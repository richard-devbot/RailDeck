"""Webhook SSRF URL validation, no-redirect opener, and async JSON posting (Layer 4)."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import socket
import urllib.error
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

WebhookSender = Callable[[str, bytes, dict[str, str], float], tuple[int, str]]
DnsResolver = Callable[[str, int], Sequence[str] | Sequence[tuple[Any, ...]]]

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)
_BLOCKED_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)


class WebhookUrlError(ValueError):
    """Raised fail-closed when a notification webhook URL violates scheme or SSRF guards."""


def _parse_ip(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except OSError:
        return None


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    if isinstance(addr, ipaddress.IPv4Address):
        return (addr,)
    ips: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if addr.ipv4_mapped is not None:
        ips.append(addr.ipv4_mapped)
    if addr.sixtofour is not None:
        ips.append(addr.sixtofour)
    if addr.teredo is not None:
        ips.extend(addr.teredo)
    return tuple(ips)


def _check_webhook_ip(ip_addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    for cand in _unwrap_ip(ip_addr):
        if (
            cand.is_link_local or cand.is_unspecified or cand.is_multicast
            or cand.is_reserved or cand.is_loopback or cand.is_private
            or any(cand in net for net in _BLOCKED_NETS)
        ):
            raise WebhookUrlError(f"Blocked private/metadata webhook IP: {cand}")


def _resolve_webhook_ips(host: str, port: int, resolver: DnsResolver | None) -> tuple[str, ...]:
    try:
        raw = (
            socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if resolver is None
            else resolver(host, port)
        )
    except OSError as exc:
        raise WebhookUrlError(f"DNS resolution failed for webhook host {host!r}: {exc}") from exc
    ips: list[str] = []
    for item in raw:
        ip_str = item if isinstance(item, str) else str(item[4][0])
        ips.append(ip_str.split("%", maxsplit=1)[0])
    if not ips:
        raise WebhookUrlError(f"DNS resolution returned no addresses for webhook host: {host!r}")
    return tuple(ips)


def validate_webhook_url(
    url: str,
    *,
    resolve_dns: bool = True,
    resolver: DnsResolver | None = None,
) -> str:
    """Validate webhook URL scheme, literals, and optional fail-closed DNS resolution."""
    raw = url.strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise WebhookUrlError("Webhook URL is empty or contains control characters.")
    parsed = urlsplit(raw)
    if "\\" in parsed.netloc:
        raise WebhookUrlError("Webhook URL authority contains forbidden backslash.")
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise WebhookUrlError(f"Forbidden webhook URL scheme: {scheme or '<empty>'!r}")
    if parsed.username is not None or parsed.password is not None:
        raise WebhookUrlError("Embedded credentials in webhook URL are forbidden.")
    if not parsed.hostname:
        raise WebhookUrlError(f"Webhook URL missing hostname: {raw!r}")
    host = parsed.hostname.strip().rstrip(".").lower()
    if host in _BLOCKED_METADATA_HOSTS or host == "localhost" or host.endswith(".localhost"):
        raise WebhookUrlError(f"Blocked metadata or loopback webhook host: {host!r}")
    ip_addr = _parse_ip(host)
    if ip_addr is not None:
        _check_webhook_ip(ip_addr)
        return raw
    if resolve_dns:
        port = parsed.port or (443 if scheme == "https" else 80)
        for ip_str in _resolve_webhook_ips(host, port, resolver):
            resolved_ip = _parse_ip(ip_str)
            if resolved_ip is None:
                raise WebhookUrlError(f"Unparseable resolved webhook IP: {ip_str!r}")
            _check_webhook_ip(resolved_ip)
    return raw


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Block all HTTP redirects so webhooks cannot bounce to SSRF/metadata targets."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> Any:
        code = args[2] if len(args) > 2 else 0
        raise WebhookUrlError(f"Webhook HTTP redirect blocked (status={code})")

    def http_error_302(self, *args: Any, **kwargs: Any) -> Any:
        code = args[2] if len(args) > 2 else 302
        raise WebhookUrlError(f"Webhook HTTP redirect blocked (status={code})")

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _urllib_post(
    url: str,
    body: bytes,
    headers: dict[str, str],
    timeout_seconds: float,
) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    opener = urllib.request.build_opener(_NoRedirectHandler())
    try:
        with opener.open(req, timeout=timeout_seconds) as resp:  # noqa: S310
            status = int(getattr(resp, "status", 200))
            return status, resp.read(1024).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return int(exc.code), str(exc.reason)


@dataclass(frozen=True)
class WebhookPostConfig:
    """Transport settings for async webhook JSON posting."""

    sender: WebhookSender
    resolve_dns: bool
    timeout_seconds: float


async def post_webhook_json(
    url: str,
    payload: dict[str, Any],
    config: WebhookPostConfig,
) -> tuple[int, str]:
    """Validate DNS (when enabled) and POST JSON off the asyncio event loop."""
    encoded = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    headers = {"Content-Type": "application/json; charset=utf-8", "User-Agent": "raildeck/2.1"}
    if config.resolve_dns:
        await asyncio.to_thread(validate_webhook_url, url, resolve_dns=True)
    return await asyncio.to_thread(config.sender, url, encoded, headers, config.timeout_seconds)


__all__ = [
    "DnsResolver",
    "WebhookPostConfig",
    "WebhookSender",
    "WebhookUrlError",
    "_NoRedirectHandler",
    "_urllib_post",
    "post_webhook_json",
    "validate_webhook_url",
]
