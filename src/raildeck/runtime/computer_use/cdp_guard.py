"""CDP navigation SSRF/scheme guard and wire-only secret expansion (Layer 4)."""

from __future__ import annotations

import ipaddress
import re
import socket
from collections.abc import Callable, Sequence
from typing import Any
from urllib.parse import urlsplit

SecretResolver = Callable[[str], str | None]
DnsResolver = Callable[[str, int], Sequence[str] | Sequence[tuple[Any, ...]]]

_ALLOWED_SCHEMES: frozenset[str] = frozenset({"http", "https"})

_BLOCKED_METADATA_HOSTS: frozenset[str] = frozenset(
    {
        "metadata",
        "metadata.goog",
        "metadata.google.internal",
        "metadata.azure.internal",
        "instance-data",
        "instance-data.ec2.internal",
    }
)

_ALWAYS_BLOCKED_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::/96"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fd00:ec2::254/128"),
)

_PRIVATE_NETS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("fc00::/7"),
)

_SECRET_PLACEHOLDER_RE = re.compile(r"<secret:([A-Za-z_][A-Za-z0-9_.-]{0,127})>")


class CdpNavigationError(ValueError):
    """Raised fail-closed when a CDP navigation URL violates scheme, SSRF, or host rules."""


def _normalize_host(raw_host: str) -> str:
    stripped = raw_host.strip().rstrip(".").lower()
    if not stripped:
        raise CdpNavigationError("Navigation URL is missing a hostname.")
    prefix = "*." if stripped.startswith("*.") else ""
    body = stripped[2:] if prefix else stripped
    if not body:
        raise CdpNavigationError(f"Invalid wildcard hostname: {raw_host!r}")
    try:
        return prefix + body.encode("idna").decode("ascii")
    except UnicodeError as exc:
        msg = f"Navigation hostname failed IDNA normalization: {raw_host!r}"
        raise CdpNavigationError(msg) from exc


def _parse_ip_literal(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        pass
    # Catch decimal/hex/octal/shorthand IPv4 literals (e.g. 2130706433, 0x7f000001, 127.1).
    try:
        return ipaddress.IPv4Address(socket.inet_aton(host))
    except OSError:
        return None


def _unwrap_embedded_ips(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> tuple[ipaddress.IPv4Address | ipaddress.IPv6Address, ...]:
    if isinstance(addr, ipaddress.IPv4Address):
        return (addr,)
    out: list[ipaddress.IPv4Address | ipaddress.IPv6Address] = [addr]
    if addr.ipv4_mapped is not None:
        out.append(addr.ipv4_mapped)
    if addr.sixtofour is not None:
        out.append(addr.sixtofour)
    if addr.teredo is not None:
        out.extend(addr.teredo)
    return tuple(out)


def _host_matches_allowlist(host: str, allowed_hosts: frozenset[str]) -> bool:
    if host in allowed_hosts:
        return True
    for pattern in allowed_hosts:
        if pattern.startswith("*.") and len(pattern) > 2:
            suffix = pattern[1:]
            if host.endswith(suffix) and len(host) > len(suffix):
                return True
    return False


def _check_ip_address(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_loopback: bool,
    allow_explicit_private: bool,
) -> None:
    for candidate in _unwrap_embedded_ips(addr):
        if candidate.is_loopback:
            if not allow_loopback:
                raise CdpNavigationError(f"Blocked loopback target IP: {candidate}")
            continue
        if (
            candidate.is_link_local
            or candidate.is_unspecified
            or candidate.is_multicast
            or candidate.is_reserved
            or any(candidate in net for net in _ALWAYS_BLOCKED_NETS)
        ):
            raise CdpNavigationError(f"Blocked SSRF/metadata target IP: {candidate}")
        if (
            any(candidate in net for net in _PRIVATE_NETS) or candidate.is_private
        ) and not allow_explicit_private:
            raise CdpNavigationError(f"Blocked private network target IP: {candidate}")


def _check_resolved_dns(
    host: str,
    port: int,
    *,
    allow_loopback: bool,
    resolver: DnsResolver | None = None,
) -> None:
    try:
        raw = (
            socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            if resolver is None
            else resolver(host, port)
        )
    except OSError as exc:
        msg = f"DNS resolution failed for navigation host {host!r}: {exc}"
        raise CdpNavigationError(msg) from exc
    ips = [(item if isinstance(item, str) else str(item[4][0])).split("%", 1)[0] for item in raw]
    if not ips:
        raise CdpNavigationError(f"DNS resolution returned no addresses for {host!r}")
    for ip_str in ips:
        parsed_ip = _parse_ip_literal(ip_str)
        if parsed_ip is None:
            raise CdpNavigationError(f"Unparseable resolved navigation IP: {ip_str!r}")
        _check_ip_address(
            parsed_ip,
            allow_loopback=allow_loopback,
            allow_explicit_private=False,
        )


def validate_navigation_url(
    url: str,
    *,
    allowed_hosts: Sequence[str] = (),
    allow_loopback: bool = False,
    resolver: DnsResolver | None = None,
) -> str:
    """Validate a CDP navigation URL against dangerous schemes, SSRF, and DNS rebinding."""
    raw = url.strip()
    if not raw or any(ord(ch) < 32 or ord(ch) == 127 for ch in raw):
        raise CdpNavigationError("Navigation URL is empty or contains control characters.")
    parsed = urlsplit(raw)
    if "\\" in parsed.netloc:
        raise CdpNavigationError("Navigation URL authority contains forbidden backslash.")
    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise CdpNavigationError(f"Forbidden navigation scheme: {scheme or '<empty>'!r}")
    if parsed.username is not None or parsed.password is not None:
        raise CdpNavigationError("Embedded URL credentials are forbidden in CDP navigation.")
    if not parsed.hostname:
        raise CdpNavigationError(f"Navigation URL missing hostname: {raw!r}")

    host = _normalize_host(parsed.hostname)
    normalized_allowed = frozenset(_normalize_host(h) for h in allowed_hosts if h.strip())
    explicitly_allowed = host in normalized_allowed

    if host in _BLOCKED_METADATA_HOSTS:
        raise CdpNavigationError(f"Blocked cloud metadata hostname: {host!r}")
    if normalized_allowed and not _host_matches_allowlist(host, normalized_allowed):
        raise CdpNavigationError(f"Navigation host {host!r} is not in allowed_hosts.")

    loopback_ok = allow_loopback or explicitly_allowed
    if host == "localhost" or host.endswith(".localhost"):
        if not loopback_ok:
            raise CdpNavigationError(f"Blocked loopback hostname: {host!r}")
        return raw

    ip_literal = _parse_ip_literal(host)
    if ip_literal is not None:
        _check_ip_address(
            ip_literal,
            allow_loopback=loopback_ok,
            allow_explicit_private=explicitly_allowed,
        )
        return raw

    port = parsed.port or (443 if scheme == "https" else 80)
    _check_resolved_dns(host, port, allow_loopback=loopback_ok, resolver=resolver)
    return raw


def enforce_allowlisted_navigation_url(
    url: str,
    *,
    allowed_hosts: Sequence[str],
    allow_loopback: bool = False,
    resolver: DnsResolver | None = None,
) -> str:
    """Require an explicit non-empty `allowed_hosts` allowlist and fail-closed SSRF validation."""
    if not any(h.strip() for h in allowed_hosts):
        raise CdpNavigationError("CDP navigation requires a non-empty allowed_hosts allowlist.")
    return validate_navigation_url(
        url,
        allowed_hosts=allowed_hosts,
        allow_loopback=allow_loopback,
        resolver=resolver,
    )


def validate_redirect_url(
    redirect_url: str,
    *,
    allowed_hosts: Sequence[str] = (),
    allow_loopback: bool = False,
    resolver: DnsResolver | None = None,
) -> str:
    """Fail-closed guard for HTTP redirect targets, blocking `file://` and internal hosts."""
    return validate_navigation_url(
        redirect_url,
        allowed_hosts=allowed_hosts,
        allow_loopback=allow_loopback,
        resolver=resolver,
    )


def expand_secret_placeholder(
    text: str,
    secret_resolver: SecretResolver | None,
) -> tuple[str, tuple[str, ...]]:
    """Expand `<secret:NAME>` placeholders wire-only for `TYPE_TEXT`, failing closed if missing."""
    matches = list(_SECRET_PLACEHOLDER_RE.finditer(text))
    if not matches:
        return text, ()
    if secret_resolver is None:
        raise ValueError("Secret placeholder requires a configured secret_resolver.")

    used: list[str] = []
    seen: set[str] = set()

    def _replace(match: re.Match[str]) -> str:
        name = match.group(1)
        resolved = secret_resolver(name)
        if resolved is None:
            raise ValueError(f"Unknown secret placeholder: {name!r}")
        if name not in seen:
            seen.add(name)
            used.append(name)
        return resolved

    expanded = _SECRET_PLACEHOLDER_RE.sub(_replace, text)
    return expanded, tuple(used)
