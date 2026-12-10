"""Extracted loopback HTTP wire, Host/Origin validation, and response helpers (Layer 5)."""

from __future__ import annotations

import asyncio
import contextlib
from urllib.parse import urlparse

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HTTP_BODY_GUARD = 16_777_216
_HTTP_READ_TIMEOUT_SECONDS = 15.0


def _parse_loopback_host_port(
    host_header: str,
    *,
    default_port: int = 80,
) -> tuple[str, int] | None:
    cleaned = host_header.strip().lower()
    if not cleaned:
        return None
    port = default_port
    if cleaned.startswith("["):
        if "]" not in cleaned:
            return None
        end = cleaned.index("]")
        hostname = cleaned[1:end]
        rest = cleaned[end + 1 :]
        if rest:
            if not rest.startswith(":") or not rest[1:].isdigit():
                return None
            port = int(rest[1:])
    elif ":" in cleaned:
        if cleaned.count(":") != 1:
            return None
        hostname, port_str = cleaned.split(":", maxsplit=1)
        if not port_str.isdigit():
            return None
        port = int(port_str)
    else:
        hostname = cleaned
    if hostname not in _LOOPBACK_HOSTS or not (1 <= port <= 65_535):
        return None
    return hostname, port


def _is_loopback_host(host: str) -> bool:
    return _parse_loopback_host_port(host) is not None


def _is_valid_loopback_origin(
    origin: str,
    *,
    expected_host_header: str | None = None,
) -> bool:
    cleaned = origin.strip()
    if not cleaned or "@" in cleaned:
        return False
    parsed = urlparse(cleaned)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        return False
    origin_host = parsed.hostname.lower()
    if origin_host not in _LOOPBACK_HOSTS:
        return False
    default_port = 443 if parsed.scheme == "https" else 80
    try:
        origin_port = default_port if parsed.port is None else int(parsed.port)
    except ValueError:
        return False
    if expected_host_header is not None:
        expected = _parse_loopback_host_port(expected_host_header, default_port=default_port)
        if expected is None:
            return False
        exp_host, exp_port = expected
        return origin_host == exp_host and origin_port == exp_port
    return True


async def _read_http_request(
    reader: asyncio.StreamReader,
) -> tuple[str, str, dict[str, str], bytes] | None:
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", maxsplit=2)
    if len(parts) < 2:
        return None
    method, path = parts[0].upper(), parts[1].split("?", maxsplit=1)[0]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, val = line.split(":", maxsplit=1)
            headers[key.strip().lower()] = val.strip()
    length = int(headers.get("content-length", "0"))
    if length < 0 or length > _HTTP_BODY_GUARD:
        raise ValueError("Invalid or oversized Content-Length")
    body = await reader.readexactly(length) if length > 0 else b""
    return method, path, headers, body


async def _safe_write(writer: asyncio.StreamWriter, data: bytes) -> None:
    with contextlib.suppress(ConnectionError, OSError):
        writer.write(data)
        await writer.drain()


def _build_http_bytes(
    status: str,
    content_type: str,
    body: bytes,
    extra_headers: dict[str, str] | None = None,
) -> bytes:
    header_lines = [
        f"HTTP/1.1 {status}",
        f"Content-Type: {content_type}",
        f"Content-Length: {len(body)}",
        "Connection: close",
    ]
    if extra_headers:
        for key, val in extra_headers.items():
            header_lines.append(f"{key}: {val}")
    return ("\r\n".join(header_lines) + "\r\n\r\n").encode("iso-8859-1") + body
