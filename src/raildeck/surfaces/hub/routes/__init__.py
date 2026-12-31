"""Declarative modular Hub RouteTable and sibling route auto-discovery."""

from __future__ import annotations

import importlib
import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

AuthTier = Literal["public", "read", "approver"]

STRICT_HTML_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; img-src 'self' data: blob:; "
        "object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def with_frame_ancestors(headers: dict[str, str], origins: tuple[str, ...]) -> dict[str, str]:
    """Return HTML security headers that let only 'self' and `origins` frame the response."""
    if "Content-Security-Policy" not in headers and "X-Frame-Options" not in headers:
        return headers
    # X-Frame-Options cannot name an origin; CSP frame-ancestors alone governs framing.
    out = {k: v for k, v in headers.items() if k != "X-Frame-Options"}
    allow = " ".join(("frame-ancestors 'self'", *origins))
    parts = [p.strip() for p in out.get("Content-Security-Policy", "").split(";") if p.strip()]
    kept = [allow if p.startswith("frame-ancestors") else p for p in parts]
    out["Content-Security-Policy"] = "; ".join(kept if allow in kept else [*kept, allow])
    return out

_STATUS_TEXT: dict[int, str] = {
    200: "OK",
    201: "Created",
    204: "No Content",
    302: "Found",
    304: "Not Modified",
    400: "Bad Request",
    401: "Unauthorized",
    403: "Forbidden",
    404: "Not Found",
    405: "Method Not Allowed",
    409: "Conflict",
    421: "Misdirected Request",
    431: "Request Header Fields Too Large",
    500: "Internal Server Error",
}
_PARAM_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


@dataclass(frozen=True)
class HttpRequest:
    """Parsed HTTP/1.1 request passed to Hub route handlers."""

    method: str
    path: str
    headers: dict[str, str]
    body: bytes = b""
    query: dict[str, list[str]] = field(default_factory=dict)
    path_params: dict[str, str] = field(default_factory=dict)

    def header(self, name: str, default: str = "") -> str:
        """Return a header value using case-insensitive lookup."""
        low = name.lower()
        for key, val in self.headers.items():
            if key.lower() == low:
                return val
        return default

    def query_one(self, key: str, default: str | None = None) -> str | None:
        """Return the first query parameter value for `key`, or `default`."""
        values = self.query.get(key)
        return values[0] if values else default

    def json_body(self) -> dict[str, Any]:
        """Parse UTF-8 JSON object body or raise ValueError."""
        if not self.body:
            return {}
        loaded = json.loads(self.body.decode("utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError("JSON request body must be an object")
        return loaded


@dataclass(frozen=True)
class HttpResponse:
    """Structured HTTP/1.1 response emitted by Hub route handlers."""

    status_code: int
    status_text: str
    content_type: str
    body: bytes
    headers: dict[str, str] = field(default_factory=dict)

    def to_wire_bytes(self) -> bytes:
        """Serialize this response into raw HTTP/1.1 wire bytes."""
        lines = [f"HTTP/1.1 {self.status_code} {self.status_text}"]
        if self.content_type:
            lines.append(f"Content-Type: {self.content_type}")
        if self.status_code not in {204, 304}:
            lines.append(f"Content-Length: {len(self.body)}")
        lines.append("Connection: close")
        for key, val in self.headers.items():
            lines.append(f"{key}: {val}")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
        return head if self.status_code in {204, 304} else head + self.body


def json_response(
    payload: Any,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    """Create a UTF-8 JSON `HttpResponse`."""
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return HttpResponse(
        status_code=status,
        status_text=_STATUS_TEXT.get(status, "OK"),
        content_type="application/json; charset=utf-8",
        body=raw,
        headers=dict(headers or {}),
    )


def html_response(
    html: str,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    """Create a UTF-8 HTML `HttpResponse`."""
    return HttpResponse(
        status_code=status,
        status_text=_STATUS_TEXT.get(status, "OK"),
        content_type="text/html; charset=utf-8",
        body=html.encode("utf-8"),
        headers=dict(headers or {}),
    )


def text_response(
    text: str,
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> HttpResponse:
    """Create a UTF-8 plain-text `HttpResponse`."""
    return HttpResponse(
        status_code=status,
        status_text=_STATUS_TEXT.get(status, "OK"),
        content_type="text/plain; charset=utf-8",
        body=text.encode("utf-8"),
        headers=dict(headers or {}),
    )


RouteHandler = Callable[[Any, HttpRequest], Awaitable[HttpResponse] | HttpResponse]


@dataclass(frozen=True)
class RouteEntry:
    """Registered declarative route binding."""

    method: str
    pattern: str
    handler: RouteHandler
    auth_tier: AuthTier
    regex: re.Pattern[str]


def _compile_pattern(pattern: str) -> re.Pattern[str]:
    parts: list[str] = ["^"]
    pos = 0
    for match in _PARAM_RE.finditer(pattern):
        parts.append(re.escape(pattern[pos : match.start()]))
        parts.append(f"(?P<{match.group(1)}>[^/]+)")
        pos = match.end()
    parts.append(re.escape(pattern[pos:]))
    parts.append("$")
    return re.compile("".join(parts))


class RouteTable:
    """Declarative route registry supporting exact and `{param}` paths."""

    def __init__(self) -> None:
        self._entries: list[RouteEntry] = []

    def add(
        self,
        method: str,
        pattern: str,
        handler: RouteHandler,
        *,
        auth_tier: AuthTier = "read",
    ) -> None:
        """Register a route handler with its HTTP method, path pattern, and auth tier."""
        self._entries.append(
            RouteEntry(
                method=method.upper(),
                pattern=pattern,
                handler=handler,
                auth_tier=auth_tier,
                regex=_compile_pattern(pattern),
            )
        )

    def match(self, method: str, path: str) -> tuple[RouteEntry, dict[str, str]] | None:
        """Return matching `(RouteEntry, path_params)` or None."""
        upper = method.upper()
        for entry in self._entries:
            if entry.method != upper:
                continue
            matched = entry.regex.match(path)
            if matched is not None:
                return entry, dict(matched.groupdict())
        return None

    def allowed_methods(self, path: str) -> list[str]:
        """Return sorted HTTP methods registered for `path` (for 405 responses)."""
        return sorted({e.method for e in self._entries if e.regex.match(path) is not None})

    def list_routes(self) -> tuple[tuple[str, str, str], ...]:
        """Return `(method, pattern, auth_tier)` tuples for introspection."""
        return tuple((e.method, e.pattern, e.auth_tier) for e in self._entries)


def discover_routes(
    router: RouteTable,
    *,
    package_dir: Path | None = None,
    package_name: str = "raildeck.surfaces.hub.routes",
) -> list[str]:
    """Auto-load sibling `*.py` route modules exposing `register_routes(router)`."""
    root = Path(__file__).parent if package_dir is None else package_dir
    loaded: list[str] = []
    if not root.is_dir():
        return loaded
    for path in sorted(root.glob("*.py")):
        if not path.is_file() or path.name.startswith("_"):
            continue
        mod_name = f"{package_name}.{path.stem}"
        module = importlib.import_module(mod_name)
        register_fn = getattr(module, "register_routes", None)
        if callable(register_fn):
            register_fn(router)
            loaded.append(mod_name)
    return loaded
