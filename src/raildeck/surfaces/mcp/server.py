"""RaildeckMcpServer supporting stdio JSON-RPC 2.0 and loopback Streamable HTTP."""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import os
import secrets
import sys
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO, TypedDict, Unpack
from urllib.parse import urlparse

from raildeck.surfaces.mcp._runtime import LazyMcpRuntime
from raildeck.surfaces.mcp.apps_ui import list_mcp_app_resources
from raildeck.surfaces.mcp.catalog import (
    CatalogConfig,
    DeferredMcpCatalog,
    ProgressiveCatalog,
    list_playbook_resources,
    playbook_resource_templates,
)
from raildeck.surfaces.mcp.transport import (
    JSONRPC_INVALID_PARAMS,
    JSONRPC_PARSE_ERROR,
    ErrorRecoveryTransport,
)

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})
_HTTP_BODY_GUARD = 16_777_216
_HTTP_READ_TIMEOUT_SECONDS = 15.0
_SESSION_POOL_BOUND = 256


class McpServerOptions(TypedDict, total=False):
    """Optional configuration keywords accepted by Raildeck MCP server entrypoints."""

    db_path: Path | None
    profile: str | None
    families: str | None
    output_schema_profile: str | None
    catalog_path: Path | None
    session_role: str | None
    auth_token: str | None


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


class _PlaybookAwareTransport(ErrorRecoveryTransport):
    """Transport extension exposing JIT playbook MCP resources and #483 rubric isolation."""

    def _dispatch(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if method == "resources/list":
            ws_root = getattr(self.runtime, "workspace_root", None)
            pb_res = list_playbook_resources(workspace_root=ws_root)
            resources = [*list_mcp_app_resources(), *pb_res]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}, []
        if method == "resources/templates/list":
            resp, notes = super()._dispatch(req_id, method, params)
            result = resp.get("result")
            if isinstance(result, dict):
                templates = list(result.get("resourceTemplates", []))
                templates.extend(playbook_resource_templates())
                result["resourceTemplates"] = templates
            return resp, notes
        if method in {"resources/read", "tools/call"}:
            try:
                return super()._dispatch(req_id, method, params)
            except PermissionError as exc:
                rule_id = (
                    "RUBRIC_ISOLATION" if method == "resources/read" else "MCP_PERMISSION_DENIED"
                )
                err = {
                    "code": JSONRPC_INVALID_PARAMS,
                    "message": str(exc),
                    "data": {"permission_denied": True, "rule_id": rule_id},
                }
                return {"jsonrpc": "2.0", "id": req_id, "error": err}, []
        return super()._dispatch(req_id, method, params)


class RaildeckMcpServer:
    """Hot/Cold Raildeck MCP server managing deferred catalog and per-connection sessions."""

    def __init__(
        self,
        workspace_root: Path,
        **options: Unpack[McpServerOptions],
    ) -> None:
        self._workspace_root = workspace_root.resolve()
        self._catalog_config = CatalogConfig(
            profile=options.get("profile"),
            families=options.get("families"),
            output_schema_profile=options.get("output_schema_profile"),
        )
        self._deferred = DeferredMcpCatalog.load(options.get("catalog_path"))
        self._runtime = LazyMcpRuntime(
            self._workspace_root,
            db_path=options.get("db_path"),
            session_role=options.get("session_role") or "builder",
        )

    @property
    def deferred_catalog(self) -> DeferredMcpCatalog:
        return self._deferred

    @property
    def runtime(self) -> LazyMcpRuntime:
        return self._runtime

    def new_transport(self) -> ErrorRecoveryTransport:
        """Create a fresh per-connection transport reset cleanly to initial hot inventory."""
        progressive = ProgressiveCatalog(self._deferred, config=self._catalog_config)
        return _PlaybookAwareTransport(progressive, self._runtime)

    def close(self) -> None:
        self._runtime.close()


def serve_stdio_streams(
    server: RaildeckMcpServer,
    stdin: TextIO,
    stdout: TextIO,
) -> int:
    """Run newline-delimited JSON-RPC 2.0 loop over text streams until EOF."""
    transport = server.new_transport()
    for raw_line in stdin:
        line = raw_line.strip()
        if not line:
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": JSONRPC_PARSE_ERROR, "message": f"Parse error: {exc}"},
            }
            stdout.write(json.dumps(err, separators=(",", ":")) + "\n")
            stdout.flush()
            continue
        response, notifications = transport.handle_message(payload)
        for note in notifications:
            stdout.write(json.dumps(note, separators=(",", ":")) + "\n")
        if response is not None:
            stdout.write(json.dumps(response, separators=(",", ":")) + "\n")
        stdout.flush()
    return 0


def run_stdio_server(
    workspace_root: Path,
    *,
    db_path: Path | None = None,
    profile: str | None = None,
    families: str | None = None,
) -> int:
    """Run Raildeck MCP server over stdio (pinned CLI/connector interface)."""
    server = RaildeckMcpServer(
        workspace_root,
        db_path=db_path,
        profile=profile,
        families=families,
    )
    try:
        return serve_stdio_streams(server, sys.stdin, sys.stdout)
    finally:
        server.close()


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


@dataclass(frozen=True)
class HttpResponse:
    """Structured HTTP response emitted by StreamableHttpApp."""

    status_code: int
    status_text: str
    content_type: str
    body: bytes
    headers: dict[str, str]

    def to_wire_bytes(self) -> bytes:
        return _build_http_bytes(
            f"{self.status_code} {self.status_text}",
            self.content_type,
            self.body,
            self.headers,
        )


@dataclass
class RunningMcpHttpServer:
    """Handle for an active in-process asyncio Streamable HTTP MCP server."""

    host: str
    port: int
    mcp_server: RaildeckMcpServer
    _asyncio_server: asyncio.Server
    auth_token: str = ""

    @property
    def url(self) -> str:
        return f"http://{self.host}:{self.port}/mcp"

    async def close(self) -> None:
        self._asyncio_server.close()
        await self._asyncio_server.wait_closed()
        self.mcp_server.close()

    async def __aenter__(self) -> RunningMcpHttpServer:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()


class StreamableHttpApp:
    """Loopback + Bearer-guarded Streamable HTTP POST /mcp app with per-session hot reset."""

    def __init__(
        self,
        mcp_server: RaildeckMcpServer,
        *,
        session_pool_bound: int = _SESSION_POOL_BOUND,
        auth_token: str | None = None,
    ) -> None:
        self._server = mcp_server
        self._session_pool_bound = max(1, session_pool_bound)
        self._sessions: OrderedDict[str, ErrorRecoveryTransport] = OrderedDict()
        explicit = (auth_token or "").strip()
        env_tok = os.environ.get("RDK_MCP_HTTP_TOKEN", "").strip()
        self._auth_token = explicit or env_tok or secrets.token_urlsafe(32)

    @property
    def auth_token(self) -> str:
        """Return the active Bearer token required for Streamable HTTP requests."""
        return self._auth_token

    @property
    def session_count(self) -> int:
        return len(self._sessions)

    def _is_authorized(self, headers: dict[str, str]) -> bool:
        raw = headers.get("authorization", "").strip()
        if len(raw) < 8 or raw[:7].lower() != "bearer ":
            return False
        candidate = raw[7:].strip()
        return bool(candidate) and hmac.compare_digest(candidate, self._auth_token)

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed = await asyncio.wait_for(
                _read_http_request(reader),
                timeout=_HTTP_READ_TIMEOUT_SECONDS,
            )
            if parsed is None:
                resp = HttpResponse(400, "Bad Request", "text/plain", b"Bad request", {})
            else:
                resp = self.handle_request(*parsed)
            await _safe_write(writer, resp.to_wire_bytes())
        except TimeoutError:
            await _safe_write(
                writer, _build_http_bytes("408 Request Timeout", "text/plain", b"Request timeout")
            )
        except asyncio.LimitOverrunError:
            await _safe_write(
                writer,
                _build_http_bytes(
                    "431 Request Header Fields Too Large", "text/plain", b"Headers too large"
                ),
            )
        except (asyncio.IncompleteReadError, ValueError):
            await _safe_write(
                writer, _build_http_bytes("400 Bad Request", "text/plain", b"Malformed request")
            )
        except ConnectionError:
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    def handle_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> HttpResponse:
        """Route one HTTP request enforcing loopback Host/Origin, Bearer auth, and isolation."""
        norm = {k.lower(): v for k, v in headers.items()}
        host_hdr = norm.get("host", "")
        if not host_hdr or not _is_loopback_host(host_hdr):
            return HttpResponse(403, "Forbidden", "text/plain", b"Loopback Host required", {})
        origin_hdr = norm.get("origin")
        if origin_hdr and not _is_valid_loopback_origin(
            origin_hdr, expected_host_header=host_hdr
        ):
            return HttpResponse(403, "Forbidden", "text/plain", b"Loopback Origin required", {})
        if not self._is_authorized(norm):
            return HttpResponse(
                401,
                "Unauthorized",
                "application/json",
                b'{"error":"Bearer token required"}',
                {"WWW-Authenticate": "Bearer"},
            )
        if path != "/mcp":
            return HttpResponse(404, "Not Found", "text/plain", b"Not found", {})
        if method == "DELETE":
            sid = norm.get("mcp-session-id")
            if sid:
                self._sessions.pop(sid, None)
            return HttpResponse(204, "No Content", "text/plain", b"", {})
        if method != "POST":
            return HttpResponse(405, "Method Not Allowed", "text/plain", b"POST /mcp required", {})
        return self._handle_post(norm, body)

    def _handle_post(self, headers: dict[str, str], body: bytes) -> HttpResponse:
        try:
            message = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err = {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": JSONRPC_PARSE_ERROR, "message": f"Parse error: {exc}"},
            }
            return HttpResponse(
                400,
                "Bad Request",
                "application/json",
                json.dumps(err, separators=(",", ":")).encode("utf-8"),
                {},
            )
        sid = headers.get("mcp-session-id")
        is_new_session = sid is None
        if sid is not None:
            transport = self._sessions.get(sid)
            if transport is None:
                return HttpResponse(
                    404, "Not Found", "application/json", b'{"error":"Unknown Mcp-Session-Id"}', {}
                )
            self._sessions.move_to_end(sid)
        else:
            # New connection without a session ID always resets cleanly to the hot inventory.
            transport = self._server.new_transport()

        response, notifications = transport.handle_message(message)
        is_valid_rpc = (
            isinstance(message, dict)
            and message.get("jsonrpc") == "2.0"
            and isinstance(message.get("method"), str)
            and bool(message.get("method"))
        )
        if is_new_session and is_valid_rpc:
            sid = f"mcp_{secrets.token_hex(12)}"
            self._sessions[sid] = transport
            while len(self._sessions) > self._session_pool_bound:
                self._sessions.popitem(last=False)

        extra = {"Mcp-Session-Id": sid} if sid is not None else {}
        if response is None:
            return HttpResponse(202, "Accepted", "application/json", b"", extra)
        accept = headers.get("accept", "").lower()
        if "text/event-stream" in accept and notifications:
            frames = [
                f"event: message\ndata: {json.dumps(item, separators=(',', ':'))}\n\n"
                for item in [*notifications, response]
            ]
            return HttpResponse(200, "OK", "text/event-stream", "".join(frames).encode(), extra)
        if notifications:
            extra["X-Raildeck-Notifications-Dropped"] = str(len(notifications))
        return HttpResponse(
            200,
            "OK",
            "application/json",
            json.dumps(response, separators=(",", ":")).encode("utf-8"),
            extra,
        )


async def start_http_server(
    workspace_root: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    **options: Unpack[McpServerOptions],
) -> RunningMcpHttpServer:
    """Start an async loopback-only Bearer-authenticated Streamable HTTP MCP server."""
    if not _is_loopback_host(host):
        raise ValueError(f"Streamable HTTP MCP server requires loopback host, got {host!r}")
    auth_token = options.get("auth_token")
    mcp_server = RaildeckMcpServer(workspace_root, **options)
    app = StreamableHttpApp(mcp_server, auth_token=auth_token)
    asyncio_server = await asyncio.start_server(app.handle_client, host=host, port=port)
    sockets = asyncio_server.sockets or ()
    bound_port = int(sockets[0].getsockname()[1]) if sockets else port
    return RunningMcpHttpServer(
        host=host,
        port=bound_port,
        mcp_server=mcp_server,
        _asyncio_server=asyncio_server,
        auth_token=app.auth_token,
    )


def run_http_server(
    workspace_root: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8765,
    **options: Unpack[McpServerOptions],
) -> int:
    """Run Raildeck Streamable HTTP MCP server on loopback until interrupted."""

    async def _serve() -> None:
        running = await start_http_server(workspace_root, host=host, port=port, **options)
        try:
            print(
                f"Raildeck MCP HTTP: {running.url} "
                f"(Authorization: Bearer {running.auth_token})",
                file=sys.stderr,
                flush=True,
            )
            await running._asyncio_server.serve_forever()
        finally:
            await running.close()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        return 0
    return 0
