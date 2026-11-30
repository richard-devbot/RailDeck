"""RaildeckMcpServer supporting stdio JSON-RPC 2.0 and loopback Streamable HTTP."""

from __future__ import annotations

import asyncio
import json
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
_SESSION_POOL_BOUND = 256


class McpServerOptions(TypedDict, total=False):
    """Optional configuration keywords accepted by Raildeck MCP server entrypoints."""

    db_path: Path | None
    profile: str | None
    families: str | None
    output_schema_profile: str | None
    catalog_path: Path | None


def _is_loopback_host(host: str) -> bool:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif ":" in cleaned and cleaned.count(":") == 1:
        cleaned = cleaned.split(":", maxsplit=1)[0]
    return cleaned in _LOOPBACK_HOSTS


def _is_valid_loopback_origin(origin: str) -> bool:
    parsed = urlparse(origin.strip())
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    return parsed.hostname.lower() in _LOOPBACK_HOSTS


class _PlaybookAwareTransport(ErrorRecoveryTransport):
    """Transport extension exposing JIT playbook MCP resources and #483 rubric isolation."""

    def _dispatch(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if method == "resources/list":
            resources = [*list_mcp_app_resources(), *list_playbook_resources()]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": resources}}, []
        if method == "resources/templates/list":
            resp, notes = super()._dispatch(req_id, method, params)
            result = resp.get("result")
            if isinstance(result, dict):
                templates = list(result.get("resourceTemplates", []))
                templates.extend(playbook_resource_templates())
                result["resourceTemplates"] = templates
            return resp, notes
        if method == "resources/read":
            try:
                return super()._dispatch(req_id, method, params)
            except PermissionError as exc:
                err = {
                    "code": JSONRPC_INVALID_PARAMS,
                    "message": str(exc),
                    "data": {"permission_denied": True, "rule_id": "RUBRIC_ISOLATION"},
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
    """Loopback-guarded Streamable HTTP POST /mcp app with per-session hot reset."""

    def __init__(
        self,
        mcp_server: RaildeckMcpServer,
        *,
        session_pool_bound: int = _SESSION_POOL_BOUND,
    ) -> None:
        self._server = mcp_server
        self._session_pool_bound = max(1, session_pool_bound)
        self._sessions: OrderedDict[str, ErrorRecoveryTransport] = OrderedDict()

    @property
    def session_count(self) -> int:
        return len(self._sessions)

    async def handle_client(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed = await _read_http_request(reader)
            if parsed is None:
                resp = HttpResponse(400, "Bad Request", "text/plain", b"Bad request", {})
            else:
                resp = self.handle_request(*parsed)
            writer.write(resp.to_wire_bytes())
            await writer.drain()
        except asyncio.LimitOverrunError:
            writer.write(
                _build_http_bytes(
                    "431 Request Header Fields Too Large", "text/plain", b"Headers too large"
                )
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ValueError):
            writer.write(_build_http_bytes("400 Bad Request", "text/plain", b"Malformed request"))
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    def handle_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str],
        body: bytes,
    ) -> HttpResponse:
        """Route one HTTP request enforcing loopback Host/Origin and session isolation."""
        norm = {k.lower(): v for k, v in headers.items()}
        host_hdr = norm.get("host", "")
        if not host_hdr or not _is_loopback_host(host_hdr):
            return HttpResponse(403, "Forbidden", "text/plain", b"Loopback Host required", {})
        origin_hdr = norm.get("origin")
        if origin_hdr and not _is_valid_loopback_origin(origin_hdr):
            return HttpResponse(403, "Forbidden", "text/plain", b"Loopback Origin required", {})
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
    """Start an async loopback-only Streamable HTTP MCP server (ideal for in-process E2E)."""
    if not _is_loopback_host(host):
        raise ValueError(f"Streamable HTTP MCP server requires loopback host, got {host!r}")
    mcp_server = RaildeckMcpServer(workspace_root, **options)
    app = StreamableHttpApp(mcp_server)
    asyncio_server = await asyncio.start_server(app.handle_client, host=host, port=port)
    sockets = asyncio_server.sockets or ()
    bound_port = int(sockets[0].getsockname()[1]) if sockets else port
    return RunningMcpHttpServer(
        host=host,
        port=bound_port,
        mcp_server=mcp_server,
        _asyncio_server=asyncio_server,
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
            await running._asyncio_server.serve_forever()
        finally:
            await running.close()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        return 0
    return 0
