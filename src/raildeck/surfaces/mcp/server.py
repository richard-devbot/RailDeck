"""RaildeckMcpServer supporting stdio JSON-RPC 2.0 and loopback Streamable HTTP."""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import sys
from collections import OrderedDict
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, TextIO, TypedDict, Unpack

from raildeck.surfaces.mcp._http_wire import (
    _HTTP_READ_TIMEOUT_SECONDS,
    _build_http_bytes,
    _is_loopback_host,
    _is_valid_loopback_origin,
    _read_http_request,
    _safe_write,
)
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

_SESSION_POOL_BOUND = 256
_CANONICAL_ROLES: tuple[str, ...] = (
    "builder", "validator", "orchestrator", "adjudicator", "redteam",
)
_CANONICAL_ROLE_SET: frozenset[str] = frozenset(_CANONICAL_ROLES)


class McpServerOptions(TypedDict, total=False):
    """Optional configuration keywords accepted by Raildeck MCP server entrypoints."""

    db_path: Path | None
    profile: str | None
    families: str | None
    output_schema_profile: str | None
    catalog_path: Path | None
    session_role: str | None
    default_autonomy: str | None
    auth_token: str | None
    role_tokens: Mapping[str, str] | None


class _PlaybookAwareTransport(ErrorRecoveryTransport):
    """Transport extension exposing JIT playbook MCP resources and #483 rubric isolation."""

    def _dispatch(
        self, req_id: Any, method: str, params: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if method == "resources/list":
            ws_root = getattr(self.runtime, "workspace_root", None)
            res = [*list_mcp_app_resources(), *list_playbook_resources(workspace_root=ws_root)]
            return {"jsonrpc": "2.0", "id": req_id, "result": {"resources": res}}, []
        if method == "resources/templates/list":
            resp, notes = super()._dispatch(req_id, method, params)
            result = resp.get("result")
            if isinstance(result, dict):
                result["resourceTemplates"] = [
                    *result.get("resourceTemplates", []), *playbook_resource_templates(),
                ]
            return resp, notes
        if method in {"resources/read", "tools/call"} or method.startswith("tasks/"):
            try:
                return super()._dispatch(req_id, method, params)
            except PermissionError as exc:
                rule_id = (
                    "RUBRIC_ISOLATION" if method == "resources/read" else "MCP_PERMISSION_DENIED"
                )
                err = {
                    "code": JSONRPC_INVALID_PARAMS, "message": str(exc),
                    "data": {"permission_denied": True, "rule_id": rule_id},
                }
                return {"jsonrpc": "2.0", "id": req_id, "error": err}, []
        return super()._dispatch(req_id, method, params)


class RaildeckMcpServer:
    """Hot/Cold Raildeck MCP server managing deferred catalog and per-role runtime pool."""

    def __init__(self, workspace_root: Path, **options: Unpack[McpServerOptions]) -> None:
        self._workspace_root = workspace_root.resolve()
        self._db_path = options.get("db_path")
        self._default_autonomy = options.get("default_autonomy")
        self._catalog_config = CatalogConfig(
            profile=options.get("profile"),
            families=options.get("families"),
            output_schema_profile=options.get("output_schema_profile"),
        )
        self._deferred = DeferredMcpCatalog.load(options.get("catalog_path"))
        self._runtime = LazyMcpRuntime(
            self._workspace_root,
            db_path=self._db_path,
            session_role=options.get("session_role") or "builder",
            default_autonomy=self._default_autonomy,
        )
        self._role_runtimes: dict[str, LazyMcpRuntime] = {
            self._runtime.session_role: self._runtime
        }

    @property
    def deferred_catalog(self) -> DeferredMcpCatalog:
        return self._deferred

    @property
    def runtime(self) -> LazyMcpRuntime:
        return self._runtime

    def _runtime_for_role(self, session_role: str | None) -> LazyMcpRuntime:
        if session_role is None:
            return self._runtime
        cleaned = session_role.strip().lower()
        if cleaned == self._runtime.session_role:
            return self._runtime
        if cleaned not in _CANONICAL_ROLE_SET:
            raise ValueError(f"Unsupported MCP session role: {session_role!r}")
        existing = self._role_runtimes.get(cleaned)
        if existing is not None:
            return existing
        created = LazyMcpRuntime(
            self._workspace_root, db_path=self._db_path,
            session_role=cleaned, default_autonomy=self._default_autonomy,
        )
        self._role_runtimes[cleaned] = created
        return created

    def new_transport(self, *, session_role: str | None = None) -> ErrorRecoveryTransport:
        """Create a fresh per-connection transport pinned to `session_role`."""
        progressive = ProgressiveCatalog(self._deferred, config=self._catalog_config)
        return _PlaybookAwareTransport(progressive, self._runtime_for_role(session_role))

    def close(self) -> None:
        for rt in self._role_runtimes.values():
            rt.close()


def serve_stdio_streams(server: RaildeckMcpServer, stdin: TextIO, stdout: TextIO) -> int:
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
                "jsonrpc": "2.0", "id": None,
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


def run_stdio_server(workspace_root: Path, **options: Unpack[McpServerOptions]) -> int:
    """Run Raildeck MCP server over stdio (pinned CLI/connector interface)."""
    server = RaildeckMcpServer(workspace_root, **options)
    try:
        return serve_stdio_streams(server, sys.stdin, sys.stdout)
    finally:
        server.close()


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
            f"{self.status_code} {self.status_text}", self.content_type, self.body, self.headers
        )


def _text_resp(status_code: int, status_text: str, message: bytes) -> HttpResponse:
    return HttpResponse(status_code, status_text, "text/plain", message, {})


def _json_resp(
    status_code: int, status_text: str, body: bytes, headers: dict[str, str] | None = None
) -> HttpResponse:
    return HttpResponse(status_code, status_text, "application/json", body, headers or {})


@dataclass
class RunningMcpHttpServer:
    """Handle for an active in-process asyncio Streamable HTTP MCP server."""

    host: str
    port: int
    mcp_server: RaildeckMcpServer
    _asyncio_server: asyncio.Server
    auth_token: str = ""
    role_tokens: dict[str, str] = field(default_factory=dict)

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


@dataclass(frozen=True)
class _HttpSession:
    transport: ErrorRecoveryTransport
    role: str
    token_digest: str


def _build_role_tokens(
    primary_role: str, auth_token: str | None, role_tokens: Mapping[str, str] | None,
) -> tuple[dict[str, str], str]:
    tokens = {
        r: v for r in _CANONICAL_ROLES
        if (v := os.environ.get(f"RDK_MCP_HTTP_TOKEN_{r.upper()}", "").strip())
    }
    for raw_role, raw_tok in (role_tokens or {}).items():
        role_key, tok_clean = str(raw_role).strip().lower(), str(raw_tok).strip()
        if role_key not in _CANONICAL_ROLE_SET or not tok_clean:
            raise ValueError(f"Invalid role or empty Bearer token for role {raw_role!r}")
        tokens[role_key] = tok_clean
    explicit = (auth_token or "").strip()
    env_primary = os.environ.get("RDK_MCP_HTTP_TOKEN", "").strip()
    if explicit:
        tokens[primary_role] = explicit
    elif primary_role not in tokens:
        tokens[primary_role] = env_primary or secrets.token_urlsafe(32)
    seen_tokens: dict[str, str] = {}
    for role_key, tok_val in tokens.items():
        if (prev := seen_tokens.get(tok_val)) is not None and prev != role_key:
            raise ValueError(f"Duplicate Bearer token configured for {prev!r} and {role_key!r}")
        seen_tokens[tok_val] = role_key
    return tokens, tokens[primary_role]


def _token_sha256(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class StreamableHttpApp:
    """Loopback + role-scoped Bearer Streamable HTTP POST /mcp app with session binding."""

    def __init__(
        self,
        mcp_server: RaildeckMcpServer,
        *,
        session_pool_bound: int = _SESSION_POOL_BOUND,
        auth_token: str | None = None,
        role_tokens: Mapping[str, str] | None = None,
    ) -> None:
        self._server = mcp_server
        self._session_pool_bound = max(1, session_pool_bound)
        self._sessions: OrderedDict[str, _HttpSession] = OrderedDict()
        primary_role = mcp_server.runtime.session_role
        self._role_tokens, self._auth_token = _build_role_tokens(
            primary_role, auth_token, role_tokens
        )
        self._token_entries: tuple[tuple[str, str, str], ...] = tuple(
            (tok, role, _token_sha256(tok)) for role, tok in self._role_tokens.items()
        )

    @property
    def auth_token(self) -> str:
        """Return the primary Bearer token required for Streamable HTTP requests."""
        return self._auth_token

    @property
    def role_tokens(self) -> dict[str, str]:
        """Return a copy of configured role-scoped Bearer tokens."""
        return dict(self._role_tokens)

    @property
    def session_count(self) -> int:
        return len(self._sessions)

    def _authenticate_role(self, headers: dict[str, str]) -> tuple[str, str] | None:
        raw = headers.get("authorization", "").strip()
        if len(raw) < 8 or raw[:7].lower() != "bearer ":
            return None
        candidate = raw[7:].strip()
        if not candidate:
            return None
        matched: tuple[str, str] | None = None
        for expected_tok, role, digest in self._token_entries:
            if hmac.compare_digest(candidate, expected_tok):
                matched = (role, digest)
        return matched

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
    ) -> None:
        try:
            parsed = await asyncio.wait_for(
                _read_http_request(reader), timeout=_HTTP_READ_TIMEOUT_SECONDS
            )
            resp = (
                _text_resp(400, "Bad Request", b"Bad request")
                if parsed is None
                else self.handle_request(*parsed)
            )
            await _safe_write(writer, resp.to_wire_bytes())
        except TimeoutError:
            await _safe_write(
                writer, _build_http_bytes("408 Request Timeout", "text/plain", b"Request timeout")
            )
        except asyncio.LimitOverrunError:
            err_st = "431 Request Header Fields Too Large"
            await _safe_write(writer, _build_http_bytes(err_st, "text/plain", b"Headers too large"))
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
        self, method: str, path: str, headers: dict[str, str], body: bytes,
    ) -> HttpResponse:
        """Route one HTTP request enforcing loopback Host/Origin, Bearer auth, and isolation."""
        norm = {k.lower(): v for k, v in headers.items()}
        host_hdr = norm.get("host", "")
        if not host_hdr or not _is_loopback_host(host_hdr):
            return _text_resp(403, "Forbidden", b"Loopback Host required")
        origin_hdr = norm.get("origin")
        if origin_hdr and not _is_valid_loopback_origin(
            origin_hdr, expected_host_header=host_hdr
        ):
            return _text_resp(403, "Forbidden", b"Loopback Origin required")
        caller = self._authenticate_role(norm)
        if caller is None:
            return _json_resp(
                401, "Unauthorized", b'{"error":"Bearer token required"}',
                {"WWW-Authenticate": "Bearer"},
            )
        if path != "/mcp":
            return _text_resp(404, "Not Found", b"Not found")
        if method == "DELETE":
            return self._handle_delete(norm, caller)
        if method != "POST":
            return _text_resp(405, "Method Not Allowed", b"POST /mcp required")
        return self._handle_post(norm, body, caller)

    def _session_matches(self, session: _HttpSession, caller: tuple[str, str]) -> bool:
        caller_role, caller_digest = caller
        return session.role == caller_role and hmac.compare_digest(
            session.token_digest, caller_digest
        )

    def _handle_delete(self, headers: dict[str, str], caller: tuple[str, str]) -> HttpResponse:
        sid = headers.get("mcp-session-id")
        if sid and (existing := self._sessions.get(sid)) is not None:
            if not self._session_matches(existing, caller):
                return _json_resp(403, "Forbidden", b'{"error":"Session role/token mismatch"}')
            self._sessions.pop(sid, None)
        return _text_resp(204, "No Content", b"")

    def _handle_post(
        self, headers: dict[str, str], body: bytes, caller: tuple[str, str],
    ) -> HttpResponse:
        try:
            message = json.loads(body.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            err = {
                "jsonrpc": "2.0", "id": None,
                "error": {"code": JSONRPC_PARSE_ERROR, "message": f"Parse error: {exc}"},
            }
            return _json_resp(400, "Bad Request", json.dumps(err, separators=(",", ":")).encode())
        caller_role, caller_digest = caller
        sid = headers.get("mcp-session-id")
        is_new_session = sid is None
        if sid is not None:
            session = self._sessions.get(sid)
            if session is None:
                return _json_resp(404, "Not Found", b'{"error":"Unknown Mcp-Session-Id"}')
            if not self._session_matches(session, caller):
                return _json_resp(403, "Forbidden", b'{"error":"Session role/token mismatch"}')
            self._sessions.move_to_end(sid)
            transport = session.transport
        else:
            transport = self._server.new_transport(session_role=caller_role)

        response, notifications = transport.handle_message(message)
        is_valid_rpc = (
            isinstance(message, dict) and message.get("jsonrpc") == "2.0"
            and isinstance(message.get("method"), str) and bool(message.get("method"))
        )
        if is_new_session and is_valid_rpc:
            sid = f"mcp_{secrets.token_hex(12)}"
            self._sessions[sid] = _HttpSession(transport, caller_role, caller_digest)
            while len(self._sessions) > self._session_pool_bound:
                self._sessions.popitem(last=False)

        extra = {"Mcp-Session-Id": sid} if sid is not None else {}
        if response is None:
            return _json_resp(202, "Accepted", b"", extra)
        accept = headers.get("accept", "").lower()
        if "text/event-stream" in accept and notifications:
            frames = [
                f"event: message\ndata: {json.dumps(item, separators=(',', ':'))}\n\n"
                for item in [*notifications, response]
            ]
            return HttpResponse(200, "OK", "text/event-stream", "".join(frames).encode(), extra)
        if notifications:
            extra["X-Raildeck-Notifications-Dropped"] = str(len(notifications))
        return _json_resp(200, "OK", json.dumps(response, separators=(",", ":")).encode(), extra)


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
    mcp_server = RaildeckMcpServer(workspace_root, **options)
    app = StreamableHttpApp(
        mcp_server, auth_token=options.get("auth_token"), role_tokens=options.get("role_tokens"),
    )
    asyncio_server = await asyncio.start_server(app.handle_client, host=host, port=port)
    sockets = asyncio_server.sockets or ()
    bound_port = int(sockets[0].getsockname()[1]) if sockets else port
    return RunningMcpHttpServer(
        host=host, port=bound_port, mcp_server=mcp_server, _asyncio_server=asyncio_server,
        auth_token=app.auth_token, role_tokens=app.role_tokens,
    )


def _write_http_token_file(port: int, token: str) -> Path:
    from raildeck.kernel.trust import resolve_raildeck_home

    tokens_dir = resolve_raildeck_home() / "tokens"
    tokens_dir.mkdir(parents=True, exist_ok=True)
    with contextlib.suppress(OSError):
        os.chmod(tokens_dir, 0o700)
    token_path = tokens_dir / f"mcp_http_{port}.token"
    fd = os.open(token_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, (token + "\n").encode("utf-8"))
    finally:
        os.close(fd)
    with contextlib.suppress(OSError):
        os.chmod(token_path, 0o600)
    return token_path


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
        token_path = _write_http_token_file(running.port, running.auth_token)
        try:
            print(
                f"Raildeck MCP HTTP: {running.url} (Bearer token file: {token_path})",
                file=sys.stderr, flush=True,
            )
            await running._asyncio_server.serve_forever()
        finally:
            with contextlib.suppress(OSError):
                token_path.unlink(missing_ok=True)
            await running.close()

    try:
        asyncio.run(_serve())
    except KeyboardInterrupt:
        return 0
    return 0
