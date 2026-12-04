"""Zero-Node async HTTP/1.1 + RFC 6455 WebSocket Hub server for Raildeck."""

from __future__ import annotations

import asyncio
import contextlib
import importlib
import importlib.util
import inspect
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import parse_qs, quote, urlsplit

import raildeck.kernel.approvals as k_appr
import raildeck.surfaces.hub.auth as hub_auth
import raildeck.surfaces.hub.projection as hub_proj
import raildeck.surfaces.hub.routes as hub_routes
import raildeck.surfaces.hub.routes.live_metrics as live_metrics
import raildeck.surfaces.hub.steering as hub_steer
import raildeck.surfaces.hub.ws as hub_ws
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.outbox import CommandConflictError, StaleRevisionError
from raildeck.kernel.tasks import InvalidTransitionError, RunNotFoundError, TaskNotFoundError
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    json_response,
    text_response,
)

_HTTP_BODY_GUARD = 4_194_304
_HTTP_READ_TIMEOUT_SECONDS = 15.0
_HTML_SECURITY_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; img-src 'self' data: blob:; "
        "object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
_STEER_ERRORS = (
    StaleRevisionError, CommandConflictError, RunNotFoundError,
    TaskNotFoundError, InvalidTransitionError, KeyError, ValueError,
)


async def _read_http_request(reader: asyncio.StreamReader) -> HttpRequest | None:
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", maxsplit=2)
    if len(parts) < 2:
        return None
    parsed = urlsplit(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, val = line.split(":", maxsplit=1)
            headers[key.strip().lower()] = val.strip()
    length = int(headers.get("content-length", "0"))
    if length < 0 or length > _HTTP_BODY_GUARD:
        raise ValueError("Invalid or oversized Content-Length")
    body = await reader.readexactly(length) if length > 0 else b""
    return HttpRequest(
        method=parts[0].upper(), path=parsed.path or "/",
        headers=headers, body=body, query=parse_qs(parsed.query, keep_blank_values=True),
    )


def _etag_matches(if_none_match: str, etag: str) -> bool:
    return any(t.strip() in {"*", etag, f"W/{etag}"} for t in if_none_match.split(","))


async def _safe_write(writer: asyncio.StreamWriter, data: bytes) -> None:
    with contextlib.suppress(ConnectionError, OSError):
        writer.write(data)
        await writer.drain()


async def _write_err(writer: asyncio.StreamWriter, msg: str, status: int) -> None:
    await _safe_write(writer, json_response({"error": msg}, status=status).to_wire_bytes())


async def _write_resp(writer: asyncio.StreamWriter, resp: HttpResponse) -> None:
    await _safe_write(writer, resp.to_wire_bytes())


async def _tail_outbox_loop(hub: HubServer, interval: float = 1.0) -> None:
    """Tail cross-process SQLite outbox rows and push them live to WebSocket subscribers."""
    last_seq = hub.stores.outbox.latest_seq()
    sql = (
        "SELECT seq, event_id, run_id, task_id, event_type, actor, payload_json, occurred_at "
        "FROM outbox WHERE seq > ? ORDER BY seq ASC LIMIT 100"
    )
    while True:
        await asyncio.sleep(interval)
        try:
            rows = hub.db.query_all(sql, (last_seq,))
        except Exception:  # noqa: BLE001
            continue
        for row in rows:
            seq = int(row["seq"])
            last_seq = seq
            if seq in hub._published_seqs:
                hub._published_seqs.discard(seq)
                continue
            try:
                payload = json.loads(str(row["payload_json"]))
            except ValueError:
                payload = {}
            hub.event_hub.publish_event({
                "seq": seq, "event_id": str(row["event_id"]), "run_id": str(row["run_id"]),
                "task_id": row["task_id"], "event_type": str(row["event_type"]),
                "actor": str(row["actor"]),
                "payload": payload if isinstance(payload, dict) else {},
                "occurred_at": str(row["occurred_at"]),
            })
        if hub._published_seqs:
            hub._published_seqs.difference_update({s for s in hub._published_seqs if s <= last_seq})


def _build_env_notification_pump(db: KernelDatabase, outbox: Any) -> Any | None:
    """Instantiate OutboxNotificationPump when webhook env vars are configured."""
    env = os.environ
    slack = env.get("RDK_SLACK_WEBHOOK", "").strip()
    teams = env.get("RDK_TEAMS_WEBHOOK", "").strip()
    discord = env.get("RDK_DISCORD_WEBHOOK", "").strip()
    tg_tok = env.get("RDK_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = env.get("RDK_TELEGRAM_CHAT_ID", "").strip()
    if not any((slack, teams, discord, tg_tok and tg_chat)):
        return None
    import raildeck.runtime.notifications as notif

    channels: list[notif.NotificationChannel] = []
    pairs = (
        (slack, notif.SlackWebhookChannel), (teams, notif.TeamsWebhookChannel),
        (discord, notif.DiscordWebhookChannel),
    )
    for url, cls in pairs:
        if url:
            with contextlib.suppress(ValueError):
                channels.append(cls(url))
    if tg_tok and tg_chat:
        with contextlib.suppress(ValueError):
            channels.append(notif.TelegramBotChannel(tg_tok, tg_chat))
    return notif.OutboxNotificationPump(db, outbox, channels) if channels else None


async def _notification_pump_loop(pump: Any, interval: float = 1.0) -> None:
    """Background tick draining durable SQLite outbox events into configured webhooks."""
    while True:
        await asyncio.sleep(interval)
        with contextlib.suppress(Exception):
            await pump.pump_once()


@dataclass
class RunningHubServer:
    """Handle for an active asyncio HubServer (TCP loopback or Unix domain socket)."""

    hub: HubServer
    _asyncio_server: asyncio.Server
    host: str | None = None
    port: int | None = None
    socket_path: Path | None = None
    _outbox_tail_task: asyncio.Task[None] | None = None
    _notification_pump_task: asyncio.Task[None] | None = None

    @property
    def base_url(self) -> str:
        """Return loopback HTTP base URL for TCP servers."""
        if self.host is None or self.port is None:
            return f"unix://{self.socket_path}"
        display = f"[{self.host}]" if ":" in self.host else self.host
        return f"http://{display}:{self.port}"

    async def close(self) -> None:
        """Stop serving, cancel background tasks, and release owned kernel resources."""
        for task in (self._outbox_tail_task, self._notification_pump_task):
            if task is not None:
                task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await task
        self._outbox_tail_task = self._notification_pump_task = None
        self._asyncio_server.close()
        await self._asyncio_server.wait_closed()
        if self.socket_path is not None:
            self.socket_path.unlink(missing_ok=True)
        self.hub.close()

    async def __aenter__(self) -> RunningHubServer:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.close()


class HubServer:
    """Zero-Node async HTTP/1.1 + WebSocket Hub wiring auth, projection, steering, and UI."""

    def __init__(
        self, workspace_root: Path | str, *, db_path: Path | None = None,
        auth: hub_auth.HubAuthManager | None = None, db: KernelDatabase | None = None,
    ) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        default_db = self.workspace_root / ".raildeck" / "kernel.sqlite3"
        self.db = db if db is not None else KernelDatabase(db_path.resolve() if db_path else default_db)  # noqa: E501
        self._owns_db = db is None
        self.stores = hub_steer.SteeringStores.from_db(self.db)
        self.auth = auth if auth is not None else hub_auth.HubAuthManager()
        self.event_hub = hub_ws.EventHub()
        self._bound_base_url: str = "http://127.0.0.1:8770"
        self._outbox_poll_interval: float = 1.0
        self._read_timeout_seconds: float = _HTTP_READ_TIMEOUT_SECONDS
        self._published_seqs: set[int] = set()
        self.notification_pump: Any | None = _build_env_notification_pump(self.db, self.stores.outbox)  # noqa: E501
        self.router = RouteTable()
        self._register_core_routes()
        self.discovered_route_modules = hub_routes.discover_routes(self.router)
        if self.router.match("GET", "/studio3d") is None:
            self.router.add("GET", "/studio3d", _route_studio3d, auth_tier="read")

    def _register_core_routes(self) -> None:
        r = self.router
        r.add("GET", "/auth/launch", _route_auth_launch, auth_tier="public")
        r.add("GET", "/", _route_deck, auth_tier="read")
        r.add("POST", "/api/approver-session", _route_approver_session, auth_tier="read")
        r.add("GET", "/api/projection", _route_projection, auth_tier="read")
        r.add("GET", "/api/events", _route_events, auth_tier="read")
        r.add("GET", "/api/attestations", _route_attestations, auth_tier="read")
        r.add("POST", "/api/steer/{action}", _route_steer, auth_tier="approver")
        r.add("POST", "/api/approvals/decide", _route_approvals_decide, auth_tier="approver")

    @property
    def bound_base_url(self) -> str:
        return self._bound_base_url

    def issue_launch_code(self) -> str:
        """Issue a single-use CLI launch code for Tier 1 login."""
        return self.auth.issue_launch_code()

    def close(self) -> None:
        if self._owns_db:
            self.db.close()

    def _check_route_auth(
        self, auth_tier: str, method: str, headers: dict[str, str]
    ) -> HttpResponse | None:
        if auth_tier == "public":
            return None
        session = self.auth.verify_request_session(headers)
        if session is None:
            return json_response({"error": "Authentication required"}, status=401)
        csrf_err = hub_auth.check_csrf_request(session, method, headers)
        if csrf_err is not None:
            return json_response({"error": csrf_err[1]}, status=csrf_err[0])
        if auth_tier == "approver" and self.auth.verify_request_approver(headers) is None:
            return json_response({"error": "Approver token required"}, status=403)
        return None

    async def handle_http_request(self, request: HttpRequest) -> HttpResponse:
        """Dispatch one HTTP request with strict 3-tier zero-trust loopback auth."""
        loop_err = hub_auth.check_loopback_request(request.headers)
        if loop_err is not None:
            return json_response({"error": loop_err[1]}, status=loop_err[0])
        if request.path == "/ws/events":
            if self.auth.verify_request_session(request.headers) is None:
                return json_response({"error": "Authentication required"}, status=401)
            return json_response({"error": "WebSocket upgrade required"}, status=400)
        matched = self.router.match(request.method, request.path)
        if matched is None:
            if self.auth.verify_request_session(request.headers) is None:
                return json_response({"error": "Authentication required"}, status=401)
            allowed = self.router.allowed_methods(request.path)
            if allowed:
                allow_hdr = {"Allow": ", ".join(allowed)}
                return json_response({"error": "Method not allowed"}, status=405, headers=allow_hdr)
            return json_response({"error": f"Not found: {request.path}"}, status=404)
        entry, path_params = matched
        auth_err = self._check_route_auth(entry.auth_tier, request.method, request.headers)
        if auth_err is not None:
            return auth_err
        bound = HttpRequest(
            request.method, request.path, request.headers, request.body, request.query, path_params
        )
        res = entry.handler(self, bound)
        return await res if inspect.isawaitable(res) else res

    async def _handle_ws_upgrade(
        self, req: HttpRequest, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        loop_err = hub_auth.check_loopback_request(req.headers)
        if loop_err is not None:
            await _write_err(writer, loop_err[1], loop_err[0])
            return
        if self.auth.verify_request_session(req.headers) is None:
            await _write_err(writer, "Authentication required", 401)
            return
        if not hub_ws.is_websocket_upgrade(req.headers):
            await _write_err(writer, "WebSocket upgrade required", 400)
            return
        writer.write(hub_ws.build_handshake_response(req.header("sec-websocket-key")))
        await writer.drain()
        run_id, raw_after = req.query_one("run_id"), req.query_one("after_seq")
        initial: tuple[dict[str, Any], ...] = ()
        if raw_after is not None:
            after_seq = max(0, int(raw_after)) if raw_after.isdigit() else 0
            ev_slice = hub_proj.list_events_slice(self.db, run_id, after_seq=after_seq)
            initial = tuple(ev_slice["events"])
        cfg = hub_ws.WsSessionConfig(run_id, initial)
        await hub_ws.serve_ws_session(reader, writer, self.event_hub, cfg)

    async def handle_client(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Accept one raw HTTP/1.1 or RFC 6455 WebSocket stream connection."""
        try:
            timeout = self._read_timeout_seconds
            req = await asyncio.wait_for(_read_http_request(reader), timeout=timeout)
            if req is None:
                await _write_resp(writer, text_response("Bad Request", status=400))
            elif req.method == "GET" and req.path == "/ws/events":
                await self._handle_ws_upgrade(req, reader, writer)
            else:
                await _write_resp(writer, await self.handle_http_request(req))
        except TimeoutError:
            await _write_resp(writer, text_response("Request Timeout", status=408))
        except asyncio.LimitOverrunError:
            await _write_resp(writer, text_response("Headers too large", status=431))
        except (asyncio.IncompleteReadError, ValueError):
            await _write_resp(writer, text_response("Malformed request", status=400))
        except ConnectionError:
            pass
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    def _start_bg_tasks(self) -> tuple[asyncio.Task[None], asyncio.Task[None] | None]:
        iv, pump = self._outbox_poll_interval, self.notification_pump
        tail = asyncio.create_task(_tail_outbox_loop(self, iv))
        return tail, asyncio.create_task(_notification_pump_loop(pump, iv)) if pump else None

    async def start_tcp_server(self, host: str = "127.0.0.1", port: int = 8770) -> RunningHubServer:
        """Start an async loopback-only TCP server."""
        if not hub_auth.is_loopback_bind_host(host):
            raise ValueError(f"HubServer requires loopback host, got {host!r}")
        srv = await asyncio.start_server(self.handle_client, host=host, port=port)
        bound_port = int(srv.sockets[0].getsockname()[1]) if srv.sockets else port
        display = f"[{host}]" if ":" in host else host
        self._bound_base_url = f"http://{display}:{bound_port}"
        tail, pump_task = self._start_bg_tasks()
        return RunningHubServer(
            self, srv, host=host, port=bound_port,
            _outbox_tail_task=tail, _notification_pump_task=pump_task,
        )

    async def start_unix_server(self, socket_path: Path | str) -> RunningHubServer:
        """Start an async Unix domain socket server (sandbox-safe real wire transport)."""
        sock = Path(socket_path)
        sock.parent.mkdir(parents=True, exist_ok=True)
        sock.unlink(missing_ok=True)
        srv = await asyncio.start_unix_server(self.handle_client, path=str(sock))
        os.chmod(sock, 0o600)
        tail, pump_task = self._start_bg_tasks()
        return RunningHubServer(
            self, srv, socket_path=sock, _outbox_tail_task=tail, _notification_pump_task=pump_task
        )


def _route_auth_launch(hub: HubServer, req: HttpRequest) -> HttpResponse:
    session = hub.auth.redeem_launch_code(req.query_one("code") or "")
    if session is None:
        return json_response(
            {"error": "Invalid, expired, or already-used launch code"},
            status=403, headers={"Cache-Control": "no-store"},
        )
    cookie = hub_auth.build_session_cookie(session.session_id)
    hdrs = {"Location": "/", "Set-Cookie": cookie, "Cache-Control": "no-store"}
    return HttpResponse(302, "Found", "text/plain; charset=utf-8", b"Redirecting to /", hdrs)


def _route_deck(hub: HubServer, req: HttpRequest) -> HttpResponse:
    session = hub.auth.verify_request_session(req.headers)
    run_id = req.query_one("run_id")
    try:
        proj, _ = hub_proj.build_projection(hub.db, run_id, connected=True)
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    active_run_id = str(proj.get("run_id") or "")
    if active_run_id and active_run_id != "none":
        proj["pending_approvals"] = [g["gate_id"] for g in live_metrics.collect_pending_gates(hub.db, active_run_id)]  # noqa: E501
        if isinstance(proj.get("budget"), dict):
            proj["budget"]["unpriced_entries"] = live_metrics.summarize_budget_entries(hub.db, active_run_id)["unpriced_entries"]  # noqa: E501
    os_mod = importlib.import_module("raildeck.surfaces.hub.routes.os_center")
    proj["os_summary"] = os_mod.build_os_summary(hub, None if active_run_id in {"", "none"} else active_run_id, headers=req.headers)  # noqa: E501
    ui_mod = importlib.import_module("raildeck.surfaces.hub.ui")
    html = str(ui_mod.render_deck_html(
        projection=proj, runs=hub_proj.list_runs_summary(hub.db),
        approvals=hub_proj.list_approvals_summary(hub.db, run_id),
        attestations=hub_proj.load_attestations(hub.workspace_root),
        has_studio3d=importlib.util.find_spec("raildeck_studio3d") is not None,
        csrf_hint="" if session is None else session.csrf_token,
    ))
    return html_response(html, headers=_HTML_SECURITY_HEADERS)


def _route_studio3d(hub: HubServer, req: HttpRequest) -> HttpResponse:
    if importlib.util.find_spec("raildeck_studio3d") is None:
        return text_response(
            "Optional extra 'raildeck-studio3d' is not installed. "
            "Install raildeck[studio3d] to enable /studio3d.",
            status=404,
        )
    try:
        proj, _ = hub_proj.build_projection(hub.db, req.query_one("run_id"), connected=True)
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    rid = str(proj.get("run_id") or "")
    ws = f"/ws/events?run_id={quote(rid, safe='')}" if rid and rid != "none" else "/ws/events"
    html = str(importlib.import_module("raildeck_studio3d").render_studio3d_html(
        projection=proj, hub_ws_path=ws
    ))
    return html_response(html, headers=_HTML_SECURITY_HEADERS)


def _route_approver_session(hub: HubServer, req: HttpRequest) -> HttpResponse:
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    pid = str(data.get("principal_id") or "").strip()
    secret = str(data.get("secret") or "")
    if not pid or not secret:
        return json_response({"error": "principal_id and secret are required"}, status=400)
    approved = hub.auth.issue_approve_token(hub.stores.approvals, pid, secret)
    if approved is None:
        return json_response({"error": "Invalid principal credentials"}, status=403)
    return json_response(
        {
            "token": approved.token, "principal_id": approved.principal_id,
            "display_name": approved.display_name, "roles": list(approved.roles),
            "expires_in_seconds": hub_auth.APPROVE_TOKEN_TTL_SECONDS,
        },
        headers={"Cache-Control": "no-store"},
    )


def _route_projection(hub: HubServer, req: HttpRequest) -> HttpResponse:
    try:
        proj, etag = hub_proj.build_projection(hub.db, req.query_one("run_id"), connected=True)
    except RunNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    if _etag_matches(req.header("if-none-match"), etag):
        hdrs = {"ETag": etag, "Cache-Control": "no-cache"}
        return HttpResponse(304, "Not Modified", "", b"", hdrs)
    return json_response(proj, headers={"ETag": etag, "Cache-Control": "no-cache"})


def _route_events(hub: HubServer, req: HttpRequest) -> HttpResponse:
    try:
        after_seq = int(req.query_one("after_seq") or "0")
        limit = int(req.query_one("limit") or "100")
    except ValueError:
        return json_response({"error": "after_seq and limit must be integers"}, status=400)
    rid = req.query_one("run_id")
    return json_response(hub_proj.list_events_slice(hub.db, rid, after_seq=after_seq, limit=limit))


def _route_attestations(hub: HubServer, _req: HttpRequest) -> HttpResponse:
    return json_response({"attestations": hub_proj.load_attestations(hub.workspace_root)})


def _execute_steer(
    hub: HubServer, action: str, actor: str, data: dict[str, Any]
) -> hub_steer.SteeringResult:
    if action == "pause":
        cmd_p = hub_steer.PauseCommand(
            str(data["run_id"]), str(data["task_id"]), actor,
            str(data["command_id"]), int(data["expected_revision"]), str(data.get("reason") or ""),
        )
        return hub_steer.steer_pause(hub.stores, cmd_p)
    if action == "whisper":
        cmd_w = hub_steer.WhisperCommand(
            str(data["run_id"]), str(data["task_id"]), actor,
            str(data["message"]), str(data["command_id"]), int(data["expected_revision"]),
        )
        return hub_steer.steer_whisper(hub.stores, cmd_w)
    if action == "autonomy":
        cmd_a = hub_steer.AutonomyCommand(
            str(data["run_id"]), actor, str(data["autonomy_level"]),
            str(data["command_id"]), int(data["expected_revision"]),
        )
        return hub_steer.steer_autonomy(hub.stores, cmd_a)
    raise KeyError(f"Unknown steering action: {action}")


def _route_steer(hub: HubServer, req: HttpRequest) -> HttpResponse:
    action = req.path_params.get("action", "")
    if action == "resume":
        return live_metrics.handle_steer_resume(hub, req)
    if action not in {"pause", "whisper", "autonomy"}:
        return json_response({"error": f"Unknown steering action: {action}"}, status=404)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    approver = hub.auth.verify_request_approver(req.headers)
    assert approver is not None
    try:
        res = _execute_steer(hub, action, approver.principal_id, data)
    except _STEER_ERRORS as exc:
        if isinstance(exc, (StaleRevisionError, CommandConflictError)):
            return json_response({"error": str(exc)}, status=409)
        if isinstance(exc, (RunNotFoundError, TaskNotFoundError)):
            return json_response({"error": str(exc)}, status=404)
        return json_response({"error": str(exc)}, status=400)
    if res.event is not None:
        hub._published_seqs.add(res.event.seq)
        hub.event_hub.publish_event(res.event)
    return json_response({
        "ok": True, "command_id": res.receipt.command_id, "replayed": res.receipt.replayed,
        "revision": res.receipt.revision, "seq": None if res.event is None else res.event.seq,
        "actor": approver.principal_id, "result": res.receipt.result,
        "event": None if res.event is None else res.event.model_dump(mode="json"),
    })


def _route_approvals_decide(hub: HubServer, req: HttpRequest) -> HttpResponse:
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    approver = hub.auth.verify_request_approver(req.headers)
    assert approver is not None
    body_principal = data.get("principal_id")
    if body_principal is not None and str(body_principal) != approver.principal_id:
        return json_response({"error": "Approver token principal mismatch"}, status=403)
    raw_dec = str(data.get("decision") or "approved")
    if raw_dec not in {"approved", "rejected"}:
        return json_response({"error": "decision must be 'approved' or 'rejected'"}, status=400)
    decision: Literal["approved", "rejected"] = "approved" if raw_dec == "approved" else "rejected"
    distinct = tuple(str(g) for g in (data.get("distinct_from_gates") or ()))
    raw_builder = data.get("builder_principal_id")
    try:
        run_id = str(data["run_id"])
        server_builders = hub.stores.approvals.derive_run_builders(run_id)
        effective_builder = (
            approver.principal_id
            if approver.principal_id in server_builders
            else (None if raw_builder is None else str(raw_builder))
        )
        before_seq = hub.stores.outbox.latest_seq(run_id)
        approval = hub_steer.steer_approve(
            hub.stores,
            hub_steer.ApproveCommand(
                run_id, str(data["gate_id"]), approver.principal_id, str(data["secret"]),
                str(data["role"]), str(data["artifact_digest"]), decision,
                str(data.get("reason") or ""), None, effective_builder, distinct,
            ),
        )
        for evt in hub.stores.outbox.list_events(run_id, after_seq=before_seq, limit=10):
            hub._published_seqs.add(evt.seq)
            hub.event_hub.publish_event(evt)
        return json_response({"ok": True, "approval": approval.model_dump(mode="json")})
    except k_appr.SeparationOfDutiesError as exc:
        return json_response({"error": str(exc)}, status=409)
    except (k_appr.PrincipalAuthError, k_appr.ApprovalInvalidError, k_appr.ApprovalError) as exc:
        return json_response({"error": str(exc)}, status=403)
    except (KeyError, ValueError) as exc:
        return json_response({"error": str(exc)}, status=400)


def run_hub_server(
    workspace_root: Path, *, host: str = "127.0.0.1", port: int = 8770, db_path: Path | None = None
) -> int:
    """Run the Raildeck Visual Office Hub on loopback and print the one-time launch URL."""

    async def _serve() -> None:
        hub = HubServer(workspace_root, db_path=db_path)
        code = hub.issue_launch_code()
        async with await hub.start_tcp_server(host=host, port=port) as running:
            print(f"Raildeck Command Deck: {running.base_url}/auth/launch?code={code}", flush=True)
            await running._asyncio_server.serve_forever()

    with contextlib.suppress(KeyboardInterrupt):
        asyncio.run(_serve())
    return 0
