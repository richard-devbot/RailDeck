"""Comprehensive unit tests for Raildeck Hub backend, 3-tier auth, WS, steering, and MCP UI."""

from __future__ import annotations

import asyncio
import importlib
import json
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.kernel import (
    ApprovalStore,
    KernelDatabase,
    LeaseFence,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    EventHub,
    HttpRequest,
    HubAuthManager,
    HubServer,
    RouteTable,
    build_projection,
    compute_accept_key,
    discover_routes,
    encode_frame,
    json_response,
    read_frame,
)
from raildeck.surfaces.hub.ws import OP_CLOSE, OP_PING, OP_PONG, OP_TEXT
from raildeck.surfaces.mcp.apps_ui import (
    GATE_REVIEW_UI_URI,
    MCP_APP_MIME_TYPE,
    OFFICE_MINI_UI_URI,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer

pytestmark = pytest.mark.unit


def _seed_run_and_principals(hub: HubServer) -> tuple[str, str]:
    tasks = TaskStore(hub.db)
    approvals = ApprovalStore(hub.db)
    run = tasks.create_run(
        Run(
            run_id="run-hub-1",
            workspace_root=str(hub.workspace_root),
            spec_digest="sha256:spec-hub-1",
            stage="build",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            state=TaskState.RUNNING,
        )
    )
    task = tasks.create_task(
        Task(
            task_id="task-build-1",
            run_id=run.run_id,
            stage="build",
            role=AgentRole.BUILDER,
            title="Implement feature",
            state=TaskState.QUEUED,
        )
    )
    leased = tasks.lease_task(task.task_id, "worker-1")
    tasks.transition_task(
        task.task_id,
        TaskState.RUNNING,
        fence=LeaseFence("worker-1", leased.fencing_epoch),
    )
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Reviewer", ("adjudicator", "reviewer"), "alice-secret")
    )
    approvals.register_principal(
        PrincipalCreate("bob", "Bob Releaser", ("adjudicator", "releaser"), "bob-secret")
    )
    return run.run_id, task.task_id


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert resp.status_code == 302
    set_cookie = resp.headers["Set-Cookie"]
    assert "HttpOnly" in set_cookie and "SameSite=Strict" in set_cookie and "Path=/" in set_cookie
    cookie_pair = set_cookie.split(";", maxsplit=1)[0]
    assert cookie_pair.startswith(f"{SESSION_COOKIE_NAME}=")
    return cookie_pair


def _csrf_token(hub: HubServer, cookie: str) -> str:
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return sess.csrf_token


async def _unlock_approver(
    hub: HubServer, cookie: str, principal_id: str, secret: str
) -> str:
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {
                "host": "127.0.0.1:8770",
                "cookie": cookie,
                "x-raildeck-csrf": _csrf_token(hub, cookie),
            },
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    data = json.loads(resp.body)
    assert data["principal_id"] == principal_id
    return str(data["token"])


async def test_three_tier_auth_loopback_launch_replay_and_approver_binding(tmp_path: Path) -> None:
    now = [1000.0]
    auth = HubAuthManager(clock=lambda: now[0])
    hub = HubServer(tmp_path, auth=auth)
    try:
        run_id, task_id = _seed_run_and_principals(hub)

        # Tier 3: bad Host -> 421 (anti-DNS-rebinding); cross-origin -> 403.
        bad_host = await hub.handle_http_request(
            HttpRequest("GET", "/api/projection", {"host": "evil.attacker.com"})
        )
        assert bad_host.status_code == 421

        lookalike_host = await hub.handle_http_request(
            HttpRequest("GET", "/api/projection", {"host": "127.0.0.1.evil.com:8770"})
        )
        assert lookalike_host.status_code == 421

        bad_origin = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/projection",
                {"host": "127.0.0.1:8770", "origin": "https://evil.example"},
            )
        )
        assert bad_origin.status_code == 403

        null_origin = await hub.handle_http_request(
            HttpRequest("GET", "/api/projection", {"host": "localhost:8770", "origin": "null"})
        )
        assert null_origin.status_code == 403

        # Missing auth -> 401 on protected routes.
        for path in ("/", "/api/projection", "/api/events", "/ws/events", "/studio3d"):
            unauth = await hub.handle_http_request(
                HttpRequest("GET", path, {"host": "127.0.0.1:8770"})
            )
            assert unauth.status_code == 401, f"Expected 401 on {path}, got {unauth.status_code}"

        # Tier 1: one-shot launch code; replay MUST return 403; expired code MUST return 403.
        code = hub.issue_launch_code()
        first = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "[::1]:8770"}, query={"code": [code]})
        )
        assert first.status_code == 302
        cookie = first.headers["Set-Cookie"].split(";", maxsplit=1)[0]

        replay = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        assert replay.status_code == 403

        exp_code = hub.issue_launch_code()
        now[0] += 601.0
        expired = await hub.handle_http_request(
            HttpRequest(
                "GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [exp_code]}
            )
        )
        assert expired.status_code == 403

        # Tier 2: wrong credentials -> 403; mutation without approve token -> 403.
        bad_unlock = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=json.dumps({"principal_id": "alice", "secret": "wrong"}).encode("utf-8"),
            )
        )
        assert bad_unlock.status_code == 403

        no_tok_steer = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/pause",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "task_id": task_id,
                        "command_id": "cmd-no-tok",
                        "expected_revision": 0,
                    }
                ).encode("utf-8"),
            )
        )
        assert no_tok_steer.status_code == 403

        # Approver token cannot impersonate another principal on /api/approvals/decide.
        alice_tok = await _unlock_approver(hub, cookie, "alice", "alice-secret")
        impersonate = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approvals/decide",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    "x-raildeck-csrf": _csrf_token(hub, cookie),
                    APPROVE_TOKEN_HEADER: alice_tok,
                },
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "gate_id": "G2_REVIEW",
                        "principal_id": "bob",
                        "secret": "bob-secret",
                        "role": "reviewer",
                        "artifact_digest": "sha256:abc",
                        "decision": "approved",
                    }
                ).encode("utf-8"),
            )
        )
        assert impersonate.status_code == 403
    finally:
        hub.close()


async def test_projection_determinism_etag_304_events_and_deck_html(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        run_id, task_id = _seed_run_and_principals(hub)
        cookie = await _login_cookie(hub)

        proj_a, etag_a = build_projection(hub.db, run_id, connected=True)
        proj_b, etag_b = build_projection(hub.db, run_id, connected=True)
        assert proj_a == proj_b
        assert etag_a == etag_b
        assert proj_a["run_id"] == run_id
        assert proj_a["budget"]["cost_display"] == "unpriced"
        assert proj_a["desks"][0]["task_id"] == task_id

        # Disconnected projection flips connected=False and changes ETag deterministically.
        proj_off, etag_off = build_projection(hub.db, run_id, connected=False)
        assert proj_off["connected"] is False
        assert etag_off != etag_a

        # HTTP /api/projection returns ETag and honors If-None-Match -> 304 Not Modified.
        r1 = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/projection",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"run_id": [run_id]},
            )
        )
        assert r1.status_code == 200
        etag = r1.headers["ETag"]
        assert etag == etag_a

        r2 = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/projection",
                {"host": "127.0.0.1:8770", "cookie": cookie, "if-none-match": etag},
                query={"run_id": [run_id]},
            )
        )
        assert r2.status_code == 304
        assert r2.body == b""

        # Resumable /api/events?run_id=...&after_seq=...
        ev_all = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/events",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"run_id": [run_id], "after_seq": ["0"]},
            )
        )
        assert ev_all.status_code == 200
        all_data = json.loads(ev_all.body)
        assert len(all_data["events"]) >= 3
        mid_seq = all_data["events"][1]["seq"]

        ev_slice = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/events",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"run_id": [run_id], "after_seq": [str(mid_seq)]},
            )
        )
        slice_data = json.loads(ev_slice.body)
        assert all(e["seq"] > mid_seq for e in slice_data["events"])

        # GET / renders real UI HTML with Semantic DOM Mirror before SVG; /studio3d -> 404 (not 501)
        deck = await hub.handle_http_request(
            HttpRequest("GET", "/", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert deck.status_code == 200
        html = deck.body.decode("utf-8")
        assert 'id="semantic-studio"' in html
        assert html.index('id="semantic-studio"') < html.index("<svg")
        assert "X-Frame-Options" in deck.headers

        s3d = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert s3d.status_code == 404
        assert "raildeck-studio3d" in s3d.body.decode("utf-8")
    finally:
        hub.close()


async def test_live_steering_pause_whisper_autonomy_and_sod_approvals(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        run_id, task_id = _seed_run_and_principals(hub)
        cookie = await _login_cookie(hub)
        alice_tok = await _unlock_approver(hub, cookie, "alice", "alice-secret")
        bob_tok = await _unlock_approver(hub, cookie, "bob", "bob-secret")
        csrf = _csrf_token(hub, cookie)
        alice_hdrs = {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": csrf,
            APPROVE_TOKEN_HEADER: alice_tok,
        }
        bob_hdrs = {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": csrf,
            APPROVE_TOKEN_HEADER: bob_tok,
        }

        # 1. Pause task + idempotent replay + stale revision 409.
        pause_body = json.dumps(
            {
                "run_id": run_id,
                "task_id": task_id,
                "command_id": "cmd-pause-1",
                "expected_revision": 0,
                "reason": "Inspect diff first",
            }
        ).encode("utf-8")
        p1 = await hub.handle_http_request(
            HttpRequest("POST", "/api/steer/pause", alice_hdrs, body=pause_body)
        )
        assert p1.status_code == 200
        p1_data = json.loads(p1.body)
        assert p1_data["replayed"] is False
        assert p1_data["revision"] == 1
        assert hub.stores.tasks.get_task(task_id).state is TaskState.INPUT_REQUIRED

        p1_replay = await hub.handle_http_request(
            HttpRequest("POST", "/api/steer/pause", alice_hdrs, body=pause_body)
        )
        assert p1_replay.status_code == 200
        assert json.loads(p1_replay.body)["replayed"] is True

        stale = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/autonomy",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "autonomy_level": "auto_pilot",
                        "command_id": "cmd-stale",
                        "expected_revision": 0,
                    }
                ).encode("utf-8"),
            )
        )
        assert stale.status_code == 409

        # 2. Whisper -> stored in InboxStore with direction="manager_to_agent" drained by worker.
        w1 = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/whisper",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "task_id": task_id,
                        "message": "Keep patch under 50 lines",
                        "command_id": "cmd-whisper-1",
                        "expected_revision": 1,
                    }
                ).encode("utf-8"),
            )
        )
        assert w1.status_code == 200
        unread = hub.stores.inbox.receive_unread(run_id, task_id)
        assert len(unread) == 1
        assert unread[0].direction == "manager_to_agent"
        assert unread[0].kind == "whisper"
        assert unread[0].body == "Keep patch under 50 lines"

        # 3. Autonomy dial -> updates runs.autonomy_level atomically.
        a1 = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/autonomy",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "autonomy_level": "read_only_recon",
                        "command_id": "cmd-auto-1",
                        "expected_revision": 2,
                    }
                ).encode("utf-8"),
            )
        )
        assert a1.status_code == 200
        assert hub.stores.tasks.get_run(run_id).autonomy_level is AutonomyLevel.READ_ONLY_RECON

        # Record a passing validation attempt so verdict-gated G2/G3 approvals succeed.
        val_task = hub.stores.tasks.create_task(
            Task(
                task_id="task-val-1",
                run_id=run_id,
                stage="08-testing",
                role=AgentRole.VALIDATOR,
                title="Validate build",
                state=TaskState.QUEUED,
            )
        )
        val_leased = hub.stores.tasks.lease_task(val_task.task_id, "validator-1")
        hub.stores.tasks.transition_task(
            val_task.task_id,
            TaskState.RUNNING,
            fence=LeaseFence("validator-1", val_leased.fencing_epoch),
        )
        hub.stores.tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-val-1",
                    task_id=val_task.task_id,
                    run_id=run_id,
                    fencing_epoch=val_leased.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="validator-1",
            )
        )

        # 4. Digest-bound approval + cross-gate SoD (G2_REVIEW -> alice, G3_RELEASE != alice).
        g2 = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approvals/decide",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "gate_id": "G2_REVIEW",
                        "secret": "alice-secret",
                        "role": "reviewer",
                        "artifact_digest": "sha256:diff-1",
                        "decision": "approved",
                        "reason": "LGTM",
                    }
                ).encode("utf-8"),
            )
        )
        assert g2.status_code == 200

        # Alice attempting G3_RELEASE MUST be rejected with 409 Conflict (cross-gate SoD!).
        g3_sod_fail = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approvals/decide",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "gate_id": "G3_RELEASE",
                        "secret": "alice-secret",
                        "role": "adjudicator",
                        "artifact_digest": "sha256:diff-1",
                        "decision": "approved",
                    }
                ).encode("utf-8"),
            )
        )
        assert g3_sod_fail.status_code == 409

        # Bob approving G3_RELEASE succeeds!
        g3_ok = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approvals/decide",
                bob_hdrs,
                body=json.dumps(
                    {
                        "run_id": run_id,
                        "gate_id": "G3_RELEASE",
                        "secret": "bob-secret",
                        "role": "releaser",
                        "artifact_digest": "sha256:diff-1",
                        "decision": "approved",
                    }
                ).encode("utf-8"),
            )
        )
        assert g3_ok.status_code == 200
        assert hub.stores.approvals.verify_approval(run_id, "G3_RELEASE", "sha256:diff-1")
    finally:
        hub.close()


async def test_rfc6455_ws_handshake_and_frame_codec() -> None:
    # Official RFC 6455 Section 1.3 handshake accept-key vector.
    assert compute_accept_key("dGhlIHNhbXBsZSBub25jZQ==") == "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="

    # Frame codec round-trip for masked small + medium (>125 bytes) frames.
    reader = asyncio.StreamReader()
    medium = "x" * 300
    reader.feed_data(encode_frame("hello", opcode=OP_TEXT, mask=True))
    reader.feed_data(encode_frame(medium, opcode=OP_TEXT, mask=True))
    reader.feed_eof()
    f1 = await read_frame(reader, require_masked=True)
    f2 = await read_frame(reader, require_masked=True)
    assert f1 is not None and f1.text() == "hello"
    assert f2 is not None and f2.text() == medium


async def _open_socketpair_client(
    hub: HubServer,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None]]:
    s_cli, s_srv = socket.socketpair()
    s_cli.setblocking(False)
    s_srv.setblocking(False)
    c_r, c_w = await asyncio.open_connection(sock=s_cli)
    srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
    return c_r, c_w, asyncio.create_task(hub.handle_client(srv_r, srv_w))


def _ws_upgrade_bytes(run_id: str, origin: str, cookie: str) -> bytes:
    return (
        f"GET /ws/events?run_id={run_id} HTTP/1.1\r\n"
        "Host: 127.0.0.1:8770\r\n"
        f"Origin: {origin}\r\n"
        f"Cookie: {cookie}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    ).encode("ascii")


async def _assert_cross_origin_ws_rejected(hub: HubServer, run_id: str, cookie: str) -> None:
    r_bad, w_bad, t_bad = await _open_socketpair_client(hub)
    w_bad.write(_ws_upgrade_bytes(run_id, "https://evil.example", cookie))
    await w_bad.drain()
    assert (await r_bad.readuntil(b"\r\n\r\n")).startswith(b"HTTP/1.1 403 ")
    w_bad.close()
    await w_bad.wait_closed()
    await t_bad


async def test_live_socketpair_ws_wire_streaming_and_origin_guard(tmp_path: Path) -> None:
    # Verify start_unix_server binds/closes cleanly on POSIX + exercise full HTTP/1.1 + RFC 6455 WS
    # wire protocol over real OS kernel sockets via socket.socketpair() (100% sandbox-safe!).
    import contextlib

    hub = HubServer(tmp_path)
    run_id, task_id = _seed_run_and_principals(hub)
    sock_path: Path | None = None
    async with contextlib.AsyncExitStack() as stack:
        if hasattr(asyncio, "start_unix_server"):
            sock_path = Path(f"/tmp/rdk_hub_{secrets.token_hex(6)}.sock")
            running = await stack.enter_async_context(await hub.start_unix_server(sock_path))
            assert running.socket_path == sock_path and sock_path.exists()
        else:
            stack.callback(hub.close)
        cookie = await _login_cookie(hub)
        alice_tok = await _unlock_approver(hub, cookie, "alice", "alice-secret")

        # Cross-origin WebSocket upgrade MUST be rejected with 403 over the wire!
        await _assert_cross_origin_ws_rejected(hub, run_id, cookie)

        # Authenticated loopback WebSocket upgrade succeeds with 101 and streams live events!
        r_ws, w_ws, t_ws = await _open_socketpair_client(hub)
        w_ws.write(_ws_upgrade_bytes(run_id, "http://127.0.0.1:8770", cookie))
        await w_ws.drain()
        hs = (await r_ws.readuntil(b"\r\n\r\n")).decode("ascii")
        assert hs.startswith("HTTP/1.1 101 ")
        assert "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in hs

        connected_frame = await read_frame(r_ws, require_masked=False)
        assert connected_frame is not None
        assert json.loads(connected_frame.text())["type"] == "connected"

        w_ws.write(encode_frame(b"hb", opcode=OP_PING, mask=True))
        await w_ws.drain()
        pong = await read_frame(r_ws, require_masked=False)
        assert pong is not None and pong.opcode == OP_PONG and pong.payload == b"hb"

        steer_body = json.dumps(
            {
                "run_id": run_id,
                "task_id": task_id,
                "message": "Stream this whisper live",
                "command_id": "cmd-ws-1",
                "expected_revision": 0,
            }
        ).encode("utf-8")
        steer_hdrs = {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": _csrf_token(hub, cookie),
            APPROVE_TOKEN_HEADER: alice_tok,
        }
        resp = await hub.handle_http_request(
            HttpRequest("POST", "/api/steer/whisper", steer_hdrs, body=steer_body)
        )
        assert resp.status_code == 200
        live_frame = await asyncio.wait_for(read_frame(r_ws, require_masked=False), timeout=2.0)
        assert live_frame is not None
        evt_msg = json.loads(live_frame.text())
        assert evt_msg["event_type"] == "manager.whisper"
        assert evt_msg["event"]["payload"]["message"] == "Stream this whisper live"

        w_ws.write(encode_frame(b"", opcode=OP_CLOSE, mask=True))
        await w_ws.drain()
        close_frame = await asyncio.wait_for(read_frame(r_ws, require_masked=False), timeout=2.0)
        assert close_frame is not None and close_frame.opcode == OP_CLOSE
        w_ws.close()
        await w_ws.wait_closed()
        await t_ws
    if sock_path is not None:
        assert not sock_path.exists()


async def test_route_auto_discovery_and_optional_studio3d_hook(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Modular route auto-discovery (Phases 4-5 drop sibling files without editing server.py).
    pkg_dir = tmp_path / "synth_routes"
    pkg_dir.mkdir()
    (pkg_dir / "__init__.py").write_text("", encoding="utf-8")
    (pkg_dir / "timeline.py").write_text(
        "from raildeck.surfaces.hub.routes import json_response\n"
        "def register_routes(router):\n"
        "    router.add('GET', '/api/timeline/{run_id}', "
        "lambda hub, req: json_response({'timeline': req.path_params['run_id']}))\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    router = RouteTable()
    loaded = discover_routes(router, package_dir=pkg_dir, package_name="synth_routes")
    assert loaded == ["synth_routes.timeline"]
    matched = router.match("GET", "/api/timeline/run-42")
    assert matched is not None
    entry, params = matched
    resp = entry.handler(None, HttpRequest("GET", "/api/timeline/run-42", {}, path_params=params))
    assert isinstance(resp, type(json_response({})))
    assert json.loads(resp.body) == {"timeline": "run-42"}

    # Optional raildeck_studio3d hook serves 200 when installed on sys.path.
    (tmp_path / "raildeck_studio3d.py").write_text(
        "def render_studio3d_html(*, projection, hub_ws_path='/ws/events'):\n"
        "    rid = projection['run_id']\n"
        "    return f'<section id=\"semantic-studio\">{rid}|{hub_ws_path}</section>'\n",
        encoding="utf-8",
    )
    hub = HubServer(tmp_path)
    try:
        _seed_run_and_principals(hub)
        cookie = await _login_cookie(hub)
        s3d = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert s3d.status_code == 200
        assert "run-hub-1|/ws/events?run_id=run-hub-1" in s3d.body.decode("utf-8")
        missing_s3d = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/studio3d",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"run_id": ["missing-run"]},
            )
        )
        assert missing_s3d.status_code == 404
    finally:
        hub.close()
        for mod_name in [
            k
            for k in list(sys.modules)
            if k == "raildeck_studio3d"
            or k.startswith("raildeck_studio3d.")
            or k == "synth_routes"
            or k.startswith("synth_routes.")
        ]:
            sys.modules.pop(mod_name, None)
        importlib.invalidate_caches()


def test_sep1865_mcp_apps_ui_resources_and_csp(tmp_path: Path) -> None:
    mcp = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = mcp.new_transport()
        listed, _ = tr.handle_message({"jsonrpc": "2.0", "id": 1, "method": "resources/list"})
        assert listed is not None
        uris = {r["uri"]: r["mimeType"] for r in listed["result"]["resources"]}
        assert uris[OFFICE_MINI_UI_URI] == MCP_APP_MIME_TYPE
        assert uris[GATE_REVIEW_UI_URI] == MCP_APP_MIME_TYPE

        # Seed a real run so SEP-1865 cards project live SQLite state.
        mcp.runtime.ensure()
        db: KernelDatabase = mcp.runtime._db
        tasks = TaskStore(db)
        tasks.create_run(
            Run(
                run_id="run-mcp-ui",
                workspace_root=str(tmp_path),
                spec_digest="sha256:spec-ui",
                stage="review",
            )
        )

        for uri in (f"{OFFICE_MINI_UI_URI}?run_id=run-mcp-ui", GATE_REVIEW_UI_URI):
            res, _ = tr.handle_message(
                {"jsonrpc": "2.0", "id": 2, "method": "resources/read", "params": {"uri": uri}}
            )
            assert res is not None
            item = res["result"]["contents"][0]
            assert item["mimeType"] == MCP_APP_MIME_TYPE
            assert item["_meta"]["sep"] == "SEP-1865"
            assert item["_meta"]["humanOnly"] is True
            assert "Content-Security-Policy" in item["text"]
            assert "run-mcp-ui" in item["text"]
    finally:
        mcp.close()


def test_rdk_deck_cli_help_cold_start_and_lazy_dispatch(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cmd = [sys.executable, "-m", "raildeck.surfaces.cli.app", "deck", "--help"]
    warm = subprocess.run(cmd, capture_output=True, text=True, check=False)
    assert warm.returncode == 0
    assert "--host" in warm.stdout and "--port" in warm.stdout

    import os

    samples: list[float] = []
    for _ in range(3):
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        samples.append((time.perf_counter() - t0) * 1000.0)
        assert proc.returncode == 0
    elapsed_ms = min(samples)
    budget_ms = 250.0 if os.environ.get("CI") else 150.0
    assert elapsed_ms < budget_ms, f"rdk deck --help took {elapsed_ms:.1f} ms (>{budget_ms:.0f} ms)"

    captured: dict[str, Any] = {}

    class _FakeHubMod:
        @staticmethod
        def run_hub_server(
            workspace_root: Path,
            *,
            host: str = "127.0.0.1",
            port: int = 8770,
            **options: Any,
        ) -> int:
            captured["args"] = (workspace_root, host, port, options)
            return 0

    monkeypatch.setitem(sys.modules, "raildeck.surfaces.hub.server", _FakeHubMod)  # type: ignore[arg-type]
    rc = cli_main(["deck", "--host", "127.0.0.1", "--port", "8790", "--workspace", str(tmp_path)])
    assert rc == 0
    assert captured["args"] == (
        tmp_path.resolve(), "127.0.0.1", 8790, {"db_path": None, "frame_ancestors": ()}
    )


def test_event_hub_filtering_and_non_loopback_bind_rejected(tmp_path: Path) -> None:
    hub_events = EventHub()
    s1, q1 = hub_events.subscribe(run_id="run-A")
    s2, q2 = hub_events.subscribe(run_id="run-B")
    assert hub_events.subscriber_count == 2
    delivered = hub_events.publish_event(
        {"seq": 1, "run_id": "run-A", "event_type": "task.created", "actor": "kernel"}
    )
    assert delivered == 1
    assert not q1.empty() and q2.empty()
    hub_events.unsubscribe(s1)
    hub_events.unsubscribe(s2)
    assert hub_events.subscriber_count == 0

    server = HubServer(tmp_path)
    try:
        with pytest.raises(ValueError, match="loopback"):
            asyncio.run(server.start_tcp_server(host="0.0.0.0", port=0))
    finally:
        server.close()


async def test_missing_run_404_missing_field_400_verified_attestation_and_disconnect(
    tmp_path: Path,
) -> None:
    from raildeck.kernel.attestation import Ed25519KeyPair, build_flight_recorder_bundle
    from raildeck.kernel.evidence import EvidenceStore

    hub = HubServer(tmp_path)
    try:
        run_id, _ = _seed_run_and_principals(hub)
        cookie = await _login_cookie(hub)
        tok = await _unlock_approver(hub, cookie, "alice", "alice-secret")

        # Missing run_id on GET / returns 404 (not unhandled RunNotFoundError).
        missing_deck = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"run_id": ["no-such-run"]},
            )
        )
        assert missing_deck.status_code == 404

        # Missing JSON fields on /api/steer/pause returns 400 Bad Request (not 404).
        bad_steer = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/pause",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    "x-raildeck-csrf": _csrf_token(hub, cookie),
                    APPROVE_TOKEN_HEADER: tok,
                },
                body=json.dumps({"run_id": run_id}).encode("utf-8"),
            )
        )
        assert bad_steer.status_code == 400

        # Real DSSE attestation is exposed with verified=True and tier metadata -> Verified DSSE.
        ev_store = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=hub.db)
        key = Ed25519KeyPair.generate()
        bundle = build_flight_recorder_bundle(
            db=hub.db,
            evidence=ev_store,
            run_id=run_id,
            signing_key=key,
            enforcement_tier="tier_2_host_hook",
        )
        att_dir = tmp_path / ".raildeck" / "attestations"
        att_dir.mkdir(parents=True, exist_ok=True)
        (att_dir / f"{run_id}.attest.json").write_text(json.dumps(bundle), encoding="utf-8")

        att_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/attestations", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert att_resp.status_code == 200
        entry = json.loads(att_resp.body)["attestations"][0]
        assert entry["verified"] is True
        assert entry["enforcement_tier"] == "tier_2_host_hook"
        assert entry["isolation_tier"] == "tier_0_worktree"

        deck = await hub.handle_http_request(
            HttpRequest("GET", "/", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert "Verified DSSE" in deck.body.decode("utf-8")

        # Abrupt disconnect during handle_client does not raise ConnectionResetError.
        class _ResetWriter:
            def write(self, _data: bytes) -> None:
                return None

            async def drain(self) -> None:
                raise ConnectionResetError("peer reset")

            def close(self) -> None:
                return None

            async def wait_closed(self) -> None:
                raise ConnectionResetError("peer reset")

        reader = asyncio.StreamReader()
        reader.feed_data(b"GET / HTTP/1.1\r\nHost: 127.0.0.1:8770\r\n\r\n")
        reader.feed_eof()
        await hub.handle_client(reader, _ResetWriter())  # type: ignore[arg-type]
    finally:
        hub.close()

    # MCP resources/read for unknown run_id returns -32602 (Invalid Params), not -32603.
    mcp = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        tr = mcp.new_transport()
        err, _ = tr.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 9,
                "method": "resources/read",
                "params": {"uri": f"{OFFICE_MINI_UI_URI}?run_id=does-not-exist"},
            }
        )
        assert err is not None and err["error"]["code"] == -32602
    finally:
        mcp.close()


def test_optional_studio3d_sys_modules_isolation_step1_import(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Import synthetic optional extra modules to verify conftest evicts them after teardown."""
    (tmp_path / "raildeck_studio3d.py").write_text("MARKER = 'temp-extra'\n", encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    mod = importlib.import_module("raildeck_studio3d")
    assert getattr(mod, "MARKER", None) == "temp-extra"
    assert "raildeck_studio3d" in sys.modules


async def test_optional_studio3d_sys_modules_isolation_step2_clean(tmp_path: Path) -> None:
    """Verify prior test's optional `raildeck_studio3d` import does not pollute subsequent tests."""
    assert not any(
        k == "raildeck_studio3d" or k.startswith("raildeck_studio3d.") for k in sys.modules
    )
    hub = HubServer(tmp_path)
    try:
        _seed_run_and_principals(hub)
        cookie = await _login_cookie(hub)
        resp = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", {"host": "127.0.0.1:8770", "cookie": cookie})
        )
        assert resp.status_code == 404
    finally:
        hub.close()
