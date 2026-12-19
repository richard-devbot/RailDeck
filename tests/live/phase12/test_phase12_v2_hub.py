"""Phase 12 (Raildeck v2.0.0) Live Gate Test: Truth-Wired Hub, 6-Page Unslop UI & WS Tailer."""

from __future__ import annotations

import asyncio
import base64
import json
import re
import secrets
import socket
import sys
from pathlib import Path
from typing import Any

import pytest

import raildeck
from raildeck.contracts import AgentRole, InboxMessage, Run, Task, TaskState, utc_now
from raildeck.kernel.approvals import PrincipalCreate
from raildeck.kernel.budgets import BudgetLedger, BudgetUsage
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse
from raildeck.surfaces.hub.server import HubServer
from raildeck.surfaces.hub.ws import OP_CLOSE, encode_frame, read_frame

REPO_ROOT = Path(__file__).resolve().parents[3]
STUDIO3D_SRC = REPO_ROOT / "packages" / "studio3d" / "src"

pytestmark = pytest.mark.live

_CANONICAL_AND_ALIAS_ROUTES: tuple[str, ...] = (
    "/",
    "/inbox",
    "/agents",
    "/workspace",
    "/audit",
    "/spend",
    "/studio3d",
    "/decisions",
    "/security",
    "/ops",
    "/timeline",
    "/arena",
    "/pip",
)
_LEAKED_ISSUE_RE = re.compile(
    r"#(?:281|110|544|141|131|133|485|453|525|537|541|546|548)\b"
)


def _http(
    hub: HubServer,
    method: str,
    path: str,
    headers: dict[str, str],
    *,
    body: dict[str, Any] | None = None,
    query: dict[str, list[str]] | None = None,
) -> HttpResponse:
    raw = b"" if body is None else json.dumps(body).encode("utf-8")
    req_headers = {"host": "127.0.0.1:8770", **headers}
    if body is not None:
        req_headers.setdefault("content-type", "application/json")
    return asyncio.run(
        hub.handle_http_request(HttpRequest(method, path, req_headers, body=raw, query=query or {}))
    )


def _session_headers(hub: HubServer) -> dict[str, str]:
    code = hub.issue_launch_code()
    resp = _http(hub, "GET", "/auth/launch", {}, query={"code": [code]})
    assert resp.status_code == 302
    cookie = resp.headers["Set-Cookie"].split(";", 1)[0]
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return {"cookie": cookie, "x-raildeck-csrf": sess.csrf_token}


def _approver_headers(hub: HubServer, principal_id: str, secret: str) -> dict[str, str]:
    sess = _session_headers(hub)
    resp = _http(
        hub,
        "POST",
        "/api/approver-session",
        sess,
        body={"principal_id": principal_id, "secret": secret},
    )
    assert resp.status_code == 200
    token = json.loads(resp.body)["token"]
    return {**sess, "x-raildeck-approve-token": token}


def _seed_v2_run(hub: HubServer, run_id: str = "run-v2-gate") -> str:
    tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest="b" * 64,
            stage="07-code",
            state=TaskState.RUNNING,
            revision=1,
        )
    )
    hub.stores.approvals.register_principal(
        PrincipalCreate(
            principal_id="operator-1",
            display_name="Lead Operator",
            roles=("reviewer", "release_manager"),
            secret="op-secret-v2",
        )
    )
    tasks.create_task(
        Task(
            task_id="t-gate-review",
            run_id=run_id,
            stage="09-code-review",
            role=AgentRole.VALIDATOR,
            title="Review release diff",
            state=TaskState.INPUT_REQUIRED,
        )
    )
    tasks.create_task(
        Task(
            task_id="t-build-1",
            run_id=run_id,
            stage="07-code",
            role=AgentRole.BUILDER,
            title="Implement feature",
            state=TaskState.SUCCEEDED,
        )
    )
    ledger = BudgetLedger(hub.db)
    for idx in range(3):
        ledger.record_usage(
            BudgetUsage(
                run_id=run_id,
                task_id="t-build-1",
                input_tokens=100 + idx * 50,
                output_tokens=40 + idx * 10,
                cost_usd=None,
                agent_exec_ms=120,
                human_wait_ms=0,
            )
        )
    InboxStore(hub.db, outbox=hub.stores.outbox).send(
        InboxMessage(
            message_id="esc-v2-1",
            run_id=run_id,
            sender="t-gate-review",
            recipient="manager",
            direction="agent_to_manager",
            kind="escalation",
            body="Need operator sign-off on release gate.",
        )
    )
    with hub.db.transaction() as conn:
        conn.execute(
            "INSERT INTO evidence_index "
            "(evidence_id, run_id, blob_path, sha256_hex, byte_length, kind, metadata_json, "
            "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "legacy-bad-ev-id",
                run_id,
                "/tmp/missing.blob",
                "f" * 64,
                16,
                "legacy",
                "{}",
                dt_to_iso(utc_now()),
            ),
        )
    return run_id


def test_phase12_v2_non_canonical_evidence_and_consistent_ssr_routes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Certify v2.0.0 version, non-canonical evidence 200 OK, 0 #NNN leaks, 0 bad CSP, KPI match."""
    assert raildeck.__version__ == "2.3.0a1"
    if str(STUDIO3D_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(STUDIO3D_SRC))

    hub = HubServer(tmp_path)
    try:
        run_id = _seed_v2_run(hub)
        hdrs = _session_headers(hub)

        # (a) Non-canonical evidence_id -> 200 OK + invalid_evidence_id drift finding on all 3 APIs.
        ov_resp = _http(hub, "GET", "/api/metrics/overview", hdrs, query={"run_id": [run_id]})
        assert ov_resp.status_code == 200
        ov = json.loads(ov_resp.body)
        drift_resp = _http(hub, "GET", "/api/drift", hdrs, query={"run_id": [run_id]})
        assert drift_resp.status_code == 200
        drift = json.loads(drift_resp.body)
        sec_resp = _http(hub, "GET", "/api/security", hdrs, query={"run_id": [run_id]})
        assert sec_resp.status_code == 200
        sec = json.loads(sec_resp.body)
        assert drift["clean"] is False
        assert any(f["category"] == "invalid_evidence_id" for f in drift["findings"])
        assert ov["trust"]["drift_clean"] is False
        assert ov["trust"]["drift_findings_count"] >= 1
        assert sec["drift"]["clean"] is False
        assert any(f["category"] == "invalid_evidence_id" for f in sec["drift"]["findings"])
        assert ov["governance"]["pending_gates_count"] == 1
        assert ov["tokens_and_cost"]["unpriced_entries"] == 3

        # (b) All 6 canonical routes + /studio3d + legacy aliases -> 200 OK, 0 #NNN tags, 0 bad CSP.
        rendered_pages: dict[str, str] = {}
        for route in _CANONICAL_AND_ALIAS_ROUTES:
            resp = _http(hub, "GET", route, hdrs, query={"run_id": [run_id]})
            assert resp.status_code == 200, f"{route} returned {resp.status_code}"
            html = resp.body.decode("utf-8")
            csp = resp.headers.get("Content-Security-Policy", "")
            assert "ws://[::1]:*" not in html, f"Invalid IPv6 CSP in HTML of {route}"
            assert "ws://[::1]:*" not in csp, f"Invalid IPv6 CSP header on {route}"
            leaked = _LEAKED_ISSUE_RE.findall(html)
            assert not leaked, f"Leaked internal issue tags {leaked} in {route}"
            rendered_pages[route] = html

        # Reconciled SSR Pending Human Gates (1) & Unpriced (3) across /, /inbox, /spend, /studio3d.
        assert "1 gates" in rendered_pages["/"]
        assert "3 unpriced" in rendered_pages["/"]
        assert 'id="gov-kpi-gates"' in rendered_pages["/inbox"]
        assert ">1</strong>" in rendered_pages["/inbox"]
        assert "3 unpriced" in rendered_pages["/spend"]
        assert "Gates: 1" in rendered_pages["/studio3d"]
        assert "unpriced (3)" in rendered_pages["/studio3d"]
    finally:
        hub.close()


def test_phase12_v2_inbox_ack_and_steer_resume_live(tmp_path: Path) -> None:
    """Certify GET /api/inbox, POST /api/inbox/ack, and POST /api/steer/resume end-to-end."""
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_v2_run(hub, "run-v2-steer")
        read_hdrs = _session_headers(hub)
        appr_hdrs = _approver_headers(hub, "operator-1", "op-secret-v2")

        # (c1) GET /api/inbox returns unacked agent_to_manager escalation.
        inbox_resp = _http(hub, "GET", "/api/inbox", read_hdrs, query={"run_id": [run_id]})
        assert inbox_resp.status_code == 200
        inbox_data = json.loads(inbox_resp.body)
        assert inbox_data["unacked_escalations_count"] == 1
        assert inbox_data["escalations"][0]["message_id"] == "esc-v2-1"

        # (c2) POST /api/inbox/ack requires approver auth and acknowledges escalation cleanly.
        unauth_ack = _http(
            hub, "POST", "/api/inbox/ack", read_hdrs, body={"message_id": "esc-v2-1"}
        )
        assert unauth_ack.status_code == 403
        ack_resp = _http(hub, "POST", "/api/inbox/ack", appr_hdrs, body={"message_id": "esc-v2-1"})
        assert ack_resp.status_code == 200
        assert json.loads(ack_resp.body)["ok"] is True
        after_resp = _http(hub, "GET", "/api/inbox", read_hdrs, query={"run_id": [run_id]})
        after_inbox = json.loads(after_resp.body)
        assert after_inbox["unacked_escalations_count"] == 0

        # (c3) POST /api/steer/resume transitions input_required -> queued with CAS & outbox event.
        res_resp = _http(
            hub,
            "POST",
            "/api/steer/resume",
            appr_hdrs,
            body={
                "run_id": run_id,
                "task_id": "t-gate-review",
                "command_id": "cmd-v2-resume-1",
                "expected_revision": 1,
                "reason": "Approved to continue",
            },
        )
        assert res_resp.status_code == 200, res_resp.body
        res_data = json.loads(res_resp.body)
        assert res_data["ok"] is True
        assert res_data["result"]["state"] == "queued"
        assert TaskStore(hub.db).get_task("t-gate-review").state is TaskState.QUEUED
    finally:
        hub.close()


def test_phase12_v2_outbox_tailer_live_ws_and_clean_close(tmp_path: Path) -> None:
    """Certify RunningHubServer background outbox tailer pushes cross-process DB writes over WS."""

    async def _run() -> None:
        hub = HubServer(tmp_path)
        hub._outbox_poll_interval = 0.05
        run_id = _seed_v2_run(hub, "run-v2-ws")
        code = hub.issue_launch_code()
        launch = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = launch.headers["Set-Cookie"].split(";", 1)[0]
        sock_path = Path(f"/tmp/rdk_v2_gate_{secrets.token_hex(4)}.sock")

        async with await hub.start_unix_server(sock_path) as running:
            tail_task = running._outbox_tail_task
            assert tail_task is not None and not tail_task.done()

            s_srv, s_cli = socket.socketpair()
            srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
            reader, writer = await asyncio.open_connection(sock=s_cli)
            client_task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
            try:
                ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
                writer.write(
                    (
                        f"GET /ws/events?run_id={run_id} HTTP/1.1\r\n"
                        f"Host: 127.0.0.1:8770\r\n"
                        f"Cookie: {cookie}\r\n"
                        f"Upgrade: websocket\r\n"
                        f"Connection: Upgrade\r\n"
                        f"Sec-WebSocket-Version: 13\r\n"
                        f"Sec-WebSocket-Key: {ws_key}\r\n\r\n"
                    ).encode("ascii")
                )
                await writer.drain()
                head = await reader.readuntil(b"\r\n\r\n")
                assert b"101 Switching Protocols" in head
                hello = await asyncio.wait_for(
                    read_frame(reader, require_masked=False), timeout=2.0
                )
                assert hello is not None and json.loads(hello.text())["type"] == "connected"

                # Simulate cross-process CLI/MCP write directly to the SQLite database.
                ext_db = KernelDatabase(hub.db.path)
                try:
                    OutboxStore(ext_db).append(
                        OutboxEventInput(
                            run_id=run_id,
                            event_type="v2.cross_process_live",
                            actor="rdk-v2-cli",
                            payload={"stage": "09-deployment", "ok": True},
                        )
                    )
                finally:
                    ext_db.close()

                frame = await asyncio.wait_for(
                    read_frame(reader, require_masked=False), timeout=2.0
                )
                assert frame is not None
                msg = json.loads(frame.text())
                assert msg["type"] == "outbox_event"
                assert msg["event_type"] == "v2.cross_process_live"
                assert msg["payload"]["stage"] == "09-deployment"

                writer.write(encode_frame(b"", opcode=OP_CLOSE, mask=True))
                await writer.drain()
                _ = await asyncio.wait_for(read_frame(reader, require_masked=False), timeout=2.0)
            finally:
                writer.close()
                await writer.wait_closed()
                await client_task

        assert tail_task.done() and running._outbox_tail_task is None

    asyncio.run(_run())
