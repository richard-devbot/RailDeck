"""Integration tests for Phase 12 W1 truth-wired Hub backend, honest posture & WS outbox tailer."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import socket
import sqlite3
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Decision,
    DecisionOutcome,
    EntitlementClaims,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    UsageEvent,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.budgets import BudgetLedger, BudgetUsage
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.entitlements import issue_entitlement_token
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.metering import MeteringLedger
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.telemetry.otel_exporter import OtelCursor, write_cursor
from raildeck.surfaces.hooks.bridge import HookDedupStore
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse
from raildeck.surfaces.hub.server import HubServer
from raildeck.surfaces.hub.ws import OP_CLOSE, encode_frame, read_frame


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
    req = HttpRequest(method, path, req_headers, body=raw, query=query or {})
    return asyncio.run(hub.handle_http_request(req))


def _get_json(
    hub: HubServer, path: str, headers: dict[str, str], run_id: str | None = None
) -> dict[str, Any]:
    q = {"run_id": [run_id]} if run_id is not None else None
    resp = _http(hub, "GET", path, headers, query=q)
    assert resp.status_code == 200, f"{path} returned {resp.status_code}: {resp.body!r}"
    loaded = json.loads(resp.body)
    assert isinstance(loaded, dict)
    return loaded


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


def _seed_basic_run(hub: HubServer, run_id: str = "run-truth-1") -> str:
    tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest="a" * 64,
            stage="07-code",
            state=TaskState.RUNNING,
            revision=2,
        )
    )
    hub.stores.approvals.register_principal(
        PrincipalCreate(
            principal_id="alice",
            display_name="Alice Reviewer",
            roles=("reviewer", "release_manager"),
            secret="alice-secret-pass",
        )
    )
    return run_id


def test_non_canonical_evidence_id_returns_200_with_typed_drift_finding(tmp_path: Path) -> None:
    """Non-canonical evidence_id never crashes with HTTP 400; emits invalid_evidence_id finding."""
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_basic_run(hub, "run-bad-ev")
        with hub.db.transaction() as conn:
            conn.execute(
                "INSERT INTO evidence_index "
                "(evidence_id, run_id, blob_path, sha256_hex, byte_length, kind, metadata_json, "
                "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "non-canonical-ev-123",
                    run_id,
                    "/tmp/nonexistent.blob",
                    "0" * 64,
                    42,
                    "legacy",
                    "{}",
                    dt_to_iso(utc_now()),
                ),
            )

        ev_store = EvidenceStore(hub.db.path.parent / "evidence", db=hub.db)
        report = TraceabilityDriftScanner(hub.db, ev_store).scan(run_id)
        assert report.clean is False
        assert any(
            f.category == "invalid_evidence_id" and f.severity == "high" for f in report.findings
        )

        hdrs = _session_headers(hub)
        drift_body = _get_json(hub, "/api/drift", hdrs, run_id)
        ov_body = _get_json(hub, "/api/metrics/overview", hdrs, run_id)
        sec_body = _get_json(hub, "/api/security", hdrs, run_id)
        _ = _get_json(hub, "/api/review", hdrs, run_id)

        assert drift_body["clean"] is False
        assert drift_body["findings"][0]["category"] == "invalid_evidence_id"
        assert drift_body["findings"][0]["severity"] == "high"
        assert ov_body["trust"]["drift_clean"] is False
        assert ov_body["trust"]["drift_findings_count"] == drift_body["finding_count"]
        assert sec_body["drift"]["clean"] is False
        assert sec_body["counts"]["drift_findings_count"] == drift_body["finding_count"]
    finally:
        hub.close()


def test_reconciled_pending_gates_and_single_source_spend_match_100_pct(tmp_path: Path) -> None:
    """Pending gates match across overview/approvals; unpriced spend matches stage table 100%."""
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_basic_run(hub, "run-reconcile")
        tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
        tasks.create_tasks(
            (
                Task(
                    task_id="t-code",
                    run_id=run_id,
                    stage="07-code",
                    role=AgentRole.BUILDER,
                    title="Implement feature",
                    state=TaskState.RUNNING,
                ),
                Task(
                    task_id="t-deploy",
                    run_id=run_id,
                    stage="09-deployment",
                    role=AgentRole.ADJUDICATOR,
                    title="Release to prod",
                    state=TaskState.INPUT_REQUIRED,
                ),
            )
        )
        OutboxStore(hub.db).append(
            OutboxEventInput(
                run_id=run_id,
                task_id="t-code",
                event_type="approval.input_required",
                actor="kernel",
                payload={"gate_id": "G2", "reason": "Design review"},
            )
        )

        # 1 priced + 3 unpriced budget_entries across 2 stages, plus 1 unpriced metering event.
        budget = BudgetLedger(hub.db)
        entries = (
            BudgetUsage(run_id, "t-code", cost_usd=Decimal("0.0250"), input_tokens=100, output_tokens=50),  # noqa: E501
            BudgetUsage(run_id, "t-code", cost_usd=None, input_tokens=200, output_tokens=60),
            BudgetUsage(run_id, "t-code", cost_usd=None, input_tokens=150, output_tokens=40),
            BudgetUsage(run_id, "t-deploy", cost_usd=None, input_tokens=50, output_tokens=10),
        )
        for usage in entries:
            budget.record_usage(usage)
        MeteringLedger(hub.db).record(
            UsageEvent(
                event_id="m-1",
                run_id=run_id,
                task_id="t-code",
                provider="anthropic",
                model="claude-sonnet",
                input_tokens=200,
                output_tokens=60,
                cost_usd=None,
            )
        )

        hdrs = _session_headers(hub)
        ov = _get_json(hub, "/api/metrics/overview", hdrs, run_id)
        app = _get_json(hub, "/api/approvals", hdrs, run_id)
        ops = _get_json(hub, "/api/ops", hdrs, run_id)

        assert ov["governance"]["pending_gates"] == ["G2", "G-action", "G3"]
        assert ov["governance"]["pending_gates_count"] == 3
        assert [g["gate_id"] for g in app["pending_gates"]] == ["G2", "G-action", "G3"]

        # SSR `/` HTML matches /api/metrics/overview before JS hydration (3 gates, 3 unpriced).
        deck_resp = _http(hub, "GET", "/", hdrs, query={"run_id": [run_id]})
        assert deck_resp.status_code == 200
        deck_html = deck_resp.body.decode("utf-8")
        assert "3 gates" in deck_html and "3 unpriced" in deck_html

        ApprovalStore(hub.db, outbox=hub.stores.outbox).record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(gate_id="G2", stage="04-planning", required_roles=("reviewer",)),
                principal_id="alice",
                secret="alice-secret-pass",
                role="reviewer",
                artifact_digest="a" * 64,
                decision="approved",
                verdict=ValidationVerdict.PASS,
            )
        )
        ov2 = _get_json(hub, "/api/metrics/overview", hdrs, run_id)
        app2 = _get_json(hub, "/api/approvals", hdrs, run_id)
        assert ov2["governance"]["pending_gates"] == ["G-action", "G3"]
        assert [g["gate_id"] for g in app2["pending_gates"]] == ["G-action", "G3"]

        stage_unpriced_sum = sum(int(s["unpriced_entries"]) for s in ops["spend_by_stage"])
        assert stage_unpriced_sum == 3
        assert ops["totals"]["unpriced_entries"] == 3
        assert ops["budget_entries"]["unpriced_entries"] == 3
        assert ov["tokens_and_cost"]["unpriced_entries"] == 3
        assert ov["tokens_and_cost"]["budget_entries"]["unpriced_entries"] == 3
        assert ov["tokens_and_cost"]["metering_ledger"]["unpriced_events"] == 1
        assert ops["metering_ledger"]["unpriced_events"] == 1
        assert Decimal(ops["totals"]["priced_cost_usd"]) == Decimal("0.0250")
    finally:
        hub.close()


def test_inbox_escalations_and_ack_api(tmp_path: Path) -> None:
    """GET /api/inbox highlights escalations with redaction; POST /api/inbox/ack is idempotent."""
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_basic_run(hub, "run-inbox")
        secret_sample = "sk-ant-api03-1234567890abcdef1234567890abcdef"
        inbox = InboxStore(hub.db, outbox=hub.stores.outbox)
        inbox.send(
            InboxMessage(
                message_id="esc-1",
                run_id=run_id,
                sender="t-worker",
                recipient="manager",
                direction="agent_to_manager",
                kind="escalation",
                body=f"Need human decision; leaked={secret_sample}",
            )
        )
        inbox.send(
            InboxMessage(
                message_id="wh-1",
                run_id=run_id,
                sender="alice",
                recipient="t-worker",
                direction="manager_to_agent",
                kind="whisper",
                body="Keep scope tight",
            )
        )

        assert _http(hub, "GET", "/api/inbox", {}).status_code == 401
        sess = _session_headers(hub)
        r_forbid = _http(hub, "POST", "/api/inbox/ack", sess, body={"message_id": "esc-1"})
        assert r_forbid.status_code == 403

        inb = _get_json(hub, "/api/inbox", sess, run_id)
        assert inb["count"] == 2
        assert inb["unacked_escalations_count"] == 1
        assert inb["escalations"][0]["message_id"] == "esc-1"
        assert secret_sample not in inb["escalations"][0]["body"]
        assert len(inb["whispers"]) == 1

        approver = _approver_headers(hub, "alice", "alice-secret-pass")
        sub_id, queue = hub.event_hub.subscribe(run_id=run_id)
        try:
            ack1 = _http(hub, "POST", "/api/inbox/ack", approver, body={"message_id": "esc-1"})
            assert ack1.status_code == 200
            d1 = json.loads(ack1.body)
            assert d1["ok"] is True and d1["already_acked"] is False
            assert d1["message"]["acked"] is True
            assert json.loads(queue.get_nowait())["event_type"] == "inbox.message_acked"

            ack2 = _http(hub, "POST", "/api/inbox/ack", approver, body={"message_id": "esc-1"})
            assert ack2.status_code == 200 and json.loads(ack2.body)["already_acked"] is True
            r404 = _http(hub, "POST", "/api/inbox/ack", approver, body={"message_id": "missing"})
            assert r404.status_code == 404
        finally:
            hub.event_hub.unsubscribe(sub_id)
    finally:
        hub.close()


def test_steer_resume_enforces_auth_cas_idempotency_and_ws_push(tmp_path: Path) -> None:
    """POST /api/steer/resume resumes paused tasks via OutboxStore + EventHub."""
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_basic_run(hub, "run-resume")
        TaskStore(hub.db, outbox=hub.stores.outbox).create_task(
            Task(
                task_id="t-worker",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Build module",
                state=TaskState.QUEUED,
            )
        )
        sess = _session_headers(hub)
        r_forbid = _http(hub, "POST", "/api/steer/resume", sess, body={"task_id": "t-worker"})
        assert r_forbid.status_code == 403

        approver = _approver_headers(hub, "alice", "alice-secret-pass")
        sub_id, queue = hub.event_hub.subscribe(run_id=run_id)
        try:
            pause_resp = _http(
                hub,
                "POST",
                "/api/steer/pause",
                approver,
                body={
                    "run_id": run_id,
                    "task_id": "t-worker",
                    "command_id": "cmd-p-1",
                    "expected_revision": 2,
                    "reason": "Inspecting output",
                },
            )
            assert pause_resp.status_code == 200
            new_rev = json.loads(pause_resp.body)["revision"]
            assert TaskStore(hub.db).get_task("t-worker").state is TaskState.INPUT_REQUIRED

            stale = _http(
                hub,
                "POST",
                "/api/steer/resume",
                approver,
                body={
                    "run_id": run_id,
                    "task_id": "t-worker",
                    "command_id": "cmd-r-stale",
                    "expected_revision": 0,
                },
            )
            assert stale.status_code == 409

            resume_body = {
                "run_id": run_id,
                "task_id": "t-worker",
                "command_id": "cmd-r-1",
                "expected_revision": new_rev,
                "reason": "Proceed",
            }
            res = _http(hub, "POST", "/api/steer/resume", approver, body=resume_body)
            assert res.status_code == 200
            res_data = json.loads(res.body)
            assert res_data["ok"] is True and res_data["replayed"] is False
            assert res_data["result"]["state"] == "queued"
            assert TaskStore(hub.db).get_task("t-worker").state is TaskState.QUEUED

            replay = _http(hub, "POST", "/api/steer/resume", approver, body=resume_body)
            assert replay.status_code == 200 and json.loads(replay.body)["replayed"] is True

            seen_types: list[str] = []
            while not queue.empty():
                seen_types.append(json.loads(queue.get_nowait())["event_type"])
            assert "manager.resume" in seen_types
        finally:
            hub.event_hub.unsubscribe(sub_id)
    finally:
        hub.close()


def _seed_posture_artifacts(state_dir: Path) -> None:
    kp = Ed25519KeyPair.generate()
    now = utc_now()
    claims = EntitlementClaims(
        jti="ent-1",
        sub="org-test",
        plan="enterprise",
        features=("hub",),
        nbf=now - timedelta(minutes=5),
        exp=now + timedelta(days=30),
    )
    tok = issue_entitlement_token(claims, kp)
    (state_dir / "entitlement.token").write_text(tok, encoding="utf-8")
    (state_dir / "entitlement.pub").write_text(kp.public_key_hex, encoding="utf-8")

    legacy_db = state_dir / "legacy" / "rstack.db"
    legacy_db.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(legacy_db)
    try:
        conn.executescript(
            "CREATE TABLE legacy_runs(run_id TEXT PRIMARY KEY, live INTEGER NOT NULL DEFAULT 0);"
            "CREATE TABLE legacy_stages(id TEXT PRIMARY KEY);"
            "CREATE TABLE legacy_approvals(id TEXT PRIMARY KEY);"
            "CREATE TABLE legacy_quarantine(id TEXT PRIMARY KEY);"
            "INSERT INTO legacy_runs(run_id, live) VALUES ('old-1', 0), ('old-2', 0);"
            "INSERT INTO legacy_quarantine(id) VALUES ('q-1');"
        )
        conn.commit()
    finally:
        conn.close()

    write_cursor(state_dir / "otel_cursor.json", OtelCursor(last_seq=1, spans_exported_total=1))
    HookDedupStore(state_dir / "hook_dedup.sqlite3").put(
        ("s1", "c1", "d1"),
        Decision(outcome=DecisionOutcome.ALLOW, reason="ok", rule_id="R1"),
    )


def test_honest_posture_fields_for_ops_and_security(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No fake offline_verified/live_writes/enabled claims; real inspection when artifacts exist."""
    for env_key in (
        "RDK_ENTITLEMENT_TOKEN",
        "RDK_ENTITLEMENT_TOKEN_PATH",
        "RDK_ENTITLEMENT_PUBLIC_KEY",
        "RDK_ENTITLEMENT_PUBLIC_KEY_PATH",
        "OTEL_EXPORTER_OTLP_ENDPOINT",
        "RDK_OTEL_ENDPOINT",
    ):
        monkeypatch.delenv(env_key, raising=False)

    hub = HubServer(tmp_path)
    try:
        run_id = _seed_basic_run(hub, "run-posture")
        hdrs = _session_headers(hub)

        ops = _get_json(hub, "/api/ops", hdrs, run_id)
        assert ops["entitlements"]["configured"] is False
        assert ops["entitlements"]["offline_verified"] is False
        assert ops["entitlements"]["mode"] == "observe"
        assert ops["legacy_shadow"]["imported"] is False
        assert ops["legacy_shadow"]["runs_imported"] == 0
        assert ops["legacy_shadow"]["quarantined"] == 0
        assert ops["legacy_shadow"]["live_invariant_enforced"] is True
        assert "live_writes" not in ops["legacy_shadow"]
        assert ops["otel"]["configured"] is False
        assert ops["otel"]["last_seq"] == 0
        assert ops["otel"]["pending_events"] >= 1

        sec = _get_json(hub, "/api/security", hdrs, run_id)
        assert sec["counts"]["hook_dedup_count"] == 0
        assert sec["counts"]["commands_count"] == 0
        assert sec["subsystems"]["redteam_shadow_audit"]["records_count"] == 0
        assert sec["subsystems"]["redteam_shadow_audit"]["status"] != "enabled"
        assert sec["broker_posture"]["redteam_shadow_audit"]["records_count"] == 0

        _seed_posture_artifacts(hub.db.path.parent)

        ops2 = _get_json(hub, "/api/ops", hdrs, run_id)
        assert ops2["entitlements"]["configured"] is True
        assert ops2["entitlements"]["offline_verified"] is True
        assert ops2["legacy_shadow"]["imported"] is True
        assert ops2["legacy_shadow"]["runs_imported"] == 2
        assert ops2["legacy_shadow"]["quarantined"] == 1
        assert ops2["legacy_shadow"]["live_invariant_enforced"] is True
        assert ops2["otel"]["configured"] is True
        assert ops2["otel"]["last_seq"] == 1

        sec2 = _get_json(hub, "/api/security", hdrs, run_id)
        assert sec2["counts"]["hook_dedup_count"] == 1
        assert sec2["subsystems"]["hook_broker_dedup"]["configured"] is True
        assert sec2["subsystems"]["hook_broker_dedup"]["records_count"] == 1
    finally:
        hub.close()


def test_cross_process_outbox_tailer_pushes_live_ws_and_cancels_cleanly(tmp_path: Path) -> None:
    """RunningHubServer outbox tailer streams cross-process SQLite writes live to /ws/events."""

    async def _run() -> None:
        hub = HubServer(tmp_path)
        assert hub._outbox_poll_interval == pytest.approx(1.0)
        hub._outbox_poll_interval = 0.05
        run_id = _seed_basic_run(hub, "run-tailer")
        code = hub.issue_launch_code()
        launch_resp = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
        )
        cookie = launch_resp.headers["Set-Cookie"].split(";", 1)[0]
        sock_path = Path(f"/tmp/rdk_p12_{secrets.token_hex(4)}.sock")

        async with await hub.start_unix_server(sock_path) as running:
            tail_task = running._outbox_tail_task
            assert tail_task is not None and not tail_task.done()

            s_srv, s_cli = socket.socketpair()
            srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
            reader, writer = await asyncio.open_connection(sock=s_cli)
            client_task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
            try:
                ws_key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
                handshake = (
                    f"GET /ws/events?run_id={run_id} HTTP/1.1\r\n"
                    f"Host: 127.0.0.1:8770\r\n"
                    f"Cookie: {cookie}\r\n"
                    f"Upgrade: websocket\r\n"
                    f"Connection: Upgrade\r\n"
                    f"Sec-WebSocket-Version: 13\r\n"
                    f"Sec-WebSocket-Key: {ws_key}\r\n\r\n"
                ).encode("ascii")
                writer.write(handshake)
                await writer.drain()
                resp_head = await reader.readuntil(b"\r\n\r\n")
                assert b"101 Switching Protocols" in resp_head

                hello = await asyncio.wait_for(read_frame(reader, require_masked=False), timeout=2)
                assert hello is not None and json.loads(hello.text())["type"] == "connected"

                ext_db = KernelDatabase(hub.db.path)
                try:
                    OutboxStore(ext_db).append(
                        OutboxEventInput(
                            run_id=run_id,
                            event_type="cli.cross_process_update",
                            actor="rdk-cli",
                            payload={"stage": "07-code", "status": "ok"},
                        )
                    )
                finally:
                    ext_db.close()

                live_frame = await asyncio.wait_for(
                    read_frame(reader, require_masked=False), timeout=2.0
                )
                assert live_frame is not None
                msg = json.loads(live_frame.text())
                assert msg["type"] == "outbox_event"
                assert msg["event_type"] == "cli.cross_process_update"
                assert msg["actor"] == "rdk-cli"
                assert msg["payload"]["stage"] == "07-code"

                writer.write(encode_frame(b"", opcode=OP_CLOSE, mask=True))
                await writer.drain()
                _ = await asyncio.wait_for(read_frame(reader, require_masked=False), timeout=2.0)
            finally:
                writer.close()
                await writer.wait_closed()
                await client_task

        assert tail_task.done() and running._outbox_tail_task is None

    asyncio.run(_run())
