"""Live Phase 7 Hard Mechanical Exit Gate E2E suite proving all 4 pillars end-to-end."""

from __future__ import annotations

import asyncio
import json
import os
import re
import socket
import stat
import sys
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    DecisionQuestion,
    IsolationTier,
    Run,
    Task,
    TaskState,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import (
    ApprovalStore,
    EvidenceStore,
    InboxStore,
    LeaseFence,
    OutboxEventInput,
    PrincipalCreate,
    TaskStore,
)
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.profiles import load_sdlc15_dag
from raildeck.runtime import StepResult, TaskWorker, WorkerDeps, WorkerStepContext
from raildeck.runtime.notifications import (
    DiscordWebhookChannel,
    EmailWebhookChannel,
    IncidentCoalescer,
    NotificationAlert,
    OutboxNotificationPump,
    SlackWebhookChannel,
    TeamsWebhookChannel,
    TelegramBotChannel,
    WebhookUrlError,
    WhatsAppWebhookChannel,
    validate_webhook_url,
)
from raildeck.runtime.notifications.channels import _urllib_post
from raildeck.runtime.process_tree import run_process_tree
from raildeck.surfaces.hub import APPROVE_TOKEN_HEADER, HttpRequest, HubServer
from raildeck.surfaces.hub.ui import render_mcp_app_card
from raildeck.surfaces.hub.ui.tokens import (
    DARK_THEME_TOKENS,
    LIGHT_THEME_TOKENS,
    WCAG_CONTRAST_PAIRS,
)
from raildeck.surfaces.hub.ws import read_frame

_REPO_ROOT = Path(__file__).resolve().parents[3]
_STUDIO3D_SRC = _REPO_ROOT / "packages" / "studio3d" / "src"
_HOST_HDR = "127.0.0.1:8770"

_PLANTED_GH_TOKEN = "ghp_Phase7LiveExitGateSecretToken1234567890"
_PLANTED_TG_TOKEN = "987654321:AAFakeTelegramBotTokenSecretValueXYZ"


async def _git(repo: Path, *args: str) -> None:
    res = await run_process_tree(("git", *args), cwd=repo, timeout_seconds=10.0)
    assert res.returncode == 0, f"git {' '.join(args)} failed: {res.stderr}"


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": _HOST_HDR}, query={"code": [code]})
    )
    assert resp.status_code == 302
    return resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]


def _csrf(hub: HubServer, cookie: str) -> str:
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return sess.csrf_token


async def _unlock_approver(hub: HubServer, cookie: str, principal_id: str, secret: str) -> str:
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": _HOST_HDR, "cookie": cookie, "x-raildeck-csrf": _csrf(hub, cookie)},
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body)["token"])


async def _connect_ws_socketpair(
    hub: HubServer,
    run_id: str,
    cookie: str,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None]]:
    s_cli, s_srv = socket.socketpair()
    s_cli.setblocking(False)
    s_srv.setblocking(False)
    c_r, c_w = await asyncio.open_connection(sock=s_cli)
    srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
    srv_task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
    raw_req = (
        f"GET /ws/events?run_id={run_id} HTTP/1.1\r\n"
        f"Host: {_HOST_HDR}\r\n"
        f"Origin: http://{_HOST_HDR}\r\n"
        f"Cookie: {cookie}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    ).encode("ascii")
    c_w.write(raw_req)
    await c_w.drain()
    handshake = (await asyncio.wait_for(c_r.readuntil(b"\r\n\r\n"), timeout=2.0)).decode("ascii")
    assert handshake.startswith("HTTP/1.1 101 ")
    hello = await asyncio.wait_for(read_frame(c_r, require_masked=False), timeout=2.0)
    assert hello is not None and json.loads(hello.text())["type"] == "connected"
    return c_r, c_w, srv_task


async def _close_ws(writer: asyncio.StreamWriter, srv_task: asyncio.Task[None]) -> None:
    writer.close()
    await writer.wait_closed()
    await asyncio.wait_for(srv_task, timeout=2.0)


def _srgb_channel(hex_pair: str) -> float:
    c = int(hex_pair, 16) / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _contrast_ratio(fg: str, bg: str) -> float:
    def _lum(hex_color: str) -> float:
        raw = hex_color.lstrip("#")
        assert len(raw) == 6
        return (
            0.2126 * _srgb_channel(raw[0:2])
            + 0.7152 * _srgb_channel(raw[2:4])
            + 0.0722 * _srgb_channel(raw[4:6])
        )

    l1, l2 = _lum(fg), _lum(bg)
    return (max(l1, l2) + 0.05) / (min(l1, l2) + 0.05)


class _WhisperCapturingExecutor:
    def __init__(self) -> None:
        self.received_whispers: list[str] = []

    async def execute(self, context: WorkerStepContext) -> StepResult:
        for msg in context.unread_messages:
            if msg.direction == "manager_to_agent" and msg.kind == "whisper":
                self.received_whispers.append(msg.body)
        return StepResult(
            summary=f"Drained {len(self.received_whispers)} review whisper(s)",
            succeeded=True,
            output={"whispers": list(self.received_whispers)},
            input_tokens=120,
            output_tokens=60,
            agent_exec_ms=20,
        )


async def _create_temp_workspace_repo(tmp_path: Path) -> Path:
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("OUTSIDE_HOST_SECRET\n", encoding="utf-8")

    repo = tmp_path / "workspace"
    repo.mkdir()
    await _git(repo, "init")
    await _git(repo, "config", "user.name", "Phase7 Verifier")
    await _git(repo, "config", "user.email", "phase7@raildeck.local")

    (repo / ".gitignore").write_text("*.log\nignored_dir/\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "service.py").write_text("def rate() -> int:\n    return 1\n", encoding="utf-8")
    (repo / "src" / "staged.py").write_text("FLAG = False\n", encoding="utf-8")
    await _git(repo, "add", ".gitignore", "src/service.py", "src/staged.py")
    await _git(repo, "commit", "-m", "Initial Phase 7 workspace")

    (repo / "noise.log").write_text("ignored\n", encoding="utf-8")
    (repo / "ignored_dir").mkdir()
    (repo / "ignored_dir" / "a.txt").write_text("ignored\n", encoding="utf-8")
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "x.js").write_text("ignored\n", encoding="utf-8")
    (repo / "image.bin").write_bytes(b"\x89PNG\r\n\x00binary")
    (repo / "src" / "config_example.txt").write_text(
        f"TOKEN={_PLANTED_GH_TOKEN}\n", encoding="utf-8"
    )
    (repo / ".ssh").mkdir()
    (repo / ".ssh" / "id_ed25519").write_text("PRIVATE KEY\n", encoding="utf-8")
    (repo / "escape_link.txt").symlink_to(outside)

    (repo / "src" / "service.py").write_text(
        "def rate() -> int:\n    return 42\n", encoding="utf-8"
    )
    (repo / "src" / "staged.py").write_text("FLAG = True\n", encoding="utf-8")
    await _git(repo, "add", "src/staged.py")
    return repo


async def _verify_workspace_read_and_diff(hub: HubServer, cookie: str) -> None:
    hdrs = {"host": _HOST_HDR, "cookie": cookie}
    page_resp = await hub.handle_http_request(HttpRequest("GET", "/workspace", hdrs))
    assert page_resp.status_code == 200
    assert "script-src 'self'" in page_resp.headers["Content-Security-Policy"]
    assert "/static/workspace-panel.js" in page_resp.body.decode("utf-8")

    tree_resp = await hub.handle_http_request(HttpRequest("GET", "/api/workspace/tree", hdrs))
    assert tree_resp.status_code == 200
    tree_data = json.loads(tree_resp.body)
    paths = {e["path"] for e in tree_data["entries"]}
    assert "src/service.py" in paths
    hidden_entries = (
        "noise.log",
        "ignored_dir",
        "node_modules",
        "escape_link.txt",
        ".ssh/id_ed25519",
    )
    for hidden in hidden_entries:
        assert hidden not in paths
    assert tree_data["git"]["is_repo"] is True
    assert len(tree_data["commits"]) >= 1

    ok_file = await hub.handle_http_request(
        HttpRequest("GET", "/api/workspace/file", hdrs, query={"path": ["src/config_example.txt"]})
    )
    assert ok_file.status_code == 200
    file_payload = json.loads(ok_file.body)
    assert _PLANTED_GH_TOKEN not in file_payload["content"]
    assert file_payload["redacted_categories"]

    bin_file = await hub.handle_http_request(
        HttpRequest("GET", "/api/workspace/file", hdrs, query={"path": ["image.bin"]})
    )
    assert bin_file.status_code == 200 and json.loads(bin_file.body)["is_binary"] is True

    for forbidden in (
        "../outside_secret.txt",
        "escape_link.txt",
        "/etc/passwd",
        ".git/config",
        ".ssh/id_ed25519",
    ):
        blocked = await hub.handle_http_request(
            HttpRequest("GET", "/api/workspace/file", hdrs, query={"path": [forbidden]})
        )
        assert blocked.status_code == 403, f"Expected 403 for {forbidden}"

    diff_resp = await hub.handle_http_request(
        HttpRequest("GET", "/api/workspace/diff", hdrs, query={"path": ["src/service.py"]})
    )
    assert diff_resp.status_code == 200
    assert "+    return 42" in json.loads(diff_resp.body)["diff_text"]

    staged_resp = await hub.handle_http_request(
        HttpRequest(
            "GET",
            "/api/workspace/diff",
            hdrs,
            query={"staged": ["true"], "path": ["src/staged.py"]},
        )
    )
    assert staged_resp.status_code == 200
    assert "+FLAG = True" in json.loads(staged_resp.body)["diff_text"]

    diff_escape = await hub.handle_http_request(
        HttpRequest(
            "GET", "/api/workspace/diff", hdrs, query={"path": ["../outside_secret.txt"]}
        )
    )
    assert diff_escape.status_code == 403


async def _verify_workspace_comment_and_ws(
    hub: HubServer,
    run_id: str,
    task_id: str,
    cookie: str,
    token: str,
) -> None:
    unauth = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/workspace/comment",
            {"host": _HOST_HDR, "cookie": cookie},
            body=json.dumps(
                {
                    "run_id": run_id,
                    "file_path": "src/service.py",
                    "line_number": 2,
                    "body": "Unauthorized comment",
                    "action": "whisper",
                }
            ).encode("utf-8"),
        )
    )
    assert unauth.status_code == 403

    approver_hdrs = {
        "host": _HOST_HDR,
        "cookie": cookie,
        "x-raildeck-csrf": _csrf(hub, cookie),
        APPROVE_TOKEN_HEADER: token,
    }
    comment_body = {
        "comment_id": "cmt-p7-live-1",
        "run_id": run_id,
        "task_id": task_id,
        "file_path": "src/service.py",
        "line_number": 2,
        "side": "new",
        "quote": "    return 42",
        "body": "Clamp rate to <= 100 and add unit test.",
        "action": "whisper",
    }
    ws_r, ws_w, ws_task = await _connect_ws_socketpair(hub, run_id, cookie)
    try:
        post_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/workspace/comment",
                approver_hdrs,
                body=json.dumps(comment_body).encode("utf-8"),
            )
        )
        assert post_resp.status_code == 201
        saved = json.loads(post_resp.body)
        assert saved["ok"] is True and saved["inbox_message_id"]

        dup_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/workspace/comment",
                approver_hdrs,
                body=json.dumps(comment_body).encode("utf-8"),
            )
        )
        assert dup_resp.status_code == 409

        missing_run = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/workspace/comment",
                approver_hdrs,
                body=json.dumps(
                    {
                        "run_id": "run-does-not-exist",
                        "file_path": "src/service.py",
                        "line_number": 2,
                        "body": "Ghost whisper",
                        "action": "whisper",
                    }
                ).encode("utf-8"),
            )
        )
        assert missing_run.status_code in {400, 404}

        seen: set[str] = set()
        for _ in range(3):
            frame = await asyncio.wait_for(read_frame(ws_r, require_masked=False), timeout=2.0)
            assert frame is not None
            seen.add(str(json.loads(frame.text()).get("event_type", "")))
            if "workspace.comment" in seen:
                break
        assert "workspace.comment" in seen
    finally:
        await _close_ws(ws_w, ws_task)


@pytest.mark.asyncio
async def test_phase7_pillar1_workspace_git_diff_and_whisper_to_worker(tmp_path: Path) -> None:
    """Pillar 1: Real temp git repo -> tree/file/diff/traversal-block -> whisper -> TaskWorker."""
    repo = await _create_temp_workspace_repo(tmp_path)
    hub = HubServer(repo, db_path=tmp_path / "state" / "kernel.sqlite3")
    try:
        tasks = TaskStore(hub.db)
        run_id = "run-phase7-ws"
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(repo),
                spec_digest="sha256:p7-ws",
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                isolation_tier=IsolationTier.TIER_0_WORKTREE,
                state=TaskState.RUNNING,
            )
        )
        task = tasks.create_task(
            Task(
                task_id="task-p7-builder",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Implement service rate change",
                state=TaskState.QUEUED,
            )
        )
        ApprovalStore(hub.db).register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("reviewer", "adjudicator"), "alice-p7!")
        )

        cookie = await _login_cookie(hub)
        token = await _unlock_approver(hub, cookie, "alice", "alice-p7!")
        await _verify_workspace_read_and_diff(hub, cookie)
        await _verify_workspace_comment_and_ws(hub, run_id, task.task_id, cookie, token)

        inbox = InboxStore(hub.db, outbox=hub.stores.outbox)
        unread = inbox.receive_unread(run_id, task.task_id)
        assert len(unread) == 1 and "src/service.py:2" in unread[0].body

        tasks.lease_task(task.task_id, "worker-p7-live")
        executor = _WhisperCapturingExecutor()
        worker = TaskWorker(
            WorkerDeps(
                task_store=tasks,
                broker=PolicyBroker(),
                evidence_store=EvidenceStore(tmp_path / "state" / "evidence", db=hub.db),
                inbox_store=inbox,
            ),
            worker_id="worker-p7-live",
        )
        outcome = await worker.execute_task(
            tasks.get_run(run_id), tasks.get_task(task.task_id), executor
        )
        assert outcome.succeeded is True
        assert len(executor.received_whispers) == 1
        assert "Clamp rate to <= 100" in executor.received_whispers[0]
        assert inbox.receive_unread(run_id, task.task_id) == []
    finally:
        hub.close()


def _tamper_0400_evidence(hub: HubServer, ev_id: str) -> None:
    row = hub.db.query_one("SELECT blob_path FROM evidence_index WHERE evidence_id = ?", (ev_id,))
    assert row is not None
    blob_path = Path(str(row["blob_path"]))
    assert stat.S_IMODE(blob_path.stat().st_mode) == 0o400
    os.chmod(blob_path, 0o600)
    blob_path.write_bytes(b"TAMPERED-EVIDENCE-BYTES")
    os.chmod(blob_path, 0o400)


@pytest.mark.asyncio
async def test_phase7_pillar2_drift_and_decision_queue_e2e(tmp_path: Path) -> None:
    """Pillar 2: GET /api/drift detects tamper + DoR; POST /api/decisions/answer clears DoR."""
    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db)
        run_id = "run-phase7-drift"
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(tmp_path),
                spec_digest="sha256:p7-drift",
                stage="04-planning",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                state=TaskState.RUNNING,
            )
        )
        t = tasks.create_task(
            Task(
                task_id="task-p7-plan",
                run_id=run_id,
                stage="04-planning",
                role=AgentRole.BUILDER,
                title="Finalize plan",
                state=TaskState.QUEUED,
            )
        )
        leased = tasks.lease_task(t.task_id, "worker-drift")
        tasks.transition_task(
            t.task_id, TaskState.RUNNING, fence=LeaseFence("worker-drift", leased.fencing_epoch)
        )
        hub.stores.approvals.register_principal(
            PrincipalCreate("alice", "Alice Adjudicator", ("reviewer", "adjudicator"), "alice-dor!")
        )

        ev_id = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=hub.db).put_bytes(
            b"sealed-plan-bytes", run_id=run_id
        )
        decisions = DecisionQueueStore(hub.db, outbox=hub.stores.outbox)
        cookie = await _login_cookie(hub)
        token = await _unlock_approver(hub, cookie, "alice", "alice-dor!")
        read_hdrs = {"host": _HOST_HDR, "cookie": cookie}

        clean_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/drift", read_hdrs, query={"run_id": [run_id]})
        )
        assert clean_resp.status_code == 200 and json.loads(clean_resp.body)["clean"] is True

        decisions.ask(
            DecisionQuestion(
                question_id="q-p7-blocking",
                run_id=run_id,
                stage="04-planning",
                asked_by="architect",
                question="Approve regional failover tier?",
                blocking=True,
            )
        )
        _tamper_0400_evidence(hub, ev_id)

        drift = json.loads(
            (
                await hub.handle_http_request(
                    HttpRequest("GET", "/api/drift", read_hdrs, query={"run_id": [run_id]})
                )
            ).body
        )
        assert drift["clean"] is False and drift["drift_score"] >= 65.0
        assert {"evidence_integrity", "dor_drift"} <= {f["category"] for f in drift["findings"]}

        dec_data = json.loads(
            (
                await hub.handle_http_request(
                    HttpRequest(
                        "GET",
                        "/api/decisions",
                        read_hdrs,
                        query={"run_id": [run_id], "only_open": ["true"]},
                    )
                )
            ).body
        )
        assert dec_data["blocking_open_count"] == 1

        no_tok = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/decisions/answer",
                read_hdrs,
                body=json.dumps({"question_id": "q-p7-blocking", "answer": "Yes"}).encode("utf-8"),
            )
        )
        assert no_tok.status_code == 403

        ws_r, ws_w, ws_task = await _connect_ws_socketpair(hub, run_id, cookie)
        try:
            ans = await hub.handle_http_request(
                HttpRequest(
                    "POST",
                    "/api/decisions/answer",
                    {
                        **read_hdrs,
                        "x-raildeck-csrf": _csrf(hub, cookie),
                        APPROVE_TOKEN_HEADER: token,
                    },
                    body=json.dumps(
                        {"question_id": "q-p7-blocking", "answer": "Yes, active-passive"}
                    ).encode("utf-8"),
                )
            )
            assert ans.status_code == 200 and json.loads(ans.body)["answered_by"] == "alice"
            frame = await asyncio.wait_for(read_frame(ws_r, require_masked=False), timeout=2.0)
            assert frame is not None
            assert json.loads(frame.text())["event_type"] == "decision.answered"
        finally:
            await _close_ws(ws_w, ws_task)

        after_cats = {
            f["category"]
            for f in json.loads(
                (
                    await hub.handle_http_request(
                        HttpRequest("GET", "/api/drift", read_hdrs, query={"run_id": [run_id]})
                    )
                ).body
            )["findings"]
        }
        assert "dor_drift" not in after_cats and "evidence_integrity" in after_cats
    finally:
        hub.close()


async def _verify_webhook_ssrf_and_error_redaction(monkeypatch: pytest.MonkeyPatch) -> None:
    for bad_url in (
        "file:///etc/passwd",
        "http://169.254.169.254/latest/meta-data/",
        "http://127.0.0.1:8770/hook",
        "http://[::ffff:169.254.169.254]/latest",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@hooks.slack.com/services/T/B/X",
    ):
        with pytest.raises(WebhookUrlError):
            validate_webhook_url(bad_url)

    def _fake_redirect_open(
        self: urllib.request.OpenerDirector,
        fullurl: Any,
        data: Any = None,
        timeout: Any = None,
    ) -> Any:
        del data, timeout
        for handler in self.handlers:
            if isinstance(handler, urllib.request.HTTPRedirectHandler):
                req = (
                    fullurl
                    if isinstance(fullurl, urllib.request.Request)
                    else urllib.request.Request(str(fullurl))
                )
                return handler.redirect_request(
                    req, None, 302, "Found", {}, "http://169.254.169.254/latest/meta-data/"
                )
        raise AssertionError("No redirect handler found")

    monkeypatch.setattr(urllib.request.OpenerDirector, "open", _fake_redirect_open)
    with pytest.raises(WebhookUrlError):
        _urllib_post("https://hooks.slack.com/services/T/B/X", b"{}", {}, 5.0)

    def _failing_tg(
        url: str, body: bytes, hdrs: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        del body, hdrs, timeout
        raise RuntimeError(f"Connection refused for {url}")

    tg_fail = TelegramBotChannel(_PLANTED_TG_TOKEN, "chat-1", sender=_failing_tg)
    fail_res = await tg_fail.send(
        NotificationAlert(
            event_type="breaker.tripped",
            category="breaker.tripped",
            severity="critical",
            run_id="run-tg-err",
            title="Test",
            body="Body",
        )
    )
    assert fail_res.ok is False and fail_res.error is not None
    assert _PLANTED_TG_TOKEN not in fail_res.error


@pytest.mark.asyncio
async def test_phase7_pillar3_notifications_pump_coalescing_and_ssrf_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pillar 3: 6-channel cursor persistence, #485 coalescing, redaction, and SSRF blocks."""
    await _verify_webhook_ssrf_and_error_redaction(monkeypatch)
    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db)
        for rid in ("run-burst-1", "run-burst-2"):
            tasks.create_run(
                Run(
                    run_id=rid,
                    workspace_root=str(tmp_path),
                    spec_digest=f"sha256:{rid}",
                    stage="07-code",
                    autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                    state=TaskState.RUNNING,
                )
            )
        hub.stores.approvals.register_principal(
            PrincipalCreate("alice", "Alice Ops", ("reviewer", "adjudicator"), "alice-ops!")
        )

        burst_runs = ("run-burst-1", "run-burst-2", "run-burst-1", "run-burst-2", "run-burst-1")
        for idx, rid in enumerate(burst_runs, start=1):
            hub.stores.outbox.append(
                OutboxEventInput(
                    run_id=rid,
                    task_id=f"task-{idx}",
                    event_type="breaker.tripped",
                    actor="worker-1",
                    payload={
                        "signature": f"pytest-oom-failure on {rid} attempt {idx}",
                        "title": f"Breaker tripped on {rid}",
                        "message": f"Leaked credential {_PLANTED_GH_TOKEN} during OOM",
                        "severity": "critical",
                    },
                )
            )

        captured: list[tuple[str, bytes]] = []

        def _capture(
            url: str, body: bytes, hdrs: dict[str, str], timeout: float
        ) -> tuple[int, str]:
            del hdrs, timeout
            captured.append((url, body))
            return 200, "ok"

        channels = (
            SlackWebhookChannel("https://hooks.slack.com/services/T1/B1/X", sender=_capture),
            TeamsWebhookChannel("https://outlook.office.com/webhook/p7", sender=_capture),
            DiscordWebhookChannel("https://discord.com/api/webhooks/1/p7", sender=_capture),
            TelegramBotChannel(_PLANTED_TG_TOKEN, "ops-chat", sender=_capture),
            WhatsAppWebhookChannel(
                "https://graph.facebook.com/v19.0/1/messages", "+15550001", sender=_capture
            ),
            EmailWebhookChannel(
                "https://mail.example.com/webhooks/send", ("ops@example.com",), sender=_capture
            ),
        )
        pump1 = OutboxNotificationPump(
            hub.db,
            hub.stores.outbox,
            channels,
            coalescer=IncidentCoalescer(window_seconds=300.0, clock=lambda: 1000.0),
            redactor=SecretRedactor(),
            pump_id="phase7-e2e-pump",
        )
        batch1 = await pump1.pump_once()
        assert (batch1.matched, batch1.emitted, batch1.suppressed, batch1.delivered) == (5, 1, 4, 6)
        for _url, raw_body in captured:
            decoded = raw_body.decode("utf-8")
            assert _PLANTED_GH_TOKEN not in decoded and _PLANTED_TG_TOKEN not in decoded

        # Simulated restart: fresh pump instance reads persisted SQLite cursor -> 0 duplicates
        pump2 = OutboxNotificationPump(
            hub.db,
            hub.stores.outbox,
            channels,
            coalescer=IncidentCoalescer(window_seconds=300.0, clock=lambda: 1000.0),
            redactor=SecretRedactor(),
            pump_id="phase7-e2e-pump",
        )
        batch2 = await pump2.pump_once()
        assert batch2.scanned == 0 and batch2.delivered == 0 and len(captured) == 6

        cookie = await _login_cookie(hub)
        token = await _unlock_approver(hub, cookie, "alice", "alice-ops!")
        st_data = json.loads(
            (
                await hub.handle_http_request(
                    HttpRequest(
                        "GET",
                        "/api/notifications/status",
                        {"host": _HOST_HDR, "cookie": cookie},
                        query={"pump_id": ["phase7-e2e-pump"]},
                    )
                )
            ).body
        )
        assert st_data["last_seq"] == batch1.new_seq and st_data["delivered_count"] == 6

        test_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/notifications/test",
                {
                    "host": _HOST_HDR,
                    "cookie": cookie,
                    "x-raildeck-csrf": _csrf(hub, cookie),
                    APPROVE_TOKEN_HEADER: token,
                },
                body=json.dumps(
                    {"dry_run": True, "body": f"Preview check {_PLANTED_GH_TOKEN}"}
                ).encode("utf-8"),
            )
        )
        assert test_resp.status_code == 200
        assert json.loads(test_resp.body)["channel_count"] == 6
        assert _PLANTED_GH_TOKEN not in test_resp.body.decode("utf-8")
    finally:
        hub.close()


def _verify_wcag_22_pairs_and_mcp_card(run_id: str, sandbox_js: str) -> None:
    assert len(WCAG_CONTRAST_PAIRS) == 22
    for theme_name, palette in (("dark", DARK_THEME_TOKENS), ("light", LIGHT_THEME_TOKENS)):
        for fg_key, bg_key, min_ratio, desc in WCAG_CONTRAST_PAIRS:
            ratio = _contrast_ratio(palette[fg_key], palette[bg_key])
            assert ratio >= min_ratio, f"{theme_name} {fg_key}/{bg_key} ({desc}): {ratio:.2f}"

    assert '"allow-scripts"' in sandbox_js
    assert "allow-same-origin" not in sandbox_js
    assert "connect-src 'none'" in sandbox_js
    assert "document.currentScript.remove()" in sandbox_js
    assert "ev.isTrusted" in sandbox_js

    card_html = render_mcp_app_card(
        "gate-review",
        projection={"run_id": run_id, "desks": []},
        gate={
            "gate_id": "G2",
            "artifact_digest": "sha256:abc",
            "artifact_preview": "<script>alert(1)</script>",
        },
        hub_url="http://127.0.0.1:8770/",
    )
    assert 'sandbox="allow-scripts"' in card_html
    assert "allow-same-origin" not in card_html
    assert "connect-src &#x27;none&#x27;" in card_html
    assert "<script>alert(1)</script>" not in card_html


@pytest.mark.asyncio
async def test_phase7_pillar4_studio2d_islands_wcag_and_studio3d_v3_e2e(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Pillar 4: 15-desk 2D Studio + 3 ESM islands + 22-pair WCAG + sandbox.js + Studio 3D v3."""
    if str(_STUDIO3D_SRC) not in sys.path:
        monkeypatch.syspath_prepend(str(_STUDIO3D_SRC))

    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db)
        run_id = "run-phase7-ui"
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(tmp_path),
                spec_digest="sha256:p7-ui",
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                state=TaskState.RUNNING,
            )
        )
        t = tasks.create_task(
            Task(
                task_id="task-p7-code",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title='Build <script>alert("xss")</script> UI',
                state=TaskState.QUEUED,
            )
        )
        leased = tasks.lease_task(t.task_id, "worker-ui")
        tasks.transition_task(
            t.task_id, TaskState.RUNNING, fence=LeaseFence("worker-ui", leased.fencing_epoch)
        )

        cookie = await _login_cookie(hub)
        hdrs = {"host": _HOST_HDR, "cookie": cookie}

        sandbox_js = ""
        for asset in ("live-studio.js", "workspace-panel.js", "sandbox.js"):
            r = await hub.handle_http_request(HttpRequest("GET", f"/static/{asset}", hdrs))
            assert r.status_code == 200 and "javascript" in r.content_type
            assert r.headers.get("X-Content-Type-Options") == "nosniff"
            assert r.headers.get("Cache-Control") == "no-store"
            if asset == "sandbox.js":
                sandbox_js = r.body.decode("utf-8")

        for bad_static in ("../server.py", "%2e%2e%2fserver.py", "unknown.js"):
            r_bad = await hub.handle_http_request(HttpRequest("GET", f"/static/{bad_static}", hdrs))
            assert r_bad.status_code == 404

        deck_resp = await hub.handle_http_request(
            HttpRequest("GET", "/", hdrs, query={"run_id": [run_id]})
        )
        assert deck_resp.status_code == 200
        assert "script-src 'self' 'unsafe-inline'" in deck_resp.headers["Content-Security-Policy"]
        html_doc = deck_resp.body.decode("utf-8")
        assert '<script>alert("xss")</script>' not in html_doc
        assert html_doc.index('id="semantic-studio"') < html_doc.index('id="plot-gate-rail"')
        for token in (
            'src="/static/live-studio.js"',
            'src="/static/os-drawer.js"',
            'src="/static/charts-live.js"',
            'href="/workspace"',
            'id="rdk-dashboard-plots"',
            'id="rdk-os-drawer"',
            'id="humans-at-gates"',
            'class="gate-lock-glyph',
            'id="dor-drawer"',
            'id="drift-panel"',
        ):
            assert token in html_doc

        dag = load_sdlc15_dag()
        assert all(f'data-stage="{s["stage_id"]}"' in html_doc for s in dag["stages"])

        _verify_wcag_22_pairs_and_mcp_card(run_id, sandbox_js)

        # GET /studio3d renders 8-room 15-stage cutaway glass office with #semantic-studio < canvas
        s3d_resp = await hub.handle_http_request(
            HttpRequest("GET", "/studio3d", hdrs, query={"run_id": [run_id]})
        )
        assert s3d_resp.status_code == 200
        s3d_html = s3d_resp.body.decode("utf-8")
        assert '<script>alert("xss")</script>' not in s3d_html
        assert s3d_html.index('id="semantic-studio"') < s3d_html.index('id="studio3d-canvas"')
        scene_match = re.search(
            r'<script id="studio3d-scene" type="application/json">(.*?)</script>',
            s3d_html,
            re.DOTALL,
        )
        assert scene_match is not None
        scene_data = json.loads(scene_match.group(1))
        assert len(scene_data["rooms"]) == 8
        assert len(scene_data["stages"]) == 15
        assert len(scene_data["missions"]) == 8
        assert len(scene_data["glb_manifest"]["slots"]) == 6
        assert scene_data["corridor_paths"]["routes"]
    finally:
        hub.close()
