"""Integration tests for TraceabilityDriftScanner, notifications pump/coalescer, and Hub ops API."""

from __future__ import annotations

import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    GatePolicy,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.contracts.stages import DecisionQuestion
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel import (
    ApprovalRequest,
    ApprovalStore,
    EvidenceStore,
    KernelDatabase,
    LeaseFence,
    OutboxEventInput,
    OutboxStore,
    PrincipalCreate,
    TaskStore,
)
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.os_compat import set_readonly_file, set_writable_for_replace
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
from raildeck.surfaces.hub import APPROVE_TOKEN_HEADER, HttpRequest, HubServer

pytestmark = pytest.mark.integration


def _seed_run(db: KernelDatabase, workspace: Path, run_id: str = "run-ops-1") -> str:
    tasks = TaskStore(db)
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(workspace),
            spec_digest="sha256:spec-ops",
            stage="04-planning",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            state=TaskState.RUNNING,
        )
    )
    task = tasks.create_task(
        Task(
            task_id=f"{run_id}-plan",
            run_id=run_id,
            stage="04-planning",
            role=AgentRole.BUILDER,
            title="Plan implementation",
            state=TaskState.QUEUED,
        )
    )
    leased = tasks.lease_task(task.task_id, "worker-1")
    tasks.transition_task(
        task.task_id, TaskState.RUNNING, fence=LeaseFence("worker-1", leased.fencing_epoch)
    )
    return run_id


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert resp.status_code == 302
    return resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]


def _csrf(hub: HubServer, cookie: str) -> str:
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
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": _csrf(hub, cookie)},
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body)["token"])


async def test_drift_scanner_detects_tamper_dor_approvals_and_clears_dor_via_hub(
    tmp_path: Path,
) -> None:
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_run(hub.db, tmp_path)
        evidence = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=hub.db)
        decisions = DecisionQueueStore(hub.db, outbox=hub.stores.outbox)
        approvals = hub.stores.approvals
        approvals.register_principal(
            PrincipalCreate("alice", "Alice Reviewer", ("reviewer", "adjudicator"), "alice-pass")
        )
        approvals.register_principal(
            PrincipalCreate("bob", "Bob Releaser", ("releaser", "adjudicator"), "bob-pass")
        )

        # Clean baseline with verified 0400 evidence blob.
        ev_id = evidence.put_bytes(b"canonical-plan-artifact", run_id=run_id)
        scanner = TraceabilityDriftScanner(hub.db, evidence, decisions)
        baseline = scanner.scan(run_id)
        assert baseline.clean is True
        assert baseline.drift_score == 0.0
        assert baseline.findings == ()

        # 1. Ask a blocking DoR question for active stage `04-planning`.
        decisions.ask(
            DecisionQuestion(
                question_id="q-dor-1",
                run_id=run_id,
                stage="04-planning",
                asked_by="architect",
                question="Should billing use Stripe or invoice-only?",
                blocking=True,
            )
        )
        dor_report = scanner.scan(run_id)
        assert dor_report.clean is False
        assert any(f.category == "dor_drift" and f.severity == "high" for f in dor_report.findings)

        # Answer via Hub POST /api/decisions/answer and prove DoR drift clears!
        cookie = await _login_cookie(hub)
        token = await _unlock_approver(hub, cookie, "alice", "alice-pass")
        ans_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/decisions/answer",
                {
                    "host": "127.0.0.1:8770",
                    "cookie": cookie,
                    "x-raildeck-csrf": _csrf(hub, cookie),
                    APPROVE_TOKEN_HEADER: token,
                },
                body=json.dumps(
                    {"question_id": "q-dor-1", "answer": "Invoice-only for MVP"}
                ).encode("utf-8"),
            )
        )
        assert ans_resp.status_code == 200
        assert json.loads(ans_resp.body)["question"]["answered_by"] == "alice"

        after_answer = scanner.scan(run_id)
        assert after_answer.clean is True
        assert after_answer.findings == ()

        # 2. Tamper with the 0400 evidence blob on disk -> critical evidence_integrity finding!
        blob = evidence.blob_path(ev_id)
        set_writable_for_replace(blob)
        blob.write_bytes(b"TAMPERED-BYTES")
        set_readonly_file(blob)

        # 3. Record a rejected gate and an expired approval -> approval_integrity findings!
        now = utc_now()
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",)
                ),
                principal_id="alice",
                secret="alice-pass",
                role="reviewer",
                artifact_digest="sha256:plan-v1",
                decision="rejected",
                reason="Missing rollback section",
                now=now - timedelta(minutes=10),
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(gate_id="G1_SPEC", stage="spec", required_roles=("releaser",)),
                principal_id="bob",
                secret="bob-pass",
                role="releaser",
                artifact_digest="sha256:spec-v1",
                decision="approved",
                ttl_seconds=60,
                now=now - timedelta(hours=2),
                verdict=ValidationVerdict.PASS,
            )
        )

        # Query through Hub GET /api/drift and verify all findings surface honestly.
        drift_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/drift",
                {"host": "127.0.0.1:8770", "cookie": cookie},
                query={"run_id": [run_id]},
            )
        )
        assert drift_resp.status_code == 200
        payload = json.loads(drift_resp.body)
        assert payload["clean"] is False
        assert payload["drift_score"] > 0.0
        categories = {f["category"] for f in payload["findings"]}
        assert "evidence_integrity" in categories
        assert "approval_integrity" in categories
        messages = " ".join(f["message"] for f in payload["findings"])
        assert "rejected" in messages.lower()
        assert "expired" in messages.lower()
    finally:
        hub.close()


def test_incident_coalescer_collapses_cross_run_burst_and_escalates_immediately() -> None:
    clock_now = [1000.0]
    coalescer = IncidentCoalescer(window_seconds=300.0, clock=lambda: clock_now[0])

    emitted: list[NotificationAlert] = []
    last_decision = None
    run_sequence = ("run-alpha-1", "run-alpha-1", "run-beta-2", "run-beta-2", "run-alpha-1")
    for idx, rid in enumerate(run_sequence):
        clock_now[0] += 5.0
        alert = NotificationAlert(
            event_type="breaker.tripped",
            category="breaker.tripped",
            severity="high",
            run_id=rid,
            title=f"Circuit breaker tripped on {rid} attempt {idx + 1}",
            body="Repeated pytest assertion failure",
            signature=f"pytest_timeout on {rid} seq {idx + 1}",
        )
        last_decision = coalescer.evaluate(alert)
        if last_decision.emit:
            emitted.append(last_decision.alert)

    assert len(emitted) == 1
    assert last_decision is not None
    assert last_decision.emit is False
    assert last_decision.suppressed_count == 4
    assert last_decision.affected_runs == ("run-alpha-1", "run-beta-2")

    # Severity escalation (high -> critical) MUST emit immediately with suppressed summary!
    clock_now[0] += 10.0
    escalated = coalescer.evaluate(
        NotificationAlert(
            event_type="breaker.tripped",
            category="breaker.tripped",
            severity="critical",
            run_id="run-beta-2",
            title="Circuit breaker tripped on run-beta-2 attempt 6",
            body="Escalated to critical outage",
            signature="pytest_timeout on run-beta-2 seq 6",
        )
    )
    assert escalated.emit is True
    assert escalated.action == "escalate"
    assert escalated.suppressed_count == 4
    assert escalated.affected_runs == ("run-alpha-1", "run-beta-2")
    assert "ESCALATED" in escalated.alert.title
    stats = coalescer.stats()
    assert stats["total_received"] == 6
    assert stats["total_emitted"] == 2
    assert stats["total_suppressed"] == 4
    assert stats["total_escalated"] == 1


async def test_six_channels_format_ssrf_url_validation_and_secret_redaction() -> None:
    # Reject dangerous schemes and AWS/GCP/Azure link-local metadata IP across URL guard + adapters.
    for bad_url in (
        "file:///etc/passwd",
        "javascript:alert(1)",
        "ftp://hooks.example.com/notify",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "https://user:pass@hooks.slack.com/services/T1/B1/X",
    ):
        with pytest.raises(WebhookUrlError):
            validate_webhook_url(bad_url)

    with pytest.raises(WebhookUrlError):
        SlackWebhookChannel("file:///etc/passwd")
    with pytest.raises(WebhookUrlError):
        TeamsWebhookChannel("http://169.254.169.254/latest/meta-data/")
    with pytest.raises(WebhookUrlError):
        DiscordWebhookChannel("ftp://discord.com/api/webhooks/1/2")
    with pytest.raises(WebhookUrlError):
        TelegramBotChannel("123:abc", "chat-1", api_base_url="http://169.254.169.254")
    with pytest.raises(WebhookUrlError):
        WhatsAppWebhookChannel("javascript:void(0)")
    with pytest.raises(WebhookUrlError):
        EmailWebhookChannel("http://169.254.169.254/send")

    sent_calls: list[tuple[str, bytes]] = []

    def fake_sender(
        url: str, body: bytes, headers: dict[str, str], timeout: float
    ) -> tuple[int, str]:
        assert headers["Content-Type"].startswith("application/json")
        assert timeout > 0
        sent_calls.append((url, body))
        return 200, "ok"

    channels = (
        SlackWebhookChannel("https://hooks.slack.com/services/T1/B1/XYZ", sender=fake_sender),
        TeamsWebhookChannel("https://outlook.office.com/webhook/abc", sender=fake_sender),
        DiscordWebhookChannel("https://discord.com/api/webhooks/123/xyz", sender=fake_sender),
        TelegramBotChannel("999999:SUPER_BOT_SECRET_TOKEN", "-10012345", sender=fake_sender),
        WhatsAppWebhookChannel(
            "https://graph.facebook.com/v19.0/12345/messages",
            "+15551234567",
            sender=fake_sender,
        ),
        EmailWebhookChannel(
            "https://mail.example.com/api/send",
            ("oncall@example.com",),
            sender=fake_sender,
        ),
    )

    planted_token = "ghp_1234567890abcdefghijklmnop"
    planted_custom = "TOP_SECRET_DEPLOY_KEY_999"
    redactor = SecretRedactor(known_secrets=(planted_custom,))
    alert = NotificationAlert(
        event_type="drift.detected",
        category="drift.detected",
        severity="critical",
        run_id="run-sec-1",
        title=f"Drift with secret {planted_custom}",
        body=f"Leaked token {planted_token} and bearer sk-proj-abcdefghijklmnop1234",
        metadata={"raw": planted_token, "custom": planted_custom},
    )

    for ch in channels:
        result = await ch.send(alert, redactor=redactor)
        assert result.ok is True
        assert result.status_code == 200
        serialized = json.dumps(result.payload)
        assert planted_token not in serialized
        assert planted_custom not in serialized
        assert "sk-proj-abcdefghijklmnop1234" not in serialized
        assert "SUPER_BOT_SECRET_TOKEN" not in serialized
        assert "[REDACTED]" in serialized

    assert len(sent_calls) == 6
    # Verify wire bytes also have zero secret leaks.
    for _, wire_bytes in sent_calls:
        wire_text = wire_bytes.decode("utf-8")
        assert planted_token not in wire_text
        assert planted_custom not in wire_text
        assert "SUPER_BOT_SECRET_TOKEN" not in wire_text


async def test_outbox_pump_persists_cursor_across_restarts_with_zero_duplicates(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / ".raildeck" / "kernel.sqlite3"
    delivered_payloads: list[dict[str, Any]] = []

    def fake_sender(
        _url: str, body: bytes, _headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        delivered_payloads.append(json.loads(body.decode("utf-8")))
        return 200, "ok"

    db1 = KernelDatabase(db_path)
    try:
        outbox1 = OutboxStore(db1)
        run1 = _seed_run(db1, tmp_path, "run-pump-1")
        run2 = _seed_run(db1, tmp_path, "run-pump-2")

        # Append 5 identical burst alerts across 2 runs + 1 distinct approval event.
        for idx, rid in enumerate((run1, run1, run2, run2, run1)):
            outbox1.append(
                OutboxEventInput(
                    run_id=rid,
                    event_type="breaker.tripped",
                    actor="validator",
                    payload={
                        "signature": f"lint_failure on {rid} try {idx}",
                        "title": "Breaker tripped",
                        "message": "Lint failed repeatedly",
                    },
                )
            )
        outbox1.append(
            OutboxEventInput(
                run_id=run1,
                event_type="decision.asked",
                actor="architect",
                payload={"question_id": "q-100", "stage": "04-planning", "blocking": True},
            )
        )

        slack = SlackWebhookChannel(
            "https://hooks.slack.com/services/T1/B1/PUMP", sender=fake_sender
        )
        pump1 = OutboxNotificationPump(db1, outbox1, [slack])
        batch1 = await pump1.pump_once()
        assert batch1.matched == 6
        assert batch1.emitted == 2  # 1 coalesced breaker + 1 decision.asked
        assert batch1.suppressed == 4
        assert batch1.delivered == 2
        assert batch1.new_seq > 0
        assert len(delivered_payloads) == 2

        # Immediate re-run on same instance delivers 0 duplicates.
        batch_repeat = await pump1.pump_once()
        assert batch_repeat.scanned == 0
        assert batch_repeat.delivered == 0
        persisted_seq = batch1.new_seq
    finally:
        db1.close()

    # Simulate full process restart with fresh KernelDatabase + OutboxNotificationPump!
    db2 = KernelDatabase(db_path)
    try:
        outbox2 = OutboxStore(db2)
        slack2 = SlackWebhookChannel(
            "https://hooks.slack.com/services/T1/B1/PUMP", sender=fake_sender
        )
        pump2 = OutboxNotificationPump(db2, outbox2, [slack2])
        status = pump2.status()
        assert status["last_seq"] == persisted_seq
        assert status["delivered_count"] == 2
        assert status["suppressed_count"] == 4

        batch_after_restart = await pump2.pump_once()
        assert batch_after_restart.scanned == 0
        assert batch_after_restart.delivered == 0
        assert len(delivered_payloads) == 2

        # New event after restart IS delivered and advances persisted cursor!
        outbox2.append(
            OutboxEventInput(
                run_id="run-pump-1",
                event_type="daemon.exited",
                actor="daemon-mgr",
                payload={"reason": "Exit code 137"},
            )
        )
        batch_new = await pump2.pump_once()
        assert batch_new.delivered == 1
        assert batch_new.new_seq > persisted_seq
        assert len(delivered_payloads) == 3
    finally:
        db2.close()


async def test_hub_ops_routes_enforce_auth_tiers_and_safe_dry_run_preview(
    tmp_path: Path,
) -> None:
    hub = HubServer(tmp_path)
    try:
        run_id = _seed_run(hub.db, tmp_path, "run-auth-1")
        hub.stores.approvals.register_principal(
            PrincipalCreate("alice", "Alice Approver", ("adjudicator", "reviewer"), "alice-secret")
        )
        decisions = DecisionQueueStore(hub.db, outbox=hub.stores.outbox)
        decisions.ask(
            DecisionQuestion(
                question_id="q-auth-1",
                run_id=run_id,
                stage="04-planning",
                asked_by="architect",
                question="Confirm API auth scheme?",
                blocking=True,
            )
        )

        # Unauthenticated requests -> 401 on all ops endpoints.
        for method, path in (
            ("GET", "/api/drift"),
            ("GET", "/api/decisions"),
            ("POST", "/api/decisions/answer"),
            ("GET", "/api/notifications/status"),
            ("POST", "/api/notifications/test"),
        ):
            unauth = await hub.handle_http_request(
                HttpRequest(method, path, {"host": "127.0.0.1:8770"})
            )
            assert unauth.status_code == 401, f"Expected 401 on {method} {path}"

        # Tier 1 read cookie allows read endpoints, but MUST get 403 on approver endpoints!
        cookie = await _login_cookie(hub)
        read_hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        for path in ("/api/drift", "/api/decisions", "/api/notifications/status"):
            ok_read = await hub.handle_http_request(
                HttpRequest("GET", path, read_hdrs, query={"run_id": [run_id]})
            )
            assert ok_read.status_code == 200, f"Expected 200 on GET {path}"

        # Verify GET /api/decisions?only_open=true returns the open DoR question.
        dec_open = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/decisions",
                read_hdrs,
                query={"run_id": [run_id], "only_open": ["true"]},
            )
        )
        assert dec_open.status_code == 200
        dec_body = json.loads(dec_open.body)
        assert dec_body["count"] == 1
        assert dec_body["blocking_open_count"] == 1

        # Approver-tier endpoints fail closed with 403 without X-Raildeck-Approve-Token!
        for path, body in (
            ("/api/decisions/answer", {"question_id": "q-auth-1", "answer": "Use OAuth2"}),
            ("/api/notifications/test", {"dry_run": True}),
        ):
            denied = await hub.handle_http_request(
                HttpRequest("POST", path, read_hdrs, body=json.dumps(body).encode("utf-8"))
            )
            assert denied.status_code == 403, f"Expected 403 on POST {path} without approver token"

        # Tier 2 approver token unlocks POST /api/decisions/answer and POST /api/notifications/test.
        token = await _unlock_approver(hub, cookie, "alice", "alice-secret")
        approver_hdrs = {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": _csrf(hub, cookie),
            APPROVE_TOKEN_HEADER: token,
        }
        test_resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/notifications/test",
                approver_hdrs,
                body=json.dumps(
                    {"title": "Preview ghp_1234567890abcdefghijklmnop", "severity": "medium"}
                ).encode("utf-8"),
            )
        )
        assert test_resp.status_code == 200
        test_data = json.loads(test_resp.body)
        assert test_data["ok"] is True
        assert test_data["dry_run"] is True
        assert test_data["channel_count"] == 6
        assert "ghp_1234567890abcdefghijklmnop" not in json.dumps(test_data)

        # GET /api/notifications/status returns persisted cursor + coalescer stats.
        st_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/notifications/status", read_hdrs)
        )
        assert st_resp.status_code == 200
        st_data = json.loads(st_resp.body)
        assert st_data["last_seq"] == 0
        assert st_data["channel_count"] == 0
        assert st_data["coalescer"]["window_seconds"] == 300.0
    finally:
        hub.close()


def test_drift_scanner_detects_sod_violation_and_failed_or_tripped_tasks(tmp_path: Path) -> None:
    db = KernelDatabase(tmp_path / ".raildeck" / "kernel.sqlite3")
    try:
        run_id = _seed_run(db, tmp_path, "run-sod-fail")
        evidence = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=db)
        tasks = TaskStore(db)
        approvals = ApprovalStore(db)
        approvals.register_principal(
            PrincipalCreate("charlie", "Charlie Dual", ("reviewer", "releaser"), "charlie-sec")
        )
        # Force same principal onto both G2_REVIEW and G3_RELEASE (bypassing distinct_from_gates).
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",)
                ),
                principal_id="charlie",
                secret="charlie-sec",
                role="reviewer",
                artifact_digest="sha256:d1",
                verdict=ValidationVerdict.PASS,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE", stage="release", required_roles=("releaser",)
                ),
                principal_id="charlie",
                secret="charlie-sec",
                role="releaser",
                artifact_digest="sha256:d1",
                verdict=ValidationVerdict.PASS,
            )
        )
        # Transition task to FAILED and emit breaker.tripped outbox event.
        cur = tasks.get_task(f"{run_id}-plan")
        tasks.transition_task(
            f"{run_id}-plan",
            TaskState.FAILED,
            fence=LeaseFence("worker-1", cur.fencing_epoch),
        )
        OutboxStore(db).append(
            OutboxEventInput(
                run_id=run_id,
                task_id=f"{run_id}-plan",
                event_type="breaker.tripped",
                actor="validator",
                payload={"failure_signature": "sig-repeat"},
            )
        )

        report = TraceabilityDriftScanner(db, evidence).scan(run_id)
        assert report.clean is False
        cats = {f.category for f in report.findings}
        assert {"approval_integrity", "task_failure", "breaker_tripped"} <= cats
        assert any(
            f.category == "approval_integrity" and f.severity == "critical"
            for f in report.findings
        )
    finally:
        db.close()


async def test_webhook_blocks_ssrf_redirects_and_redacts_telegram_token_in_errors() -> None:
    import io
    import urllib.error
    import urllib.request
    from email.message import Message

    from raildeck.runtime.notifications.channels import _NoRedirectHandler

    # 1. Verify _NoRedirectHandler blocks 301/302/307/308 redirects (e.g. to 169.254.169.254).
    handler = _NoRedirectHandler()
    req = urllib.request.Request("https://hooks.slack.com/services/T1/B1/X", method="POST")
    hdrs = Message()
    hdrs["Location"] = "http://169.254.169.254/latest/meta-data/"
    for status_code in (301, 302, 303, 307, 308):
        method = getattr(handler, f"http_error_{status_code}")
        with pytest.raises(WebhookUrlError, match="redirect blocked"):
            method(req, io.BytesIO(b""), status_code, "Found", hdrs)
    with pytest.raises(WebhookUrlError, match="redirect blocked"):
        handler.redirect_request(
            req, io.BytesIO(b""), 302, "Found", hdrs, "http://169.254.169.254/latest/meta-data/"
        )

    # 2. Verify Telegram bot token + caller secrets are redacted in BOTH exception & HTTP errors.
    bot_token = "123456:TG_ULTRA_SECRET_TOKEN_XYZ"
    alert = NotificationAlert(
        event_type="drift.detected",
        category="drift.detected",
        severity="high",
        run_id="run-err-1",
        title="Drift",
        body="Body",
    )

    def failing_exc_sender(
        url: str, _body: bytes, _headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        raise urllib.error.URLError(f"Connection refused posting to {url}")

    tg_exc = TelegramBotChannel(bot_token, "-100999", sender=failing_exc_sender)
    res_exc = await tg_exc.send(alert)
    assert res_exc.ok is False
    assert res_exc.error is not None
    assert bot_token not in res_exc.error
    assert "[REDACTED]" in res_exc.error

    def failing_http_sender(
        url: str, _body: bytes, _headers: dict[str, str], _timeout: float
    ) -> tuple[int, str]:
        return 502, f"Upstream error for {url} with ghp_1234567890abcdefghijklmnop"

    tg_http = TelegramBotChannel(bot_token, "-100999", sender=failing_http_sender)
    res_http = await tg_http.send(alert)
    assert res_http.ok is False
    assert res_http.status_code == 502
    assert res_http.error is not None
    assert bot_token not in res_http.error
    assert "ghp_1234567890abcdefghijklmnop" not in res_http.error
    assert "[REDACTED]" in res_http.error


def test_drift_scanner_wave_c2_builder_sod_digest_zero_attempt_and_unscoped_evidence(
    tmp_path: Path,
) -> None:
    from raildeck.contracts import InboxMessage
    from raildeck.kernel.inbox import InboxStore

    with KernelDatabase(tmp_path / ".raildeck" / "kernel.sqlite3") as db:
        run_id = "run-drift-c2"
        tasks, outbox = TaskStore(db), OutboxStore(db)
        evidence = EvidenceStore(tmp_path / ".raildeck" / "evidence", db=db)
        inbox, approvals = InboxStore(db, outbox=outbox), ApprovalStore(db, outbox=outbox)

        tasks.create_run(
            Run(
                run_id=run_id, workspace_root=str(tmp_path), spec_digest="sha256:spec-c2",
                stage="09-deployment", autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                state=TaskState.RUNNING,
            )
        )
        t0 = tasks.create_task(
            Task(
                task_id="t-zero-att", run_id=run_id, stage="07-code",
                role=AgentRole.BUILDER, title="Unverified success", state=TaskState.QUEUED,
            )
        )
        leased = tasks.lease_task(t0.task_id, "worker-0")
        fence = LeaseFence("worker-0", leased.fencing_epoch)
        for st in (TaskState.RUNNING, TaskState.VALIDATING):
            tasks.transition_task(t0.task_id, st, fence=fence)
        # Seed a corrupted 0-attempt SUCCEEDED row directly (TaskStore blocks VALIDATING->SUCCEEDED
        # with 0 attempts) so TraceabilityDriftScanner can prove it catches DB tampering.
        with db.transaction() as conn:
            conn.execute(
                "UPDATE tasks SET state = 'succeeded', lease_owner = NULL, "
                "lease_expires_at = NULL WHERE task_id = ?",
                (t0.task_id,),
            )

        approvals.register_principal(PrincipalCreate("ext-b", "ExtB", ("reviewer",), "p1"))
        approvals.register_principal(PrincipalCreate("rel-1", "Rel1", ("releaser",), "p2"))
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",),
                    forbid_builder_self_approval=False,
                ),
                principal_id="ext-b", secret="p1", role="reviewer",
                artifact_digest="sha256:digest-a", verdict=ValidationVerdict.PASS,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE", stage="release", required_roles=("releaser",)
                ),
                principal_id="rel-1", secret="p2", role="releaser",
                artifact_digest="sha256:digest-b", verdict=ValidationVerdict.PASS,
            )
        )
        inbox.send(
            InboxMessage(
                message_id="msg-h-1", run_id=run_id, sender="ext-b", recipient="orchestrator",
                direction="agent_to_manager", kind="status", body="Submitted",
                payload={"kind": "harness_submission"},
            )
        )
        unscoped_id = evidence.put_bytes(
            b"unscoped-payload", run_id=None, metadata={"ref_run": run_id}
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id, event_type="evidence.linked", actor="worker-0",
                payload={"evidence_id": unscoped_id},
            )
        )
        blob = evidence.blob_path(unscoped_id)
        set_writable_for_replace(blob)
        blob.write_bytes(b"CORRUPTED-UNSCOPED")
        set_readonly_file(blob)

        report = TraceabilityDriftScanner(db, evidence).scan(run_id)
        assert report.clean is False
        cats = {(f.category, f.severity) for f in report.findings}
        assert {
            ("traceability_mismatch", "critical"),
            ("approval_integrity", "critical"),
            ("unscoped_evidence", "high"),
            ("evidence_integrity", "critical"),
        } <= cats
        msgs = " ".join(f.message for f in report.findings)
        assert "0 recorded validation attempts" in msgs
        assert "builder 'ext-b'" in msgs
        assert "does not match G3" in msgs
