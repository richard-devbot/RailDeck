"""Comprehensive unit tests for Phase 17C-1 OS Center APIs, 4 pure-SVG plots & OS Drawer."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    DecisionQuestion,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.kernel import (
    ApprovalRequest,
    ApprovalStore,
    BudgetLedger,
    BudgetUsage,
    InboxStore,
    LeaseFence,
    OutboxEventInput,
    OutboxStore,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
    WorkspaceSkillStore,
)
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.runtime.skills import SkillDraftRequest, SkillSynthesizer, SynthesizerDeps
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    HttpRequest,
    HubServer,
)
from raildeck.surfaces.hub.routes.os_center import build_os_summary
from raildeck.surfaces.hub.ui.charts import (
    render_all_dashboard_plots,
    render_run_progress_rail_svg,
    render_stage_velocity_svg,
    render_token_burn_svg,
    render_validation_trend_svg,
)
from raildeck.surfaces.hub.ui.os_drawer import render_os_drawer, render_os_topbar_pills
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, STAGE_META_15

pytestmark = pytest.mark.unit
_HOST = "127.0.0.1:8770"


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": _HOST}, query={"code": [code]})
    )
    assert resp.status_code == 302
    pair = resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    assert pair.startswith(f"{SESSION_COOKIE_NAME}=")
    return pair


def _csrf(hub: HubServer, cookie: str) -> str:
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return sess.csrf_token


async def _unlock(hub: HubServer, cookie: str, principal_id: str, secret: str) -> str:
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": _HOST, "cookie": cookie, "x-raildeck-csrf": _csrf(hub, cookie)},
            body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body)["token"])


def _seed_full_run(hub: HubServer) -> tuple[str, str]:
    tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
    approvals = ApprovalStore(hub.db, outbox=hub.stores.outbox)
    outbox = OutboxStore(hub.db)
    budgets = BudgetLedger(hub.db)
    inbox = InboxStore(hub.db, outbox=outbox)
    decisions = DecisionQueueStore(hub.db, outbox=outbox)

    ws = hub.workspace_root
    (ws / ".raildeck").mkdir(parents=True, exist_ok=True)
    (ws / ".raildeck/policy.yaml").write_text("zero_downtime: true\n", encoding="utf-8")

    run = tasks.create_run(
        Run(
            run_id="run-os-1",
            workspace_root=str(ws),
            spec_digest="a" * 64,
            stage="07-code",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            state=TaskState.RUNNING,
            budget_ceiling=BudgetCeiling(max_tokens=100_000),
        )
    )
    t_plan = tasks.create_task(
        Task(
            task_id="t-plan", run_id=run.run_id, stage="plan",
            role=AgentRole.ORCHESTRATOR, title="Plan", state=TaskState.QUEUED,
        )
    )
    t_code = tasks.create_task(
        Task(
            task_id="t-code", run_id=run.run_id, stage="07-code",
            role=AgentRole.BUILDER, title="Implement", state=TaskState.QUEUED,
        )
    )
    leased_plan = tasks.lease_task(t_plan.task_id, "w-1")
    tasks.transition_task(
        t_plan.task_id, TaskState.RUNNING, fence=LeaseFence("w-1", leased_plan.fencing_epoch)
    )
    tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id="att-1", task_id=t_plan.task_id, run_id=run.run_id,
                fencing_epoch=1, infra_retry_count=0, content_attempt_count=1,
                agent_exec_ms=1200, human_wait_ms=400,
                cost_usd=Decimal("0.0450"), input_tokens=1200, output_tokens=300,
                verdict=ValidationVerdict.PASS,
            ),
            lease_owner="w-1",
            actor="validator",
        )
    )
    leased_code = tasks.lease_task(t_code.task_id, "w-2")
    tasks.transition_task(
        t_code.task_id, TaskState.RUNNING, fence=LeaseFence("w-2", leased_code.fencing_epoch)
    )
    tasks.finish_validation_and_schedule_retry(
        ValidationOutcomeInput(
            attempt=Attempt(
                attempt_id="att-2", task_id=t_code.task_id, run_id=run.run_id,
                fencing_epoch=1, infra_retry_count=0, content_attempt_count=2,
                agent_exec_ms=3400, human_wait_ms=0,
                cost_usd=None, input_tokens=2000, output_tokens=500,
                verdict=ValidationVerdict.FAIL, failure_signature="ruff-err",
            ),
            lease_owner="w-2",
            actor="validator",
        )
    )
    # Unlinked budget_entry fallback (no attempt_id) with unpriced cost & wait time.
    budgets.record_usage(
        BudgetUsage(
            run_id=run.run_id, task_id=t_code.task_id, cost_usd=None,
            input_tokens=500, output_tokens=250, agent_exec_ms=0, human_wait_ms=900,
        )
    )

    approvals.register_principal(
        PrincipalCreate("alice", "Alice Human", ("adjudicator", "reviewer"), "alice-pw")
    )
    approvals.register_principal(
        PrincipalCreate("orchestrator", "Agent Orchestrator", ("reviewer",), "orch-pw")
    )
    approvals.record_approval(
        ApprovalRequest(
            run_id=run.run_id,
            policy=GatePolicy(gate_id="G0", stage="00-environment", required_roles=("reviewer",)),
            principal_id="alice", role="reviewer", secret="alice-pw",
            artifact_digest="a" * 64, decision="approved", reason="env ok",
            verdict=ValidationVerdict.PASS,
        )
    )

    outbox.append(OutboxEventInput(
        run.run_id, "task.updated", "builder", task_id=t_code.task_id, payload={"note": "noise"}
    ))
    outbox.append(OutboxEventInput(
        run.run_id, "hook.pre_tool_denied", "hook", task_id=t_code.task_id,
        payload={"rule": "forbid_rm_rf", "reason": "blocked destructive command"},
    ))
    outbox.append(OutboxEventInput(
        run.run_id, "breaker.tripped", "kernel", task_id=t_code.task_id,
        payload={"reason": "repeated failure signature"},
    ))
    outbox.append(OutboxEventInput(
        run.run_id, "approval.input_required", "orchestrator", task_id=t_code.task_id,
        payload={"gate_id": "G2", "artifact_digest": "a" * 64, "reason": "Design review needed"},
    ))
    outbox.append(OutboxEventInput(
        run.run_id, "approval.recorded", "alice", task_id=t_code.task_id,
        payload={"gate_id": "G1", "decision": "rejected", "reason": "Missing NFRs"},
    ))
    decisions.ask(DecisionQuestion(
        question_id="dq-block-1", run_id=run.run_id, stage="02-requirements",
        asked_by="builder", blocking=True, question="Should API support pagination?",
    ))
    inbox.send(InboxMessage(
        message_id="msg-esc-1", run_id=run.run_id, sender="builder",
        recipient="manager", direction="agent_to_manager", kind="escalation",
        body="Need database migration sign-off",
    ))
    synth = SkillSynthesizer(SynthesizerDeps(
        workspace_root=ws, store=WorkspaceSkillStore(hub.db),
        decisions=decisions, outbox=outbox,
    ))
    outcome = synth.propose_skill(SkillDraftRequest(
        skill_id="ws-zero-downtime",
        title="Zero Downtime Schema Migration",
        practice="app-engineering",
        role_class="builder",
        stage_ids=("07-code",),
        policy_refs=(".raildeck/policy.yaml",),
        source_run_id=run.run_id,
    ))
    return run.run_id, outcome.record.sha256


async def test_os_summary_empty_and_approver_session_status(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        cookie = await _login_cookie(hub)
        r_empty = await hub.handle_http_request(
            HttpRequest("GET", "/api/os/summary", {"host": _HOST, "cookie": cookie})
        )
        assert r_empty.status_code == 200
        empty_data = json.loads(r_empty.body)
        assert empty_data["run_id"] is None
        assert empty_data["revision"] == 0
        assert empty_data["guardrails"]["armed_count"] == 0
        assert empty_data["guardrails"]["armed_breakdown"] == {
            "kernel_run_controls": 0,
            "active_hooks": 0,
            "enforced_packs": 0,
            "cedar_guardrails": 0,
        }
        assert len(empty_data["guardrails"]["governance_packs"]) == 8
        assert all(p["enforced"] is False for p in empty_data["guardrails"]["governance_packs"])
        assert len(empty_data["charts"]["gate_rail"]["stages"]) == 15
        assert len(empty_data["charts"]["gate_rail"]["gates"]) == 6

        r_404 = await hub.handle_http_request(
            HttpRequest(
                "GET", "/api/os/summary", {"host": _HOST, "cookie": cookie},
                query={"run_id": ["missing-run"]},
            )
        )
        assert r_404.status_code == 404

        _seed_full_run(hub)
        r_locked = await hub.handle_http_request(
            HttpRequest("GET", "/api/approver-session", {"host": _HOST, "cookie": cookie})
        )
        assert r_locked.status_code == 200
        assert json.loads(r_locked.body) == {
            "unlocked": False, "principal_id": None, "display_name": None, "roles": [],
        }

        tok = await _unlock(hub, cookie, "alice", "alice-pw")
        r_sess = await hub.handle_http_request(
            HttpRequest(
                "GET", "/api/approver-session",
                {"host": _HOST, "cookie": cookie, APPROVE_TOKEN_HEADER: tok},
            )
        )
        assert r_sess.status_code == 200
        sess_data = json.loads(r_sess.body)
        assert sess_data["unlocked"] is True
        assert sess_data["principal_id"] == "alice"
        assert "token" not in sess_data and "secret" not in sess_data
    finally:
        hub.close()


async def test_os_summary_full_aggregation_and_ssr_helper(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        cookie = await _login_cookie(hub)
        run_id, _ = _seed_full_run(hub)
        tok = await _unlock(hub, cookie, "alice", "alice-pw")
        r_sum = await hub.handle_http_request(
            HttpRequest(
                "GET", "/api/os/summary",
                {"host": _HOST, "cookie": cookie, APPROVE_TOKEN_HEADER: tok},
                query={"run_id": [run_id]},
            )
        )
        assert r_sum.status_code == 200
        data = json.loads(r_sum.body)
        assert data["run_id"] == run_id
        assert data["approver_session"]["principal_id"] == "alice"

        needs = data["needs_decision"]
        assert len(needs["pending_gates"]) >= 1
        assert len(needs["blocking_dor"]) == 1
        assert len(needs["escalations"]) == 1
        assert len(needs["proposed_skills"]) == 1
        assert needs["total_count"] == (
            len(needs["pending_gates"]) + len(needs["blocking_dor"])
            + len(needs["escalations"]) + len(needs["proposed_skills"])
        )

        alert_types = {a["event_type"] for a in data["alerts"]}
        assert "task.updated" not in alert_types
        assert {"hook.pre_tool_denied", "breaker.tripped", "approval.input_required",
                "approval.recorded", "decision.asked", "workspace_skill.proposed"} <= alert_types
        assert "notifications_status" in data

        guard = data["guardrails"]
        assert guard["breaker_tripped"] is True
        assert guard["blast_radius"] == "critical"
        assert guard["armed_count"] >= 4
        assert guard["armed_breakdown"]["kernel_run_controls"] == 4
        assert guard["armed_breakdown"]["active_hooks"] == 1
        assert guard["token_utilization_pct"] is not None
        assert isinstance(data["revision"], int)

        vel_by_stage = {v["stage_id"]: v for v in data["charts"]["stage_velocity"]}
        assert vel_by_stage["04-planning"]["agent_exec_ms"] == 1200
        assert vel_by_stage["04-planning"]["human_wait_ms"] == 400
        assert vel_by_stage["07-code"]["agent_exec_ms"] == 3400
        assert vel_by_stage["07-code"]["human_wait_ms"] == 900

        burn = data["charts"]["token_burn"]
        assert len(burn["points"]) == 3
        assert burn["unpriced_count"] == 2
        assert Decimal(burn["priced_cost_usd"]) == Decimal("0.0450")
        assert "+2 unpriced" in burn["cost_display"]
        assert burn["points"][1]["unpriced"] is True and burn["points"][1]["cost_usd"] is None

        trend = data["charts"]["validation_trend"]
        assert trend["total_blocks"] >= 4
        assert trend["total_retries"] == 1
        assert trend["first_pass_rate_pct"] == 50.0

        direct = build_os_summary(hub, run_id)
        assert direct["run_id"] == run_id
        assert direct["charts"]["token_burn"]["unpriced_count"] == 2
    finally:
        hub.close()


async def test_skills_api_auth_and_toctou_tamper_guards(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        cookie = await _login_cookie(hub)
        _, orig_sha = _seed_full_run(hub)

        r_list = await hub.handle_http_request(
            HttpRequest("GET", "/api/skills", {"host": _HOST, "cookie": cookie})
        )
        assert r_list.status_code == 200
        sk_data = json.loads(r_list.body)
        assert sk_data["proposed_count"] == 1
        assert sk_data["skills"][0]["file_integrity"] is True

        # Missing approver token -> 403.
        r_no_tok = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/approve",
                {"host": _HOST, "cookie": cookie},
                body=json.dumps({"expected_sha256": orig_sha}).encode("utf-8"),
            )
        )
        assert r_no_tok.status_code == 403

        # Agent identity ("orchestrator") forbidden -> 403.
        csrf = _csrf(hub, cookie)
        agent_tok = await _unlock(hub, cookie, "orchestrator", "orch-pw")
        agent_hdrs = {
            "host": _HOST,
            "cookie": cookie,
            "x-raildeck-csrf": csrf,
            APPROVE_TOKEN_HEADER: agent_tok,
        }
        r_agent = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/approve",
                agent_hdrs,
                body=json.dumps({"expected_sha256": orig_sha}).encode("utf-8"),
            )
        )
        assert r_agent.status_code == 403

        # Wrong expected_sha256 -> 409.
        human_tok = await _unlock(hub, cookie, "alice", "alice-pw")
        human_hdrs = {
            "host": _HOST,
            "cookie": cookie,
            "x-raildeck-csrf": csrf,
            APPROVE_TOKEN_HEADER: human_tok,
        }
        r_bad_sha = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/approve",
                human_hdrs,
                body=json.dumps({"expected_sha256": "0" * 64}).encode("utf-8"),
            )
        )
        assert r_bad_sha.status_code == 409

        # On-disk tamper -> file_integrity=False & approve returns 409.
        skill_file = hub.workspace_root / ".raildeck/skills/ws-zero-downtime.md"
        skill_file.write_bytes(skill_file.read_bytes() + b"\n<!-- tampered -->\n")
        r_list_t = await hub.handle_http_request(
            HttpRequest("GET", "/api/skills", {"host": _HOST, "cookie": cookie})
        )
        assert json.loads(r_list_t.body)["skills"][0]["file_integrity"] is False
        r_tamper = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/approve",
                human_hdrs,
                body=json.dumps({"expected_sha256": orig_sha}).encode("utf-8"),
            )
        )
        assert r_tamper.status_code == 409
    finally:
        hub.close()


async def test_skills_api_human_approval_rejection_and_ws_dedupe(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        cookie = await _login_cookie(hub)
        _, orig_sha = _seed_full_run(hub)
        human_tok = await _unlock(hub, cookie, "alice", "alice-pw")

        # Subscribe to EventHub and verify approve publishes + records _published_seqs.
        csrf = _csrf(hub, cookie)
        appr_hdrs = {
            "host": _HOST,
            "cookie": cookie,
            "x-raildeck-csrf": csrf,
            APPROVE_TOKEN_HEADER: human_tok,
        }
        _sub_id, sub_q = hub.event_hub.subscribe()
        r_ok = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/approve",
                appr_hdrs,
                body=json.dumps({"expected_sha256": orig_sha}).encode("utf-8"),
            )
        )
        assert r_ok.status_code == 200
        ok_body = json.loads(r_ok.body)
        assert ok_body["ok"] is True
        assert ok_body["approved_by"] == "alice"
        assert ok_body["skill"]["status"] == "approved"
        assert ok_body["skill"]["file_integrity"] is True
        seq_approved = ok_body["published_seqs"][0]
        assert seq_approved in hub._published_seqs
        ws_msg = json.loads(sub_q.get_nowait())
        assert ws_msg["event_type"] == "workspace_skill.approved"
        assert ws_msg["seq"] == seq_approved

        r_rej_empty = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/reject",
                appr_hdrs,
                body=json.dumps({"reason": "   "}).encode("utf-8"),
            )
        )
        assert r_rej_empty.status_code == 400

        r_rej = await hub.handle_http_request(
            HttpRequest(
                "POST", "/api/skills/ws-zero-downtime/reject",
                appr_hdrs,
                body=json.dumps({"reason": "Superseded by org policy"}).encode("utf-8"),
            )
        )
        assert r_rej.status_code == 200
        rej_body = json.loads(r_rej.body)
        assert rej_body["skill"]["status"] == "rejected"
        assert rej_body["published_seqs"][0] in hub._published_seqs
        ws_rej = json.loads(sub_q.get_nowait())
        assert ws_rej["event_type"] == "workspace_skill.rejected"
    finally:
        hub.close()


def test_four_pure_svg_plots_and_unpriced_honesty() -> None:
    gate_rail = {
        "stages": [
            {"stage_id": "00-environment", "state": "succeeded", "task_id": "t-env"},
            {"stage_id": "07-code", "state": "running", "task_id": "t-code"},
        ],
        "gates": [
            {"gate_id": "G0", "status": "approved", "decided_by": "alice"},
            {"gate_id": "G1", "status": "rejected", "decided_by": "bob"},
            {"gate_id": "G2", "status": "pending"},
        ],
    }
    svg4 = render_run_progress_rail_svg(gate_rail)
    assert 'viewBox="0 0 960 88"' in svg4
    assert 'id="humans-at-gates"' in svg4
    assert 'data-task-id="t-code"' in svg4
    for meta in STAGE_META_15:
        assert f'data-stage="{meta.stage_id}"' in svg4
    for spec in CANONICAL_GATE_SPECS:
        assert f'data-gate-id="{spec.gate_id}"' in svg4
    for lock in ("locked", "pending", "unlocked", "rejected"):
        assert f'data-gate-lock="{lock}"' in svg4

    svg1 = render_stage_velocity_svg([
        {"stage_id": "04-planning", "label": "04 Plan",
         "agent_exec_ms": 2300, "human_wait_ms": 65000},
        {"stage_id": "07-code", "label": "07 Code",
         "agent_exec_ms": 40000, "human_wait_ms": 0},
    ])
    assert 'viewBox="0 0 560 190"' in svg1
    assert 'fill="var(--cy)"' in svg1 and 'fill="var(--wn)"' in svg1
    assert "Exec 42.3s · Human Wait 1m 05s" in svg1
    assert "Awaiting first stage attempt" in render_stage_velocity_svg([])

    svg2_unpriced = render_token_burn_svg({
        "points": [
            {"seq": 1, "cumulative_tokens": 1500, "cumulative_output_tokens": 400,
             "cost_usd": None, "unpriced": True},
        ],
        "budget_ceiling": {"max_tokens": 10000},
        "priced_cost_usd": None,
        "unpriced_count": 1,
    })
    assert 'viewBox="0 0 560 190"' in svg2_unpriced
    assert 'fill="var(--c)"' in svg2_unpriced and 'stroke="var(--wn)"' in svg2_unpriced
    assert 'data-unpriced="true"' in svg2_unpriced
    assert "$0.00" not in svg2_unpriced
    assert "1 unpriced" in svg2_unpriced

    svg3 = render_validation_trend_svg({
        "stages": [
            {"stage_id": "07-code", "label": "07 Code", "first_pass": 3,
             "content_retries": 1, "infra_retries": 1, "guardrail_blocks": 2},
        ],
        "first_pass_rate_pct": 60.0, "total_retries": 2, "total_blocks": 2,
    })
    assert 'viewBox="0 0 960 185"' in svg3
    assert "First-Pass Rate 60% · 2 Retries · 2 Guardrail Blocks" in svg3
    assert ">Code<" in svg3 and ">Plan<" in svg1
    for metric in ("first_pass", "content_retries", "infra_retries", "guardrail_blocks"):
        assert f'data-metric="{metric}"' in svg3

    combined = render_all_dashboard_plots(
        {}, {"desks": [{"stage": "build", "state": "running", "task_id": "t-1"}],
             "pending_approvals": ["G2"]},
    )
    assert 'id="rdk-dashboard-plots"' in combined
    assert 'data-task-id="t-1"' in combined
    assert "@keyframes" not in combined and "onclick=" not in combined.lower()


def test_os_drawer_html_invariants_and_xss_escaping() -> None:
    xss = '<script>alert("xss")</script>'
    summary: dict[str, Any] = {
        "run_id": "run-drawer-1",
        "approver_session": {
            "principal_id": "alice", "display_name": "Alice <Admin>", "roles": ["reviewer"],
        },
        "needs_decision": {
            "pending_gates": [{"gate_id": "G2", "artifact_digest": "sha256:abc", "reason": xss}],
            "blocking_dor": [{"question_id": "dq-1", "question": f"Confirm {xss}"}],
            "escalations": [{"message_id": "m-1", "sender": "builder", "body": xss}],
            "proposed_skills": [
                {"skill_id": "ws-1", "sha256": "deadbeef" * 8, "tier1_summary": xss,
                 "file_integrity": True},
            ],
            "total_count": 4,
        },
        "guardrails": {
            "cedar_rules_count": 3, "breaker_tripped": False, "token_utilization_pct": 22.5,
            "sod_clean": True, "sod_conflicts": [], "drift_findings_count": 1,
            "blast_radius": "medium", "armed_count": 9,
            "governance_packs": [{"pack_id": "dor", "title": "DoR Pack"}],
        },
        "alerts": [
            {"seq": 9, "event_type": "hook.pre_tool_denied", "severity": "high", "summary": xss},
        ],
        "notifications_status": {"channels": ["SlackWebhookChannel"]},
    }
    pills = render_os_topbar_pills(summary)
    assert 'data-open-os-drawer="guardrails"' in pills
    assert 'data-open-os-drawer="decisions"' in pills
    assert "Guardrails: 9 Armed · 1 Drift" in pills
    assert "Action Center (4)" in pills

    drawer = render_os_drawer(
        summary,
        approvals=[{"gate_id": "G0", "decision": "approved", "principal_id": "alice"}],
        attestations=[{
            "run_id": "run-drawer-1", "verified": True, "key_id": "ed25519-k1",
            "statement_digest": "sha256:stmt", "isolation_tier": "tier_1_local_microvm",
        }],
        csrf_hint="csrf-token-hint",
    )
    assert 'id="rdk-os-drawer"' in drawer and " hidden>" in drawer
    for sec in ("decisions", "guardrails", "alerts"):
        assert f'data-os-section="{sec}"' in drawer
    assert 'id="steer-approve-form"' in drawer
    assert 'name="role"' in drawer and 'value="reviewer"' in drawer
    assert 'id="approve-secret"' in drawer and 'type="password"' in drawer
    assert 'id="dor-drawer"' in drawer and 'data-endpoint="/api/decisions"' in drawer
    assert 'action="/api/decisions/answer"' in drawer
    assert 'data-ack-message="m-1"' in drawer
    assert 'data-skill-approve="ws-1"' in drawer and 'data-skill-reject="ws-1"' in drawer
    assert 'id="drift-panel"' in drawer and 'id="drift-badge"' in drawer
    assert 'id="os-blast-radius-row"' in drawer
    assert 'id="blast-radius-radar"' not in drawer
    assert 'id="os-sandbox-posture-row"' in drawer
    assert 'data-test-notifications="true"' in drawer
    assert 'id="flight-recorder-inspector"' in drawer and "Verified DSSE" in drawer
    for ch in ("slack", "teams", "discord", "telegram", "whatsapp", "email"):
        assert f'data-channel="{ch}"' in drawer

    assert "<script>" not in drawer and "&lt;script&gt;" in drawer
    assert "onclick=" not in drawer.lower() and "@keyframes" not in drawer
    assert "localStorage" not in drawer and "window.prompt" not in drawer


def test_phase3a_int_ticks_dedup_waterfall_and_sparse_overview_strips() -> None:
    from raildeck.surfaces.hub.ui._chart_utils import _int_ticks, x_tick_anchor

    assert _int_ticks(0) == [0, 1]
    assert _int_ticks(1) == [0, 1]
    assert _int_ticks(2) == [0, 1, 2]
    for peak in (1, 2, 3, 4, 5, 7, 10, 33, 100, 1500, 42000):
        ticks = _int_ticks(peak)
        assert ticks[0] == 0 and ticks[-1] == peak
        assert len(ticks) == len(set(ticks)), f"Duplicate ticks for peak={peak}: {ticks}"
        assert ticks == sorted(ticks)

    tx, anchor = x_tick_anchor(3, 4, 535.0, (38.0, 560))
    assert anchor == "end" and tx <= 552.0

    # Peak=1 validation trend must never emit duplicate 1, 1, 0, 0 ticks.
    svg_p1 = render_validation_trend_svg({
        "stages": [{"stage_id": "07-code", "first_pass": 1}],
        "first_pass_rate_pct": 100.0, "total_retries": 0, "total_blocks": 0,
    })
    assert svg_p1.count(">0<") == 1 and svg_p1.count(">1<") == 1

    # Horizontal Stage Velocity Waterfall layout.
    vel_svg = render_stage_velocity_svg([
        {"stage_id": "04-planning", "agent_exec_ms": 100, "human_wait_ms": 50},
        {"stage_id": "07-code", "agent_exec_ms": 200, "human_wait_ms": 0},
    ])
    assert 'data-layout="horizontal-waterfall"' in vel_svg

    # Sparse N=1 / 0-token run renders compact strips instead of giant empty SVGs.
    sparse_html = render_all_dashboard_plots(
        {
            "charts": {
                "stage_velocity": [
                    {"stage_id": "12-security-threat-model", "agent_exec_ms": 106,
                     "human_wait_ms": 0},
                ],
                "token_burn": {"points": [], "total_tokens": 0, "unpriced_count": 1},
                "validation_trend": {
                    "stages": [{"stage_id": "12-security-threat-model", "first_pass": 1}],
                    "first_pass_rate_pct": 100.0,
                },
            }
        },
        {"desks": [], "pending_approvals": []},
    )
    assert 'id="sparse-stage-velocity"' in sparse_html
    assert 'id="sparse-token-burn"' in sparse_html
    assert 'id="sparse-validation-trend"' in sparse_html


def test_phase3a_evals_spend_timeline_and_arena_visual_invariants() -> None:
    from raildeck.surfaces.hub.ui.arena_view import render_arena_html
    from raildeck.surfaces.hub.ui.eval_charts import (
        render_eval_error_cost_svg,
        render_eval_trend_svg,
    )
    from raildeck.surfaces.hub.ui.evals_view import render_evals_html
    from raildeck.surfaces.hub.ui.ops_view import render_ops_html
    from raildeck.surfaces.hub.ui.timeline import render_timeline_html

    runs_2 = [
        {"eval_run_id": "eval-a1b2c3d4", "dataset_name": "d", "model": "m",
         "pass_rate": 0.5, "p50_ms": 10, "p95_ms": 20, "p99_ms": 30,
         "infra_error_trials": 0, "capability_error_trials": 1, "unpriced_trials": 1},
        {"eval_run_id": "eval-b436d45f", "dataset_name": "d", "model": "m",
         "pass_rate": 0.9, "p50_ms": 12, "p95_ms": 24, "p99_ms": 36,
         "infra_error_trials": 1, "capability_error_trials": 0, "unpriced_trials": 1},
    ]
    trend_svg = render_eval_trend_svg(runs_2)
    assert 'text-anchor="end"' in trend_svg and "b436d45f" in trend_svg
    err_svg = render_eval_error_cost_svg(runs_2)
    assert "Infra Error" in err_svg and "Capability Fail" in err_svg
    assert "Unpriced Cost Marker" in err_svg
    assert err_svg.count(">0<") == 1 and err_svg.count(">1<") == 1

    proj: dict[str, Any] = {"run_id": "r1", "connected": True, "desks": [], "budget": {}}
    ev0 = render_evals_html(proj, data={"eval_runs": []})
    assert 'id="evals-empty-state"' in ev0
    assert (
        'id="evals-kpi-grid" class="rdk-kpi-grid" aria-label="Eval Metrics Summary" hidden'
        in ev0
    )
    ev1 = render_evals_html(proj, data={"eval_runs": runs_2[:1]})
    assert 'id="evals-single-scorecard"' in ev1
    assert 'id="evals-kpi-cost-sub"' in ev1

    ops_html = render_ops_html(
        proj,
        data={"spend_by_stage": [{"stage": "07-code", "input_tokens": 500, "output_tokens": 120}]},
    )
    assert "rdk-channel-strip" in ops_html
    assert "otel-signals-3" in ops_html
    assert "otel-workbench-two" in ops_html
    assert "rdk-inline-bar" in ops_html

    tl_empty = render_timeline_html("r1", [])
    assert 'id="timeline-empty-state"' in tl_empty
    assert 'id="timeline-inspector-panel"' not in tl_empty
    assert 'id="timeline-fork-panel"' not in tl_empty

    arena_html = render_arena_html([
        {
            "arena_id": "a1", "run_id": "r1", "winner_id": "c1",
            "contenders": [{
                "contender_id": "c1", "label": "A", "status": "promoted",
                "test_verdict": "pass",
                "mutation": {"killed": 9, "total_mutants": 10, "score_ratio": 0.9,
                             "threshold": 0.8, "passed": True},
            }],
        }
    ])
    assert 'class="mut-threshold"' in arena_html
    assert 'data-threshold-pct="80.0"' in arena_html

