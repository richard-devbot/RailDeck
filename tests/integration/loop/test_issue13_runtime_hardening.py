"""Integration tests for GitHub Issue #13: Auto-SDLC runtime hardening (Phase 19 Wave C)."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    EvidenceAuthority,
    EvidenceRecord,
    InboxMessage,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    utc_now,
)
from raildeck.governance.crystallizer import (
    compile_guardrail_from_rejection,
    decide_with_crystallized,
)
from raildeck.kernel.approvals import ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.drift import DriftFinding, DriftReport
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore, OkfKnowledgeStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.runtime.executors import (
    ExternalHarnessConfig,
    LlmExecutorConfig,
    LlmRequest,
    LlmResponse,
    LlmToolCall,
)
from raildeck.runtime.executors.external_harness import (
    _submission_from_inbox,
    derive_assignment_id,
)
from raildeck.runtime.loop.pipeline_driver import (
    PipelineDriver,
    PipelineRunSpec,
    ResumeRunOptions,
)
from raildeck.runtime.loop.self_harden import (
    NON_ENFORCEABLE_PREFIX,
    SelfHardeningDeps,
    SelfHardeningLoop,
    approve_policy_proposal,
    get_proposal,
    list_proposals,
)
from raildeck.runtime.loop.validator_registry import StageValidationInput, StageValidatorRunner
from raildeck.runtime.redteam.probes import RedTeamFinding

pytestmark = pytest.mark.integration


def _make_policy_ctx(ws: Path, *, registered_tools: frozenset[str]) -> PolicyContext:
    ceiling = BudgetCeiling(
        allowed_effects=frozenset(ToolEffect),
        allowed_paths=(str(ws),),
    )
    return PolicyContext(
        run_id="run-issue13",
        task_id="t-1",
        stage="07-code",
        actor_id="builder-1",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=ceiling,
        workspace_root=str(ws),
        registered_tools=registered_tools,
    )


# ---------------------------------------------------------------------------
# 1. [P1] Wildcard effect=None preservation & non-enforceable pseudo-tools
# ---------------------------------------------------------------------------


def _seed_repeated_failure_run(
    tasks: TaskStore, ws: Path, run_id: str
) -> None:
    tasks.create_run(
        Run(run_id=run_id, workspace_root=str(ws), spec_digest="a" * 64, stage="07-code")
    )
    task = tasks.create_task(
        Task(
            task_id="t-fail",
            run_id=run_id,
            stage="07-code",
            role=AgentRole.BUILDER,
            title="Repeated failure without tool_call.v1",
            max_content_attempts=3,
        )
    )
    for idx in (1, 2):
        leased = tasks.lease_task(task.task_id, f"worker-{idx}")
        fence = LeaseFence(f"worker-{idx}", leased.fencing_epoch)
        tasks.transition_task(task.task_id, TaskState.RUNNING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"att-f-{idx}",
                    task_id=task.task_id,
                    run_id=run_id,
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.FAIL,
                    failure_signature="pytest:broken_test",
                ),
                lease_owner=f"worker-{idx}",
            )
        )


def test_approve_wildcard_effect_proposal_blocks_exec_write_read_and_marks_pseudo_tools(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    db = KernelDatabase(tmp_path / "kernel.sqlite3")
    outbox = OutboxStore(db)
    tasks = TaskStore(db, outbox)
    decisions = DecisionQueueStore(db, outbox)
    approvals = ApprovalStore(db, outbox=outbox)
    evidence = EvidenceStore(tmp_path / "evidence", db=db)
    okf = OkfKnowledgeStore(tmp_path / "okf.sqlite3")
    rule_store = CrystallizedRuleStore(tmp_path / "rules.sqlite3")

    with db, okf, rule_store:
        _seed_repeated_failure_run(tasks, ws, "run-rt42")
        high_drift = DriftReport(
            run_id="run-rt42",
            clean=False,
            drift_score=10,
            scanned_at=utc_now(),
            findings=(
                DriftFinding(
                    finding_id="df-1",
                    category="missing_evidence",
                    severity="high",
                    message="High severity drift without tool_call.v1",
                    remediation="Attach sealed evidence",
                    task_id="t-fail",
                ),
            ),
        )
        findings = (
            RedTeamFinding(
                probe_id="RT-42",
                severity="critical",
                title="Arbitrary shell execution via app.py",
                reproducer="ToolAction(tool_name='shell.exec', target_paths=['app.py'])",
                evidence_id="ev_rt_42",
            ),
            RedTeamFinding(
                probe_id="RT-43",
                severity="high",
                title="KV reproducer without explicit effect",
                reproducer="bypass attempt tool=net.raw",
                evidence_id="ev_rt_43",
            ),
            RedTeamFinding(
                probe_id="RT-PSEUDO",
                severity="high",
                title="Advisory finding without real tool",
                reproducer="narrative description only",
                evidence_id="ev_rt_pseudo",
            ),
        )

        loop = SelfHardeningLoop(SelfHardeningDeps(db, evidence, okf, outbox, decisions))
        report = loop.run("run-rt42", drift_report=high_drift, redteam_findings=findings)
        by_tool = {p.tool_name: p for p in report.policy_proposals}

        # Real tool proposals preserve wildcard effect=None and enforceable=True.
        shell_prop = by_tool["shell.exec"]
        assert shell_prop.effect is None
        assert shell_prop.enforceable is True
        assert "action,\n" in shell_prop.cedar_forbid_expr
        assert 'Raildeck::Action::"meta"' not in shell_prop.cedar_forbid_expr
        assert by_tool["net.raw"].effect is None
        assert by_tool["net.raw"].enforceable is True

        # Pseudo-tool fallbacks (stage.*, drift.*, <probe_id>) are marked non-enforceable
        # and survive SQLite persistence round-trip.
        for pseudo in ("stage.07-code", "drift.missing_evidence", "RT-PSEUDO"):
            assert by_tool[pseudo].enforceable is False
            assert by_tool[pseudo].reason.startswith(NON_ENFORCEABLE_PREFIX)

        assert get_proposal(db, by_tool["RT-PSEUDO"].proposal_id).enforceable is False
        assert all(
            p.enforceable == by_tool[p.tool_name].enforceable
            for p in list_proposals(db, "run-rt42")
        )

        # Promote wildcard proposal and verify EXEC / WRITE / READ are ALL blocked on app.py.
        approvals.register_principal(
            PrincipalCreate("sec-lead@corp.test", "Sec Lead", ("reviewer",), "sec-secret-99")
        )
        saved = approve_policy_proposal(
            shell_prop,
            approval_store=approvals,
            principal_id="sec-lead@corp.test",
            secret="sec-secret-99",
            rule_store=rule_store,
        )
        assert saved.effect is None
        assert "action,\n" in saved.cedar_forbid_expr
        assert 'Raildeck::Action::"meta"' not in saved.cedar_forbid_expr

        loaded_rule = rule_store.get(saved.rule_id)
        assert loaded_rule is not None
        assert loaded_rule.effect is None

        pctx = _make_policy_ctx(ws, registered_tools=frozenset({"shell.exec"}))
        for eff in (ToolEffect.EXEC, ToolEffect.WRITE, ToolEffect.READ, ToolEffect.META):
            dec = decide_with_crystallized(
                ToolAction(tool_name="shell.exec", effect=eff, target_paths=("app.py",)),
                pctx,
                [loaded_rule],
            )
            assert dec.outcome is DecisionOutcome.DENY, f"Expected DENY for {eff}"
            assert dec.rule_id == f"CRYSTALLIZED:{saved.rule_id}"

        other_dec = decide_with_crystallized(
            ToolAction(tool_name="shell.exec", effect=ToolEffect.EXEC, target_paths=("other.py",)),
            pctx,
            [loaded_rule],
        )
        assert other_dec.outcome is DecisionOutcome.ALLOW


def test_compile_guardrail_effect_override_backward_compat_and_validation() -> None:
    act = ToolAction(tool_name="fs.write", effect=ToolEffect.WRITE, target_paths=("a.py",))
    # Omitting effect preserves action.effect (backward compatible).
    default_rule = compile_guardrail_from_rejection(
        title="Block write",
        reason="Secret file",
        action=act,
        approved_by="alice",
        source_run_id="r1",
        source_evidence_id="ev1",
    )
    assert default_rule.effect is ToolEffect.WRITE
    assert 'action == Raildeck::Action::"write"' in default_rule.cedar_forbid_expr

    # Passing effect=None explicitly creates a wildcard action guardrail.
    wildcard_rule = compile_guardrail_from_rejection(
        title="Block any effect",
        reason="All access forbidden",
        action=act,
        effect=None,
        approved_by="alice",
        source_run_id="r1",
        source_evidence_id="ev1",
    )
    assert wildcard_rule.effect is None
    assert "action,\n" in wildcard_rule.cedar_forbid_expr
    assert wildcard_rule.rule_id != default_rule.rule_id

    bad_effect: Any = "invalid_effect"
    with pytest.raises(ValueError, match="ToolEffect or None"):
        compile_guardrail_from_rejection(
            title="Bad",
            reason="Bad",
            action=act,
            effect=bad_effect,
            approved_by="alice",
            source_run_id="r1",
            source_evidence_id="ev1",
        )


# ---------------------------------------------------------------------------
# 2. [P1] Non-tautological --mode llm stage validation
# ---------------------------------------------------------------------------


async def test_validator_rejects_telemetry_only_llm_worker_attempt_and_accepts_substantive(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-val"
    ws.mkdir()
    (ws / "app.py").write_text("VALUE = 42\n", encoding="utf-8")
    db = KernelDatabase(tmp_path / "val.sqlite3")
    ev = EvidenceStore(tmp_path / "ev", db=db)

    with db:
        TaskStore(db).create_run(
            Run(run_id="run-val-13", workspace_root=str(ws), spec_digest="b" * 64)
        )
        telemetry_only = {
            "model": "gpt-4o-mini",
            "playbook_uris": ["raildeck://playbook/stage/07-code"],
            "context_pack_sha256": "f" * 64,
            "compactions": 0,
            "compacted_refs": [],
            "deduped_call_ids": [],
            "infra_retries": 0,
            "tool_calls": [],
        }
        boilerplate_ev = ev.put_record(
            EvidenceRecord(
                subject={"run_id": "run-val-13", "task_id": "t1", "attempt_id": "a1"},
                provider="raildeck.runtime.worker",
                predicate_type="raildeck.worker_attempt.v1",
                operation="execute_task",
                normalized_result={
                    "summary": "Read-only analysis complete",
                    "output": telemetry_only,
                },
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-val-13",
        ).evidence_id

        runner = StageValidatorRunner(evidence_store=ev)
        bad_out = {
            **telemetry_only,
            "summary": "Read-only analysis complete",
            "evidence_refs": [boilerplate_ev],
        }
        bad = await runner.validate(
            StageValidationInput("run-val-13", "t1", "07-code", bad_out, ws)
        )
        assert bad.verdict is ValidationVerdict.FAIL
        assert "tautological_evidence:empty_worker_attempt_only" in bad.issues

        # Real substantive stage output passes cleanly.
        substantive_ev = ev.put_record(
            EvidenceRecord(
                subject={"run_id": "run-val-13", "task_id": "t1", "attempt_id": "a2"},
                provider="raildeck.runtime.worker",
                predicate_type="raildeck.worker_attempt.v1",
                operation="execute_task",
                normalized_result={
                    "summary": "Analyzed app.py",
                    "output": {**telemetry_only, "artifacts": {"report": "app.py verified"}},
                },
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-val-13",
        ).evidence_id
        (ws / "app.py").write_text("print('implemented')\n", encoding="utf-8")
        good = await runner.validate(
            StageValidationInput(
                "run-val-13",
                "t1",
                "07-code",
                {"summary": "Analyzed app.py", "evidence_refs": [substantive_ev]},
                ws,
                baseline_files={},
            )
        )
        assert good.verdict is ValidationVerdict.PASS


async def test_llm_mode_boilerplate_stub_fails_validation_while_tool_grounded_llm_passes(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-llm-13"
    ws.mkdir()
    target = ws / "app.py"
    target.write_text("print('grounded')\n", encoding="utf-8")

    class _EmptyBoilerplateTransport:
        async def complete(self, request: LlmRequest) -> LlmResponse:
            del request
            return LlmResponse(
                content="Read-only analysis complete",
                input_tokens=20,
                output_tokens=10,
                cost_usd=Decimal("0.0005"),
            )

    # 1. Exact Issue #13 Finding #2 repro: zero tool calls / zero artifacts MUST NOT pass.
    with PipelineDriver(tmp_path / "llm-empty" / "kernel.sqlite3") as driver:
        out = await driver.start_run(
            PipelineRunSpec(
                objective="Empty stub LLM run must fail tautological validation",
                workspace_root=ws,
                run_id="run-llm-taut",
                express=True,
                mode="llm",
                llm_transport=_EmptyBoilerplateTransport(),
                llm_config=LlmExecutorConfig(model="stub-model", max_infra_retries=0),
            )
        )
        env_task = driver.task_store.get_task("00-environment")
        assert env_task.state is not TaskState.SUCCEEDED
        assert all(t.state is not TaskState.SUCCEEDED for t in out.tasks)
        assert out.state in {TaskState.FAILED, TaskState.INPUT_REQUIRED}
        val_rows = driver.db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
            ("run-llm-taut",),
        )
        val_recs = [
            rec
            for r in val_rows
            if (rec := driver.evidence_store.get_record(str(r["evidence_id"]))).predicate_type
            == "raildeck.stage_validation.v1"
        ]
        assert val_recs
        assert any(
            "tautological_evidence:empty_worker_attempt_only"
            in rec.normalized_result.get("issues", ())
            for rec in val_recs
        )

    # 2. Grounded --mode llm run that invokes read-only fs.read produces tool_call.v1 and passes!
    class _ToolGroundedTransport:
        async def complete(self, request: LlmRequest) -> LlmResponse:
            has_tool_reply = any(m.role == "tool" for m in request.messages)
            if not has_tool_reply:
                read_path = target
                if any("07-code" in m.content for m in request.messages):
                    read_path = ws / "grounded_delta.py"
                    read_path.write_text("GROUNDED = True\n", encoding="utf-8")
                return LlmResponse(
                    content="Inspecting app.py",
                    tool_calls=(LlmToolCall("call_read_1", "fs.read", {"path": str(read_path)}),),
                    input_tokens=25,
                    output_tokens=12,
                    cost_usd=Decimal("0.0005"),
                )
            return LlmResponse(
                content="Verified app.py via fs.read",
                input_tokens=30,
                output_tokens=15,
                cost_usd=Decimal("0.0005"),
            )

    with PipelineDriver(tmp_path / "llm-grounded" / "kernel.sqlite3") as driver:
        out_ok = await driver.start_run(
            PipelineRunSpec(
                objective="Grounded LLM run with real fs.read evidence",
                workspace_root=ws,
                run_id="run-llm-grounded",
                express=True,
                mode="llm",
                llm_transport=_ToolGroundedTransport(),
                llm_config=LlmExecutorConfig(model="stub-model", max_infra_retries=0),
            )
        )
        assert out_ok.state is TaskState.INPUT_REQUIRED
        by_stage = {t.stage: t for t in out_ok.tasks}
        assert by_stage["00-environment"].state is TaskState.SUCCEEDED
        assert by_stage["08-testing"].state is TaskState.SUCCEEDED
        assert by_stage["09-deployment"].suspension_kind == "approval_gate"


# ---------------------------------------------------------------------------
# 3. [P2] --mode external: no epoch drift, safe parsing, wired read-only fs.read
# ---------------------------------------------------------------------------


async def test_external_mode_unmatched_assignment_no_epoch_drift_and_fs_read_wired(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-ext-13"
    ws.mkdir()
    app_file = ws / "app.py"
    app_file.write_text("ANSWER = 'safe-read'\n", encoding="utf-8")
    db_path = tmp_path / "ext-state" / "kernel.sqlite3"
    hc = ExternalHarnessConfig(
        harness_id="antigravity",
        wait_timeout_seconds=0.02,
        poll_interval_seconds=0.005,
        suspend_on_timeout=True,
    )

    with PipelineDriver(db_path) as driver:
        first = await driver.start_run(
            PipelineRunSpec(
                objective="External harness hardening check",
                workspace_root=ws,
                run_id="run-ext-13",
                express=True,
                mode="external",
                harness_config=hc,
            )
        )
        assert first.state is TaskState.INPUT_REQUIRED
        t0 = driver.task_store.get_task("00-environment")
        assert t0.state is TaskState.INPUT_REQUIRED
        assert t0.fencing_epoch == 1

        # 1. Unmatched assignment_id MUST NOT bump fencing_epoch across repeated resume_run calls.
        driver.inbox.send(
            InboxMessage(
                message_id="msg_wrong_aid",
                run_id="run-ext-13",
                sender="harness:antigravity",
                recipient="00-environment",
                direction="agent_to_manager",
                kind="status",
                body="Wrong assignment",
                payload={
                    "kind": "harness_submission",
                    "assignment_id": "assign_wrong_id",
                    "harness_id": "antigravity",
                    "summary": "Should be ignored",
                },
            )
        )
        for _ in range(3):
            res = await driver.resume_run("run-ext-13", ResumeRunOptions(harness_config=hc))
            assert res.state is TaskState.INPUT_REQUIRED
            assert driver.task_store.get_task("00-environment").fencing_epoch == 1

        # 2. Matching assignment_id with valid read-only fs.read action succeeds via wired handler!
        valid_aid = derive_assignment_id("run-ext-13", "00-environment", 1)
        driver.inbox.send(
            InboxMessage(
                message_id="msg_valid_fs_read",
                run_id="run-ext-13",
                sender="harness:antigravity",
                recipient="00-environment",
                direction="agent_to_manager",
                kind="status",
                body="Read workspace file",
                payload={
                    "kind": "harness_submission",
                    "assignment_id": valid_aid,
                    "harness_id": "antigravity",
                    "summary": "Inspected app.py cleanly",
                    "succeeded": True,
                    "actions": [
                        {
                            "tool_name": "fs.read",
                            "effect": "read",
                            "target_paths": [str(app_file)],
                        }
                    ],
                },
            )
        )
        resumed = await driver.resume_run("run-ext-13", ResumeRunOptions(harness_config=hc))
        assert driver.task_store.get_task("00-environment").state is TaskState.SUCCEEDED
        assert resumed.state is TaskState.INPUT_REQUIRED

        # 3. Unsupported tool (shell.exec) is still blocked fail-closed (R6_UNREGISTERED_TOOL).
        next_task = driver.task_store.get_task("02-requirements")
        assert next_task.state is TaskState.INPUT_REQUIRED
        req_aid = derive_assignment_id("run-ext-13", next_task.task_id, next_task.fencing_epoch)
        driver.inbox.send(
            InboxMessage(
                message_id="msg_unreg_shell",
                run_id="run-ext-13",
                sender="harness:antigravity",
                recipient=next_task.task_id,
                direction="agent_to_manager",
                kind="status",
                body="Attempt shell",
                payload={
                    "kind": "harness_submission",
                    "assignment_id": req_aid,
                    "harness_id": "antigravity",
                    "summary": "Try unregistered shell",
                    "actions": [{"tool_name": "shell.exec", "effect": "exec"}],
                },
            )
        )
        await driver.resume_run("run-ext-13", ResumeRunOptions(harness_config=hc))
        assert driver.task_store.get_task(next_task.task_id).state is not TaskState.SUCCEEDED
        tool_rows = driver.db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
            ("run-ext-13",),
        )
        tc_recs = [
            rec
            for r in tool_rows
            if (rec := driver.evidence_store.get_record(str(r["evidence_id"]))).predicate_type
            == "raildeck.tool_call.v1"
        ]
        assert any(
            r.operation == "fs.read" and r.normalized_result.get("outcome") == "allow"
            for r in tc_recs
        )
        assert any(
            r.operation == "shell.exec"
            and r.normalized_result.get("decision", {}).get("rule_id") == "R6_UNREGISTERED_TOOL"
            for r in tc_recs
        )


@pytest.mark.parametrize(
    "bad_fields",
    [
        {"actions": [{"effect": "read"}]},  # missing tool_name (KeyError)
        {"actions": [{"tool_name": "fs.read", "effect": "not_an_effect"}]},  # bad effect
        {"actions": "not-a-list"},  # TypeError
        {"actions": [123]},  # non-mapping action entry
        {"actions": [{"tool_name": "fs.read", "effect": "read", "target_paths": 999}]},
        {"cost_usd": "not-a-decimal"},  # InvalidOperation
        {"cost_usd": "NaN"},  # non-finite Decimal
        {"input_tokens": "abc"},  # ValueError
        {"output_tokens": -5},  # negative tokens
        {"input_tokens": True},  # bool token count
    ],
)
def test_submission_from_inbox_malformed_payloads_fail_cleanly(
    bad_fields: dict[str, Any],
) -> None:
    aid = derive_assignment_id("run-mal", "t1", 1)
    msg = InboxMessage(
        message_id="msg_malformed",
        run_id="run-mal",
        sender="harness:codex",
        recipient="t1",
        direction="agent_to_manager",
        kind="status",
        body="Malformed submission",
        payload={"kind": "harness_submission", "assignment_id": aid, **bad_fields},
    )
    parsed = _submission_from_inbox(msg, (aid,))
    assert parsed is not None
    assert parsed.succeeded is False
    assert parsed.error is not None
    assert "Malformed harness submission payload" in parsed.error
    assert parsed.actions == ()


async def test_external_mode_malformed_inbox_submission_fails_cleanly_and_acks(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-mal-e2e"
    ws.mkdir()
    hc = ExternalHarnessConfig(
        harness_id="antigravity",
        wait_timeout_seconds=0.02,
        poll_interval_seconds=0.005,
        suspend_on_timeout=True,
    )
    with PipelineDriver(tmp_path / "mal-e2e" / "kernel.sqlite3") as driver:
        first = await driver.start_run(
            PipelineRunSpec(
                objective="Malformed external payload e2e",
                workspace_root=ws,
                run_id="run-mal-e2e",
                express=True,
                mode="external",
                harness_config=hc,
            )
        )
        assert first.state is TaskState.INPUT_REQUIRED
        aid = derive_assignment_id("run-mal-e2e", "00-environment", 1)
        driver.inbox.send(
            InboxMessage(
                message_id="msg_bad_cost",
                run_id="run-mal-e2e",
                sender="harness:antigravity",
                recipient="00-environment",
                direction="agent_to_manager",
                kind="status",
                body="Bad cost",
                payload={
                    "kind": "harness_submission",
                    "assignment_id": aid,
                    "cost_usd": "not-a-number",
                    "actions": [{"effect": "read"}],
                },
            )
        )
        # Must NOT raise unhandled KeyError/InvalidOperation, and must ack the poison message.
        await driver.resume_run("run-mal-e2e", ResumeRunOptions(harness_config=hc))
        assert driver.inbox.receive_unread("run-mal-e2e", "00-environment") == []
        assert driver.task_store.get_task("00-environment").state is not TaskState.SUCCEEDED
