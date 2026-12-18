"""Integration tests for Phase 11 W1: ValidatorRegistry, StageValidatorRunner, and GoalVerifier."""

from __future__ import annotations

import json
import sys
from datetime import timedelta
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    EvidenceAuthority,
    EvidenceRecord,
    GatePolicy,
    InboxMessage,
    IsolationTier,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
    utc_now,
)
from raildeck.contracts.stages import DecisionQuestion
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.os_compat import set_writable_for_replace
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.playbooks.loader import CANONICAL_STAGE_IDS, RubricAccessError, load_stage_rubric
from raildeck.runtime.loop import (
    CheckResult,
    GoalPredicate,
    GoalSpec,
    GoalVerifier,
    PredicateResult,
    StageValidationInput,
    StageValidatorRunner,
    ValidatorProfile,
    ValidatorRegistry,
    ValidatorSecurityError,
)


def _setup_run(
    tmp_path: Path, *, run_id: str = "run-loop-1", succeed_tasks: bool = True
) -> tuple[KernelDatabase, EvidenceStore, TaskStore, DecisionQueueStore, OutboxStore]:
    ws = tmp_path / "ws"
    ws.mkdir(exist_ok=True)
    db = KernelDatabase(tmp_path / "kernel.db")
    evidence = EvidenceStore(tmp_path / "evidence", db=db)
    outbox = OutboxStore(db)
    tasks = TaskStore(db, outbox=outbox)
    decisions = DecisionQueueStore(db, outbox=outbox)
    ceiling = BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}))
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(ws),
            spec_digest="sha256:" + "a" * 64,
            stage="07-code",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_0_WORKTREE,
            budget_ceiling=ceiling,
        )
    )
    t = Task(
        task_id=f"{run_id}:07-code",
        run_id=run_id,
        stage="07-code",
        role=AgentRole.BUILDER,
        title="Implement feature",
        budget_ceiling=ceiling,
    )
    tasks.create_tasks([t])
    if succeed_tasks:
        leased = tasks.lease_task(t.task_id, "worker-1")
        fence = LeaseFence("worker-1", leased.fencing_epoch)
        tasks.transition_task(t.task_id, TaskState.RUNNING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"att-{run_id}-07",
                    task_id=t.task_id,
                    run_id=run_id,
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="worker-1",
            )
        )
    return db, evidence, tasks, decisions, outbox


def _seal_stage_evidence(evidence: EvidenceStore, run_id: str, stage: str = "07-code") -> str:
    rec = EvidenceRecord(
        subject={"run_id": run_id, "task_id": f"{run_id}:{stage}", "stage": stage},
        provider="builder.test",
        predicate_type="raildeck.stage_output.v1",
        operation=f"stage:{stage}",
        parameters={},
        normalized_result={"summary": f"Completed {stage}"},
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        recorded_at=utc_now(),
    )
    return evidence.put_record(rec, run_id=run_id).evidence_id


@pytest.mark.integration
def test_validator_registry_15_stages_and_priority_order() -> None:
    reg = ValidatorRegistry()
    profiles = reg.all_profiles()
    assert set(profiles) == set(CANONICAL_STAGE_IDS)
    assert len(profiles) == 15
    for sid, prof in profiles.items():
        assert prof.stage_id == sid
        assert prof.read_only is True
        assert prof.rubric_uri == f"raildeck://playbook/rubric/{sid}"

    assert reg.get("07-code.initial").stage_id == "07-code"
    assert reg.get("12-security-threat-model.final").stage_id == "12-security-threat-model"
    assert (
        reg.resolve_for_stages(["00-environment", "06-architecture"]).stage_id == "06-architecture"
    )
    assert reg.resolve_for_stages(["06-architecture", "08-testing"]).stage_id == "08-testing"
    assert reg.resolve_for_stages(["08-testing", "07-code"]).stage_id == "07-code"
    assert (
        reg.resolve_for_stages(["07-code", "13-compliance-checker"]).stage_id
        == "13-compliance-checker"
    )
    assert (
        reg.resolve_for_stages(
            ["13-compliance-checker", "12-security-threat-model", "07-code"]
        ).stage_id
        == "12-security-threat-model"
    )


@pytest.mark.integration
def test_validator_registry_workspace_overrides_and_security(tmp_path: Path) -> None:
    override_path = tmp_path / ".raildeck" / "validators" / "registry.json"
    override_path.parent.mkdir(parents=True)

    # Partial override deep-merges cleanly over defaults.
    override_path.write_text(
        json.dumps(
            {
                "07-code": {"model_hint": "opus"},
                "09-deployment": {
                    "validator": "validator.09-deployment.custom",
                    "required_checks": [
                        "rubric_loaded",
                        "output_contract",
                        "evidence_integrity",
                        "smoke",
                    ],
                },
                "99-unknown-stage": {"model_hint": "haiku"},
            }
        ),
        encoding="utf-8",
    )
    reg = ValidatorRegistry.from_workspace(tmp_path)
    assert reg.get("07-code").model_hint == "opus"
    assert reg.get("07-code").read_only is True
    assert reg.get("07-code").validator_id == "validator.07-code"
    assert reg.get("09-deployment").validator_id == "validator.09-deployment.custom"
    assert "smoke" in reg.get("09-deployment").required_checks
    assert len(reg.warnings) == 1

    # Malformed JSON warns cleanly and keeps defaults.
    override_path.write_text("{not valid json", encoding="utf-8")
    malformed_reg = ValidatorRegistry.from_workspace(tmp_path)
    assert len(malformed_reg.warnings) == 1
    assert malformed_reg.get("07-code").model_hint == "sonnet"

    # Empty list overrides MUST NOT strip default contract fields or required checks.
    override_path.write_text(
        json.dumps({"07-code": {"output_contract_fields": [], "required_checks": []}}),
        encoding="utf-8",
    )
    empty_list_reg = ValidatorRegistry.from_workspace(tmp_path)
    assert empty_list_reg.get("07-code").output_contract_fields == ("summary", "evidence_refs")
    assert empty_list_reg.get("07-code").required_checks == (
        "rubric_loaded",
        "output_contract",
        "evidence_integrity",
    )

    # Security invariant: strictly refuse read_only=False via file override or Python API.
    override_path.write_text(json.dumps({"07-code": {"read_only": False}}), encoding="utf-8")
    with pytest.raises(ValidatorSecurityError):
        ValidatorRegistry.from_workspace(tmp_path)

    with pytest.raises(ValidatorSecurityError):
        ValidatorProfile("07-code", "validator.07-code", "haiku", read_only=False)


@pytest.mark.integration
async def test_stage_validator_runner_pass_fail_unrun_tamper_and_483(tmp_path: Path) -> None:
    db, evidence, _, _, _ = _setup_run(tmp_path)
    try:
        ev_id = _seal_stage_evidence(evidence, "run-loop-1", "07-code")
        rubric = load_stage_rubric("07-code", caller_role="validator")

        async def _custom_checker(profile, req, doc):
            assert doc.sha256 == rubric.sha256
            return [CheckResult("custom_audit", ValidationVerdict.PASS, "Audit clean")]

        runner = StageValidatorRunner(evidence_store=evidence, checker=_custom_checker)

        ws = tmp_path / "ws"
        baseline_files = {p.name: "0" for p in ()}
        (ws / "api.py").write_text("def handle() -> str:\n    return 'ok'\n", encoding="utf-8")

        # Happy path with real sealed evidence, real code diff, command check, and custom checker.
        ok = await runner.validate(
            StageValidationInput(
                run_id="run-loop-1",
                task_id="run-loop-1:07-code",
                stage_id="07-code.initial",
                builder_output={
                    "summary": "Implemented API",
                    "evidence_refs": [ev_id],
                    "files_created": ["api.py"],
                },
                workspace_dir=ws,
                command_checks={"smoke": [sys.executable, "-c", "print('ok')"]},
                baseline_files=baseline_files,
            )
        )
        assert ok.verdict is ValidationVerdict.PASS
        assert ok.retry_recommendation == "none"
        assert ok.rubric_uri == rubric.uri
        assert ok.rubric_sha256 == rubric.sha256
        assert ok.evidence_id is not None
        assert evidence.get_record(ok.evidence_id).predicate_type == "raildeck.stage_validation.v1"

        # #483 anti-leak: builder role is strictly denied validator rubric access.
        with pytest.raises(RubricAccessError):
            await runner.validate(
                StageValidationInput(
                    run_id="run-loop-1",
                    task_id="run-loop-1:07-code",
                    stage_id="07-code",
                    builder_output={"summary": "Hi", "evidence_refs": [ev_id]},
                    caller_role="builder",
                )
            )

        # Missing builder output contract fields -> FAIL + retry_builder.
        missing_out = await runner.validate(
            StageValidationInput(
                run_id="run-loop-1",
                task_id="run-loop-1:07-code",
                stage_id="07-code",
                builder_output={"summary": "   ", "evidence_refs": []},
            )
        )
        assert missing_out.verdict is ValidationVerdict.FAIL
        assert missing_out.retry_recommendation == "retry_builder"
        assert any("missing_contract_field:summary" in i for i in missing_out.issues)

        # Arbitrary bogus artifact_digest without sealed evidence blob MUST FAIL (no fail-open!).
        bogus_digest = await runner.validate(
            StageValidationInput(
                run_id="run-loop-1",
                task_id="run-loop-1:07-code",
                stage_id="07-code",
                builder_output={"summary": "ok", "artifact_digest": "bogus"},
            )
        )
        assert bogus_digest.verdict is ValidationVerdict.FAIL
        assert "unverified_evidence_digest" in bogus_digest.issues

        # Failing subprocess command -> FAIL.
        cmd_fail = await runner.validate(
            StageValidationInput(
                run_id="run-loop-1",
                task_id="run-loop-1:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Implemented",
                    "evidence_refs": [ev_id],
                    "files_created": ["api.py"],
                },
                command_checks={"unit": [sys.executable, "-c", "import sys; sys.exit(2)"]},
            )
        )
        assert cmd_fail.verdict is ValidationVerdict.FAIL
        assert any("cmd_failed:unit:rc=2" in i for i in cmd_fail.issues)

        # Unrun required check -> UNAVAILABLE (fail-dominant, NEVER PASS).
        ov_path = tmp_path / "ws" / ".raildeck" / "validators" / "registry.json"
        ov_path.parent.mkdir(parents=True, exist_ok=True)
        ov_path.write_text(
            json.dumps(
                {
                    "07-code": {
                        "required_checks": [
                            "rubric_loaded",
                            "output_contract",
                            "evidence_integrity",
                            "missing_required_check",
                        ]
                    }
                }
            ),
            encoding="utf-8",
        )
        strict_runner = StageValidatorRunner(
            ValidatorRegistry.from_workspace(tmp_path / "ws"), evidence_store=evidence
        )
        unrun = await strict_runner.validate(
            StageValidationInput(
                run_id="run-loop-1",
                task_id="run-loop-1:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Implemented",
                    "evidence_refs": [ev_id],
                    "files_created": ["api.py"],
                },
                workspace_dir=ws,
                baseline_files=baseline_files,
            )
        )
        assert unrun.verdict is ValidationVerdict.UNAVAILABLE
        assert unrun.retry_recommendation == "block"
        assert any("unrun:missing_required_check" in i for i in unrun.issues)

        # Tampered sealed blob -> FAIL + block!
        blob = evidence.blob_path(ev_id)
        set_writable_for_replace(blob)
        blob.write_bytes(b"tampered-bytes")
        tampered = await runner.validate(
            StageValidationInput(
                run_id="run-loop-1",
                task_id="run-loop-1:07-code",
                stage_id="07-code",
                builder_output={
                    "summary": "Implemented",
                    "evidence_refs": [ev_id],
                    "files_created": ["api.py"],
                },
            )
        )
        assert tampered.verdict is ValidationVerdict.FAIL
        assert tampered.retry_recommendation == "block"
    finally:
        db.close()


@pytest.mark.integration
async def test_goal_verifier_all_predicates_and_bounded_outer_loop(tmp_path: Path) -> None:
    db, evidence, tasks, decisions, outbox = _setup_run(
        tmp_path, run_id="run-goal-1", succeed_tasks=False
    )
    try:
        verifier = GoalVerifier(db, evidence, decisions=decisions, outbox=outbox)
        task_id = "run-goal-1:07-code"
        decisions.ask(
            DecisionQuestion(
                question_id="dq-block-1",
                run_id="run-goal-1",
                stage="07-code",
                asked_by="builder",
                question="Which auth provider?",
                blocking=True,
            )
        )
        spec = GoalSpec(
            goal_id="goal-ship-v1",
            run_id="run-goal-1",
            workspace_dir=tmp_path / "ws",
            max_iterations=3,
            predicates=(
                GoalPredicate.all_stages_succeeded(),
                GoalPredicate.zero_drift(),
                GoalPredicate.zero_open_blocking_decisions(),
                GoalPredicate.evidence_present(min_count=1, stage_ids=("07-code",)),
                GoalPredicate.sod_clean(),
                GoalPredicate.command_exit_zero(
                    [sys.executable, "-c", "print('goal-ok')"], name="smoke_cmd"
                ),
            ),
        )

        # Bounded unmet run (no remediation) -> stops at max_iterations=2, emits goal.unmet.
        unmet = await verifier.verify_until_met(
            spec, step_callback=lambda _i, _r: None, max_iterations=2
        )
        assert unmet.met is False
        assert unmet.iterations_used == 2
        assert unmet.evidence_id is not None
        assert unmet.outbox_event_id is not None
        unmet_events = [e for e in outbox.list_events("run-goal-1") if e.event_type == "goal.unmet"]
        assert len(unmet_events) == 1

        # Prior goal receipt must NOT falsely satisfy evidence_present.
        ev_only = await verifier.evaluate(
            GoalSpec("goal-ev", "run-goal-1", (GoalPredicate.evidence_present(min_count=1),))
        )
        assert ev_only[0].passed is False

        # Outer loop remediation via async step_callback converges on iteration 3!
        approvals = ApprovalStore(db, outbox=outbox)
        approvals.register_principal(PrincipalCreate("rev-goal", "Reviewer", ("reviewer",), "r1"))
        approvals.register_principal(PrincipalCreate("rel-goal", "Releaser", ("release",), "r2"))

        async def _remediate(iteration: int, _results: tuple[PredicateResult, ...]) -> None:
            if iteration == 1:
                leased = tasks.lease_task(task_id, "worker-1")
                fence = LeaseFence("worker-1", leased.fencing_epoch)
                tasks.transition_task(task_id, TaskState.RUNNING, fence=fence)
                tasks.finish_validation_and_schedule_retry(
                    ValidationOutcomeInput(
                        attempt=Attempt(
                            attempt_id="att-goal-1",
                            task_id=task_id,
                            run_id="run-goal-1",
                            fencing_epoch=leased.fencing_epoch,
                            verdict=ValidationVerdict.PASS,
                        ),
                        lease_owner="worker-1",
                    )
                )
                _seal_stage_evidence(evidence, "run-goal-1", "07-code")
            elif iteration == 2:
                decisions.answer("dq-block-1", answer="OIDC", answered_by="human-lead")
                digest = "sha256:" + "d" * 64
                approvals.record_approval(
                    ApprovalRequest(
                        run_id="run-goal-1",
                        policy=GatePolicy(
                            gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",)
                        ),
                        principal_id="rev-goal",
                        secret="r1",
                        role="reviewer",
                        artifact_digest=digest,
                    )
                )
                approvals.record_approval(
                    ApprovalRequest(
                        run_id="run-goal-1",
                        policy=GatePolicy(
                            gate_id="G3_RELEASE",
                            stage="09-deployment",
                            required_roles=("release",),
                            distinct_from_gates=("G2_REVIEW",),
                        ),
                        principal_id="rel-goal",
                        secret="r2",
                        role="release",
                        artifact_digest=digest,
                    )
                )

        receipt = await verifier.verify_until_met(spec, step_callback=_remediate, max_iterations=3)
        assert receipt.met is True
        assert receipt.iterations_used == 3
        assert len(receipt.receipt_sha256) == 64
        assert receipt.evidence_id is not None
        stored = evidence.get_record(receipt.evidence_id)
        assert stored.normalized_result["receipt_sha256"] == receipt.receipt_sha256
        verified_events = [
            e for e in outbox.list_events("run-goal-1") if e.event_type == "goal.verified"
        ]
        assert len(verified_events) == 1
        assert verified_events[0].payload["receipt_sha256"] == receipt.receipt_sha256
    finally:
        db.close()


@pytest.mark.integration
async def test_goal_verifier_catches_sod_violation_and_command_failure(tmp_path: Path) -> None:
    db, evidence, _, decisions, outbox = _setup_run(
        tmp_path, run_id="run-sod-1", succeed_tasks=True
    )
    try:
        _seal_stage_evidence(evidence, "run-sod-1", "07-code")
        approvals = ApprovalStore(db, outbox=outbox)
        approvals.register_principal(
            PrincipalCreate("alice", "Alice", ("reviewer", "release"), "s1")
        )
        approvals.register_principal(PrincipalCreate("bob", "Bob", ("release",), "s2"))
        digest = "sha256:" + "b" * 64
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-1",
                policy=GatePolicy(gate_id="G2", stage="07-code", required_roles=("reviewer",)),
                principal_id="alice",
                secret="s1",
                role="reviewer",
                artifact_digest=digest,
            )
        )
        # Clean SoD when distinct principal Bob approves G3.
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-1",
                policy=GatePolicy(
                    gate_id="G3",
                    stage="09-deployment",
                    required_roles=("release",),
                    distinct_from_gates=("G2",),
                ),
                principal_id="bob",
                secret="s2",
                role="release",
                artifact_digest=digest,
            )
        )
        verifier = GoalVerifier(db, evidence, decisions=decisions, outbox=outbox)
        clean_res = await verifier.verify_once(
            GoalSpec("goal-sod-ok", "run-sod-1", (GoalPredicate.sod_clean(),))
        )
        assert clean_res.met is True

        # Inject a cross-gate SoD conflict directly in SQLite (alice approves G3 too).
        now = utc_now()
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    "apr_conflict_1",
                    "run-sod-1",
                    "G3",
                    "alice",
                    "release",
                    digest,
                    "approved",
                    "conflict",
                    dt_to_iso(now),
                    dt_to_iso(now + timedelta(hours=1)),
                ),
            )
        bad_cmd = [sys.executable, "-c", "import sys; sys.exit(1)"]
        bad_res = await verifier.verify_once(
            GoalSpec(
                "goal-sod-bad",
                "run-sod-1",
                (
                    GoalPredicate.sod_clean(),
                    GoalPredicate.command_exit_zero(bad_cmd),
                    GoalPredicate.command_exit_zero(["definitely-missing-binary-xyz"], name="miss"),
                ),
            )
        )
        assert bad_res.met is False
        assert bad_res.predicate_results[0].passed is False
        assert bad_res.predicate_results[1].passed is False
        assert bad_res.predicate_results[2].verdict is ValidationVerdict.UNAVAILABLE
    finally:
        db.close()


@pytest.mark.integration
async def test_goal_verifier_wave_c2_requires_unexpired_g2_g3_and_blocks_inbox_builders(
    tmp_path: Path,
) -> None:
    db, evidence, _, decisions, outbox = _setup_run(
        tmp_path, run_id="run-sod-c2", succeed_tasks=True
    )
    try:
        verifier = GoalVerifier(db, evidence, decisions=decisions, outbox=outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        inbox = InboxStore(db, outbox=outbox)

        # 1. Zero approvals MUST fail sod_clean().
        zero_res = await verifier.evaluate(
            GoalSpec("g-zero", "run-sod-c2", (GoalPredicate.sod_clean(),))
        )
        assert zero_res[0].passed is False
        assert "missing_approval:G2" in zero_res[0].detail
        assert "missing_approval:G3" in zero_res[0].detail

        # 2. Expired G2 + mismatched G3 digest -> fails.
        approvals.register_principal(PrincipalCreate("rev-c2", "Rev", ("reviewer",), "s1"))
        approvals.register_principal(PrincipalCreate("rel-c2", "Rel", ("release",), "s2"))
        past = utc_now() - timedelta(hours=2)
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-c2",
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",)
                ),
                principal_id="rev-c2",
                secret="s1",
                role="reviewer",
                artifact_digest="sha256:d1",
                ttl_seconds=60,
                now=past,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-c2",
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="release",
                    required_roles=("release",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="rel-c2",
                secret="s2",
                role="release",
                artifact_digest="sha256:d2",
            )
        )
        bad_gate_res = await verifier.evaluate(
            GoalSpec("g-bad", "run-sod-c2", (GoalPredicate.sod_clean(),))
        )
        assert bad_gate_res[0].passed is False
        assert "expired_approval:G2" in bad_gate_res[0].detail
        assert "digest_mismatch:G2_G3" in bad_gate_res[0].detail

        # 3. Fresh matching G2 + G3 passes, until inbox harness_submission reveals rev-c2!
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-c2",
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="review", required_roles=("reviewer",)
                ),
                principal_id="rev-c2",
                secret="s1",
                role="reviewer",
                artifact_digest="sha256:d2",
            )
        )
        ok_res = await verifier.evaluate(
            GoalSpec("g-ok", "run-sod-c2", (GoalPredicate.sod_clean(),))
        )
        assert ok_res[0].passed is True

        inbox.send(
            InboxMessage(
                message_id="msg-gv-sub",
                run_id="run-sod-c2",
                sender="kernel",
                recipient="orchestrator",
                direction="agent_to_manager",
                kind="status",
                body="Patch",
                payload={"kind": "harness_submission", "harness_id": "rev-c2"},
            )
        )
        inbox_sod_res = await verifier.evaluate(
            GoalSpec("g-inbox", "run-sod-c2", (GoalPredicate.sod_clean(),))
        )
        assert inbox_sod_res[0].passed is False
        assert "builder_self_approval:rev-c2" in inbox_sod_res[0].detail
    finally:
        db.close()
