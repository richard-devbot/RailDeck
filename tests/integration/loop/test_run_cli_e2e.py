"""End-to-end integration tests for PipelineDriver and `rdk run` / `rdk goal` CLI (Phase 11 W3)."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import TaskState, ValidationVerdict
from raildeck.runtime import StepResult, WorkerStepContext
from raildeck.runtime.executors import (
    ExternalHarnessSubmission,
    LlmExecutorConfig,
    LlmRequest,
    LlmResponse,
    LlmToolCall,
    LlmTransportError,
)
from raildeck.runtime.loop.pipeline_driver import (
    GoalVerifyOptions,
    PipelineDriver,
    PipelineRunSpec,
    ResumeRunOptions,
)
from raildeck.runtime.loop.retry_scheduler import RetryPolicy
from raildeck.surfaces.cli.app import main as cli_main


class _FlakyThenOkLlmTransport:
    """Deterministic Mode B transport failing once with 503 then returning priced usage."""

    def __init__(self, workspace: Path | None = None) -> None:
        self.calls: int = 0
        self.prompts: list[str] = []
        self._workspace = workspace

    async def complete(self, request: LlmRequest) -> LlmResponse:
        self.calls += 1
        if request.messages:
            self.prompts.append(request.messages[0].content)
        if self.calls == 1:
            raise LlmTransportError("Service temporarily unavailable", status_code=503)
        if not any(m.role == "tool" for m in request.messages):
            read_target = "README.md"
            is_code = any("07-code" in m.content for m in request.messages)
            if self._workspace is not None and is_code:
                (self._workspace / "llm_delta.py").write_text("DELTA = True\n", encoding="utf-8")
                read_target = "llm_delta.py"
            read_call = LlmToolCall(f"call_read_{self.calls}", "fs.read", {"path": read_target})
            return LlmResponse(
                content="Reading workspace README",
                tool_calls=(read_call,),
                input_tokens=60,
                output_tokens=20,
                cost_usd=Decimal("0.0020"),
            )
        return LlmResponse(
            content=f"Completed via fake LLM (call #{self.calls})",
            input_tokens=60,
            output_tokens=25,
            cost_usd=Decimal("0.0022"),
        )


class _BlockedPolicyExecutor:
    """StepExecutor returning a non-retryable BLOCKED_POLICY error to verify fail-fast."""

    def __init__(self) -> None:
        self.calls = 0

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        self.calls += 1
        return StepResult(
            summary=f"BLOCKED_POLICY on {ctx.task.stage}",
            succeeded=False,
            error="BLOCKED_POLICY: forbidden write outside scope",
        )


@pytest.mark.integration
async def test_pipeline_driver_dry_run_express_e2e_metering_and_goal_verify(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / ".raildeck").mkdir()
    (ws / ".raildeck" / "integrations.json").write_text(
        json.dumps({"ticketing": {"provider": "file-based"}, "notifications": {"channel": "none"}}),
        encoding="utf-8",
    )
    db_path = tmp_path / "state" / "kernel.sqlite3"

    with PipelineDriver(db_path) as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Implement OAuth2 login flow",
                workspace_root=ws,
                run_id="run-e2e-express",
                profile="lean-mvp",
                express=True,
                mode="dry-run",
                run_self_harden=True,
            )
        )
        assert outcome.state is TaskState.SUCCEEDED
        assert len(outcome.tasks) == 7
        assert all(t.state is TaskState.SUCCEEDED for t in outcome.tasks)
        assert outcome.release_receipt is not None
        assert outcome.release_receipt.target == "simulated"
        assert outcome.self_hardening is not None
        assert outcome.self_hardening.auto_enforced is False

        # Honest MeteringLedger: 7 events written, all cost_usd=None preserved as unpriced.
        assert len(outcome.metering_events) == 7
        assert all(e.cost_usd is None for e in outcome.metering_events)
        assert outcome.usage_summary.total_events == 7
        assert outcome.usage_summary.unpriced_events == 7
        assert outcome.usage_summary.priced_events == 0
        assert outcome.usage_summary.total_cost_usd == Decimal("0")

        # Real StageValidatorRunner evidence sealed for all 7 stages.
        val_rows = driver.db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
            ("run-e2e-express",),
        )
        stage_val_preds = [
            driver.evidence_store.get_record(str(r["evidence_id"])).predicate_type
            for r in val_rows
        ]
        assert stage_val_preds.count("raildeck.stage_validation.v1") == 7

        # GoalVerifier outer-loop verification: default rejects simulated dry-run SoD.
        unmet_default = await driver.verify_goal(
            "run-e2e-express",
            GoalVerifyOptions(
                check_commands=((sys.executable, "-c", "print('ok')"),),
                max_iterations=1,
            ),
        )
        assert unmet_default.met is False
        sod_res = next(r for r in unmet_default.predicate_results if r.predicate == "sod_clean")
        assert sod_res.passed is False
        assert sod_res.metrics["simulated"] is True

        # With explicit allow_simulated=True, dry-run goal verification passes honestly.
        receipt = await driver.verify_goal(
            "run-e2e-express",
            GoalVerifyOptions(
                check_commands=((sys.executable, "-c", "print('ok')"),),
                max_iterations=2,
                allow_simulated=True,
            ),
        )
        assert receipt.met is True
        assert receipt.iterations_used == 1
        assert receipt.evidence_id is not None
        assert receipt.outbox_event_id is not None
        assert len(receipt.receipt_sha256) == 64


@pytest.mark.integration
async def test_pipeline_driver_full_15_stage_auto_triggers_self_hardening(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-full"
    ws.mkdir()
    db_path = tmp_path / "full" / "kernel.sqlite3"

    with PipelineDriver(db_path) as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Full 15-stage compliance release",
                workspace_root=ws,
                run_id="run-full-15",
                profile="business-flex",
                express=False,
                mode="dry-run",
                run_self_harden=False,
            )
        )
        assert outcome.state is TaskState.SUCCEEDED
        assert len(outcome.tasks) == 19
        assert len({t.stage for t in outcome.tasks}) == 15
        # 11-feedback-loop completion automatically triggers SelfHardeningLoop.
        assert outcome.self_hardening is not None
        assert outcome.self_hardening.auto_enforced is False
        for prop in outcome.self_hardening.policy_proposals:
            assert prop.status == "proposed"
            assert prop.requires_human_approval is True
        assert len(outcome.metering_events) == 19


@pytest.mark.integration
async def test_pipeline_driver_setup_needs_blocks_stage_and_resume_skips_succeeded(
    tmp_path: Path,
) -> None:
    ws = tmp_path / "ws-setup"
    ws.mkdir()
    (ws / ".raildeck").mkdir()
    (ws / ".raildeck" / "integrations.json").write_text(
        json.dumps({"notifications": {"channel": "slack"}}),
        encoding="utf-8",
    )
    db_path = tmp_path / "state" / "kernel.sqlite3"
    executed_on_resume: list[str] = []

    class _TrackingExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            executed_on_resume.append(ctx.task.stage)
            return StepResult(
                summary=f"Resumed {ctx.task.stage}",
                succeeded=True,
                output={"stage": ctx.task.stage, "resumed": True},
            )

    with PipelineDriver(db_path) as driver:
        first = await driver.start_run(
            PipelineRunSpec(
                objective="Ship Slack-notified express build",
                workspace_root=ws,
                run_id="run-setup-block",
                express=True,
                mode="dry-run",
                env={},
            )
        )
        assert first.state is TaskState.INPUT_REQUIRED
        assert any(n.platform == "slack" and not n.satisfied for n in first.setup_needs)
        assert "10-summary" in first.suspended_tasks
        succeeded_first = [t.task_id for t in first.tasks if t.state is TaskState.SUCCEEDED]
        assert len(succeeded_first) == 6

        open_qs = driver.decisions.list_questions("run-setup-block", only_open=True)
        assert len(open_qs) == 1
        assert open_qs[0].stage == "10-summary"
        driver.decisions.answer(
            open_qs[0].question_id,
            answer="SLACK_WEBHOOK_URL configured in .env",
            answered_by="operator",
        )

        resumed = await driver.resume_run(
            "run-setup-block",
            ResumeRunOptions(mode="dry-run", step_executor=_TrackingExecutor()),
        )
        assert resumed.state is TaskState.SUCCEEDED
        assert resumed.recovery_plan is not None
        assert len(resumed.recovery_plan.completed_tasks) == 6
        # Only 10-summary executed on resume; the 6 SUCCEEDED tasks were skipped!
        assert executed_on_resume == ["10-summary"]
        assert resumed.usage_summary.total_events == 7


def _make_ext_provider(ws: Path) -> Any:
    def _provider(assignment: dict[str, Any]) -> ExternalHarnessSubmission:
        arts: dict[str, Any] = {"stage_result": f"completed:{assignment['stage']}"}
        if assignment["stage"] == "07-code":
            (ws / "ext_delta.py").write_text("EXT = True\n", encoding="utf-8")
            arts["files_created"] = ["ext_delta.py"]
        return ExternalHarnessSubmission(
            assignment_id=str(assignment["assignment_id"]),
            harness_id="antigravity",
            summary=f"Harness completed {assignment['stage']}",
            artifacts=arts,
            succeeded=True,
            input_tokens=50,
            output_tokens=20,
            cost_usd=None,
        )

    return _provider


@pytest.mark.integration
async def test_pipeline_driver_external_llm_modes_and_retry_policy(tmp_path: Path) -> None:
    ws = tmp_path / "ws-modes"
    ws.mkdir()
    (ws / "README.md").write_text("# Workspace README\n", encoding="utf-8")

    # 1. Mode A ("external") without provider suspends cleanly with prepared JIT context.
    with PipelineDriver(tmp_path / "ext-wait" / "kernel.sqlite3") as driver:
        ext_wait = await driver.start_run(
            PipelineRunSpec(
                objective="External IDE-driven build",
                workspace_root=ws,
                run_id="run-ext-wait",
                express=True,
                mode="external",
            )
        )
        assert ext_wait.state is TaskState.INPUT_REQUIRED
        assert "00-environment" in ext_wait.suspended_tasks
        ctx0 = ext_wait.stage_contexts["00-environment"]
        assert ctx0.compiled_pack is not None
        assert ctx0.compiled_pack.playbook_uris

    # 2. Mode A ("external") with submission_provider suspends fail-closed on 09-deployment
    # until distinct human G2+G3 approvals are recorded, then completes cleanly on resume.
    _provider = _make_ext_provider(ws)

    def _record_human_g2_g3(driver: PipelineDriver, run_id: str) -> None:
        from raildeck.contracts import GatePolicy
        from raildeck.kernel import ApprovalRequest, PrincipalCreate

        driver.approvals.register_principal(
            PrincipalCreate("alice-rev", "Alice", ("reviewer",), "s1")
        )
        driver.approvals.register_principal(
            PrincipalCreate("bob-rel", "Bob", ("release_manager",), "s2")
        )
        dig = "sha256:" + "d" * 64
        driver.approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",)
                ),
                principal_id="alice-rev",
                secret="s1",
                role="reviewer",
                artifact_digest=dig,
            )
        )
        driver.approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="09-deployment",
                    required_roles=("release_manager",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="bob-rel",
                secret="s2",
                role="release_manager",
                artifact_digest=dig,
            )
        )

    with PipelineDriver(tmp_path / "ext-ok" / "kernel.sqlite3") as driver:
        ext_blocked = await driver.start_run(
            PipelineRunSpec(
                objective="External harness submission run",
                workspace_root=ws,
                run_id="run-ext-ok",
                express=True,
                mode="external",
                submission_provider=_provider,
            )
        )
        assert ext_blocked.state is TaskState.INPUT_REQUIRED
        dep_task = driver.task_store.get_task("09-deployment")
        assert dep_task.state is TaskState.INPUT_REQUIRED
        assert dep_task.suspension_kind == "approval_gate"

        _record_human_g2_g3(driver, "run-ext-ok")
        ext_ok = await driver.resume_run(
            "run-ext-ok",
            ResumeRunOptions(submission_provider=_provider),
        )
        assert ext_ok.state is TaskState.SUCCEEDED
        assert ext_ok.usage_summary.total_events == 7
        assert ext_ok.usage_summary.total_input_tokens == 350
        assert ext_ok.usage_summary.unpriced_events == 7
        mode_evts = [
            e for e in driver.outbox.list_events("run-ext-ok", after_seq=0)
            if e.event_type == "run.mode_selected"
        ]
        assert any(e.payload.get("resumed") is True for e in mode_evts)

    # 3. Mode B ("llm") retries transient 503 via RetryPolicy, fails closed on 09-deployment
    # without G2+G3, and completes + meters priced tokens once distinct human G2+G3 exist.
    transport = _FlakyThenOkLlmTransport(ws)
    with PipelineDriver(tmp_path / "llm-ok" / "kernel.sqlite3") as driver:
        llm_blocked = await driver.start_run(
            PipelineRunSpec(
                objective="Mode B LLM execution with JIT playbooks",
                workspace_root=ws,
                run_id="run-llm-ok",
                express=True,
                mode="llm",
                llm_transport=transport,
                llm_config=LlmExecutorConfig(
                    model="fake-gpt-4o-mini",
                    max_infra_retries=0,
                ),
                retry_policy=RetryPolicy(max_infra_retries=2, base_delay_s=0.0, max_delay_s=0.0),
            )
        )
        assert llm_blocked.state is TaskState.INPUT_REQUIRED
        assert driver.task_store.get_task("09-deployment").suspension_kind == "approval_gate"

        _record_human_g2_g3(driver, "run-llm-ok")
        llm_out = await driver.resume_run(
            "run-llm-ok",
            ResumeRunOptions(
                llm_transport=transport,
                llm_config=LlmExecutorConfig(model="fake-gpt-4o-mini", max_infra_retries=0),
                retry_policy=RetryPolicy(max_infra_retries=2, base_delay_s=0.0, max_delay_s=0.0),
            ),
        )
        assert llm_out.state is TaskState.SUCCEEDED
        assert transport.calls >= 8  # 1 transient 503 + 7 successful stages
        assert any("raildeck://playbook/" in p for p in transport.prompts)
        assert llm_out.usage_summary.priced_events == 7
        assert llm_out.usage_summary.total_cost_usd == Decimal("0.0294")

    # 4. Non-retryable BLOCKED_POLICY never retries and escalates to INPUT_REQUIRED.
    blocked_exec = _BlockedPolicyExecutor()
    with PipelineDriver(tmp_path / "blocked" / "kernel.sqlite3") as driver:
        blocked = await driver.start_run(
            PipelineRunSpec(
                objective="Test fail-fast policy escalation",
                workspace_root=ws,
                run_id="run-blocked",
                express=True,
                mode="dry-run",
                step_executor=blocked_exec,
                retry_policy=RetryPolicy(max_infra_retries=3, base_delay_s=0.0, max_delay_s=0.0),
            )
        )
        assert blocked.state is TaskState.INPUT_REQUIRED
        assert blocked_exec.calls == 1


@pytest.mark.integration
def test_cli_run_and_goal_end_to_end_and_cold_start(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "cli-ws"
    ws.mkdir()
    db_path = tmp_path / "cli-state" / "kernel.sqlite3"

    # 1. `rdk run start --express --mode dry-run --json`
    rc1 = cli_main([
        "run", "start",
        "--objective", "CLI dry-run objective",
        "--profile", "lean-mvp",
        "--express",
        "--mode", "dry-run",
        "--run-id", "run-cli-01",
        "--workspace", str(ws),
        "--db", str(db_path),
        "--json",
    ])
    assert rc1 == 0
    start_data = json.loads(capsys.readouterr().out)
    assert start_data["ok"] is True
    assert start_data["run_id"] == "run-cli-01"
    assert start_data["state"] == "succeeded"
    assert start_data["task_count"] == 7
    assert start_data["metering_event_count"] == 7
    assert start_data["usage"]["unpriced_events"] == 7
    assert start_data["release_receipt"]["target"] == "simulated"

    # 2. Second run against the SAME DB succeeds cleanly (multi-run task namespacing).
    rc2 = cli_main([
        "run", "start",
        "--objective", "Second run same DB",
        "--express",
        "--mode", "dry-run",
        "--run-id", "run-cli-02",
        "--workspace", str(ws),
        "--db", str(db_path),
        "--json",
    ])
    assert rc2 == 0
    second_data = json.loads(capsys.readouterr().out)
    assert second_data["state"] == "succeeded"

    # 3. `rdk run status` (all runs & single run)
    assert cli_main(["run", "status", "--db", str(db_path), "--json"]) == 0
    all_status = json.loads(capsys.readouterr().out)
    assert len(all_status["runs"]) == 2

    assert cli_main(["run", "status", "run-cli-01", "--db", str(db_path), "--json"]) == 0
    one_status = json.loads(capsys.readouterr().out)
    assert one_status["run"]["run_id"] == "run-cli-01"
    assert len(one_status["tasks"]) == 7

    # 4. `rdk run resume` on already-succeeded run skips cleanly.
    rc_res = cli_main([
        "run", "resume", "run-cli-01",
        "--mode", "dry-run",
        "--workspace", str(ws),
        "--db", str(db_path),
        "--json",
    ])
    assert rc_res == 0
    res_data = json.loads(capsys.readouterr().out)
    assert res_data["state"] == "succeeded"
    assert len(res_data["recovery_plan"]["completed_tasks"]) == 7

    # 5. `rdk goal verify` rejects dry-run by default; passes with --allow-simulated.
    rc_goal_unmet = cli_main([
        "goal", "verify", "run-cli-01",
        "--check-cmd", f"{sys.executable} -c pass",
        "--max-iter", "1",
        "--db", str(db_path),
        "--json",
    ])
    assert rc_goal_unmet == 1
    goal_unmet = json.loads(capsys.readouterr().out)
    assert goal_unmet["met"] is False

    rc_goal_ok = cli_main([
        "goal", "verify", "run-cli-01",
        "--check-cmd", f"{sys.executable} -c pass",
        "--max-iter", "2",
        "--allow-simulated",
        "--db", str(db_path),
        "--json",
    ])
    assert rc_goal_ok == 0
    goal_ok = json.loads(capsys.readouterr().out)
    assert goal_ok["met"] is True
    assert goal_ok["evidence_id"].startswith("ev_")
    assert any(
        p["kind"] == "command_exit_zero" and p["passed"] for p in goal_ok["predicate_results"]
    )

    rc_goal_fail = cli_main([
        "goal", "verify", "run-cli-01",
        "--check-cmd", f"{sys.executable} -c 'raise SystemExit(1)'",
        "--max-iter", "1",
        "--allow-simulated",
        "--db", str(db_path),
        "--json",
    ])
    assert rc_goal_fail == 1
    goal_fail = json.loads(capsys.readouterr().out)
    assert goal_fail["met"] is False
    assert goal_fail["predicate_results"][-1]["verdict"] == ValidationVerdict.FAIL.value

    # 6. CLI cold-start isolation check: `rdk run` & `rdk goal` keep heavy modules unloaded.
    for sub in ("run", "goal"):
        t0 = time.perf_counter()
        proc = subprocess.run(
            [
                sys.executable, "-c",
                "import sys; from raildeck.surfaces.cli.app import build_parser; "
                "p = build_parser(); "
                "assert 'raildeck.runtime' not in sys.modules; "
                "assert 'pydantic' not in sys.modules; "
                f"assert {sub!r} in p._subparsers._group_actions[0].choices",
            ],
            capture_output=True, text=True, check=False,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        assert proc.returncode == 0, proc.stderr
        assert elapsed_ms < 500.0


@pytest.mark.integration
async def test_wave_c2_checkpoints_safe_llm_typed_resume_validator_and_transitive_recovery(
    tmp_path: Path,
) -> None:
    from raildeck.contracts import (
        AgentRole,
        EvidenceAuthority,
        EvidenceRecord,
        Run,
        Task,
        utc_now,
    )
    from raildeck.runtime.checkpoints.graph import CheckpointGraph
    from raildeck.runtime.loop._pipeline_helpers import (
        CommandCheckOptions,
        _detect_stage_command_checks,
    )
    from raildeck.runtime.loop.validator_registry import StageValidationInput, StageValidatorRunner

    ws = tmp_path / "ws-c2"
    ws.mkdir()
    (ws / "pyproject.toml").write_text("[project]\nname='demo'\n[tool.pytest]\n", encoding="utf-8")
    (ws / "app.py").write_text("print('hi')\n", encoding="utf-8")
    db_path = tmp_path / "state-c2" / "kernel.sqlite3"

    # 1. Safe --mode llm default returns {} unless allow_host_test_commands or docker_configured.
    assert _detect_stage_command_checks(ws, CommandCheckOptions(mode="llm")) == {}
    assert _detect_stage_command_checks(
        ws, CommandCheckOptions(mode="llm", docker_configured=True)
    )

    # 2. Automatic stage-boundary CoW checkpoints + checkpoint.recorded outbox events.
    with PipelineDriver(db_path) as driver:
        out = await driver.start_run(
            PipelineRunSpec(
                objective="Verify CoW stage checkpoints",
                workspace_root=ws,
                run_id="run-c2-cp",
                express=True,
                mode="dry-run",
            )
        )
        assert out.state is TaskState.SUCCEEDED
        cp_events = [
            e for e in driver.outbox.list_events("run-c2-cp", after_seq=0)
            if e.event_type == "checkpoint.recorded"
        ]
        assert len(cp_events) == 7
        with CheckpointGraph(db_path.parent) as graph:
            nodes = graph.list_timeline("run-c2-cp")
            assert len(nodes) == 7
            assert all(graph.inspect_checkpoint(n.checkpoint_id).verified for n in nodes)

        # 3. Non-tautological & run-scoped StageValidatorRunner._check_evidence.
        ev = driver.evidence_store
        other_run_ev = ev.put_record(
            EvidenceRecord(
                subject={"run_id": "other-run", "stage": "07-code"},
                provider="test",
                predicate_type="raildeck.stage_output.v1",
                operation="stage:07-code",
                normalized_result={"summary": "from wrong run"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-c2-cp",
        ).evidence_id
        failed_val_ev = ev.put_record(
            EvidenceRecord(
                subject={"run_id": "run-c2-cp", "stage": "07-code"},
                provider="validator.07-code",
                predicate_type="raildeck.validation.v1",
                operation="pytest",
                normalized_result={"verdict": "fail"},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-c2-cp",
        ).evidence_id
        empty_att_ev = ev.put_record(
            EvidenceRecord(
                subject={"run_id": "run-c2-cp", "task_id": "t1", "attempt_id": "a1"},
                provider="raildeck.runtime.worker",
                predicate_type="raildeck.worker_attempt.v1",
                operation="execute_task",
                normalized_result={"summary": "empty", "output": {}},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id="run-c2-cp",
        ).evidence_id

        svr = StageValidatorRunner(evidence_store=ev)
        r_wrong = await svr.validate(
            StageValidationInput(
                "run-c2-cp", "t1", "07-code",
                {"summary": "ok", "evidence_refs": [other_run_ev]}, ws,
            )
        )
        assert r_wrong.verdict is ValidationVerdict.FAIL
        assert any("evidence_run_mismatch" in i for i in r_wrong.issues)

        r_failv = await svr.validate(
            StageValidationInput(
                "run-c2-cp", "t1", "07-code",
                {"summary": "ok", "evidence_refs": [failed_val_ev]}, ws,
            )
        )
        assert r_failv.verdict is ValidationVerdict.FAIL
        assert any("evidence_validation_failed" in i for i in r_failv.issues)

        r_taut = await svr.validate(
            StageValidationInput(
                "run-c2-cp", "t1", "07-code",
                {"summary": "ok", "evidence_refs": [empty_att_ev]}, ws,
            )
        )
        assert r_taut.verdict is ValidationVerdict.FAIL
        assert any("tautological_evidence" in i for i in r_taut.issues)

        # 4. Typed suspension_kind resume & transitive blocked_ids in plan_recovery.
        driver.task_store.create_run(
            Run(run_id="run-c2-dag", workspace_root=str(ws), spec_digest="b" * 64)
        )
        driver.task_store.create_tasks((
            Task(task_id="c2_a", run_id="run-c2-dag", stage="01-transcript",
                 role=AgentRole.BUILDER, title="A"),
            Task(task_id="c2_b", run_id="run-c2-dag", stage="02-requirements",
                 role=AgentRole.BUILDER, title="B", depends_on=("c2_a",)),
            Task(task_id="c2_c", run_id="run-c2-dag", stage="04-planning",
                 role=AgentRole.BUILDER, title="C", depends_on=("c2_b",)),
            Task(task_id="c2_d", run_id="run-c2-dag", stage="00-environment",
                 role=AgentRole.BUILDER, title="D"),
        ))
        leased_a = driver.task_store.lease_task("c2_a", "worker-c2")
        driver.task_store.suspend_for_input(
            leased_a.task_id, "paused by manager",
            suspension_kind="manager_pause", allow_admin_override=True,
        )
        orch = driver._build_orch(ws, ResumeRunOptions(mode="dry-run"))
        assert orch.resume_unblocked_stages("run-c2-dag") == []
        assert driver.task_store.get_task("c2_a").state is TaskState.INPUT_REQUIRED

        plan = driver.recovery.plan_recovery("run-c2-dag")
        assert set(plan.blocked_tasks) == {"c2_a", "c2_b", "c2_c"}
        assert plan.resumable_tasks == ("c2_d",)
