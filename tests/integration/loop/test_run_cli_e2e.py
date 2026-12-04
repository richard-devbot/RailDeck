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

    def __init__(self) -> None:
        self.calls: int = 0
        self.prompts: list[str] = []

    async def complete(self, request: LlmRequest) -> LlmResponse:
        self.calls += 1
        if request.messages:
            self.prompts.append(request.messages[0].content)
        if self.calls == 1:
            raise LlmTransportError("Service temporarily unavailable", status_code=503)
        return LlmResponse(
            content=f"Completed via fake LLM (call #{self.calls})",
            input_tokens=120,
            output_tokens=45,
            cost_usd=Decimal("0.0042"),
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
            return StepResult(summary=f"Resumed {ctx.task.stage}", succeeded=True)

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


@pytest.mark.integration
async def test_pipeline_driver_external_llm_modes_and_retry_policy(tmp_path: Path) -> None:
    ws = tmp_path / "ws-modes"
    ws.mkdir()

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

    # 2. Mode A ("external") with submission_provider completes cleanly.
    def _provider(assignment: dict[str, Any]) -> ExternalHarnessSubmission:
        return ExternalHarnessSubmission(
            assignment_id=str(assignment["assignment_id"]),
            harness_id="antigravity",
            summary=f"Harness completed {assignment['stage']}",
            succeeded=True,
            input_tokens=50,
            output_tokens=20,
            cost_usd=None,
        )

    with PipelineDriver(tmp_path / "ext-ok" / "kernel.sqlite3") as driver:
        ext_ok = await driver.start_run(
            PipelineRunSpec(
                objective="External harness submission run",
                workspace_root=ws,
                run_id="run-ext-ok",
                express=True,
                mode="external",
                submission_provider=_provider,
            )
        )
        assert ext_ok.state is TaskState.SUCCEEDED
        assert ext_ok.usage_summary.total_events == 7
        assert ext_ok.usage_summary.total_input_tokens == 350
        assert ext_ok.usage_summary.unpriced_events == 7

    # 3. Mode B ("llm") retries transient 503 via RetryPolicy & meters priced tokens.
    transport = _FlakyThenOkLlmTransport()
    with PipelineDriver(tmp_path / "llm-ok" / "kernel.sqlite3") as driver:
        llm_out = await driver.start_run(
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
