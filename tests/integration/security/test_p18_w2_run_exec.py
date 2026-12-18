"""Phase 18 Wave 2A: P1 Issue #4 tests — honest dry-run SoD, external handoff UX, llm scope."""

from __future__ import annotations

import json
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    EvidenceAuthority,
    EvidenceRecord,
    GatePolicy,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.runtime.executors import LlmExecutorConfig, LlmRequest, LlmResponse, LlmToolCall
from raildeck.runtime.loop.goal_verifier import GoalPredicate, GoalSpec, GoalVerifier
from raildeck.runtime.loop.pipeline_driver import (
    PipelineDriver,
    PipelineRunSpec,
    ResumeRunOptions,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.cli.run_cmd import _print_outcome_lines


class _StubLlmTransport:
    """Deterministic stub transport for verifying `--mode llm` read-only tool scope."""

    def __init__(self, workspace: Path | None = None) -> None:
        self._workspace = workspace

    async def complete(self, request: LlmRequest) -> LlmResponse:
        if not any(m.role == "tool" for m in request.messages):
            read_target = "README.md"
            is_code = any("07-code" in m.content for m in request.messages)
            if self._workspace is not None and is_code:
                (self._workspace / "stub_delta.py").write_text("STUB = True\n", encoding="utf-8")
                read_target = "stub_delta.py"
            return LlmResponse(
                content="Reading workspace README",
                tool_calls=(LlmToolCall("call_ro_1", "fs.read", {"path": read_target}),),
                input_tokens=20,
                output_tokens=5,
                cost_usd=Decimal("0.0005"),
            )
        return LlmResponse(
            content="Read-only analysis complete",
            input_tokens=20,
            output_tokens=10,
            cost_usd=Decimal("0.0005"),
        )


def _seed_human_approved_run(db_path: Path, ws: Path, run_id: str) -> None:
    """Create a real non-dry-run completed run with distinct human G2/G3 approvals."""
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(db_path.parent / "evidence", db=db)

        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(ws.resolve()),
                spec_digest="a" * 64,
                stage="07-code",
            )
        )
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="run.mode_selected",
                actor="pipeline-driver",
                payload={"mode": "external"},
            )
        )
        task = tasks.create_task(
            Task(
                task_id=f"{run_id}:07-code",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Implement feature",
            )
        )
        leased = tasks.lease_task(task.task_id, "builder-pat")
        fence = LeaseFence("builder-pat", leased.fencing_epoch)
        tasks.transition_task(task.task_id, TaskState.RUNNING, fence=fence)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"att-{run_id}-07",
                    task_id=task.task_id,
                    run_id=run_id,
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="builder-pat",
            )
        )

        evidence.put_record(
            EvidenceRecord(
                subject={"run_id": run_id, "stage": "07-code"},
                provider="raildeck.runtime.loop.stage_validator",
                predicate_type="raildeck.stage_validation.v1",
                operation="stage.validate",
                parameters={"stage": "07-code"},
                normalized_result={"verdict": ValidationVerdict.PASS.value},
                authority=EvidenceAuthority.CONTROLLED_REPLAY,
                recorded_at=utc_now(),
            ),
            run_id=run_id,
        )

        approvals.register_principal(PrincipalCreate("alice-rev", "Alice", ("reviewer",), "sec-a"))
        approvals.register_principal(PrincipalCreate("bob-rel", "Bob", ("release",), "sec-b"))
        digest = "sha256:" + "c" * 64
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",)
                ),
                principal_id="alice-rev",
                secret="sec-a",
                role="reviewer",
                artifact_digest=digest,
                builder_principal_id="builder-pat",
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="09-deployment",
                    required_roles=("release",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="bob-rel",
                secret="sec-b",
                role="release",
                artifact_digest=digest,
                builder_principal_id="builder-pat",
            )
        )


@pytest.mark.integration
def test_dry_run_goal_verify_fails_sod_by_default_and_passes_with_allow_simulated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()
    db_path = tmp_path / "state" / "kernel.sqlite3"

    rc_start = cli_main([
        "run", "start",
        "--objective", "Dry-run SoD honesty check",
        "--express",
        "--mode", "dry-run",
        "--run-id", "v1",
        "--workspace", str(ws),
        "--db", str(db_path),
    ])
    assert rc_start == 0
    _ = capsys.readouterr()

    # 1. Default `rdk goal verify v1` MUST exit 1 ([UNMET], [FAIL] sod_clean).
    rc_default = cli_main([
        "goal", "verify", "v1",
        "--max-iter", "1",
        "--db", str(db_path),
    ])
    out_default = capsys.readouterr().out
    assert rc_default == 1
    assert "[UNMET]" in out_default
    assert "[FAIL] sod_clean:" in out_default
    assert "Simulated dry-run approvals (dryrun-*)" in out_default
    assert "--allow-simulated" in out_default

    # Also check JSON output carries simulated=True metric and verdict=fail.
    rc_default_json = cli_main([
        "goal", "verify", "v1",
        "--max-iter", "1",
        "--db", str(db_path),
        "--json",
    ])
    assert rc_default_json == 1
    data_default = json.loads(capsys.readouterr().out)
    assert data_default["met"] is False
    sod_default = next(
        p for p in data_default["predicate_results"] if p["predicate"] == "sod_clean"
    )
    assert sod_default["passed"] is False
    assert sod_default["verdict"] == ValidationVerdict.FAIL.value
    assert sod_default["metrics"]["simulated"] is True

    # 2. `rdk goal verify v1 --allow-simulated` exits 0 ([MET]) with explicit Simulated wording.
    rc_allow = cli_main([
        "goal", "verify", "v1",
        "--allow-simulated",
        "--max-iter", "1",
        "--db", str(db_path),
    ])
    out_allow = capsys.readouterr().out
    assert rc_allow == 0
    assert "[MET]" in out_allow
    assert "[PASS] sod_clean: Simulated dry-run SoD (not human-approved)" in out_allow

    rc_allow_json = cli_main([
        "goal", "verify", "v1",
        "--allow-simulated",
        "--max-iter", "1",
        "--db", str(db_path),
        "--json",
    ])
    assert rc_allow_json == 0
    data_allow = json.loads(capsys.readouterr().out)
    assert data_allow["met"] is True
    sod_allow = next(p for p in data_allow["predicate_results"] if p["predicate"] == "sod_clean")
    assert sod_allow["passed"] is True
    assert "Simulated" in sod_allow["detail"]
    assert sod_allow["metrics"]["simulated"] is True


@pytest.mark.integration
def test_human_approved_run_passes_goal_verify_without_allow_simulated(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "human-ws"
    ws.mkdir()
    db_path = tmp_path / "human-state" / "kernel.sqlite3"
    _seed_human_approved_run(db_path, ws, "run-human-1")

    rc = cli_main([
        "goal", "verify", "run-human-1",
        "--max-iter", "1",
        "--db", str(db_path),
        "--json",
    ])
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["met"] is True
    sod = next(p for p in data["predicate_results"] if p["predicate"] == "sod_clean")
    assert sod["passed"] is True
    assert sod["detail"] == "Separation of Duties clean"
    assert sod["metrics"]["simulated"] is False


@pytest.mark.integration
async def test_goal_verifier_detects_dryrun_mode_even_without_approvals_and_case_insensitive_ids(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "edge.sqlite3"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(tmp_path / "ev", db=db)

        # Case 1: run.mode_selected == "dry-run" with zero approvals still flagged simulated.
        tasks.create_run(
            Run(
                run_id="run-mode-only",
                workspace_root=str(tmp_path),
                spec_digest="1" * 64,
                stage="00-environment",
            )
        )
        outbox.append(
            OutboxEventInput(
                "run-mode-only",
                "run.mode_selected",
                "pipeline-driver",
                payload={"mode": "dry-run"},
            )
        )
        gv = GoalVerifier(db, evidence, outbox=outbox)
        r1 = await gv.verify_once(GoalSpec("g1", "run-mode-only", (GoalPredicate.sod_clean(),)))
        assert r1.met is False
        assert r1.predicate_results[0].metrics["simulated"] is True

        # Case 2: uppercase DRYRUN-* approver without run.mode_selected is also flagged.
        tasks.create_run(
            Run(
                run_id="run-case-id",
                workspace_root=str(tmp_path),
                spec_digest="2" * 64,
                stage="08-testing",
            )
        )
        approvals.register_principal(
            PrincipalCreate("DRYRUN-Reviewer-1", "Dry", ("reviewer",), "s")
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-case-id",
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",)
                ),
                principal_id="DRYRUN-Reviewer-1",
                secret="s",
                role="reviewer",
                artifact_digest="sha256:abc",
                verdict=ValidationVerdict.PASS,
            )
        )
        r2 = await gv.verify_once(GoalSpec("g2", "run-case-id", (GoalPredicate.sod_clean(),)))
        assert r2.met is False
        assert r2.predicate_results[0].metrics["simulated"] is True


@pytest.mark.integration
def test_external_mode_suspension_emits_actionable_next_step_text_and_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "ext-ws"
    ws.mkdir()
    db_path = tmp_path / "ext-state" / "kernel.sqlite3"

    # Default `--mode external` on `rdk run start` (text output).
    rc_start = cli_main([
        "run", "start",
        "--objective", "External harness handoff UX check",
        "--express",
        "--run-id", "run-ext-ux",
        "--workspace", str(ws),
        "--db", str(db_path),
    ])
    assert rc_start == 0
    start_text = capsys.readouterr().out
    assert "state=input_required mode=external" in start_text
    assert "next:" in start_text
    assert "inbox_send" in start_text
    assert "harness_submission" in start_text
    assert "rdk run resume run-ext-ux" in start_text
    assert "--mode dry-run" in start_text

    # `rdk run resume` still suspended in external mode emits `next_action` in JSON.
    rc_resume = cli_main([
        "run", "resume", "run-ext-ux",
        "--workspace", str(ws),
        "--db", str(db_path),
        "--json",
    ])
    assert rc_resume == 0
    resume_data = json.loads(capsys.readouterr().out)
    assert resume_data["state"] == "input_required"
    assert resume_data["mode"] == "external"
    assert "inbox_send" in resume_data["next_action"]
    assert "rdk run resume run-ext-ux" in resume_data["next_action"]


@pytest.mark.integration
async def test_llm_mode_surfaces_read_only_tool_scope_and_mode_help_clarity(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    ws = tmp_path / "llm-ws"
    ws.mkdir()
    (ws / "README.md").write_text("# LLM scope workspace\n", encoding="utf-8")
    db_path = tmp_path / "llm-state" / "kernel.sqlite3"

    with PipelineDriver(db_path) as driver:
        suspended = await driver.start_run(
            PipelineRunSpec(
                objective="Read-only LLM scope verification",
                workspace_root=ws,
                run_id="run-llm-scope",
                express=True,
                mode="llm",
                llm_transport=_StubLlmTransport(ws),
                llm_config=LlmExecutorConfig(model="stub-model", max_infra_retries=0),
            )
        )
        # 09-deployment fails closed awaiting distinct human G2+G3 approvals in --mode llm.
        assert suspended.state is TaskState.INPUT_REQUIRED
        tasks = TaskStore(driver.db)
        approvals = ApprovalStore(driver.db)
        dep_task = next(
            t for t in tasks.list_tasks("run-llm-scope") if t.stage == "09-deployment"
        )
        assert dep_task.suspension_kind == "approval_gate"

        approvals.register_principal(
            PrincipalCreate("rev-llm", "Rev LLM", ("reviewer",), "sec-rev")
        )
        approvals.register_principal(
            PrincipalCreate("rel-llm", "Rel LLM", ("releaser",), "sec-rel")
        )
        digest = "sha256:" + "e" * 64
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-llm-scope",
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",)
                ),
                principal_id="rev-llm",
                secret="sec-rev",
                role="reviewer",
                artifact_digest=digest,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-llm-scope",
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="09-deployment",
                    required_roles=("releaser",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="rel-llm",
                secret="sec-rel",
                role="releaser",
                artifact_digest=digest,
            )
        )
        outcome = await driver.resume_run(
            "run-llm-scope",
            ResumeRunOptions(
                mode="llm",
                llm_transport=_StubLlmTransport(ws),
                llm_config=LlmExecutorConfig(model="stub-model", max_infra_retries=0),
            ),
        )
        assert outcome.state is TaskState.SUCCEEDED
        payload = outcome.to_dict()
        assert payload["tool_scope"] == "read_only (fs.read)"
        assert "next_action" not in payload
        rendered = "\n".join(_print_outcome_lines(payload))
        assert "tool_scope: read_only (fs.read)" in rendered

    # Verify CLI `--mode` help text clarifies all three modes cleanly.
    with pytest.raises(SystemExit) as exc_info:
        cli_main(["run", "start", "--help"])
    assert exc_info.value.code == 0
    help_text = capsys.readouterr().out
    assert "fs.read" in help_text
    assert "host harness" in help_text
    assert "deterministic simulation" in help_text
