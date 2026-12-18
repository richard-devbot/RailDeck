"""Phase 11 Live E2E verification: Self-Hardening Loop Engineering & `rdk run` / `rdk goal`."""

from __future__ import annotations

import json
import os
import statistics
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    DecisionQuestion,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.approvals import (
    ApprovalStore,
    PrincipalAuthError,
    PrincipalCreate,
    SeparationOfDutiesError,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.metering import MeteringLedger
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore, OkfKnowledgeStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.playbooks.loader import RubricAccessError
from raildeck.runtime.loop import (
    StageValidationInput,
    StageValidatorRunner,
    ValidatorRegistry,
    ValidatorSecurityError,
)
from raildeck.runtime.loop.retry_scheduler import (
    PipelineRecoveryManager,
    RetryAction,
    RetryPolicy,
    evaluate_retry_decision,
)
from raildeck.runtime.loop.self_harden import (
    ADVISORY_BANNER,
    SelfHardeningDeps,
    SelfHardeningLoop,
    approve_policy_proposal,
    get_proposal,
)
from raildeck.runtime.redteam.probes import RedTeamFinding
from raildeck.runtime.stages.env_adopt import scan_setup_needs, validate_integrations_config

_RAILD_ROOT = Path(__file__).resolve().parents[3]
_SRC_DIR = _RAILD_ROOT / "src"


def _run_rdk(
    *argv: str,
    cwd: Path,
    strip_env_keys: tuple[str, ...] = (),
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    for key in strip_env_keys:
        env.pop(key, None)
    existing_pp = env.get("PYTHONPATH", "")
    env["PYTHONPATH"] = f"{_SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else str(_SRC_DIR)
    import raildeck.kernel._system_pin as sp

    if sp._SYSTEM_PIN_PATH is not None:
        bootstrap = (
            "import sys; from pathlib import Path; "
            "import raildeck.kernel._system_pin as sp; "
            f"sp._SYSTEM_PIN_PATH = Path({str(sp._SYSTEM_PIN_PATH)!r}); "
            "sp._REQUIRE_ROOT_PIN_OWNER = False; "
            "from raildeck.surfaces.cli.app import main; sys.exit(main(sys.argv[1:]))"
        )
        cmd = [sys.executable, "-c", bootstrap, *argv]
    else:
        cmd = [sys.executable, "-m", "raildeck.surfaces.cli.app", *argv]
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


class _NoReadEnv(Mapping[str, str]):
    """Presence-only mapping that fails if any secret value is read."""

    def __init__(self, keys: set[str]) -> None:
        self._keys = frozenset(keys)

    def __contains__(self, key: object) -> bool:
        return key in self._keys

    def __getitem__(self, key: str) -> str:
        raise AssertionError(f"Must not read env value for {key}")

    def __iter__(self) -> Iterator[str]:
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)


def _assert_pre_resume_state_and_answer(db_path: Path, run_id: str) -> None:
    """Verify 6 sealed Maker/Checker records, honest metering, recovery plan, then unblock."""
    with KernelDatabase(db_path) as db:
        ev_store = EvidenceStore(db_path.parent / "evidence", db=db)
        decisions = DecisionQueueStore(db, OutboxStore(db))
        events = MeteringLedger(db).list_events(run_id=run_id, limit=100)
        assert len(events) == 6
        assert all(e.cost_usd is None for e in events)

        rows = db.query_all(
            "SELECT evidence_id FROM evidence_index WHERE run_id = ? AND kind = 'record'",
            (run_id,),
        )
        recs = [ev_store.get_record(str(r["evidence_id"])) for r in rows]
        vals = [r for r in recs if r.predicate_type == "raildeck.stage_validation.v1"]
        assert len(vals) == 6
        assert all(r.normalized_result["verdict"] == ValidationVerdict.PASS.value for r in vals)
        assert all(
            str(r.normalized_result["rubric_uri"]).startswith("raildeck://playbook/rubric/")
            for r in vals
        )

        recovery = PipelineRecoveryManager(db)
        plan = recovery.plan_recovery(run_id)
        assert len(plan.completed_tasks) == 6
        assert plan.blocked_tasks == ("10-summary",)

        now = utc_now()
        sched = recovery.create_schedule(
            "p11-live-watch",
            interval_seconds=600,
            run_id=run_id,
            next_run_at=now - timedelta(minutes=2),
        )
        assert [s.schedule_id for s in recovery.due_missed_schedules(now, mark_fired=True)] == [
            sched.schedule_id
        ]
        assert recovery.due_missed_schedules(now) == []

        open_qs = decisions.list_questions(run_id, only_open=True)
        assert len(open_qs) == 1
        assert open_qs[0].stage == "10-summary"
        decisions.answer(
            open_qs[0].question_id,
            answer="RDK_SLACK_WEBHOOK configured in .env",
            answered_by="human-operator",
        )


def _assert_goal_sealed_and_emitted(db_path: Path, run_id: str, goal_data: dict[str, Any]) -> None:
    """Confirm sealed `raildeck.goal_verification.v1` record and `goal.verified` outbox event."""
    with KernelDatabase(db_path) as db:
        ev_store = EvidenceStore(db_path.parent / "evidence", db=db)
        goal_rec = ev_store.get_record(str(goal_data["evidence_id"]))
        assert goal_rec.predicate_type == "raildeck.goal_verification.v1"
        assert goal_rec.normalized_result["receipt_sha256"] == goal_data["receipt_sha256"]
        outbox_evts = OutboxStore(db).list_events(run_id, after_seq=0)
        assert any(e.event_type == "goal.verified" for e in outbox_evts)


@pytest.mark.live
def test_phase11_live_full_loop_cli_intake_resume_goal_and_metering(tmp_path: Path) -> None:
    """Prove full CLI E2E: intake -> Maker/Checker -> recovery/resume -> /goal -> metering."""
    ws = tmp_path / "app"
    cfg_dir = ws / ".raildeck"
    cfg_dir.mkdir(parents=True)
    db_path = tmp_path / "state" / "kernel.sqlite3"

    # 1. Credential-shaped key in integrations.json must fail-fast before persisting any run.
    (cfg_dir / "integrations.json").write_text(
        json.dumps({"ticketing": {"provider": "jira", "api_token": "leaked-secret"}}),
        encoding="utf-8",
    )
    bad = _run_rdk(
        "run", "start", "--objective", "Bad cred", "--express", "--mode", "dry-run",
        "--run-id", "run-bad-cred", "--workspace", str(ws), "--db", str(db_path), "--json",
        cwd=ws,
    )
    assert bad.returncode == 1
    assert json.loads(bad.stdout)["ok"] is False

    # 2. Valid integrations.json with unsatisfied Slack blocks ONLY 10-summary; env never read.
    (cfg_dir / "integrations.json").write_text(
        json.dumps(
            {"ticketing": {"provider": "file-based"}, "notifications": {"channel": "slack"}}
        ),
        encoding="utf-8",
    )
    needs = scan_setup_needs(ws, env=_NoReadEnv(set()))
    assert any(
        n.platform == "slack" and n.consumer_stage == "10-summary" and not n.satisfied
        for n in needs
    )

    start = _run_rdk(
        "run", "start", "--objective", "Phase 11 live E2E", "--profile", "lean-mvp",
        "--express", "--mode", "dry-run", "--run-id", "run-p11-live",
        "--workspace", str(ws), "--db", str(db_path), "--json",
        cwd=ws, strip_env_keys=("RDK_SLACK_WEBHOOK",),
    )
    assert start.returncode == 0, start.stderr
    s_data: dict[str, Any] = json.loads(start.stdout)
    assert s_data["state"] == TaskState.INPUT_REQUIRED.value
    assert s_data["suspended_tasks"] == ["10-summary"]
    assert s_data["metering_event_count"] == 6
    assert s_data["usage"]["unpriced_events"] == 6
    assert Decimal(str(s_data["usage"]["total_cost_usd"])) == Decimal("0")

    _assert_pre_resume_state_and_answer(db_path, "run-p11-live")

    # 3. `rdk run resume` skips the 6 SUCCEEDED stages, completes 10-summary, & runs self-harden.
    resume = _run_rdk(
        "run", "resume", "run-p11-live", "--mode", "dry-run", "--self-harden",
        "--workspace", str(ws), "--db", str(db_path), "--json",
        cwd=ws,
    )
    assert resume.returncode == 0, resume.stderr
    r_data: dict[str, Any] = json.loads(resume.stdout)
    assert r_data["state"] == TaskState.SUCCEEDED.value
    assert len(r_data["recovery_plan"]["completed_tasks"]) == 6
    assert r_data["metering_event_count"] == 1
    assert r_data["usage"]["total_events"] == 7
    assert r_data["usage"]["unpriced_events"] == 7
    assert r_data["self_hardening"]["auto_enforced"] is False

    # 4. `rdk goal verify` rejects dry-run by default; --allow-simulated emits goal.verified.
    goal_default = _run_rdk(
        "goal", "verify", "run-p11-live", "--check-cmd", f"{sys.executable} -c pass",
        "--max-iter", "1", "--workspace", str(ws), "--db", str(db_path), "--json",
        cwd=ws,
    )
    assert goal_default.returncode == 1
    assert json.loads(goal_default.stdout)["met"] is False

    goal = _run_rdk(
        "goal", "verify", "run-p11-live", "--check-cmd", f"{sys.executable} -c pass",
        "--max-iter", "2", "--allow-simulated", "--workspace", str(ws), "--db", str(db_path),
        "--json",
        cwd=ws,
    )
    assert goal.returncode == 0, goal.stderr
    g_data: dict[str, Any] = json.loads(goal.stdout)
    assert g_data["ok"] is True and g_data["met"] is True
    assert len(g_data["receipt_sha256"]) == 64
    _assert_goal_sealed_and_emitted(db_path, "run-p11-live", g_data)


@pytest.mark.live
async def test_phase11_live_validator_and_retry_security_invariants(tmp_path: Path) -> None:
    """Prove ValidatorRegistry read_only=True, #483 rubric guard, fail-closed digest, & retry."""
    ws = tmp_path / "val-ws"
    reg_file = ws / ".raildeck" / "validators" / "registry.json"
    reg_file.parent.mkdir(parents=True)

    reg_file.write_text(json.dumps({"07-code": {"read_only": False}}), encoding="utf-8")
    with pytest.raises(ValidatorSecurityError):
        ValidatorRegistry.from_workspace(ws)

    reg_file.write_text(
        json.dumps({"07-code": {"output_contract_fields": [], "required_checks": []}}),
        encoding="utf-8",
    )
    reg = ValidatorRegistry.from_workspace(ws)
    assert reg.get("07-code").read_only is True
    assert len(reg.get("07-code").output_contract_fields) >= 2

    with KernelDatabase(tmp_path / "val.sqlite3") as db:
        ev_store = EvidenceStore(tmp_path / "val-ev", db=db)
        runner = StageValidatorRunner(reg, evidence_store=ev_store)
        with pytest.raises(RubricAccessError):
            await runner.validate(
                StageValidationInput(
                    "run-v", "t-v", "07-code",
                    {"summary": "ok", "artifact_digest": "bogus"}, caller_role="builder",
                )
            )
        bogus = await runner.validate(
            StageValidationInput(
                "run-v", "t-v", "07-code", {"summary": "ok", "artifact_digest": "bogus"}
            )
        )
        assert bogus.verdict is ValidationVerdict.FAIL
        assert "unverified_evidence_digest" in bogus.issues

    policy = RetryPolicy(max_infra_retries=3, base_delay_s=2.0, max_delay_s=60.0)
    assert policy.decide(TimeoutError("blip"), attempt=1).action is RetryAction.RETRY
    for non_retryable in ("NEEDS_CONTEXT", "INPUT_REQUIRED", "BLOCKED_POLICY"):
        dec = evaluate_retry_decision(non_retryable, attempt=1, policy=policy)
        assert dec.should_retry is False and dec.action is RetryAction.ESCALATE_HUMAN

    with pytest.raises(ValueError):
        validate_integrations_config({"notifications": {"channel": "slack", "secret_url": "x"}})


@pytest.mark.live
def test_phase11_live_self_hardening_okf_and_human_gated_cedar_proposals(tmp_path: Path) -> None:
    """Prove SelfHardeningLoop emits advisory OKF + status='proposed' Cedar ONLY (0 auto-rules)."""
    db = KernelDatabase(tmp_path / "sh.sqlite3")
    ev_store = EvidenceStore(tmp_path / "sh-ev", db=db)
    okf = OkfKnowledgeStore(tmp_path / "sh-okf.sqlite3")
    rules = CrystallizedRuleStore(tmp_path / "sh-rules.sqlite3")
    with db, okf, rules:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        decisions = DecisionQueueStore(db, outbox)
        tasks.create_run(
            Run(
                run_id="run-sh", workspace_root=str(tmp_path),
                spec_digest="b" * 64, stage="07-code",
            )
        )
        task = tasks.create_task(
            Task(
                task_id="run-sh:07-code", run_id="run-sh", stage="07-code",
                role=AgentRole.BUILDER, title="Code", max_content_attempts=3,
            )
        )
        for idx in (1, 2):
            leased = tasks.lease_task(task.task_id, f"worker-{idx}")
            tasks.transition_task(
                task.task_id,
                TaskState.RUNNING,
                fence=LeaseFence(f"worker-{idx}", leased.fencing_epoch),
            )
            tasks.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id=f"att-sh-{idx}", task_id=task.task_id, run_id="run-sh",
                        fencing_epoch=leased.fencing_epoch, verdict=ValidationVerdict.FAIL,
                        failure_signature="ruff:S603",
                    ),
                    lease_owner=f"worker-{idx}",
                )
            )
        decisions.ask(
            DecisionQuestion(
                question_id="q-sh-1", run_id="run-sh", stage="07-code",
                asked_by="04-planning", question="Confirm sandbox policy", blocking=True,
            )
        )
        rt = RedTeamFinding(
            probe_id="policy_bypass.write_secret", severity="high",
            title="Attempted secret write", reproducer="ToolAction(tool_name='fs.write')",
            evidence_id="ev_rt_p11",
        )
        report = SelfHardeningLoop(
            SelfHardeningDeps(db, ev_store, okf, outbox, decisions)
        ).run("run-sh", redteam_findings=(rt,))

        assert report.auto_enforced is False
        assert len(report.lessons_recorded) >= 3
        assert all(e.advisory_only and ADVISORY_BANNER in e.body for e in report.lessons_recorded)
        assert len(report.policy_proposals) >= 2
        assert all(
            p.status == "proposed" and p.requires_human_approval is True
            for p in report.policy_proposals
        )
        assert rules.list_rules() == []

        approvals = ApprovalStore(db, outbox=outbox)
        approvals.register_principal(
            PrincipalCreate("security-lead@org.io", "Security Lead", ("reviewer",), "lead-secret")
        )
        approvals.register_principal(
            PrincipalCreate("worker-1", "Builder Worker", ("reviewer",), "worker-secret")
        )
        target_prop = report.policy_proposals[0]
        with pytest.raises(PrincipalAuthError, match="accountable human"):
            approve_policy_proposal(
                target_prop,
                approval_store=approvals,
                principal_id="11-feedback-loop",
                secret="any",
                rule_store=rules,
            )
        with pytest.raises(PrincipalAuthError, match="Authentication failed"):
            approve_policy_proposal(
                target_prop,
                approval_store=approvals,
                principal_id="security-lead@org.io",
                secret="wrong-secret",
                rule_store=rules,
            )
        with pytest.raises(SeparationOfDutiesError, match="cannot self-approve"):
            approve_policy_proposal(
                target_prop,
                approval_store=approvals,
                principal_id="worker-1",
                secret="worker-secret",
                rule_store=rules,
            )
        promoted = approve_policy_proposal(
            target_prop,
            approval_store=approvals,
            principal_id="security-lead@org.io",
            secret="lead-secret",
            rule_store=rules,
        )
        assert promoted.approved_by == "security-lead@org.io"
        assert len(rules.list_rules()) == 1
        assert get_proposal(db, target_prop.proposal_id).status == "approved"


@pytest.mark.live
def test_phase11_live_cli_cold_start_latency_under_150ms(tmp_path: Path) -> None:
    """Measure real subprocess cold-start latency for `rdk --version`, `rdk run/goal --help`."""
    for argv in (("--version",), ("run", "--help"), ("goal", "--help")):
        timings_ms: list[float] = []
        for _ in range(5):
            t0 = time.perf_counter()
            proc = _run_rdk(*argv, cwd=tmp_path)
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert proc.returncode == 0, proc.stderr
            timings_ms.append(elapsed_ms)
        median_ms = statistics.median(timings_ms)
        assert median_ms < 150.0, f"rdk {' '.join(argv)} median {median_ms:.1f} ms >= 150 ms"
