"""Phase 19 Wave C independent adversarial E2E verification suite.

Covers:
1. Full PipelineDriver run -> `rdk attest export` (persisted operator key) ->
   byte-identical `statementDigest` on re-export -> `rdk attest replay-verify --json`
   exits 0 with all 6 pillars True (`outbox_events_verified > 0`,
   `checkpoints_verified > 0`, `evidence_blobs_verified > 0`).
2. Full `raildeck.tool_call.v1` replay test (including `PolicyBroker.decide()` replay
   PASS and tamper FAIL when recorded `decision` or `policy_digest` is altered).
3. SQLite V3 trigger immutability (`UPDATE`/`DELETE` on append-only tables,
   `evidence_index` DELETE & visibility downgrade, `policy_proposals` DELETE,
   `runs` `ON DELETE RESTRICT`).
4. CoW checkpoint `chmod u+w` and content tamper detection by `replay_verify_bundle`
   and fail-closed `rdk replay inspect --file` (exit 1).
5. Fail-closed `09-deployment` across non-dry-run modes (`suspension_kind="approval_gate"`),
   `resume_unblocked_stages` refusal on non-`dor_blocked` suspensions, `GoalVerifier._eval_sod`
   rejection of 0 approvals / expired G2+G3 / inbox builder self-approval,
   `CircuitBreaker.hydrate` budget enforcement across pause/resume, and
   `SelfHardeningLoop` persisted `policy_proposals` + scrypt + SoD.
6. Arena diff-header spoofing (`+++ b/.git/hooks/pre-commit`) and symlink escapes rejected;
   prime-order Ed25519 and canonical base64url entitlements enforced.
"""

from __future__ import annotations

import json
import os
import sqlite3
from datetime import timedelta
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
    DecisionQuestion,
    EntitlementClaims,
    EvidenceAuthority,
    EvidenceRecord,
    GatePolicy,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    utc_now,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.governance.breakers import CircuitBreaker
from raildeck.kernel.approvals import (
    ApprovalRequest,
    ApprovalStore,
    PrincipalAuthError,
    PrincipalCreate,
    SeparationOfDutiesError,
)
from raildeck.kernel.attestation import build_flight_recorder_bundle
from raildeck.kernel.db import SCHEMA_VERSION, KernelDatabase, dt_to_iso
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.delivery import DeliveryBudgeter
from raildeck.kernel.ed25519 import (
    Ed25519KeyPair,
    load_or_create_operator_key,
    verify_signature,
)
from raildeck.kernel.entitlements import (
    issue_entitlement_token,
    verify_entitlement_token,
)
from raildeck.kernel.evidence import AccessScope, EvidenceStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore, OkfKnowledgeStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.runtime._diff_utils import parse_unified_diff_hunks, validate_safe_rel_path
from raildeck.runtime.checkpoints.graph import CheckpointGraph
from raildeck.runtime.dag_scheduler import DagScheduler, SchedulerDeps
from raildeck.runtime.executors import LlmExecutorConfig, LlmRequest, LlmResponse, LlmToolCall
from raildeck.runtime.loop.goal_verifier import GoalPredicate, GoalSpec, GoalVerifier
from raildeck.runtime.loop.pipeline_driver import PipelineDriver, PipelineRunSpec
from raildeck.runtime.loop.self_harden import (
    SelfHardeningDeps,
    SelfHardeningLoop,
    approve_policy_proposal,
    get_proposal,
    list_proposals,
)
from raildeck.runtime.mutation_oracle import _copy_isolated_workspace, parse_unified_diff_lines
from raildeck.runtime.replay_verifier import replay_verify_bundle
from raildeck.runtime.stages.context_packer import StageContextPacker
from raildeck.runtime.stages.orchestrator import OrchestratorDeps, SdlcStageOrchestrator
from raildeck.runtime.stages.release import ReleaseExecutor
from raildeck.runtime.validator import SubprocessValidatorBackend, ValidationRunner
from raildeck.runtime.worker import (
    StepResult,
    TaskWorker,
    WorkerDeps,
    WorkerStepContext,
)
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.integration

_ALL_SIX_PILLARS: tuple[str, ...] = (
    "dsse_signature",
    "outbox_chain",
    "evidence_integrity",
    "checkpoints",
    "policy_replay",
    "dag_verdict_sod",
)


class _StubLlmTransport:
    """Deterministic offline LLM transport stub for verifying `--mode llm` gates."""

    def __init__(self, workspace: Path | None = None) -> None:
        self._workspace = workspace

    async def complete(self, request: LlmRequest) -> LlmResponse:
        if not any(m.role == "tool" for m in request.messages):
            read_target = "main.py"
            is_code = any("07-code" in m.content for m in request.messages)
            if self._workspace is not None and is_code:
                delta = self._workspace / "wave_c_delta.py"
                delta.write_text("WAVE_C = True\n", encoding="utf-8")
                read_target = "wave_c_delta.py"
            return LlmResponse(
                content="Inspecting main.py",
                tool_calls=(LlmToolCall("call_wc_read", "fs.read", {"path": read_target}),),
                input_tokens=16,
                output_tokens=8,
                cost_usd=Decimal("0.0002"),
            )
        return LlmResponse(
            content="Stage analysis completed",
            input_tokens=16,
            output_tokens=8,
            cost_usd=Decimal("0.0003"),
        )


def _create_isolated_rdk_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    rdk_home = tmp_path / "rdk_home"
    rdk_home.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.delenv("RDK_OPERATOR_KEY_PATH", raising=False)
    return rdk_home


# ---------------------------------------------------------------------------
# 1. Full PipelineDriver -> rdk attest export (deterministic) -> 6-pillar CLI replay-verify
# ---------------------------------------------------------------------------


async def test_pipeline_driver_export_deterministic_and_6_pillar_replay_verify_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    rdk_home = _create_isolated_rdk_home(tmp_path, monkeypatch)
    ws = tmp_path / "workspace"
    ws.mkdir()
    (ws / "app.py").write_text("def greet() -> str:\n    return 'hello'\n", encoding="utf-8")

    state_dir = tmp_path / "state"
    db_path = state_dir / "kernel.sqlite3"
    evidence_dir = state_dir / "evidence"
    run_id = "run-wave-c-e2e"

    with PipelineDriver(db_path, evidence_dir=evidence_dir) as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Wave C full pipeline replay verification",
                workspace_root=ws,
                run_id=run_id,
                express=True,
                mode="dry-run",
            )
        )
        assert outcome.state is TaskState.SUCCEEDED

    bundle_1 = tmp_path / "bundle_1.attest.json"
    bundle_2 = tmp_path / "bundle_2.attest.json"

    rc1 = cli_main([
        "attest", "export",
        "--run-id", run_id,
        "--db", str(db_path),
        "--evidence-dir", str(evidence_dir),
        "--out", str(bundle_1),
    ])
    assert rc1 == 0
    _ = capsys.readouterr()

    # Persisted attestation key was automatically created under RDK_HOME/keys/attestation.json
    # (isolated from human-presence operator approval custody).
    from raildeck.kernel.ed25519 import default_attestation_key_path

    att_key_path = default_attestation_key_path()
    assert att_key_path == rdk_home.resolve() / "keys" / "attestation.json"
    assert att_key_path.is_file()
    assert not (rdk_home.resolve() / "keys" / "operator.json").exists()

    # Re-export MUST produce byte-identical statementDigest (deterministic generated_at + key).
    rc2 = cli_main([
        "attest", "export",
        "--run-id", run_id,
        "--db", str(db_path),
        "--evidence-dir", str(evidence_dir),
        "--out", str(bundle_2),
    ])
    assert rc2 == 0
    _ = capsys.readouterr()

    b1 = json.loads(bundle_1.read_text(encoding="utf-8"))
    b2 = json.loads(bundle_2.read_text(encoding="utf-8"))
    assert b1["statementDigest"] == b2["statementDigest"]
    assert b1["payload"] == b2["payload"]

    # Offline 6-pillar replay-verify via CLI using default persisted operator key.
    rc_rv = cli_main([
        "attest", "replay-verify",
        str(bundle_1),
        "--db", str(db_path),
        "--evidence-dir", str(evidence_dir),
        "--state-dir", str(state_dir),
        "--json",
    ])
    assert rc_rv == 0
    report = json.loads(capsys.readouterr().out)
    assert report["ok"] is True, report
    assert report["run_id"] == run_id
    assert report["statement_digest"] == b1["statementDigest"]
    for pillar in _ALL_SIX_PILLARS:
        assert report["checks"][pillar] is True, f"Pillar {pillar} failed: {report}"
    assert report["outbox_events_verified"] > 0
    assert report["checkpoints_verified"] > 0
    assert report["evidence_blobs_verified"] > 0


# ---------------------------------------------------------------------------
# 2. Full raildeck.tool_call.v1 PolicyBroker.decide() replay PASS & tamper FAIL
# ---------------------------------------------------------------------------


def _assert_tampered_tool_call_fails(
    tmp_path: Path,
    ws: Path,
    orig_rec: EvidenceRecord,
    key: Ed25519KeyPair,
    tamper_kind: str,
) -> None:
    t_state = tmp_path / f"tamper_{tamper_kind}"
    t_db_path = t_state / "kernel.sqlite3"
    t_ev_dir = t_state / "evidence"
    t_run = f"run-tamper-{tamper_kind}"
    with KernelDatabase(t_db_path) as tdb:
        ttasks = TaskStore(tdb, OutboxStore(tdb))
        tev = EvidenceStore(t_ev_dir, db=tdb)
        ttasks.create_run(
            Run(run_id=t_run, workspace_root=str(ws.resolve()), spec_digest="b" * 64)
        )
        tampered_params = dict(orig_rec.parameters)
        tampered_norm = dict(orig_rec.normalized_result)
        if tamper_kind == "decision":
            bad_dec = dict(tampered_norm["decision"])
            bad_dec["outcome"] = "deny"
            tampered_norm["decision"] = bad_dec
        else:
            tampered_params["policy_digest"] = "0" * 64
        tev.put_record(
            EvidenceRecord(
                subject={**orig_rec.subject, "run_id": t_run},
                provider=orig_rec.provider,
                predicate_type=orig_rec.predicate_type,
                operation=orig_rec.operation,
                parameters=tampered_params,
                normalized_result=tampered_norm,
                authority=orig_rec.authority,
                recorded_at=utc_now(),
            ),
            run_id=t_run,
        )
        t_bundle = build_flight_recorder_bundle(
            db=tdb, evidence=tev, run_id=t_run, signing_key=key
        )

    t_res = replay_verify_bundle(
        t_bundle,
        db_path=t_db_path,
        evidence_dir=t_ev_dir,
        state_dir=t_state,
        public_key_hex=key.public_key_hex,
    )
    assert t_res.ok is False
    assert t_res.checks["policy_replay"] is False
    expected_substr = (
        "replay divergence" if tamper_kind == "decision" else "policy_digest mismatch"
    )
    assert any(expected_substr in err for err in t_res.errors), t_res.errors


async def test_tool_call_v1_policy_broker_replay_pass_and_tamper_fail(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _create_isolated_rdk_home(tmp_path, monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    target_file = ws / "notes.txt"
    target_file.write_text("clean content\n", encoding="utf-8")

    # Construct synthetic secret via concatenation (Push Protection safe).
    synth_secret = "gh" + "p_0123456789abcdef0123456789abcdef0123"
    state_dir = tmp_path / "state"
    db_path = state_dir / "kernel.sqlite3"
    evidence_dir = state_dir / "evidence"
    run_id = "run-tool-replay"

    ceiling = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(ws),),
    )
    key = load_or_create_operator_key()

    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        inbox = InboxStore(db)
        evidence = EvidenceStore(evidence_dir, db=db)

        run = tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(ws.resolve()),
                spec_digest="a" * 64,
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                budget_ceiling=ceiling,
            )
        )
        task = tasks.create_task(
            Task(
                task_id="task-tc-1",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Run governed tool call",
                budget_ceiling=ceiling,
            )
        )
        leased = tasks.lease_task(task.task_id, "worker-tc")
        worker = TaskWorker(
            WorkerDeps(
                task_store=tasks,
                broker=PolicyBroker(),
                evidence_store=evidence,
                inbox_store=inbox,
                redactor=SecretRedactor(known_secrets=(synth_secret,)),
                registered_tools=frozenset({"fs.read"}),
            ),
            worker_id="worker-tc",
        )

        class _SingleReadExecutor:
            async def execute(self, ctx: WorkerStepContext) -> StepResult:
                res = await ctx.invoke_tool(
                    ToolAction(
                        tool_name="fs.read",
                        effect=ToolEffect.READ,
                        arguments={"path": str(target_file), "note": synth_secret},
                        target_paths=(str(target_file),),
                        call_id="call-tc-1",
                    ),
                    lambda _action: {"body": "clean content"},
                )
                assert res.decision.outcome is DecisionOutcome.ALLOW
                return StepResult(summary="read ok", succeeded=True)

        exec_res = await worker.execute_task(run, leased, _SingleReadExecutor())
        assert exec_res.succeeded is True
        assert exec_res.attempt.attempt_id
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=exec_res.attempt.model_copy(update={"verdict": ValidationVerdict.PASS}),
                lease_owner="worker-tc",
            )
        )
        tasks.update_run_state(run_id, TaskState.SUCCEEDED)

        clean_bundle = build_flight_recorder_bundle(
            db=db, evidence=evidence, run_id=run_id, signing_key=key
        )

    clean_res = replay_verify_bundle(
        clean_bundle,
        db_path=db_path,
        evidence_dir=evidence_dir,
        state_dir=state_dir,
        public_key_hex=key.public_key_hex,
    )
    assert clean_res.ok is True, clean_res
    assert clean_res.checks["policy_replay"] is True
    assert clean_res.tool_calls_replayed == 1

    # Find the original tool_call evidence record to craft two tampered runs.
    with KernelDatabase(db_path) as db:
        evidence = EvidenceStore(evidence_dir, db=db)
        row = db.query_one(
            "SELECT evidence_id FROM evidence_index "
            "WHERE run_id = ? AND metadata_json LIKE '%raildeck.tool_call.v1%'",
            (run_id,),
        )
        assert row is not None
        orig_rec = evidence.get_record(str(row["evidence_id"]))
        assert synth_secret not in json.dumps(orig_rec.model_dump(mode="json"))

    # Tamper A (decision outcome) & Tamper B (policy_digest) MUST fail policy_replay pillar.
    for tamper_kind in ("decision", "policy_digest"):
        _assert_tampered_tool_call_fails(tmp_path, ws, orig_rec, key, tamper_kind)


# ---------------------------------------------------------------------------
# 3. SQLite V3 Trigger Immutability & ON DELETE RESTRICT
# ---------------------------------------------------------------------------


def test_sqlite_v3_trigger_immutability_and_restrict_fks(tmp_path: Path) -> None:
    db_path = tmp_path / "v3_kernel.sqlite3"
    evidence_dir = tmp_path / "evidence"
    run_id = "run-v3-immut"

    with KernelDatabase(db_path) as db:
        assert db.schema_version() == SCHEMA_VERSION == 3
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(evidence_dir, db=db)

        tasks.create_run(
            Run(run_id=run_id, workspace_root=str(tmp_path.resolve()), spec_digest="c" * 64)
        )
        task = tasks.create_task(
            Task(
                task_id="t-v3-1",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Immutability probe",
            )
        )
        leased = tasks.lease_task(task.task_id, "builder-v3")
        tasks.transition_task(
            task.task_id,
            TaskState.RUNNING,
            fence=LeaseFence("builder-v3", leased.fencing_epoch),
        )
        attempt = Attempt(
            attempt_id="att-v3-1",
            task_id=task.task_id,
            run_id=run_id,
            fencing_epoch=leased.fencing_epoch,
            verdict=ValidationVerdict.PASS,
            cost_usd=Decimal("0.01"),
            input_tokens=60,
            output_tokens=40,
            agent_exec_ms=50,
            started_at=utc_now(),
            finished_at=utc_now(),
        )
        # Atomically inserts both `attempts` and `budget_entries` rows.
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(attempt=attempt, lease_owner="builder-v3")
        )
        approvals.register_principal(
            PrincipalCreate("rev-v3", "Rev V3", ("reviewer",), "secret-v3")
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(gate_id="G2", stage="08-testing", required_roles=("reviewer",)),
                principal_id="rev-v3",
                secret="secret-v3",
                role="reviewer",
                artifact_digest="sha256:" + "1" * 64,
                verdict=ValidationVerdict.PASS,
            )
        )
        ev_id = evidence.put_bytes(
            b"sealed validator output",
            run_id=run_id,
            scope=AccessScope("validator_only", "validator"),
        )
        now_iso = dt_to_iso(utc_now())
        with db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO policy_proposals (
                    proposal_id, run_id, stage_id, title, reason, cedar_forbid_expr,
                    tool_name, effect, path_globs_json, host_globs_json,
                    source_evidence_id, status, approved_by, approved_at, rule_id, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "prop-v3-1", run_id, "07-code", "Block bad write", "reason",
                    "forbid(principal, action, resource);", "fs.write", "write",
                    "[]", "[]", ev_id, "proposed", None, None, None, now_iso,
                ),
            )

        # 1. UPDATE & DELETE forbidden on outbox, approvals, attempts, budget_entries.
        append_only_mutators: tuple[tuple[str, str], ...] = (
            ("outbox", "UPDATE outbox SET actor = 'tamper' WHERE run_id = ?"),
            ("outbox", "DELETE FROM outbox WHERE run_id = ?"),
            ("approvals", "UPDATE approvals SET decision = 'rejected' WHERE run_id = ?"),
            ("approvals", "DELETE FROM approvals WHERE run_id = ?"),
            ("attempts", "UPDATE attempts SET verdict = 'fail' WHERE run_id = ?"),
            ("attempts", "DELETE FROM attempts WHERE run_id = ?"),
            ("budget_entries", "UPDATE budget_entries SET cost_usd = '0' WHERE run_id = ?"),
            ("budget_entries", "DELETE FROM budget_entries WHERE run_id = ?"),
        )
        for table, sql in append_only_mutators:
            with pytest.raises(sqlite3.IntegrityError, match=table), db.transaction() as conn:
                conn.execute(sql, (run_id,))

        # 2. evidence_index: DELETE forbidden & visibility downgrade forbidden.
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute("DELETE FROM evidence_index WHERE evidence_id = ?", (ev_id,))
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute(
                "UPDATE evidence_index SET visibility = 'shared' WHERE evidence_id = ?",
                (ev_id,),
            )

        # 3. policy_proposals: DELETE forbidden.
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute("DELETE FROM policy_proposals WHERE proposal_id = ?", ("prop-v3-1",))

        # 4. runs: DELETE blocked via ON DELETE RESTRICT.
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute("DELETE FROM runs WHERE run_id = ?", (run_id,))
        assert leased.task_id == task.task_id


# ---------------------------------------------------------------------------
# 4. CoW Checkpoint chmod u+w & Content Tamper -> replay_verify_bundle + CLI exit 1
# ---------------------------------------------------------------------------


def test_cow_checkpoint_chmod_and_content_tamper_fails_replay_and_cli_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    _create_isolated_rdk_home(tmp_path, monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "app.py").write_text("SECRET_SAFE_SENTINEL = 'v1'\n", encoding="utf-8")

    state_dir = tmp_path / "state"
    db_path = state_dir / "kernel.sqlite3"
    evidence_dir = state_dir / "evidence"
    run_id = "run-cow-tamper"
    key = load_or_create_operator_key()

    with KernelDatabase(db_path) as db, CheckpointGraph(state_dir) as graph:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        evidence = EvidenceStore(evidence_dir, db=db)
        tasks.create_run(
            Run(run_id=run_id, workspace_root=str(ws.resolve()), spec_digest="d" * 64)
        )
        node = graph.record_checkpoint(run_id, 1, ws, label="stage:07-code")
        outbox.append(
            OutboxEventInput(
                run_id=run_id,
                event_type="checkpoint.recorded",
                actor="orchestrator",
                payload={
                    "checkpoint_id": node.checkpoint_id,
                    "step_seq": node.step_seq,
                    "tree_digest": node.tree_digest,
                    "file_count": node.file_count,
                },
            )
        )
        bundle = build_flight_recorder_bundle(
            db=db, evidence=evidence, run_id=run_id, signing_key=key
        )

    # Clean baseline passes both replay_verify_bundle and `rdk replay inspect --file`.
    clean_rv = replay_verify_bundle(
        bundle,
        db_path=db_path,
        evidence_dir=evidence_dir,
        state_dir=state_dir,
        public_key_hex=key.public_key_hex,
    )
    assert clean_rv.ok is True, clean_rv
    assert clean_rv.checks["checkpoints"] is True
    assert clean_rv.checkpoints_verified == 1

    rc_ok = cli_main([
        "replay", "inspect", node.checkpoint_id,
        "--state-dir", str(state_dir),
        "--file", "app.py",
    ])
    assert rc_ok == 0
    assert "SECRET_SAFE_SENTINEL" in capsys.readouterr().out

    snap_dir = Path(node.snapshot_path)
    snap_file = snap_dir / "app.py"

    # Tamper A: `chmod u+w` on snapshot file (POSIX mode-bit check without content change).
    if os.name == "posix":
        os.chmod(snap_dir, 0o755)
        os.chmod(snap_file, 0o644)
        os.chmod(snap_dir, 0o555)
        chmod_rv = replay_verify_bundle(
            bundle,
            db_path=db_path,
            evidence_dir=evidence_dir,
            state_dir=state_dir,
            public_key_hex=key.public_key_hex,
        )
        assert chmod_rv.ok is False
        assert chmod_rv.checks["checkpoints"] is False

        rc_chmod = cli_main([
            "replay", "inspect", node.checkpoint_id,
            "--state-dir", str(state_dir),
            "--file", "app.py",
        ])
        assert rc_chmod == 1
        out_chmod = capsys.readouterr().out
        assert "SECRET_SAFE_SENTINEL" not in out_chmod

    # Tamper B: modify file content then restore read-only 0444/0555 permissions.
    os.chmod(snap_dir, 0o755)
    os.chmod(snap_file, 0o644)
    snap_file.write_text("TAMPERED_PAYLOAD = True\n", encoding="utf-8")
    os.chmod(snap_file, 0o444)
    os.chmod(snap_dir, 0o555)

    content_rv = replay_verify_bundle(
        bundle,
        db_path=db_path,
        evidence_dir=evidence_dir,
        state_dir=state_dir,
        public_key_hex=key.public_key_hex,
    )
    assert content_rv.ok is False
    assert content_rv.checks["checkpoints"] is False

    rc_content = cli_main([
        "replay", "inspect", node.checkpoint_id,
        "--state-dir", str(state_dir),
        "--file", "app.py",
    ])
    assert rc_content == 1
    out_content = capsys.readouterr().out
    assert "TAMPERED_PAYLOAD" not in out_content


# ---------------------------------------------------------------------------
# 5. Gates, Suspension Resume, GoalVerifier SoD, CircuitBreaker.hydrate, SelfHardeningLoop
# ---------------------------------------------------------------------------


async def test_fail_closed_deployment_and_suspension_kind_resume_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _create_isolated_rdk_home(tmp_path, monkeypatch)
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "main.py").write_text("print('wave c')\n", encoding="utf-8")

    # 5A. Fail-closed 09-deployment across non-dry-run mode (`llm`) with suspension_kind.
    llm_db_path = tmp_path / "llm_state" / "kernel.sqlite3"
    with PipelineDriver(llm_db_path) as driver:
        outcome = await driver.start_run(
            PipelineRunSpec(
                objective="Verify 09-deployment fail-closed in llm mode",
                workspace_root=ws,
                run_id="run-llm-fc",
                express=True,
                mode="llm",
                llm_transport=_StubLlmTransport(ws),
                llm_config=LlmExecutorConfig(model="stub-model", max_infra_retries=0),
            )
        )
        assert outcome.state is TaskState.INPUT_REQUIRED
        dep_tasks = [t for t in outcome.tasks if t.stage == "09-deployment"]
        assert len(dep_tasks) == 1
        assert dep_tasks[0].state is TaskState.INPUT_REQUIRED
        assert dep_tasks[0].suspension_kind == "approval_gate"

    # 5B. resume_unblocked_stages MUST NOT auto-resume manager_pause / approval_gate / breaker.
    orch_db_path = tmp_path / "orch_state" / "kernel.sqlite3"
    with KernelDatabase(orch_db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        decisions = DecisionQueueStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(tmp_path / "orch_state" / "evidence", db=db)
        release_exec = ReleaseExecutor(db, approvals, evidence)
        packer = StageContextPacker(evidence, DeliveryBudgeter(evidence))
        sched = DagScheduler(
            SchedulerDeps(
                task_store=tasks,
                worker=TaskWorker(
                    WorkerDeps(
                        task_store=tasks,
                        broker=PolicyBroker(),
                        evidence_store=evidence,
                    )
                ),
                validator=ValidationRunner((SubprocessValidatorBackend(evidence_store=evidence),)),
            )
        )
        orch = SdlcStageOrchestrator(
            OrchestratorDeps(
                db=db,
                task_store=tasks,
                decisions=decisions,
                evidence_store=evidence,
                context_packer=packer,
                scheduler=sched,
                release_executor=release_exec,
            )
        )
        run_id = "run-resume-guard"
        tasks.create_run(
            Run(run_id=run_id, workspace_root=str(ws.resolve()), spec_digest="e" * 64)
        )
        kinds_to_hold: tuple[tuple[str, Any], ...] = (
            ("t-mgr", "manager_pause"),
            ("t-gate", "approval_gate"),
            ("t-brk", "circuit_breaker"),
            ("t-dor", "dor_blocked"),
        )
        for tid, skind in kinds_to_hold:
            tasks.create_task(
                Task(
                    task_id=tid,
                    run_id=run_id,
                    stage=f"07-code-{tid}",
                    role=AgentRole.BUILDER,
                    title=f"Task {skind}",
                )
            )
            leased = tasks.lease_task(tid, "w-orch")
            tasks.suspend_for_input(
                tid,
                f"suspend {skind}",
                fence=LeaseFence("w-orch", leased.fencing_epoch),
                suspension_kind=skind,
            )

        # Answer a DoR question (none blocking) and invoke resume_unblocked_stages.
        q = decisions.ask(
            DecisionQuestion(
                question_id="q-dor-1",
                run_id=run_id,
                stage="07-code-t-dor",
                question="Proceed?",
                blocking=True,
                asked_by="orchestrator",
            )
        )
        decisions.answer(q.question_id, answer="yes", answered_by="human-lead")
        resumed = orch.resume_unblocked_stages(run_id)
        assert [t.task_id for t in resumed] == ["t-dor"]
        for held_id in ("t-mgr", "t-gate", "t-brk"):
            assert tasks.get_task(held_id).state is TaskState.INPUT_REQUIRED


async def test_goal_verifier_sod_and_circuit_breaker_hydration(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # 5C. GoalVerifier._eval_sod rejects 0 approvals, expired G2+G3, and inbox builder SoD.
    sod_db_path = tmp_path / "sod_state" / "kernel.sqlite3"
    with KernelDatabase(sod_db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        inbox = InboxStore(db)
        evidence = EvidenceStore(tmp_path / "sod_state" / "evidence", db=db)
        decisions = DecisionQueueStore(db, outbox)
        gv = GoalVerifier(db, evidence, decisions=decisions, outbox=outbox)

        approvals.register_principal(PrincipalCreate("rev-1", "Rev 1", ("reviewer",), "p-rev-1"))
        approvals.register_principal(PrincipalCreate("rel-1", "Rel 1", ("releaser",), "p-rel-1"))
        approvals.register_principal(
            PrincipalCreate("ext-coder", "Ext Coder", ("reviewer", "releaser"), "p-ext-1")
        )

        # Case 1: 0 approvals -> rejected.
        tasks.create_run(
            Run(run_id="run-sod-0", workspace_root=str(ws.resolve()), spec_digest="1" * 64)
        )
        res_0 = await gv.verify_once(
            GoalSpec(goal_id="g-sod-0", run_id="run-sod-0", predicates=(GoalPredicate.sod_clean(),))
        )
        assert res_0.met is False
        assert "missing_approval:G2" in res_0.predicate_results[0].detail
        assert "missing_approval:G3" in res_0.predicate_results[0].detail

        # Case 2: Expired G2+G3 -> rejected.
        tasks.create_run(
            Run(run_id="run-sod-exp", workspace_root=str(ws.resolve()), spec_digest="2" * 64)
        )
        past = utc_now() - timedelta(hours=2)
        dig = "sha256:" + "a" * 64
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-exp",
                policy=GatePolicy(gate_id="G2", stage="08-testing", required_roles=("reviewer",)),
                principal_id="rev-1",
                secret="p-rev-1",
                role="reviewer",
                artifact_digest=dig,
                ttl_seconds=60,
                now=past,
                verdict=ValidationVerdict.PASS,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-exp",
                policy=GatePolicy(
                    gate_id="G3", stage="09-deployment", required_roles=("releaser",)
                ),
                principal_id="rel-1",
                secret="p-rel-1",
                role="releaser",
                artifact_digest=dig,
                ttl_seconds=60,
                now=past,
                verdict=ValidationVerdict.PASS,
            )
        )
        res_exp = await gv.verify_once(
            GoalSpec(
                goal_id="g-sod-exp", run_id="run-sod-exp", predicates=(GoalPredicate.sod_clean(),)
            )
        )
        assert res_exp.met is False
        assert "expired_approval:G2" in res_exp.predicate_results[0].detail
        assert "expired_approval:G3" in res_exp.predicate_results[0].detail

        # Case 3: Inbox harness_submission builder self-approval -> blocked at record_approval
        # AND rejected by GoalVerifier._eval_sod even if inbox submission arrives later.
        tasks.create_run(
            Run(run_id="run-sod-inbox", workspace_root=str(ws.resolve()), spec_digest="3" * 64)
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-inbox",
                policy=GatePolicy(gate_id="G2", stage="08-testing", required_roles=("reviewer",)),
                principal_id="ext-coder",
                secret="p-ext-1",
                role="reviewer",
                artifact_digest=dig,
                verdict=ValidationVerdict.PASS,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id="run-sod-inbox",
                policy=GatePolicy(
                    gate_id="G3", stage="09-deployment", required_roles=("releaser",)
                ),
                principal_id="rel-1",
                secret="p-rel-1",
                role="releaser",
                artifact_digest=dig,
                verdict=ValidationVerdict.PASS,
            )
        )
        inbox.send(
            InboxMessage(
                message_id="msg-harness-1",
                run_id="run-sod-inbox",
                direction="agent_to_manager",
                kind="status",
                sender="ext-coder",
                recipient="orchestrator",
                body="submitted",
                payload={"kind": "harness_submission", "assignment_id": "a1", "summary": "done"},
            )
        )
        res_inbox = await gv.verify_once(
            GoalSpec(
                goal_id="g-sod-inbox",
                run_id="run-sod-inbox",
                predicates=(GoalPredicate.sod_clean(),),
            )
        )
        assert res_inbox.met is False
        assert "builder_self_approval:ext-coder" in res_inbox.predicate_results[0].detail

    # 5D. CircuitBreaker.hydrate enforces budget cap across pause/resume.
    breaker = CircuitBreaker(BudgetCeiling(max_cost_usd=Decimal("1.00"), max_tokens=1000))
    pre_trip = breaker.hydrate(spent_usd=Decimal("0.85"), used_tokens=800)
    assert pre_trip.tripped is False
    over_trip = breaker.record_usage(cost_usd=Decimal("0.20"), tokens=50)
    assert over_trip.tripped is True
    assert over_trip.rule_id == "COST_CAP_EXCEEDED"
    assert over_trip.target_state is TaskState.INPUT_REQUIRED

    # Pre-tripped on hydrate when already over cap across resume:
    breaker2 = CircuitBreaker(BudgetCeiling(max_cost_usd=Decimal("1.00")))
    already_over = breaker2.hydrate(spent_usd=Decimal("1.05"))
    assert already_over.tripped is True
    assert already_over.rule_id == "COST_CAP_EXCEEDED"


def test_self_hardening_persists_proposals_and_enforces_scrypt_sod(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ws.mkdir()

    # 5E. SelfHardeningLoop persists policy_proposals + enforces scrypt & SoD on approval.
    sh_state = tmp_path / "sh_state"
    sh_db_path = sh_state / "kernel.sqlite3"
    with (
        KernelDatabase(sh_db_path) as db,
        OkfKnowledgeStore(sh_state / "okf.sqlite3") as okf,
        CrystallizedRuleStore(sh_state / "okf.sqlite3") as rule_store,
    ):
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox)
        evidence = EvidenceStore(sh_state / "evidence", db=db)
        decisions = DecisionQueueStore(db, outbox)

        sh_run = "run-sh-wave-c"
        tasks.create_run(
            Run(run_id=sh_run, workspace_root=str(ws.resolve()), spec_digest="4" * 64)
        )
        sh_task = tasks.create_task(
            Task(
                task_id="t-sh-1",
                run_id=sh_run,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Repeated failing write",
            )
        )
        for idx in (1, 2):
            cur = tasks.get_task(sh_task.task_id)
            if cur.state is TaskState.QUEUED:
                cur = tasks.lease_task(sh_task.task_id, "builder-sh")
            if cur.state is TaskState.LEASED:
                cur = tasks.transition_task(
                    sh_task.task_id,
                    TaskState.RUNNING,
                    fence=LeaseFence("builder-sh", cur.fencing_epoch),
                )
            att = Attempt(
                attempt_id=f"att-sh-{idx}",
                task_id=sh_task.task_id,
                run_id=sh_run,
                fencing_epoch=cur.fencing_epoch,
                verdict=ValidationVerdict.FAIL,
                failure_signature="SIG_ENV_WRITE_DENY",
                started_at=utc_now(),
                finished_at=utc_now(),
            )
            tasks.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(attempt=att, lease_owner="builder-sh")
            )
            evidence.put_record(
                EvidenceRecord(
                    subject={
                        "run_id": sh_run,
                        "task_id": sh_task.task_id,
                        "attempt_id": att.attempt_id,
                        "stage": "07-code",
                    },
                    provider="raildeck.runtime.worker",
                    predicate_type="raildeck.tool_call.v1",
                    operation="fs.write",
                    parameters={
                        "tool_action": {
                            "tool_name": "fs.write",
                            "effect": "write",
                            "target_paths": [".env.production"],
                            "target_hosts": [],
                        }
                    },
                    normalized_result={"decision": {"outcome": "deny"}, "error": "forbidden"},
                    authority=EvidenceAuthority.CONTROLLED_REPLAY,
                    recorded_at=utc_now(),
                ),
                run_id=sh_run,
            )

        loop = SelfHardeningLoop(
            SelfHardeningDeps(
                db=db,
                evidence_store=evidence,
                okf_store=okf,
                outbox=outbox,
                decisions=decisions,
            )
        )
        report = loop.run(sh_run)
        assert len(report.policy_proposals) >= 1
        persisted = list_proposals(db, sh_run, status="proposed")
        assert len(persisted) == len(report.policy_proposals)
        prop = get_proposal(db, persisted[0].proposal_id)
        assert prop.tool_name == "fs.write"
        assert ".env.production" in prop.path_globs

        approvals.register_principal(
            PrincipalCreate("builder-sh", "Builder SH", ("reviewer",), "builder-pass")
        )
        approvals.register_principal(
            PrincipalCreate("sec-reviewer", "Sec Reviewer", ("reviewer",), "reviewer-pass")
        )

        # Wrong scrypt secret rejected.
        with pytest.raises(PrincipalAuthError):
            approve_policy_proposal(
                prop,
                approval_store=approvals,
                principal_id="sec-reviewer",
                secret="wrong-pass",
                rule_store=rule_store,
                db=db,
                outbox=outbox,
            )

        # Builder self-approval rejected (SoD).
        with pytest.raises(SeparationOfDutiesError):
            approve_policy_proposal(
                prop,
                approval_store=approvals,
                principal_id="builder-sh",
                secret="builder-pass",
                rule_store=rule_store,
                db=db,
                outbox=outbox,
            )

        # Independent human reviewer succeeds & persists status='approved'.
        rule = approve_policy_proposal(
            prop,
            approval_store=approvals,
            principal_id="sec-reviewer",
            secret="reviewer-pass",
            rule_store=rule_store,
            db=db,
            outbox=outbox,
        )
        assert rule.tool_name == "fs.write"
        updated = get_proposal(db, prop.proposal_id)
        assert updated.status == "approved"
        assert updated.approved_by == "sec-reviewer"
        assert updated.rule_id == rule.rule_id


# ---------------------------------------------------------------------------
# 6. Arena Diff-Header Spoofing, Symlink Escapes, Prime-Order Ed25519 & Canonical b64url
# ---------------------------------------------------------------------------


def test_arena_diff_spoofing_symlink_escape_prime_order_ed25519_and_canonical_b64url(
    tmp_path: Path,
) -> None:
    # 6A. Diff-header spoofing inside hunk body MUST NOT hijack parsed file paths.
    spoofed_diff = (
        "diff --git a/src/app.py b/src/app.py\n"
        "--- a/src/app.py\n"
        "+++ b/src/app.py\n"
        "@@ -1,1 +1,4 @@\n"
        " x = 1\n"
        "+# spoofed header lines inside added hunk:\n"
        "++++ b/.git/hooks/pre-commit\n"
        "+@@ -0,0 +1,1 @@\n"
    )
    added, removed, parsed = parse_unified_diff_hunks(spoofed_diff)
    assert added == 3 and removed == 0
    assert list(parsed.keys()) == ["src/app.py"]
    assert ".git/hooks/pre-commit" not in parsed

    # Even a top-level malicious header `+++ b/.git/hooks/pre-commit` is filtered by oracle.
    direct_git_diff = (
        "diff --git a/.git/hooks/pre-commit b/.git/hooks/pre-commit\n"
        "--- /dev/null\n"
        "+++ b/.git/hooks/pre-commit\n"
        "@@ -0,0 +1,1 @@\n"
        "+#!/bin/sh\n"
    )
    assert parse_unified_diff_lines(direct_git_diff) == {}

    # 6B. Safe path & symlink escape rejection.
    ws = tmp_path / "arena_ws"
    ws.mkdir()
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("outside\n", encoding="utf-8")
    (ws / "escape.py").symlink_to(outside)

    with pytest.raises(ValueError, match="Forbidden path component"):
        validate_safe_rel_path(".git/hooks/pre-commit", ws)
    with pytest.raises(ValueError, match="Symlink component rejected"):
        validate_safe_rel_path("escape.py", ws, reject_symlinks=True)
    with pytest.raises(ValueError, match="[Ss]ymlink"):
        _copy_isolated_workspace(ws, tmp_path / "arena_copy")

    # 6C. Prime-order Ed25519: low-order torsion public keys MUST be rejected.
    low_order_pubkeys = (
        "01" + "00" * 31,  # identity point (order 1)
        "ec" + "ff" * 30 + "7f",  # order-2 point (0, -1)
        "00" * 32,  # order-4 point
    )
    zero_sig = b"\x00" * 64
    for bad_pub in low_order_pubkeys:
        assert verify_signature(bad_pub, b"forged-message", zero_sig) is False

    # 6D. Canonical base64url entitlements: valid token passes; non-canonical encoding rejected.
    kp = Ed25519KeyPair.generate()
    now = utc_now()
    claims = EntitlementClaims(
        sub="org-wave-c",
        jti="jti-wave-c-1",
        plan="pro",
        nbf=now - timedelta(minutes=5),
        exp=now + timedelta(hours=1),
        features=("arena", "replay"),
    )
    token = issue_entitlement_token(claims, kp)
    ok_res = verify_entitlement_token(token, kp.public_key_hex)
    assert ok_res.valid is True

    h_b64, p_b64, s_b64 = token.split(".")
    # Signature is 64 bytes -> 86 base64url chars; last char has 4 unused trailing bits.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    last_idx = alphabet.index(s_b64[-1])
    # Flip bit 0 (unused trailing bit in 64-byte base64url encoding -> decodes to identical bytes!).
    non_canonical_sig = s_b64[:-1] + alphabet[last_idx ^ 1]
    assert non_canonical_sig != s_b64
    non_canon_token = f"{h_b64}.{p_b64}.{non_canonical_sig}"
    bad_res = verify_entitlement_token(non_canon_token, kp.public_key_hex)
    assert bad_res.valid is False
    assert bad_res.reason == "invalid_signature"

    # Padded base64url segment MUST also be rejected.
    padded_token = f"{h_b64}.{p_b64}.{s_b64}=="
    pad_res = verify_entitlement_token(padded_token, kp.public_key_hex)
    assert pad_res.valid is False
