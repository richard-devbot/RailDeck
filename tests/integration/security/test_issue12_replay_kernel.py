"""Issue #12 regression tests: Pure-Replay Flight Recorder & Kernel Ledger v3 hardening.

Covers all 4 Issue #12 items:
1. Historical approval TTL evaluation at `deploy_at` (`release.executed` / `09-deployment`
   `task.validation_committed` / `predicate.generated_at`), rejecting pre-deploy expiry and
   post-deploy retroactive approvals while passing valid historical releases after TTL expiry.
2. DB-vs-signed-predicate canonical cross-check (`approvals`, `telemetry`/`budget_entries`,
   `tasks`, `attempts`, plus Ed25519 `operator_sig_hex`) and read-only forensic `KernelDatabase`
   (`read_only=True`) that preserves `0444` SQLite permissions & bytes untouched.
3. `commands` v3 immutability triggers (`trg_commands_no_update`/`trg_commands_no_delete`),
   `ON DELETE RESTRICT`, persisted `applied_revision` returned on idempotent replay, clean
   upgrade of legacy V2 and pre-fix V3 databases, and `TaskStore` edge transition guards
   (removing `INPUT_REQUIRED -> LEASED/RUNNING` and rejecting 0-attempt `VALIDATING -> SUCCEEDED`).
4. `TraceabilityDriftScanner` flagging `SUCCEEDED` `09-deployment` tasks missing G2/G3 approvals
   and paginating `_scan_outbox_breakers` via `after_seq` beyond 5,000 events.
"""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from datetime import datetime, timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    CommandEnvelope,
    GatePolicy,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel._migrations import apply_all_migrations
from raildeck.kernel._schema import OUTBOX_GENESIS_HASH, compute_outbox_chain_sha256
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.attestation import build_flight_recorder_bundle
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import SCHEMA_VERSION, KernelDatabase, dt_to_iso
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.ed25519 import Ed25519KeyPair, load_or_create_operator_key
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import (
    InvalidTransitionError,
    LeaseFence,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.runtime.replay_verifier import replay_verify_bundle
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.integration


def _seed_deployed_run(
    tmp_path: Path,
    *,
    run_id: str,
    deploy_at: datetime,
    g2_created_at: datetime,
    g2_ttl: int = 3_600,
    g3_created_at: datetime | None = None,
    g3_ttl: int = 3_600,
    emit_release_executed: bool = True,
    operator_key: Ed25519KeyPair,
) -> tuple[Path, Path, Path, dict[str, object]]:
    """Seed a signed deployed run with controlled historical approval & deployment timestamps."""
    state_dir = tmp_path / run_id
    db_path = state_dir / "kernel.sqlite3"
    evidence_dir = state_dir / "evidence"
    digest = "sha256:" + "a" * 64
    g3_ts = g2_created_at if g3_created_at is None else g3_created_at

    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        approvals = ApprovalStore(db, outbox=outbox, operator_key=operator_key)
        evidence = EvidenceStore(evidence_dir, db=db)

        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(state_dir.resolve()),
                spec_digest="b" * 64,
                stage="09-deployment",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            )
        )
        t_code = tasks.create_task(
            Task(
                task_id=f"{run_id}-code",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Implement feature",
            )
        )
        t_dep = tasks.create_task(
            Task(
                task_id=f"{run_id}-deploy",
                run_id=run_id,
                stage="09-deployment",
                role=AgentRole.VALIDATOR,
                title="Deploy release",
                depends_on=(t_code.task_id,),
            )
        )
        leased_c = tasks.lease_task(t_code.task_id, "builder-1")
        tasks.transition_task(
            t_code.task_id, TaskState.RUNNING, fence=LeaseFence("builder-1", leased_c.fencing_epoch)
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"{run_id}-att-code",
                    task_id=t_code.task_id,
                    run_id=run_id,
                    fencing_epoch=leased_c.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                    cost_usd=Decimal("0.05"),
                    input_tokens=100,
                    output_tokens=50,
                    agent_exec_ms=200,
                    started_at=deploy_at - timedelta(minutes=20),
                    finished_at=deploy_at - timedelta(minutes=15),
                ),
                lease_owner="builder-1",
            )
        )

        approvals.register_principal(PrincipalCreate("alice", "Alice", ("reviewer",), "alice-sec"))
        approvals.register_principal(PrincipalCreate("bob", "Bob", ("releaser",), "bob-sec"))
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G2_REVIEW", stage="08-testing", required_roles=("reviewer",)
                ),
                principal_id="alice",
                secret="alice-sec",
                role="reviewer",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
                now=g2_created_at,
                ttl_seconds=g2_ttl,
            )
        )
        approvals.record_approval(
            ApprovalRequest(
                run_id=run_id,
                policy=GatePolicy(
                    gate_id="G3_RELEASE",
                    stage="09-deployment",
                    required_roles=("releaser",),
                    distinct_from_gates=("G2_REVIEW",),
                ),
                principal_id="bob",
                secret="bob-sec",
                role="releaser",
                artifact_digest=digest,
                verdict=ValidationVerdict.PASS,
                now=g3_ts,
                ttl_seconds=g3_ttl,
            )
        )

        leased_d = tasks.lease_task(t_dep.task_id, "deployer-1")
        tasks.transition_task(
            t_dep.task_id, TaskState.RUNNING, fence=LeaseFence("deployer-1", leased_d.fencing_epoch)
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id=f"{run_id}-att-dep",
                    task_id=t_dep.task_id,
                    run_id=run_id,
                    fencing_epoch=leased_d.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                    cost_usd=Decimal("0.02"),
                    input_tokens=40,
                    output_tokens=20,
                    agent_exec_ms=80,
                    started_at=deploy_at - timedelta(seconds=30),
                    finished_at=deploy_at,
                ),
                lease_owner="deployer-1",
            )
        )
        if emit_release_executed:
            outbox.append(
                OutboxEventInput(
                    run_id=run_id,
                    task_id=t_dep.task_id,
                    event_type="release.executed",
                    actor="deployer-1",
                    payload={"artifact_digest": digest},
                    occurred_at=deploy_at,
                )
            )
        tasks.update_run_state(run_id, TaskState.SUCCEEDED)
        evidence.put_bytes(b"release-manifest", run_id=run_id)
        bundle = build_flight_recorder_bundle(
            db=db,
            evidence=evidence,
            run_id=run_id,
            signing_key=operator_key,
            generated_at=deploy_at,
        )
    return state_dir, db_path, evidence_dir, bundle


# ---------------------------------------------------------------------------
# 1. Historical Approval TTL Evaluation at deploy_at
# ---------------------------------------------------------------------------


def test_replay_verify_historical_approval_ttl_evaluated_at_deploy_at(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    op_key_path = tmp_path / "keys" / "operator.json"
    monkeypatch.setenv("RDK_OPERATOR_KEY_PATH", str(op_key_path))
    kp = load_or_create_operator_key()

    now = utc_now()
    # Deployed 2h ago; approvals created 2h10m ago with 1h TTL -> expired 70m ago vs wall clock,
    # but STILL VALID (+50m remaining) at deploy_at!
    deploy_at = now - timedelta(hours=2)
    approved_at = deploy_at - timedelta(minutes=10)
    state_dir, db_path, ev_dir, bundle = _seed_deployed_run(
        tmp_path,
        run_id="run-hist-valid",
        deploy_at=deploy_at,
        g2_created_at=approved_at,
        g2_ttl=3_600,
        g3_ttl=3_600,
        emit_release_executed=True,
        operator_key=kp,
    )

    res = replay_verify_bundle(
        bundle,
        db_path=db_path,
        evidence_dir=ev_dir,
        state_dir=state_dir,
        public_key_hex=kp.public_key_hex,
    )
    assert res.ok is True, res
    assert res.checks["dag_verdict_sod"] is True

    # Also verify via CLI `rdk attest replay-verify --json`.
    bundle_file = tmp_path / "hist.attest.json"
    bundle_file.write_text(json.dumps(bundle), encoding="utf-8")
    rc = cli_main([
        "attest", "replay-verify", str(bundle_file),
        "--db", str(db_path),
        "--evidence-dir", str(ev_dir),
        "--state-dir", str(state_dir),
        "--json",
    ])
    assert rc == 0
    cli_out = json.loads(capsys.readouterr().out)
    assert cli_out["ok"] is True
    assert cli_out["checks"]["dag_verdict_sod"] is True

    # Case A2: No `release.executed` event -> derives deploy_at from 09-deployment
    # `task.validation_committed` outbox timestamp (2h ago) and STILL passes after TTL expires!
    with monkeypatch.context() as mp:
        mp.setattr("raildeck.kernel.tasks.utc_now", lambda: deploy_at)
        mp.setattr("raildeck.kernel.outbox.utc_now", lambda: deploy_at)
        s_no_rel, db_no_rel, ev_no_rel, b_no_rel = _seed_deployed_run(
            tmp_path,
            run_id="run-hist-no-release-evt",
            deploy_at=deploy_at,
            g2_created_at=approved_at,
            g2_ttl=3_600,
            g3_ttl=3_600,
            emit_release_executed=False,
            operator_key=kp,
        )
    res_no_rel = replay_verify_bundle(
        b_no_rel,
        db_path=db_no_rel,
        evidence_dir=ev_no_rel,
        state_dir=s_no_rel,
        public_key_hex=kp.public_key_hex,
    )
    assert res_no_rel.ok is True, res_no_rel
    assert res_no_rel.checks["dag_verdict_sod"] is True

    # Case B: Approval expired 5s BEFORE deploy_at -> MUST FAIL.
    s_exp, db_exp, ev_exp, b_exp = _seed_deployed_run(
        tmp_path,
        run_id="run-hist-expired-before-deploy",
        deploy_at=deploy_at,
        g2_created_at=deploy_at - timedelta(seconds=65),
        g2_ttl=60,
        g3_created_at=deploy_at - timedelta(seconds=65),
        g3_ttl=60,
        emit_release_executed=True,
        operator_key=kp,
    )
    res_exp = replay_verify_bundle(
        b_exp,
        db_path=db_exp,
        evidence_dir=ev_exp,
        state_dir=s_exp,
        public_key_hex=kp.public_key_hex,
    )
    assert res_exp.ok is False
    assert res_exp.checks["dag_verdict_sod"] is False
    assert any("09-deployment G2 approval is expired" in e for e in res_exp.errors)
    assert any("09-deployment G3 approval is expired" in e for e in res_exp.errors)

    # Case C: Retroactive approval created AFTER deploy_at -> MUST FAIL.
    s_post, db_post, ev_post, b_post = _seed_deployed_run(
        tmp_path,
        run_id="run-hist-retroactive",
        deploy_at=deploy_at,
        g2_created_at=deploy_at + timedelta(minutes=5),
        g2_ttl=3_600,
        g3_created_at=deploy_at - timedelta(minutes=5),
        g3_ttl=3_600,
        emit_release_executed=True,
        operator_key=kp,
    )
    res_post = replay_verify_bundle(
        b_post,
        db_path=db_post,
        evidence_dir=ev_post,
        state_dir=s_post,
        public_key_hex=kp.public_key_hex,
    )
    assert res_post.ok is False
    assert res_post.checks["dag_verdict_sod"] is False
    assert any("created after deployment" in e for e in res_post.errors)


# ---------------------------------------------------------------------------
# 2. DB-vs-Signed-Predicate Cross-Check & Read-Only Forensic DB (chmod 0444)
# ---------------------------------------------------------------------------


def _drop_triggers_and_exec(db_path: Path, sql: str, params: tuple[object, ...] = ()) -> None:
    conn = sqlite3.connect(str(db_path))
    try:
        for row in conn.execute("SELECT name FROM sqlite_master WHERE type = 'trigger'").fetchall():
            conn.execute(f"DROP TRIGGER IF EXISTS {row[0]}")
        conn.execute(sql, params)
        conn.commit()
    finally:
        conn.close()


def test_replay_verify_catches_db_vs_predicate_tamper_and_preserves_0444_db(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_OPERATOR_KEY_PATH", str(tmp_path / "keys" / "operator.json"))
    kp = load_or_create_operator_key()
    now = utc_now()

    # 2A. Tamper approvals, budget_entries, tasks, and attempts independently -> each MUST FAIL.
    tamper_cases: tuple[tuple[str, str, str], ...] = (
        (
            "approvals",
            "UPDATE approvals SET principal_id='dave-forged', reason='TAMPERED', "
            "operator_sig_hex='0000' WHERE gate_id='G3_RELEASE'",
            "predicate.approvals",
        ),
        (
            "telemetry",
            "UPDATE budget_entries SET cost_usd='0.00'",
            "predicate.telemetry",
        ),
        (
            "tasks",
            "UPDATE tasks SET title='FORGED_TITLE' WHERE stage='07-code'",
            "predicate.tasks",
        ),
        (
            "attempts",
            "UPDATE attempts SET agent_exec_ms=99999",
            "predicate.attempts",
        ),
    )
    for label, sql, expected_err in tamper_cases:
        s_dir, db_p, ev_d, bundle = _seed_deployed_run(
            tmp_path,
            run_id=f"run-tamper-{label}",
            deploy_at=now - timedelta(minutes=10),
            g2_created_at=now - timedelta(minutes=20),
            operator_key=kp,
        )
        _drop_triggers_and_exec(db_p, sql)
        rv = replay_verify_bundle(
            bundle,
            db_path=db_p,
            evidence_dir=ev_d,
            state_dir=s_dir,
            public_key_hex=kp.public_key_hex,
        )
        assert rv.ok is False, f"Expected tamper failure for {label}"
        assert rv.checks["dag_verdict_sod"] is False
        assert any(expected_err in err for err in rv.errors), rv.errors
        if label == "approvals":
            assert any("Ed25519 operator signature" in err for err in rv.errors), rv.errors

    # 2B. Forensic read-only open: chmod 0444 kernel.sqlite3 stays 0o444 and byte-identical!
    s_ro, db_ro, ev_ro, bundle_ro = _seed_deployed_run(
        tmp_path,
        run_id="run-ro-forensic",
        deploy_at=now - timedelta(minutes=5),
        g2_created_at=now - timedelta(minutes=10),
        operator_key=kp,
    )
    orig_bytes = db_ro.read_bytes()
    if os.name == "posix":
        os.chmod(db_ro, 0o444)
    try:
        rv_ro = replay_verify_bundle(
            bundle_ro,
            db_path=db_ro,
            evidence_dir=ev_ro,
            state_dir=s_ro,
            public_key_hex=kp.public_key_hex,
        )
        assert rv_ro.ok is True, rv_ro
        assert all(rv_ro.checks.values())
        assert db_ro.read_bytes() == orig_bytes
        if os.name == "posix":
            assert stat.S_IMODE(db_ro.stat().st_mode) == 0o444

        # Direct KernelDatabase(read_only=True) allows reads + BudgetLedger, blocks writes.
        with KernelDatabase(db_ro, read_only=True) as ro_db:
            assert ro_db.read_only is True
            summary = BudgetLedger(ro_db).summarize("run-ro-forensic")
            assert summary.total_cost_usd == Decimal("0.07")
            with pytest.raises(sqlite3.OperationalError), ro_db.transaction() as conn:
                conn.execute("DELETE FROM runs WHERE run_id = 'run-ro-forensic'")

        # Even inside a 0555 read-only parent directory (no -wal), forensic replay still passes!
        if os.name == "posix":
            os.chmod(s_ro, 0o555)
            try:
                rv_ro_dir = replay_verify_bundle(
                    bundle_ro,
                    db_path=db_ro,
                    evidence_dir=ev_ro,
                    state_dir=s_ro,
                    public_key_hex=kp.public_key_hex,
                )
                assert rv_ro_dir.ok is True, rv_ro_dir
            finally:
                os.chmod(s_ro, 0o700)
    finally:
        if os.name == "posix":
            os.chmod(db_ro, 0o600)


# ---------------------------------------------------------------------------
# 3. commands V3 Immutability, RESTRICT, applied_revision, Migration & TaskStore Guards
# ---------------------------------------------------------------------------


def test_commands_v3_immutability_restrict_applied_revision_and_migration(tmp_path: Path) -> None:
    db_path = tmp_path / "fresh_cmds.sqlite3"
    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        tasks.create_run(Run(run_id="run-cmd", workspace_root=str(tmp_path), spec_digest="c" * 64))

        def _bumper(_conn: sqlite3.Connection) -> dict[str, str]:
            tasks.update_run_state("run-cmd", TaskState.RUNNING, actor="manager")
            return {"status": "bumped"}

        env = CommandEnvelope(
            command_id="cmd-bump-replay",
            expected_revision=0,
            actor="manager",
            command_type="start",
        )
        r1 = outbox.apply_command("run-cmd", env, _bumper)
        r2 = outbox.apply_command("run-cmd", env, _bumper)
        assert r1.replayed is False and r1.revision == 2
        assert r2.replayed is True and r2.revision == 2 and r2.result == {"status": "bumped"}

        # Immutability triggers block UPDATE and DELETE on commands.
        with (
            pytest.raises(sqlite3.IntegrityError, match="commands is append-only"),
            db.transaction() as conn,
        ):
            conn.execute(
                "UPDATE commands SET actor = 'tamper' WHERE command_id = ?", (env.command_id,)
            )
        with (
            pytest.raises(sqlite3.IntegrityError, match="commands is append-only"),
            db.transaction() as conn,
        ):
            conn.execute("DELETE FROM commands WHERE command_id = ?", (env.command_id,))

        # DDL carries ON DELETE RESTRICT and applied_revision.
        ddl_row = db.query_one(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'commands'"
        )
        assert ddl_row is not None
        assert "ON DELETE RESTRICT" in str(ddl_row[0]).upper()
        assert "applied_revision" in str(ddl_row[0])

        # Verify ON DELETE RESTRICT on a bare run referenced only by commands.
        now_iso = dt_to_iso(utc_now())
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO runs VALUES ('run-bare', ?, ?, '07-code', 'supervised_writes', "
                "'tier_0_worktree', 'queued', 1, '{}', ?, ?)",
                (str(tmp_path), "d" * 64, now_iso, now_iso),
            )
            conn.execute(
                "INSERT INTO commands (command_id, run_id, expected_revision, applied_revision, "
                "actor, command_type, payload_json, result_json, issued_at, applied_at) "
                "VALUES ('cmd-bare', 'run-bare', 0, 1, 'mgr', 'noop', '{}', '{}', ?, ?)",
                (now_iso, now_iso),
            )
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute("DELETE FROM runs WHERE run_id = 'run-bare'")


def test_commands_v3_upgrade_from_legacy_v2_and_prefix_v3(tmp_path: Path) -> None:
    # Upgrade a legacy V2 database -> V3 gets commands RESTRICT, applied_revision, and triggers.
    legacy_v2 = tmp_path / "legacy_v2.sqlite3"
    ts = dt_to_iso(utc_now())
    raw_v2 = sqlite3.connect(str(legacy_v2))
    try:
        apply_all_migrations(raw_v2, ts)
        raw_v2.execute(
            "INSERT INTO runs VALUES ('r-v2', ?, ?, '07-code', 'supervised_writes', "
            "'tier_0_worktree', 'running', 1, '{}', ?, ?)",
            (str(tmp_path), "e" * 64, ts, ts),
        )
        raw_v2.execute(
            "INSERT INTO commands (command_id, run_id, expected_revision, actor, command_type, "
            "payload_json, result_json, issued_at, applied_at) "
            "VALUES ('c-v2', 'r-v2', 0, 'mgr', 'ping', '{}', '{\"ok\":true}', ?, ?)",
            (ts, ts),
        )
        raw_v2.commit()
    finally:
        raw_v2.close()

    with KernelDatabase(legacy_v2) as upgraded_v2:
        assert upgraded_v2.schema_version() == SCHEMA_VERSION == 3
        row_v2 = upgraded_v2.query_one(
            "SELECT applied_revision FROM commands WHERE command_id = 'c-v2'"
        )
        assert row_v2 is not None and int(row_v2["applied_revision"]) == 1
        with (
            pytest.raises(sqlite3.IntegrityError, match="commands is append-only"),
            upgraded_v2.transaction() as conn,
        ):
            conn.execute("DELETE FROM commands WHERE command_id = 'c-v2'")
        with pytest.raises(sqlite3.IntegrityError), upgraded_v2.transaction() as conn:
            conn.execute("DELETE FROM runs WHERE run_id = 'r-v2'")

    # Upgrade an existing pre-fix V3 database (already at version 3, old commands DDL).
    legacy_v3 = tmp_path / "legacy_v3.sqlite3"
    with KernelDatabase(legacy_v3):
        pass
    raw = sqlite3.connect(str(legacy_v3))
    try:
        raw.execute("DROP TRIGGER IF EXISTS trg_commands_no_update")
        raw.execute("DROP TRIGGER IF EXISTS trg_commands_no_delete")
        raw.execute("DROP TABLE commands")
        raw.execute(
            "CREATE TABLE commands (command_id TEXT PRIMARY KEY, "
            "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE, "
            "expected_revision INTEGER NOT NULL, actor TEXT NOT NULL, command_type TEXT NOT NULL, "
            "payload_json TEXT NOT NULL, result_json TEXT NOT NULL, issued_at TEXT NOT NULL, "
            "applied_at TEXT NOT NULL) STRICT"
        )
        raw.execute(
            "INSERT INTO runs VALUES ('r-old', ?, ?, '07-code', 'supervised_writes', "
            "'tier_0_worktree', 'running', 1, '{}', ?, ?)",
            (str(tmp_path), "e" * 64, ts, ts),
        )
        raw.execute(
            "INSERT INTO commands (command_id, run_id, expected_revision, actor, command_type, "
            "payload_json, result_json, issued_at, applied_at) "
            "VALUES ('c-old', 'r-old', 0, 'mgr', 'ping', '{}', '{\"ok\":true}', ?, ?)",
            (ts, ts),
        )
        raw.commit()
    finally:
        raw.close()

    with KernelDatabase(legacy_v3) as upgraded:
        assert upgraded.schema_version() == SCHEMA_VERSION == 3
        row = upgraded.query_one(
            "SELECT applied_revision FROM commands WHERE command_id = 'c-old'"
        )
        assert row is not None and int(row["applied_revision"]) == 1
        with (
            pytest.raises(sqlite3.IntegrityError, match="commands is append-only"),
            upgraded.transaction() as conn,
        ):
            conn.execute("DELETE FROM commands WHERE command_id = 'c-old'")
        with pytest.raises(sqlite3.IntegrityError), upgraded.transaction() as conn:
            conn.execute("DELETE FROM runs WHERE run_id = 'r-old'")


def test_task_store_blocks_input_required_direct_lease_run_and_zero_attempt_success(
    tmp_path: Path,
) -> None:
    with KernelDatabase(tmp_path / "tasks.sqlite3") as db:
        tasks = TaskStore(db)
        tasks.create_run(Run(run_id="run-ts", workspace_root=str(tmp_path), spec_digest="f" * 64))
        t = tasks.create_task(
            Task(
                task_id="t-edge",
                run_id="run-ts",
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Edge transition guard",
            )
        )
        leased = tasks.lease_task(t.task_id, "w-1")
        fence = LeaseFence("w-1", leased.fencing_epoch)
        tasks.suspend_for_input(t.task_id, "pause", fence=fence, suspension_kind="manual")

        # INPUT_REQUIRED -> LEASED and INPUT_REQUIRED -> RUNNING are forbidden.
        with pytest.raises(InvalidTransitionError):
            tasks.transition_task(t.task_id, TaskState.LEASED)
        with pytest.raises(InvalidTransitionError):
            tasks.transition_task(t.task_id, TaskState.RUNNING)

        # Resume -> QUEUED -> lease -> RUNNING -> VALIDATING.
        resumed = tasks.transition_task(t.task_id, TaskState.QUEUED)
        assert resumed.state is TaskState.QUEUED
        leased2 = tasks.lease_task(t.task_id, "w-2")
        fence2 = LeaseFence("w-2", leased2.fencing_epoch)
        tasks.transition_task(t.task_id, TaskState.RUNNING, fence=fence2)
        tasks.transition_task(t.task_id, TaskState.VALIDATING, fence=fence2)

        # VALIDATING -> SUCCEEDED with 0 attempts is rejected fail-closed!
        with pytest.raises(InvalidTransitionError, match="0 attempts"):
            tasks.transition_task(t.task_id, TaskState.SUCCEEDED, fence=fence2)


# ---------------------------------------------------------------------------
# 4. TraceabilityDriftScanner: 0-Approval 09-deployment & >5,000 Outbox Pagination
# ---------------------------------------------------------------------------


def test_drift_scanner_flags_zero_approval_deployment_and_paginates_outbox_over_5000(
    tmp_path: Path,
) -> None:
    with KernelDatabase(tmp_path / "drift.sqlite3") as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox)
        evidence = EvidenceStore(tmp_path / "evidence", db=db)

        # 4A. 09-deployment SUCCEEDED (1 PASS attempt), 0 approvals, no release.executed -> CRIT!
        run_id = "run-zero-apr-deploy"
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(tmp_path),
                spec_digest="1" * 64,
                stage="09-deployment",
                state=TaskState.SUCCEEDED,
            )
        )
        t_dep = tasks.create_task(
            Task(
                task_id="t-dep-no-apr",
                run_id=run_id,
                stage="09-deployment",
                role=AgentRole.VALIDATOR,
                title="Unapproved deploy",
            )
        )
        leased = tasks.lease_task(t_dep.task_id, "worker-dep")
        tasks.transition_task(
            t_dep.task_id, TaskState.RUNNING, fence=LeaseFence("worker-dep", leased.fencing_epoch)
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-dep-pass",
                    task_id=t_dep.task_id,
                    run_id=run_id,
                    fencing_epoch=leased.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="worker-dep",
            )
        )

        report = TraceabilityDriftScanner(db, evidence).scan(run_id)
        assert report.clean is False
        assert report.drift_score > 0.0
        apr_findings = [
            f for f in report.findings
            if f.category == "approval_integrity" and f.severity == "critical"
        ]
        assert len(apr_findings) == 2
        joined = " ".join(f.message for f in apr_findings)
        assert "G2" in joined and "G3" in joined

        # 4B. Breaker event beyond 5,000 outbox rows is still discovered via after_seq pagination!
        run_big = "run-big-outbox"
        tasks.create_run(
            Run(run_id=run_big, workspace_root=str(tmp_path), spec_digest="2" * 64)
        )
        base_events = outbox.list_events(run_big)
        prev_hash = base_events[-1].chain_sha256
        next_seq = outbox.latest_seq() + 1
        now_iso = dt_to_iso(utc_now())
        rows_to_insert: list[tuple[object, ...]] = []
        for idx in range(5_020):
            eid = f"evt_bulk_{idx:05d}"
            ch = compute_outbox_chain_sha256(
                seq=next_seq,
                event_id=eid,
                run_id=run_big,
                task_id=None,
                event_type="heartbeat.tick",
                actor="kernel",
                payload_json="{}",
                occurred_at=now_iso,
                prev_hash=prev_hash,
            )
            rows_to_insert.append((
                next_seq, eid, run_big, None, "heartbeat.tick", "kernel",
                "{}", now_iso, "public", "kernel", prev_hash, ch,
            ))
            prev_hash = ch
            next_seq += 1
        with db.transaction() as conn:
            conn.executemany(
                "INSERT INTO outbox (seq, event_id, run_id, task_id, event_type, actor, "
                "payload_json, occurred_at, visibility, owner_role, prev_hash, chain_sha256) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                rows_to_insert,
            )
        trip_evt = outbox.append(
            OutboxEventInput(
                run_id=run_big,
                task_id="t-late-trip",
                event_type="breaker.tripped",
                actor="validator",
                payload={"failure_signature": "late-sig"},
            )
        )
        assert trip_evt.seq > 5_000
        assert prev_hash != OUTBOX_GENESIS_HASH

        big_report = TraceabilityDriftScanner(db, evidence).scan(run_big)
        assert big_report.clean is False
        assert any(
            f.category == "breaker_tripped" and f.task_id == "t-late-trip"
            for f in big_report.findings
        ), big_report.findings
