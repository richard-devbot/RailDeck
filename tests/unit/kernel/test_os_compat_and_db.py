"""Unit tests for cross-platform os_compat and SQLite STRICT WAL KernelDatabase."""

from __future__ import annotations

import os
import sqlite3
import stat
from pathlib import Path

import pytest
from filelock import Timeout

from raildeck.kernel.db import SCHEMA_VERSION, KernelDatabase
from raildeck.kernel.os_compat import (
    ExclusiveFileLock,
    SecurityPathError,
    atomic_write_bytes,
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
    set_readonly_file,
)
from raildeck.kernel.os_compat import windows as win_compat

pytestmark = pytest.mark.unit


def test_private_permissions_and_atomic_write(tmp_path: Path) -> None:
    private_dir = tmp_path / "vault"
    set_private_dir(private_dir)
    if os.name == "posix":
        assert stat.S_IMODE(private_dir.stat().st_mode) == 0o700

    rw_file = private_dir / "state.bin"
    atomic_write_bytes(rw_file, b"hello", readonly=False)
    assert rw_file.read_bytes() == b"hello"
    if os.name == "posix":
        assert stat.S_IMODE(rw_file.stat().st_mode) == 0o600

    ro_file = private_dir / "immutable.blob"
    atomic_write_bytes(ro_file, b"sealed", readonly=True)
    assert ro_file.read_bytes() == b"sealed"
    if os.name == "posix":
        assert stat.S_IMODE(ro_file.stat().st_mode) == 0o400
    assert [p.name for p in private_dir.iterdir() if p.name.endswith(".tmp")] == []


def test_symlink_and_foreign_owner_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    real_file = tmp_path / "real.txt"
    real_file.write_bytes(b"data")
    set_private_file(real_file)
    set_readonly_file(real_file)

    link_path = tmp_path / "evil_link"
    link_path.symlink_to(real_file)
    with pytest.raises(SecurityPathError):
        reject_symlink_or_foreign_owner(link_path)

    if os.name == "posix":
        monkeypatch.setattr(os, "geteuid", lambda: real_file.stat().st_uid + 999)
        with pytest.raises(SecurityPathError):
            reject_symlink_or_foreign_owner(real_file)


def test_windows_compat_module_reparse_and_atomic_write(tmp_path: Path) -> None:
    # Verify Windows backend functions execute cleanly without any POSIX-only refusal (Law 7).
    target = tmp_path / "win_dir" / "item.bin"
    win_compat.atomic_write_bytes(target, b"win-bytes", readonly=True)
    assert target.read_bytes() == b"win-bytes"
    win_compat.set_writable_for_replace(target)
    target.unlink()

    real = tmp_path / "real.dat"
    real.write_bytes(b"ok")
    link = tmp_path / "link.dat"
    link.symlink_to(real)
    with pytest.raises(PermissionError):
        win_compat.reject_symlink_or_foreign_owner(link)


def test_exclusive_file_lock_blocks_second_holder(tmp_path: Path) -> None:
    lock_path = tmp_path / "locks" / "kernel.lock"
    lock_a = ExclusiveFileLock(lock_path, timeout_seconds=0.5)
    lock_b = ExclusiveFileLock(lock_path, timeout_seconds=0.05)
    with lock_a, pytest.raises(Timeout):
        lock_b.acquire()
    with lock_b:
        assert lock_path.exists()


def test_kernel_database_pragmas_strict_tables_and_nested_savepoints(tmp_path: Path) -> None:
    db_path = tmp_path / "kernel" / "raildeck.db"
    with KernelDatabase(db_path) as db:
        assert db.schema_version() == SCHEMA_VERSION
        mode = db.query_one("PRAGMA journal_mode")
        sync = db.query_one("PRAGMA synchronous")
        fks = db.query_one("PRAGMA foreign_keys")
        busy = db.query_one("PRAGMA busy_timeout")
        assert mode is not None and str(mode[0]).lower() == "wal"
        assert sync is not None and int(sync[0]) == 2  # FULL
        assert fks is not None and int(fks[0]) == 1
        assert busy is not None and int(busy[0]) == 5000

        # STRICT table enforces column datatype integrity.
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                ("not-an-integer", "2026-01-01T00:00:00Z"),
            )

        # Nested savepoint rollback preserves outer transaction work.
        outer_ver = SCHEMA_VERSION + 1
        inner_ver = SCHEMA_VERSION + 2
        with db.transaction() as outer:
            outer.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (outer_ver, "2026-01-01T00:00:00Z"),
            )
            with pytest.raises(RuntimeError), db.transaction() as inner:
                inner.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (inner_ver, "2026-01-01T00:00:00Z"),
                )
                raise RuntimeError("inner failure")

        assert (
            db.query_one("SELECT version FROM schema_migrations WHERE version = ?", (outer_ver,))
            is not None
        )
        assert (
            db.query_one("SELECT version FROM schema_migrations WHERE version = ?", (inner_ver,))
            is None
        )


def test_v1_to_v2_live_migration_and_backfill(tmp_path: Path) -> None:
    from raildeck.kernel._migrations import MIGRATION_V1_STATEMENTS

    db_path = tmp_path / "legacy" / "kernel.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    ts = "2026-01-01T00:00:00+00:00"

    conn = sqlite3.connect(str(db_path))
    try:
        for stmt in MIGRATION_V1_STATEMENTS:
            conn.execute(stmt)
        conn.execute("INSERT INTO schema_migrations (version, applied_at) VALUES (1, ?)", (ts,))
        conn.execute(
            "INSERT INTO runs (run_id, workspace_root, spec_digest, stage, autonomy_level, "
            "isolation_tier, state, revision, budget_ceiling_json, created_at, updated_at) "
            "VALUES ('r1', ?, ?, '07-code', 'supervised_writes', 'tier_0_worktree', 'running', "
            "0, '{}', ?, ?)",
            (str(tmp_path), "a" * 64, ts, ts),
        )
        conn.execute(
            "INSERT INTO evidence_index (evidence_id, run_id, blob_path, sha256_hex, byte_length, "
            "kind, metadata_json, created_at) VALUES (?, 'r1', '/tmp/a', ?, 10, 'record', ?, ?)",
            ("ev_" + "1" * 64, "1" * 64, '{"predicate_type":"raildeck.stage_validation.v1"}', ts),
        )
        conn.execute(
            "INSERT INTO evidence_index (evidence_id, run_id, blob_path, sha256_hex, byte_length, "
            "kind, metadata_json, created_at) VALUES (?, 'r1', '/tmp/b', ?, 10, 'blob', '{}', ?)",
            ("ev_" + "2" * 64, "2" * 64, ts),
        )
        conn.execute(
            "INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at) VALUES ('e1', 'r1', NULL, 'stage.checked', 'validator', '{}', ?)",
            (ts,),
        )
        conn.execute(
            "INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at) VALUES ('e2', 'r1', NULL, 'task.updated', 'builder', '{}', ?)",
            (ts,),
        )
        conn.execute(
            "INSERT INTO inbox (message_id, run_id, sender, recipient, direction, kind, body, "
            "payload_json, created_at, acked_at) VALUES ('m1', 'r1', 'validator:08', 'manager', "
            "'agent_to_manager', 'status', 'check done', '{}', ?, NULL)",
            (ts,),
        )
        conn.execute(
            "INSERT INTO inbox (message_id, run_id, sender, recipient, direction, kind, body, "
            "payload_json, created_at, acked_at) VALUES ('m2', 'r1', 'builder', 'manager', "
            "'agent_to_manager', 'status', 'build ok', '{}', ?, NULL)",
            (ts,),
        )
        conn.commit()
    finally:
        conn.close()

    with KernelDatabase(db_path) as db:
        assert db.schema_version() == SCHEMA_VERSION == 3
        ev_val = db.query_one(
            "SELECT visibility, owner_role FROM evidence_index WHERE evidence_id = ?",
            ("ev_" + "1" * 64,),
        )
        ev_pub = db.query_one(
            "SELECT visibility, owner_role FROM evidence_index WHERE evidence_id = ?",
            ("ev_" + "2" * 64,),
        )
        assert ev_val is not None and (ev_val["visibility"], ev_val["owner_role"]) == (
            "validator_only",
            "validator",
        )
        assert ev_pub is not None and (ev_pub["visibility"], ev_pub["owner_role"]) == (
            "public",
            "builder",
        )
        ob_val = db.query_one("SELECT visibility, owner_role FROM outbox WHERE event_id = 'e1'")
        ob_pub = db.query_one("SELECT visibility, owner_role FROM outbox WHERE event_id = 'e2'")
        assert ob_val is not None and ob_val["visibility"] == "validator_only"
        assert ob_pub is not None and ob_pub["visibility"] == "public"
        ib_val = db.query_one("SELECT visibility, owner_role FROM inbox WHERE message_id = 'm1'")
        ib_pub = db.query_one("SELECT visibility, owner_role FROM inbox WHERE message_id = 'm2'")
        assert ib_val is not None and ib_val["visibility"] == "validator_only"
        assert ib_pub is not None and ib_pub["visibility"] == "public"
        apr_cols = {str(r[1]) for r in db.query_all("PRAGMA table_info(approvals)")}
        assert {"operator_key_id", "operator_sig_hex"} <= apr_cols
        task_cols = {str(r[1]) for r in db.query_all("PRAGMA table_info(tasks)")}
        assert "suspension_kind" in task_cols
        ob_cols = {str(r[1]) for r in db.query_all("PRAGMA table_info(outbox)")}
        assert {"visibility", "owner_role", "prev_hash", "chain_sha256"} <= ob_cols

    # Re-opening an already-migrated V3 database must remain idempotent.
    with KernelDatabase(db_path) as db2:
        assert db2.schema_version() == SCHEMA_VERSION == 3


def test_v2_to_v3_migration_restrict_fks_and_immutability_triggers(tmp_path: Path) -> None:
    from raildeck.kernel._migrations import apply_all_migrations
    from raildeck.kernel.outbox import OutboxStore

    db_path = tmp_path / "v2_upgrade" / "kernel.sqlite3"
    db_path.parent.mkdir(parents=True, exist_ok=True)
    ts = "2026-01-02T00:00:00+00:00"

    raw = sqlite3.connect(str(db_path))
    try:
        apply_all_migrations(raw, ts)
        raw.execute(
            "INSERT INTO runs VALUES ('r1', ?, ?, '07-code', 'supervised_writes', "
            "'tier_0_worktree', 'running', 0, '{}', ?, ?)",
            (str(tmp_path), "a" * 64, ts, ts),
        )
        raw.execute(
            "INSERT INTO tasks (task_id, run_id, stage, role, title, state, depends_on_json, "
            "lease_owner, lease_expires_at, fencing_epoch, revision, budget_ceiling_json, "
            "max_content_attempts, max_infra_retries, created_at, updated_at) "
            "VALUES ('t1', 'r1', '07-code', 'builder', 'Build', 'queued', '[]', "
            "NULL, NULL, 0, 0, '{}', 3, 2, ?, ?)",
            (ts, ts),
        )
        raw.execute(
            "INSERT INTO principals VALUES ('p1', 'Alice', '[\"reviewer\"]', 's', 'h', ?, 1)",
            (ts,),
        )
        raw.execute(
            "INSERT INTO approvals VALUES ('ap1', 'r1', 'G2', 'p1', 'reviewer', 'dig1', "
            "'approved', 'ok', ?, ?, 'ed25519:1234', 'deadbeef')",
            (ts, ts),
        )
        raw.execute(
            "INSERT INTO attempts VALUES ('at1', 't1', 'r1', 1, 0, 1, 0, 10, '0.01', 10, 5, "
            "'pass', NULL, ?, ?)",
            (ts, ts),
        )
        raw.execute(
            "INSERT INTO budget_entries VALUES ('b1', 'r1', 't1', 'at1', '0.01', 10, 5, 10, 0, "
            "0, 1, ?)",
            (ts,),
        )
        raw.execute(
            "INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at, visibility, owner_role) "
            "VALUES ('e1', 'r1', 't1', 'task.created', 'kernel', '{}', ?, 'public', 'kernel')",
            (ts,),
        )
        raw.execute(
            "INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at, visibility, owner_role) "
            "VALUES ('e2', 'r1', 't1', 'stage.checked', 'validator', '{}', ?, 'validator_only', "
            "'validator')",
            (ts,),
        )
        raw.execute(
            "INSERT INTO evidence_index VALUES (?, 'r1', '/tmp/e1', ?, 4, 'blob', '{}', ?, "
            "'public', 'builder')",
            ("ev_" + "3" * 64, "3" * 64, ts),
        )
        raw.commit()
    finally:
        raw.close()

    with KernelDatabase(db_path) as db:
        assert db.schema_version() == SCHEMA_VERSION == 3
        fk_on = db.query_one("PRAGMA foreign_keys")
        assert fk_on is not None and int(fk_on[0]) == 1

        # Preserved Wave A & Wave B columns and indexes.
        apr = db.query_one(
            "SELECT operator_key_id, operator_sig_hex FROM approvals WHERE approval_id = 'ap1'"
        )
        assert apr is not None and (apr["operator_key_id"], apr["operator_sig_hex"]) == (
            "ed25519:1234",
            "deadbeef",
        )
        idx_names = {
            str(r[0]) for r in db.query_all("SELECT name FROM sqlite_master WHERE type = 'index'")
        }
        expected_idxs = {
            "idx_outbox_run_seq",
            "idx_outbox_run_vis_seq",
            "idx_evidence_run_vis",
            "idx_policy_proposals_run",
        }
        assert expected_idxs <= idx_names

        # Outbox hash chain backfilled and valid.
        chain = OutboxStore(db).verify_chain("r1")
        assert chain.ok is True and chain.event_count == 2 and chain.high_water_seq == 2

        # ON DELETE RESTRICT blocks deleting parent run referenced by ledger rows.
        with pytest.raises(sqlite3.IntegrityError), db.transaction() as conn:
            conn.execute("DELETE FROM runs WHERE run_id = 'r1'")

        # Append-only triggers abort UPDATE and DELETE on all ledger tables.
        ev3 = "ev_" + "3" * 64
        blocked_ops = (
            ("UPDATE outbox SET actor = 'evil' WHERE event_id = 'e1'", "outbox is append-only"),
            ("DELETE FROM outbox WHERE event_id = 'e1'", "outbox is append-only"),
            (
                "UPDATE approvals SET decision = 'rejected' WHERE approval_id = 'ap1'",
                "approvals is append-only",
            ),
            ("DELETE FROM approvals WHERE approval_id = 'ap1'", "approvals is append-only"),
            (
                "UPDATE attempts SET verdict = 'fail' WHERE attempt_id = 'at1'",
                "attempts is append-only",
            ),
            ("DELETE FROM attempts WHERE attempt_id = 'at1'", "attempts is append-only"),
            (
                "UPDATE budget_entries SET input_tokens = 0 WHERE entry_id = 'b1'",
                "budget_entries is append-only",
            ),
            ("DELETE FROM budget_entries WHERE entry_id = 'b1'", "budget_entries is append-only"),
            ("DELETE FROM evidence_index WHERE evidence_id = ?", "evidence_index is append-only"),
            (
                "UPDATE evidence_index SET sha256_hex = '0' WHERE evidence_id = ?",
                "evidence_index is append-only",
            ),
            (
                "UPDATE evidence_index SET owner_role = 'evil' WHERE evidence_id = ?",
                "evidence_index is append-only",
            ),
        )
        for stmt, msg in blocked_ops:
            params = (ev3,) if "?" in stmt else ()
            with pytest.raises(sqlite3.IntegrityError, match=msg), db.transaction() as conn:
                conn.execute(stmt, params)

        # Monotonic tightening on evidence_index is allowed, downgrade is aborted.
        with db.transaction() as conn:
            conn.execute(
                "UPDATE evidence_index SET visibility = 'validator_only', owner_role = 'validator' "
                "WHERE evidence_id = ?",
                (ev3,),
            )
        with (
            pytest.raises(sqlite3.IntegrityError, match="evidence_index is append-only"),
            db.transaction() as conn,
        ):
            conn.execute(
                "UPDATE evidence_index SET visibility = 'public', owner_role = 'builder' "
                "WHERE evidence_id = ?",
                (ev3,),
            )

        # policy_proposals allows insert + status update, forbids delete.
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO policy_proposals VALUES ('prop1', 'r1', '07-code', 'Block env', "
                "'no env writes', 'forbid(...)', 'fs.write', 'write', '[]', '[]', 'ev_1', "
                "'proposed', NULL, NULL, NULL, ?)",
                (ts,),
            )
        with (
            pytest.raises(sqlite3.IntegrityError, match="policy_proposals cannot be deleted"),
            db.transaction() as conn,
        ):
            conn.execute("DELETE FROM policy_proposals WHERE proposal_id = 'prop1'")
