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
        assert db.schema_version() == 2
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

    # Re-opening an already-migrated V2 database must remain idempotent.
    with KernelDatabase(db_path) as db2:
        assert db2.schema_version() == 2
