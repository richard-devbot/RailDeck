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
        with db.transaction() as outer:
            outer.execute(
                "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                (2, "2026-01-01T00:00:00Z"),
            )
            with pytest.raises(RuntimeError), db.transaction() as inner:
                inner.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (3, "2026-01-01T00:00:00Z"),
                )
                raise RuntimeError("inner failure")

        assert db.query_one("SELECT version FROM schema_migrations WHERE version = 2") is not None
        assert db.query_one("SELECT version FROM schema_migrations WHERE version = 3") is None
