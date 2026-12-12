"""Cross-platform SQLite STRICT WAL kernel database and transaction manager."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path
from types import TracebackType
from typing import Any

from raildeck.contracts import (
    DEFAULT_LIMIT_REGISTRY,
    canonical_json_bytes,
    utc_now,
)
from raildeck.kernel._migrations import apply_all_migrations, ensure_approval_sig_columns
from raildeck.kernel._schema import (
    apply_fresh_v3_schema,
    apply_migration_v3,
    ensure_v3_triggers,
    has_existing_kernel_tables,
    needs_commands_v3_rebuild,
    rebuild_commands_v3,
)
from raildeck.kernel.os_compat import (
    ExclusiveFileLock,
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

SCHEMA_VERSION = 3


def ensure_utc(value: datetime) -> datetime:
    """Normalize any datetime to a UTC-aware datetime instance."""
    if value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value.astimezone(UTC)


def dt_to_iso(value: datetime) -> str:
    """Serialize a datetime to canonical UTC ISO-8601 string."""
    return ensure_utc(value).isoformat()


def iso_to_dt(raw: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a UTC-aware datetime."""
    parsed = datetime.fromisoformat(raw)
    return ensure_utc(parsed)


def decimal_to_db(value: Decimal | None) -> str | None:
    """Serialize finite Decimal to exact string preserving None as NULL."""
    if value is None:
        return None
    if not value.is_finite():
        raise ValueError("Decimal value must be finite")
    return format(value.normalize(), "f")


def db_to_decimal(raw: str | None) -> Decimal | None:
    """Deserialize exact Decimal string or NULL."""
    return None if raw is None else Decimal(raw)


def json_dumps_canonical(value: Any) -> str:
    """Serialize a Python/Pydantic object to deterministic JSON text."""
    return canonical_json_bytes(value).decode("utf-8")


def json_loads_dict(raw: str) -> dict[str, Any]:
    """Parse a JSON object string into a dictionary."""
    loaded = json.loads(raw)
    if not isinstance(loaded, dict):
        raise ValueError("Expected JSON object")
    return loaded


class KernelDatabase:
    """SQLite STRICT WAL database with single nested-savepoint transaction boundary."""

    def __init__(
        self,
        db_path: Path | str,
        *,
        busy_timeout_ms: int | None = None,
        read_only: bool = False,
    ) -> None:
        resolved_timeout = DEFAULT_LIMIT_REGISTRY.get("sqlite_busy_timeout_ms").resolve(
            call_value=busy_timeout_ms,
        )
        self._path = Path(db_path)
        self._read_only = read_only
        if not read_only:
            set_private_dir(self._path.parent)
        reject_symlink_or_foreign_owner(self._path)
        self._busy_timeout_ms = resolved_timeout
        self._lock = threading.RLock()
        self._tx_depth = 0
        if read_only:
            self._conn = self._connect_read_only(resolved_timeout)
            return
        self._conn = sqlite3.connect(
            str(self._path),
            timeout=resolved_timeout / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._configure_pragmas()
        self._migrate()
        set_private_file(self._path)

    def _connect_read_only(self, timeout_ms: int) -> sqlite3.Connection:
        resolved = self._path.resolve()
        wal_exists = Path(f"{resolved}-wal").exists()
        immutable = "" if (os.access(resolved.parent, os.W_OK) or wal_exists) else "&immutable=1"
        uri = f"{resolved.as_uri()}?mode=ro{immutable}"
        conn = sqlite3.connect(
            uri,
            uri=True,
            timeout=timeout_ms / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute(f"PRAGMA busy_timeout={timeout_ms}")
        return conn

    @property
    def read_only(self) -> bool:
        """Return True if this database handle was opened in forensic read-only mode."""
        return self._read_only

    @property
    def path(self) -> Path:
        """Return the SQLite database file path."""
        return self._path

    @property
    def busy_timeout_ms(self) -> int:
        """Return configured SQLite busy_timeout in milliseconds."""
        return self._busy_timeout_ms

    def _configure_pragmas(self) -> None:
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute(f"PRAGMA busy_timeout={self._busy_timeout_ms}")

    @staticmethod
    def _ensure_approval_sig_columns(conn: sqlite3.Connection) -> None:
        ensure_approval_sig_columns(conn)

    def _current_schema_version_unlocked(self) -> int:
        exists = self._conn.execute(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations'"
        ).fetchone()
        if exists is None:
            return 0
        row = self._conn.execute("SELECT MAX(version) AS v FROM schema_migrations").fetchone()
        return int(row["v"]) if row is not None and row["v"] is not None else 0

    def _run_v3_rebuild(self, now_iso: str) -> None:
        self._conn.execute("PRAGMA foreign_keys=OFF")
        self._conn.execute("PRAGMA legacy_alter_table=OFF")
        try:
            with self.transaction() as conn:
                apply_migration_v3(conn, now_iso)
        finally:
            self._conn.execute("PRAGMA foreign_keys=ON")

    def _run_commands_v3_rebuild(self) -> None:
        self._conn.execute("PRAGMA foreign_keys=OFF")
        self._conn.execute("PRAGMA legacy_alter_table=OFF")
        try:
            with self.transaction() as conn:
                rebuild_commands_v3(conn)
                ensure_v3_triggers(conn)
                fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_violations:
                    raise sqlite3.IntegrityError(
                        f"commands V3 rebuild aborted due to FK violations: {fk_violations!r}"
                    )
        finally:
            self._conn.execute("PRAGMA foreign_keys=ON")

    def _migrate(self) -> None:
        now_iso = dt_to_iso(utc_now())
        with self._lock:
            ver = self._current_schema_version_unlocked()
            if ver == 0 and not has_existing_kernel_tables(self._conn):
                with self.transaction() as conn:
                    apply_fresh_v3_schema(conn, now_iso)
                return
            if ver < 2:
                with self.transaction() as conn:
                    apply_all_migrations(conn, now_iso)
                ver = self._current_schema_version_unlocked()
            if ver < 3:
                self._run_v3_rebuild(now_iso)
                return
            if needs_commands_v3_rebuild(self._conn):
                self._run_commands_v3_rebuild()
                return
            with self.transaction() as conn:
                ensure_v3_triggers(conn)

    def schema_version(self) -> int:
        """Return the highest applied migration version."""
        with self._lock:
            row = self._conn.execute(
                "SELECT MAX(version) AS v FROM schema_migrations",
            ).fetchone()
            return int(row["v"]) if row is not None and row["v"] is not None else 0

    def exclusive_lock(self, *, timeout_seconds: float = 10.0) -> ExclusiveFileLock:
        """Return a cross-process advisory file lock paired with this database."""
        return ExclusiveFileLock(
            self._path.with_suffix(f"{self._path.suffix}.lock"),
            timeout_seconds=timeout_seconds,
        )

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run an atomic IMMEDIATE transaction (using SAVEPOINT when nested)."""
        with self._lock:
            is_outer = self._tx_depth == 0
            sp_name = f"rdk_sp_{self._tx_depth}"
            begin_sql = "BEGIN" if self._read_only else "BEGIN IMMEDIATE"
            self._conn.execute(begin_sql if is_outer else f"SAVEPOINT {sp_name}")
            self._tx_depth += 1
            try:
                yield self._conn
            except BaseException:
                self._tx_depth -= 1
                if is_outer:
                    self._conn.execute("ROLLBACK")
                else:
                    self._conn.execute(f"ROLLBACK TO SAVEPOINT {sp_name}")
                    self._conn.execute(f"RELEASE SAVEPOINT {sp_name}")
                raise
            else:
                self._tx_depth -= 1
                self._conn.execute("COMMIT" if is_outer else f"RELEASE SAVEPOINT {sp_name}")

    def query_one(self, sql: str, params: tuple[Any, ...] = ()) -> sqlite3.Row | None:
        """Execute a read query and return one row or None."""
        with self._lock:
            return self._conn.execute(sql, params).fetchone()  # type: ignore[no-any-return]

    def query_all(self, sql: str, params: tuple[Any, ...] = ()) -> list[sqlite3.Row]:
        """Execute a read query and return all matching rows."""
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> KernelDatabase:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
