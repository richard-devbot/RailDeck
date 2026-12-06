"""Cross-platform SQLite STRICT WAL kernel database and transaction manager."""

from __future__ import annotations

import json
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
from raildeck.kernel.os_compat import (
    ExclusiveFileLock,
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

SCHEMA_VERSION = 1

_MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY,
        workspace_root TEXT NOT NULL,
        spec_digest TEXT NOT NULL,
        stage TEXT NOT NULL,
        autonomy_level TEXT NOT NULL,
        isolation_tier TEXT NOT NULL,
        state TEXT NOT NULL,
        revision INTEGER NOT NULL,
        budget_ceiling_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        stage TEXT NOT NULL,
        role TEXT NOT NULL,
        title TEXT NOT NULL,
        state TEXT NOT NULL,
        depends_on_json TEXT NOT NULL,
        lease_owner TEXT,
        lease_expires_at TEXT,
        fencing_epoch INTEGER NOT NULL,
        revision INTEGER NOT NULL,
        budget_ceiling_json TEXT NOT NULL,
        max_content_attempts INTEGER NOT NULL,
        max_infra_retries INTEGER NOT NULL,
        content_attempts_used INTEGER NOT NULL DEFAULT 0,
        infra_retries_used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_tasks_run_state ON tasks(run_id, state)",
    """
    CREATE TABLE IF NOT EXISTS attempts (
        attempt_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        fencing_epoch INTEGER NOT NULL,
        infra_retry_count INTEGER NOT NULL,
        content_attempt_count INTEGER NOT NULL,
        human_wait_ms INTEGER NOT NULL,
        agent_exec_ms INTEGER NOT NULL,
        cost_usd TEXT,
        input_tokens INTEGER NOT NULL,
        output_tokens INTEGER NOT NULL,
        verdict TEXT,
        failure_signature TEXT,
        started_at TEXT NOT NULL,
        finished_at TEXT
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id, started_at)",
    """
    CREATE TABLE IF NOT EXISTS principals (
        principal_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        roles_json TEXT NOT NULL,
        secret_salt TEXT NOT NULL,
        secret_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS approvals (
        approval_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        gate_id TEXT NOT NULL,
        principal_id TEXT NOT NULL REFERENCES principals(principal_id),
        role TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        operator_key_id TEXT,
        operator_sig_hex TEXT
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_approvals_run_gate ON approvals(run_id, gate_id, created_at)",
    """
    CREATE TABLE IF NOT EXISTS budget_entries (
        entry_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        task_id TEXT,
        attempt_id TEXT,
        cost_usd TEXT,
        input_tokens INTEGER NOT NULL,
        output_tokens INTEGER NOT NULL,
        agent_exec_ms INTEGER NOT NULL,
        human_wait_ms INTEGER NOT NULL,
        infra_retry_delta INTEGER NOT NULL,
        content_attempt_delta INTEGER NOT NULL,
        recorded_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_budget_run_task ON budget_entries(run_id, task_id)",
    """
    CREATE TABLE IF NOT EXISTS inbox (
        message_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        direction TEXT NOT NULL,
        kind TEXT NOT NULL,
        body TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        acked_at TEXT
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_inbox_recipient ON inbox(run_id, recipient, acked_at)",
    """
    CREATE TABLE IF NOT EXISTS outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        task_id TEXT,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        occurred_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_outbox_run_seq ON outbox(run_id, seq)",
    """
    CREATE TABLE IF NOT EXISTS commands (
        command_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        expected_revision INTEGER NOT NULL,
        actor TEXT NOT NULL,
        command_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        result_json TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        applied_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_index (
        evidence_id TEXT PRIMARY KEY,
        run_id TEXT,
        blob_path TEXT NOT NULL,
        sha256_hex TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        kind TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS workspace_skills (
        skill_id TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        practice TEXT NOT NULL,
        role_class TEXT NOT NULL,
        status TEXT NOT NULL,
        trust_tier TEXT NOT NULL,
        file_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        token_budget INTEGER NOT NULL,
        trigger TEXT NOT NULL,
        source_run_id TEXT NOT NULL,
        source_evidence_id TEXT NOT NULL,
        approved_by TEXT NOT NULL DEFAULT '',
        approved_at TEXT,
        rejection_reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        metadata_json TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_ws_skills_status ON workspace_skills(status, practice)",
)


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
    ) -> None:
        resolved_timeout = DEFAULT_LIMIT_REGISTRY.get("sqlite_busy_timeout_ms").resolve(
            call_value=busy_timeout_ms,
        )
        self._path = Path(db_path)
        set_private_dir(self._path.parent)
        reject_symlink_or_foreign_owner(self._path)
        self._busy_timeout_ms = resolved_timeout
        self._lock = threading.RLock()
        self._tx_depth = 0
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
        cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(approvals)").fetchall()}
        if "operator_key_id" not in cols:
            conn.execute("ALTER TABLE approvals ADD COLUMN operator_key_id TEXT")
        if "operator_sig_hex" not in cols:
            conn.execute("ALTER TABLE approvals ADD COLUMN operator_sig_hex TEXT")

    def _migrate(self) -> None:
        with self.transaction() as conn:
            for stmt in _MIGRATION_V1_STATEMENTS:
                conn.execute(stmt)
            self._ensure_approval_sig_columns(conn)
            row = conn.execute(
                "SELECT version FROM schema_migrations WHERE version = ?",
                (SCHEMA_VERSION,),
            ).fetchone()
            if row is None:
                conn.execute(
                    "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
                    (SCHEMA_VERSION, dt_to_iso(utc_now())),
                )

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
            self._conn.execute("BEGIN IMMEDIATE" if is_outer else f"SAVEPOINT {sp_name}")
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
