"""Trigger-immutable SQLite STRICT WAL honest metering ledger (Layer 3)."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from types import TracebackType

from raildeck.contracts import DEFAULT_LIMIT_REGISTRY, UsageEvent, UsageSummary, utc_now
from raildeck.kernel.db import (
    KernelDatabase,
    db_to_decimal,
    decimal_to_db,
    ensure_utc,
    iso_to_dt,
)
from raildeck.kernel.os_compat import (
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

_METERING_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS metering_events (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        run_id TEXT NOT NULL,
        task_id TEXT,
        provider TEXT NOT NULL,
        model TEXT NOT NULL,
        input_tokens INTEGER NOT NULL CHECK (input_tokens >= 0),
        output_tokens INTEGER NOT NULL CHECK (output_tokens >= 0),
        cost_usd TEXT,
        recorded_at TEXT NOT NULL
    ) STRICT""",
    "CREATE INDEX IF NOT EXISTS idx_metering_run_rec ON metering_events(run_id, recorded_at)",
    """CREATE TRIGGER IF NOT EXISTS trg_metering_events_no_update
    BEFORE UPDATE ON metering_events
    BEGIN SELECT RAISE(ABORT, 'metering_events is append-only'); END""",
    """CREATE TRIGGER IF NOT EXISTS trg_metering_events_no_delete
    BEFORE DELETE ON metering_events
    BEGIN SELECT RAISE(ABORT, 'metering_events is append-only'); END""",
    """CREATE TABLE IF NOT EXISTS metering_clock (
        clock_id INTEGER PRIMARY KEY CHECK (clock_id = 1),
        high_water_utc TEXT NOT NULL
    ) STRICT""",
    """CREATE TRIGGER IF NOT EXISTS trg_metering_clock_monotonic
    BEFORE UPDATE ON metering_clock WHEN NEW.high_water_utc < OLD.high_water_utc
    BEGIN SELECT RAISE(ABORT, 'metering_clock is monotonic'); END""",
    """CREATE TRIGGER IF NOT EXISTS trg_metering_clock_no_delete
    BEFORE DELETE ON metering_clock
    BEGIN SELECT RAISE(ABORT, 'metering_clock cannot be deleted'); END""",
)


class ClockRollbackError(RuntimeError):
    """Raised when an event or clock check observes a timestamp behind high_water_utc."""


def _utc_iso_fixed(value: datetime) -> str:
    """Format UTC datetime with fixed microsecond width so lexical ordering is exact."""
    return ensure_utc(value).isoformat(timespec="microseconds")


def _row_to_event(row: sqlite3.Row) -> UsageEvent:
    return UsageEvent(
        event_id=str(row["event_id"]),
        run_id=str(row["run_id"]),
        task_id=None if row["task_id"] is None else str(row["task_id"]),
        provider=str(row["provider"]),
        model=str(row["model"]),
        input_tokens=int(row["input_tokens"]),
        output_tokens=int(row["output_tokens"]),
        cost_usd=db_to_decimal(None if row["cost_usd"] is None else str(row["cost_usd"])),
        recorded_at=iso_to_dt(str(row["recorded_at"])),
    )


def _open_standalone_conn(db_path: Path, busy_timeout_ms: int) -> sqlite3.Connection:
    set_private_dir(db_path.parent)
    reject_symlink_or_foreign_owner(db_path)
    conn = sqlite3.connect(
        str(db_path),
        timeout=busy_timeout_ms / 1000.0,
        isolation_level=None,
        check_same_thread=False,
    )
    conn.row_factory = sqlite3.Row
    for pragma in (
        "journal_mode=WAL",
        "synchronous=FULL",
        "foreign_keys=ON",
        f"busy_timeout={busy_timeout_ms}",
    ):
        conn.execute(f"PRAGMA {pragma}")
    return conn


class MeteringLedger:
    """Append-only, trigger-immutable SQLite STRICT WAL metering ledger."""

    def __init__(
        self,
        target: KernelDatabase | Path | str,
        *,
        busy_timeout_ms: int | None = None,
    ) -> None:
        self._lock = threading.RLock()
        self._tx_depth = 0
        if isinstance(target, KernelDatabase):
            self._kernel_db: KernelDatabase | None = target
            self._conn: sqlite3.Connection | None = None
            self._path = target.path
        else:
            timeout = DEFAULT_LIMIT_REGISTRY.get("sqlite_busy_timeout_ms").resolve(
                call_value=busy_timeout_ms,
            )
            self._kernel_db = None
            self._path = Path(target)
            self._conn = _open_standalone_conn(self._path, timeout)
        self._ensure_schema()
        if self._kernel_db is None:
            set_private_file(self._path)

    @property
    def path(self) -> Path:
        """Return the underlying SQLite database file path."""
        return self._path

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        if self._kernel_db is not None:
            with self._kernel_db.transaction() as conn:
                yield conn
            return
        assert self._conn is not None
        with self._lock:
            is_outer = self._tx_depth == 0
            sp = f"rdk_meter_sp_{self._tx_depth}"
            self._conn.execute("BEGIN IMMEDIATE" if is_outer else f"SAVEPOINT {sp}")
            self._tx_depth += 1
            try:
                yield self._conn
            except BaseException:
                self._tx_depth -= 1
                self._conn.execute("ROLLBACK" if is_outer else f"ROLLBACK TO SAVEPOINT {sp}")
                if not is_outer:
                    self._conn.execute(f"RELEASE SAVEPOINT {sp}")
                raise
            else:
                self._tx_depth -= 1
                self._conn.execute("COMMIT" if is_outer else f"RELEASE SAVEPOINT {sp}")

    def _query_one(self, sql: str, params: tuple[object, ...] = ()) -> sqlite3.Row | None:
        if self._kernel_db is not None:
            return self._kernel_db.query_one(sql, params)
        assert self._conn is not None
        with self._lock:
            return self._conn.execute(sql, params).fetchone()  # type: ignore[no-any-return]

    def _query_all(self, sql: str, params: tuple[object, ...] = ()) -> list[sqlite3.Row]:
        if self._kernel_db is not None:
            return self._kernel_db.query_all(sql, params)
        assert self._conn is not None
        with self._lock:
            return self._conn.execute(sql, params).fetchall()

    def _ensure_schema(self) -> None:
        with self._transaction() as conn:
            for stmt in _METERING_SCHEMA_STATEMENTS:
                conn.execute(stmt)

    def _read_clock_in_tx(self, conn: sqlite3.Connection) -> datetime | None:
        row = conn.execute(
            "SELECT high_water_utc FROM metering_clock WHERE clock_id = 1"
        ).fetchone()
        return None if row is None else iso_to_dt(str(row["high_water_utc"]))

    def _upsert_clock_in_tx(
        self, conn: sqlite3.Connection, current: datetime | None, candidate: datetime
    ) -> datetime:
        iso_val = _utc_iso_fixed(candidate)
        if current is None:
            conn.execute(
                "INSERT INTO metering_clock (clock_id, high_water_utc) VALUES (1, ?)", (iso_val,)
            )
            return candidate
        if candidate > current:
            conn.execute(
                "UPDATE metering_clock SET high_water_utc = ? WHERE clock_id = 1", (iso_val,)
            )
            return candidate
        return current

    def high_water_utc(self) -> datetime | None:
        """Return the highest UTC timestamp ever observed by this ledger, or None."""
        row = self._query_one("SELECT high_water_utc FROM metering_clock WHERE clock_id = 1")
        return None if row is None else iso_to_dt(str(row["high_water_utc"]))

    def advance_clock(self, now_utc: datetime | None = None) -> datetime:
        """Validate monotonic clock progression and advance `high_water_utc` forward."""
        candidate = ensure_utc(utc_now() if now_utc is None else now_utc)
        with self._transaction() as conn:
            current = self._read_clock_in_tx(conn)
            if current is not None and candidate < current:
                raise ClockRollbackError(
                    f"Clock rollback detected: {candidate.isoformat()} < {current.isoformat()}"
                )
            return self._upsert_clock_in_tx(conn, current, candidate)

    def record(self, event: UsageEvent, *, allow_backdated: bool = False) -> UsageEvent:
        """Append an immutable usage event and advance the monotonic clock."""
        rec_dt = ensure_utc(event.recorded_at)
        with self._transaction() as conn:
            current = self._read_clock_in_tx(conn)
            if current is not None and rec_dt < current and not allow_backdated:
                raise ClockRollbackError(
                    f"Clock rollback detected: {rec_dt.isoformat()} < {current.isoformat()}"
                )
            conn.execute(
                "INSERT INTO metering_events "
                "(event_id, run_id, task_id, provider, model, input_tokens, "
                "output_tokens, cost_usd, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    event.event_id, event.run_id, event.task_id, event.provider, event.model,
                    event.input_tokens, event.output_tokens, decimal_to_db(event.cost_usd),
                    _utc_iso_fixed(rec_dt),
                ),
            )
            self._upsert_clock_in_tx(conn, current, rec_dt)
        return event.model_copy(update={"recorded_at": rec_dt})

    def list_events(self, *, run_id: str | None = None, limit: int = 1000) -> list[UsageEvent]:
        """List append-only usage events in insertion order."""
        if run_id is None:
            rows = self._query_all(
                "SELECT * FROM metering_events ORDER BY seq ASC LIMIT ?", (limit,)
            )
        else:
            rows = self._query_all(
                "SELECT * FROM metering_events WHERE run_id = ? ORDER BY seq ASC LIMIT ?",
                (run_id, limit),
            )
        return [_row_to_event(row) for row in rows]

    def summarize(self, *, run_id: str | None = None) -> UsageSummary:
        """Compute an honest UsageSummary preserving unpriced events separately from $0."""
        sql = "SELECT input_tokens, output_tokens, cost_usd FROM metering_events"
        rows = (
            self._query_all(sql) if run_id is None
            else self._query_all(f"{sql} WHERE run_id = ?", (run_id,))
        )
        priced = unpriced = total_in = total_out = 0
        total_cost = Decimal("0")
        for row in rows:
            total_in += int(row["input_tokens"])
            total_out += int(row["output_tokens"])
            if row["cost_usd"] is None:
                unpriced += 1
            else:
                priced += 1
                total_cost += Decimal(str(row["cost_usd"]))
        return UsageSummary(
            total_events=priced + unpriced, priced_events=priced, unpriced_events=unpriced,
            total_cost_usd=total_cost, total_input_tokens=total_in,
            total_output_tokens=total_out, high_water_utc=self.high_water_utc(),
        )

    def count_distinct_runs(self, *, since_utc: datetime | None = None) -> int:
        """Count distinct metered runs, optionally since a UTC cutoff timestamp."""
        sql = "SELECT COUNT(DISTINCT run_id) AS n FROM metering_events"
        row = (
            self._query_one(sql) if since_utc is None
            else self._query_one(f"{sql} WHERE recorded_at >= ?", (_utc_iso_fixed(since_utc),))
        )
        return 0 if row is None else int(row["n"])

    def close(self) -> None:
        """Close the standalone SQLite connection (no-op when borrowing KernelDatabase)."""
        if self._conn is not None:
            with self._lock:
                self._conn.close()

    def __enter__(self) -> MeteringLedger:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()
