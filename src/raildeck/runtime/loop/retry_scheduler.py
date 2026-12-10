"""Retry-with-backoff policy, missed-run schedule table, and startup recovery (Layer 4)."""

from __future__ import annotations

import hashlib
import math
import secrets
import sqlite3
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

from raildeck.contracts import Task, TaskState, utc_now
from raildeck.kernel.db import KernelDatabase, dt_to_iso, ensure_utc, iso_to_dt
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.executors.errors import ClassifiedError, ErrorClass, classify_error

_CREATE_SCHEDULES_SQL = (
    "CREATE TABLE IF NOT EXISTS schedules ("
    "schedule_id TEXT PRIMARY KEY, run_id TEXT, name TEXT NOT NULL, "
    "interval_seconds INTEGER NOT NULL CHECK (interval_seconds > 0), "
    "next_run_at TEXT NOT NULL, last_run_at TEXT, "
    "enabled INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL) STRICT"
)
_CREATE_SCHEDULES_IDX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_schedules_enabled_next ON schedules(enabled, next_run_at)"
)
_NON_RETRYABLE_TOKENS: tuple[str, ...] = (
    "NEEDS_CONTEXT", "INPUT_REQUIRED", "BLOCKED_POLICY", "POLICY_DENIED",
)
_HUMAN_ESCALATE = frozenset({ErrorClass.BILLING_QUOTA, ErrorClass.AUTH_ERROR})
_BLOCKED_STATES = frozenset({TaskState.INPUT_REQUIRED, TaskState.FAILED, TaskState.CANCELLED})
OutcomeInput = BaseException | int | str | TaskState | ClassifiedError


class RetryAction(StrEnum):
    """Action selected after classifying a task/provider failure."""

    RETRY = "retry"
    ESCALATE_HUMAN = "escalate_human"
    COMPACT_AND_RETRY = "compact_and_retry"
    FAIL_TERMINAL = "fail_terminal"


@dataclass(frozen=True)
class RetryPolicy:
    """Bounded exponential-backoff policy separating transient infra retries from human blocks."""

    max_infra_retries: int = 3
    base_delay_s: float = 2.0
    max_delay_s: float = 60.0
    backoff_factor: float = 2.0
    jitter_ratio: float = 0.25

    def __post_init__(self) -> None:
        floats = (self.base_delay_s, self.max_delay_s, self.backoff_factor, self.jitter_ratio)
        if self.max_infra_retries < 0 or any(not math.isfinite(v) for v in floats):
            raise ValueError("max_infra_retries must be >= 0 and floats must be finite")
        if self.base_delay_s < 0.0 or self.max_delay_s < self.base_delay_s:
            raise ValueError("must satisfy 0.0 <= base_delay_s <= max_delay_s")
        if self.backoff_factor < 1.0 or not (0.0 <= self.jitter_ratio <= 1.0):
            raise ValueError("backoff_factor must be >= 1.0 and jitter_ratio in [0.0, 1.0]")

    def decide(
        self, outcome: OutcomeInput, *, attempt: int = 1, jitter_seed: int | str | None = None
    ) -> RetryDecision:
        """Evaluate whether `outcome` should be retried under this policy."""
        return evaluate_retry_decision(
            outcome, attempt=attempt, policy=self, jitter_seed=jitter_seed
        )


@dataclass(frozen=True)
class RetryDecision:
    """Deterministic classification of whether and when to retry a failed step."""

    should_retry: bool
    action: RetryAction
    delay_seconds: float
    attempt_next: int
    error_class: ErrorClass | None
    reason: str


@dataclass(frozen=True)
class RecoveryPlan:
    """Deterministic startup recovery plan computed from persisted SQLite run/task state."""

    run_id: str
    completed_tasks: tuple[str, ...]
    resumable_tasks: tuple[str, ...]
    blocked_tasks: tuple[str, ...]
    stale_leases_reclaimed: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize this recovery plan to a JSON-safe dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class ScheduleRecord:
    """Persistent lightweight schedule row supporting missed-run recovery on startup."""

    schedule_id: str
    run_id: str | None
    name: str
    interval_seconds: int
    next_run_at: datetime
    last_run_at: datetime | None
    enabled: bool
    created_at: datetime

    def to_dict(self) -> dict[str, Any]:
        """Serialize schedule metadata to a JSON-safe dictionary."""
        return {
            "schedule_id": self.schedule_id,
            "run_id": self.run_id,
            "name": self.name,
            "interval_seconds": self.interval_seconds,
            "next_run_at": dt_to_iso(self.next_run_at),
            "last_run_at": None if self.last_run_at is None else dt_to_iso(self.last_run_at),
            "enabled": self.enabled,
            "created_at": dt_to_iso(self.created_at),
        }


def compute_backoff_delay(
    attempt: int,
    policy: RetryPolicy,
    *,
    jitter_seed: int | str | None = None,
    retry_after_ms: int | None = None,
) -> float:
    """Compute a pure deterministic capped exponential backoff delay in seconds."""
    exp = max(0, attempt - 1)
    raw = min(policy.max_delay_s, policy.base_delay_s * (policy.backoff_factor**exp))
    if retry_after_ms is not None and retry_after_ms > 0:
        raw = max(raw, min(policy.max_delay_s, retry_after_ms / 1000.0))
    if jitter_seed is None or policy.jitter_ratio == 0.0 or raw == 0.0:
        return round(raw, 6)
    digest = hashlib.sha256(f"{jitter_seed}:{attempt}".encode()).digest()
    unit = int.from_bytes(digest[:8], "big") / float((1 << 64) - 1)
    jittered = raw + raw * policy.jitter_ratio * (2.0 * unit - 1.0)
    return round(min(policy.max_delay_s, max(0.0, jittered)), 6)


def _match_non_retryable(outcome: object) -> str | None:
    if isinstance(outcome, TaskState):
        return "INPUT_REQUIRED" if outcome is TaskState.INPUT_REQUIRED else None
    if isinstance(outcome, (str, BaseException)):
        upper = str(outcome).strip().upper()
        for token in _NON_RETRYABLE_TOKENS:
            if token in upper:
                return token
    return None


def _classify_outcome(outcome: OutcomeInput) -> ClassifiedError:
    if isinstance(outcome, ClassifiedError):
        return outcome
    if isinstance(outcome, (BaseException, int)):
        return classify_error(outcome)
    text = outcome.value if isinstance(outcome, TaskState) else str(outcome)
    if "BLOCKED_INFRA" in text.upper():
        return ClassifiedError(ErrorClass.TRANSIENT_INFRA, True, False, None, text)
    return classify_error(RuntimeError(text))


def evaluate_retry_decision(
    outcome: OutcomeInput,
    *,
    attempt: int = 1,
    policy: RetryPolicy | None = None,
    jitter_seed: int | str | None = None,
) -> RetryDecision:
    """Retry transient infra up to cap; fail-fast on NEEDS_CONTEXT/INPUT_REQUIRED/policy/billing."""
    active = RetryPolicy() if policy is None else policy
    if attempt < 1:
        raise ValueError("attempt must be >= 1")
    blocked = _match_non_retryable(outcome)
    if blocked is not None:
        reason = f"Non-retryable {blocked}: escalate directly to human Decision Queue."
        return RetryDecision(False, RetryAction.ESCALATE_HUMAN, 0.0, attempt, None, reason)

    err = _classify_outcome(outcome)
    ec = err.error_class
    if ec in _HUMAN_ESCALATE:
        reason = f"Fail-fast {ec.value}: {err.message}"
        return RetryDecision(False, RetryAction.ESCALATE_HUMAN, 0.0, attempt, ec, reason)
    if err.requires_compaction:
        reason = f"Context overflow requires compaction before retry: {err.message}"
        return RetryDecision(False, RetryAction.COMPACT_AND_RETRY, 0.0, attempt, ec, reason)
    if err.retryable_infra and attempt <= active.max_infra_retries:
        delay = compute_backoff_delay(
            attempt, active, jitter_seed=jitter_seed, retry_after_ms=err.retry_after_ms
        )
        reason = f"Transient {ec.value} (retry {attempt}/{active.max_infra_retries} in {delay}s)"
        return RetryDecision(True, RetryAction.RETRY, delay, attempt + 1, ec, reason)
    reason = f"Terminal or retries exhausted ({ec.value}): {err.message}"
    return RetryDecision(False, RetryAction.FAIL_TERMINAL, 0.0, attempt, ec, reason)


def _row_to_schedule(row: sqlite3.Row) -> ScheduleRecord:
    last_raw = row["last_run_at"]
    return ScheduleRecord(
        str(row["schedule_id"]),
        None if row["run_id"] is None else str(row["run_id"]),
        str(row["name"]),
        int(row["interval_seconds"]),
        iso_to_dt(str(row["next_run_at"])),
        None if last_raw is None else iso_to_dt(str(last_raw)),
        bool(int(row["enabled"])),
        iso_to_dt(str(row["created_at"])),
    )


def _propagate_blocked_ids(tasks: list[Task]) -> set[str]:
    blocked_ids = {t.task_id for t in tasks if t.state in _BLOCKED_STATES}
    queued = [t for t in tasks if t.state is TaskState.QUEUED]
    changed = True
    while changed:
        changed = False
        for task in queued:
            if task.task_id not in blocked_ids and any(d in blocked_ids for d in task.depends_on):
                blocked_ids.add(task.task_id)
                changed = True
    return blocked_ids


class PipelineRecoveryManager:
    """Computes deterministic startup recovery plans and tracks missed schedules in SQLite."""

    def __init__(
        self,
        db: KernelDatabase,
        task_store: TaskStore | None = None,
        outbox: OutboxStore | None = None,
    ) -> None:
        self._db = db
        self._outbox = outbox if outbox is not None else OutboxStore(db)
        self._task_store = task_store if task_store is not None else TaskStore(db, self._outbox)
        with self._db.transaction() as conn:
            conn.execute(_CREATE_SCHEDULES_SQL)
            conn.execute(_CREATE_SCHEDULES_IDX_SQL)

    def plan_recovery(
        self, run_id: str, *, now: datetime | None = None, reclaim_leases: bool = True
    ) -> RecoveryPlan:
        """Inspect persisted tasks, reclaim stale leases, and skip SUCCEEDED tasks idempotently."""
        check_now = utc_now() if now is None else ensure_utc(now)
        self._task_store.get_run(run_id)
        reclaimed_ids: tuple[str, ...] = ()
        if reclaim_leases:
            reclaimed = self._task_store.reclaim_expired_leases(run_id, now=check_now)
            reclaimed_ids = tuple(t.task_id for t in reclaimed)

        tasks = self._task_store.list_tasks(run_id)
        completed = tuple(t.task_id for t in tasks if t.state is TaskState.SUCCEEDED)
        blocked_ids = _propagate_blocked_ids(tasks)
        blocked = [t.task_id for t in tasks if t.task_id in blocked_ids]
        resumable = [
            t.task_id
            for t in tasks
            if t.state is TaskState.QUEUED and t.task_id not in blocked_ids
        ]

        plan = RecoveryPlan(run_id, completed, tuple(resumable), tuple(blocked), reclaimed_ids)
        if reclaimed_ids:
            evt = OutboxEventInput(
                run_id, "recovery.planned", "recovery-manager", payload=plan.to_dict()
            )
            self._outbox.append(evt)
        return plan

    def recover_all_active_runs(self, *, now: datetime | None = None) -> list[RecoveryPlan]:
        """Compute recovery plans across every non-terminal persisted run on startup."""
        rows = self._db.query_all(
            "SELECT run_id FROM runs WHERE state NOT IN (?, ?, ?) ORDER BY created_at ASC",
            (TaskState.SUCCEEDED.value, TaskState.FAILED.value, TaskState.CANCELLED.value),
        )
        return [self.plan_recovery(str(row["run_id"]), now=now) for row in rows]

    def create_schedule(
        self,
        name: str,
        interval_seconds: int,
        *,
        run_id: str | None = None,
        next_run_at: datetime | None = None,
    ) -> ScheduleRecord:
        """Persist a lightweight recurring schedule for missed-run recovery."""
        cleaned = name.strip()
        if not cleaned or interval_seconds <= 0:
            raise ValueError("schedule requires non-empty name and interval_seconds > 0")
        now = utc_now()
        next_dt = (
            now + timedelta(seconds=interval_seconds)
            if next_run_at is None
            else ensure_utc(next_run_at)
        )
        sid = f"sched_{secrets.token_hex(8)}"
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO schedules (schedule_id, run_id, name, interval_seconds, "
                "next_run_at, last_run_at, enabled, created_at) VALUES (?, ?, ?, ?, ?, NULL, 1, ?)",
                (sid, run_id, cleaned, interval_seconds, dt_to_iso(next_dt), dt_to_iso(now)),
            )
        row = self._db.query_one("SELECT * FROM schedules WHERE schedule_id = ?", (sid,))
        assert row is not None
        return _row_to_schedule(row)

    def due_missed_schedules(
        self, now: datetime | None = None, *, mark_fired: bool = False
    ) -> list[ScheduleRecord]:
        """Return enabled schedules whose `next_run_at <= now` for missed-run startup recovery."""
        check_now = utc_now() if now is None else ensure_utc(now)
        rows = self._db.query_all(
            "SELECT * FROM schedules WHERE enabled = 1 ORDER BY next_run_at ASC, schedule_id ASC",
        )
        due = [rec for row in rows if (rec := _row_to_schedule(row)).next_run_at <= check_now]
        if mark_fired and due:
            sql = "UPDATE schedules SET last_run_at = ?, next_run_at = ? WHERE schedule_id = ?"
            with self._db.transaction() as conn:
                for rec in due:
                    nxt = check_now + timedelta(seconds=rec.interval_seconds)
                    conn.execute(sql, (dt_to_iso(check_now), dt_to_iso(nxt), rec.schedule_id))
        return due

    def list_schedules(self, *, enabled_only: bool = True) -> list[ScheduleRecord]:
        """List persisted schedules ordered by next execution time."""
        clause = "WHERE enabled = 1 " if enabled_only else ""
        sql = f"SELECT * FROM schedules {clause}ORDER BY next_run_at ASC, schedule_id ASC"
        return [_row_to_schedule(row) for row in self._db.query_all(sql)]


__all__ = [
    "PipelineRecoveryManager", "RecoveryPlan", "RetryAction", "RetryDecision",
    "RetryPolicy", "ScheduleRecord", "compute_backoff_delay", "evaluate_retry_decision",
]
