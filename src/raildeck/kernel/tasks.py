"""DAG task store, fenced leases, and atomic validation/retry transitions."""

from __future__ import annotations

import json
import secrets
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from raildeck.contracts import (
    RDK_FAILURE_SIGNATURE_CUTOFF,
    RDK_TASK_LEASE_TTL_SECONDS,
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    OutboxEvent,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.db import (
    KernelDatabase,
    db_to_decimal,
    decimal_to_db,
    dt_to_iso,
    ensure_utc,
    iso_to_dt,
    json_dumps_canonical,
)
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore

_Q, _L, _R, _V, _I = (
    TaskState.QUEUED,
    TaskState.LEASED,
    TaskState.RUNNING,
    TaskState.VALIDATING,
    TaskState.INPUT_REQUIRED,
)
_S, _F, _C = TaskState.SUCCEEDED, TaskState.FAILED, TaskState.CANCELLED

_ALLOWED_TRANSITIONS: dict[TaskState, frozenset[TaskState]] = {
    _Q: frozenset({_L, _C}),
    _L: frozenset({_R, _Q, _I, _C}),
    _R: frozenset({_V, _I, _F, _C}),
    _V: frozenset({_S, _Q, _F, _I, _C}),
    _I: frozenset({_Q, _L, _R, _F, _C}),
    _S: frozenset(),
    _F: frozenset(),
    _C: frozenset(),
}
_LEASE_CLEARING_STATES = frozenset({_Q, _I, _S, _F, _C})


class RunNotFoundError(KeyError):
    """Raised when a run_id does not exist."""


class TaskNotFoundError(KeyError):
    """Raised when a task_id does not exist."""


class StaleFenceError(RuntimeError):
    """Raised when a worker presents a stale fencing epoch or mismatched lease owner."""


class InvalidTransitionError(ValueError):
    """Raised when a task state transition violates the workflow state machine."""


@dataclass(frozen=True)
class LeaseFence:
    """Fencing token proving active lease ownership for a task mutation."""

    owner: str
    fencing_epoch: int


@dataclass(frozen=True)
class ValidationOutcomeInput:
    """Input bundle for atomic validation commit, budget record, and retry scheduling."""

    attempt: Attempt
    lease_owner: str
    is_infra_failure: bool = False
    actor: str = "validator"
    failure_signature_cutoff: int = RDK_FAILURE_SIGNATURE_CUTOFF


@dataclass(frozen=True)
class ValidationCommitResult:
    """Atomic result returned by `finish_validation_and_schedule_retry`."""

    task: Task
    attempt: Attempt
    event: OutboxEvent
    retry_scheduled: bool
    breaker_tripped: bool


def _row_to_run(r: sqlite3.Row) -> Run:
    return Run(
        run_id=str(r["run_id"]),
        workspace_root=str(r["workspace_root"]),
        spec_digest=str(r["spec_digest"]),
        stage=str(r["stage"]),
        autonomy_level=AutonomyLevel(str(r["autonomy_level"])),
        isolation_tier=IsolationTier(str(r["isolation_tier"])),
        state=TaskState(str(r["state"])),
        revision=int(r["revision"]),
        budget_ceiling=BudgetCeiling.model_validate_json(str(r["budget_ceiling_json"])),
        created_at=iso_to_dt(str(r["created_at"])),
        updated_at=iso_to_dt(str(r["updated_at"])),
    )


def _row_to_task(r: sqlite3.Row) -> Task:
    deps = tuple(str(d) for d in json.loads(str(r["depends_on_json"])))
    return Task(
        task_id=str(r["task_id"]),
        run_id=str(r["run_id"]),
        stage=str(r["stage"]),
        role=AgentRole(str(r["role"])),
        title=str(r["title"]),
        state=TaskState(str(r["state"])),
        depends_on=deps,
        lease_owner=r["lease_owner"],
        fencing_epoch=int(r["fencing_epoch"]),
        revision=int(r["revision"]),
        budget_ceiling=BudgetCeiling.model_validate_json(str(r["budget_ceiling_json"])),
        max_content_attempts=int(r["max_content_attempts"]),
        max_infra_retries=int(r["max_infra_retries"]),
        created_at=iso_to_dt(str(r["created_at"])),
        updated_at=iso_to_dt(str(r["updated_at"])),
    )


def _row_to_attempt(r: sqlite3.Row) -> Attempt:
    v_raw, f_raw = r["verdict"], r["finished_at"]
    return Attempt(
        attempt_id=str(r["attempt_id"]),
        task_id=str(r["task_id"]),
        run_id=str(r["run_id"]),
        fencing_epoch=int(r["fencing_epoch"]),
        infra_retry_count=int(r["infra_retry_count"]),
        content_attempt_count=int(r["content_attempt_count"]),
        human_wait_ms=int(r["human_wait_ms"]),
        agent_exec_ms=int(r["agent_exec_ms"]),
        cost_usd=db_to_decimal(r["cost_usd"]),
        input_tokens=int(r["input_tokens"]),
        output_tokens=int(r["output_tokens"]),
        verdict=None if v_raw is None else ValidationVerdict(str(v_raw)),
        failure_signature=r["failure_signature"],
        started_at=iso_to_dt(str(r["started_at"])),
        finished_at=None if f_raw is None else iso_to_dt(str(f_raw)),
    )


def _deps_succeeded(conn: sqlite3.Connection, run_id: str, depends_on: tuple[str, ...]) -> bool:
    if not depends_on:
        return True
    marks = ",".join("?" for _ in depends_on)
    rows = conn.execute(
        f"SELECT task_id, state FROM tasks WHERE run_id = ? AND task_id IN ({marks})",
        (run_id, *depends_on),
    ).fetchall()
    states = {str(r["task_id"]): str(r["state"]) for r in rows}
    return all(states.get(dep) == _S.value for dep in depends_on)


def _check_fence(task: Task, fence: LeaseFence | None) -> None:
    if fence is None:
        return
    if task.fencing_epoch != fence.fencing_epoch or task.lease_owner != fence.owner:
        raise StaleFenceError(
            f"Stale fence for {task.task_id}: expected owner={task.lease_owner!r} "
            f"epoch={task.fencing_epoch}, got owner={fence.owner!r} epoch={fence.fencing_epoch}",
        )


def _resolve_next_state(
    task_row: sqlite3.Row,
    outcome: ValidationOutcomeInput,
    verdict: ValidationVerdict,
    sig_hits: int,
) -> tuple[TaskState, bool, bool, int, int]:
    c_used, i_used = int(task_row["content_attempts_used"]), int(task_row["infra_retries_used"])
    max_c, max_i = int(task_row["max_content_attempts"]), int(task_row["max_infra_retries"])
    if not outcome.is_infra_failure and verdict in {ValidationVerdict.PASS, ValidationVerdict.WARN}:
        return _S, False, False, c_used + 1, i_used
    if outcome.is_infra_failure:
        new_i = i_used + 1
        retry = new_i <= max_i
        return (_Q if retry else _F, retry, False, c_used, new_i)
    new_c = c_used + 1
    if outcome.attempt.failure_signature and sig_hits >= outcome.failure_signature_cutoff:
        return _I, False, True, new_c, i_used
    if new_c < max_c:
        return _Q, True, False, new_c, i_used
    return _F, False, False, new_c, i_used


class TaskStore:
    """SQLite-backed DAG run/task state store with fenced leases and atomic retries."""

    def __init__(self, db: KernelDatabase, outbox: OutboxStore | None = None) -> None:
        self._db = db
        self._outbox = outbox if outbox is not None else OutboxStore(db)

    def create_run(self, run: Run) -> Run:
        """Persist a new governed SDLC run and emit `run.created` atomically."""
        with self._db.transaction() as conn:
            conn.execute(
                "INSERT INTO runs (run_id, workspace_root, spec_digest, stage, autonomy_level, "
                "isolation_tier, state, revision, budget_ceiling_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run.run_id, run.workspace_root, run.spec_digest, run.stage,
                    run.autonomy_level.value, run.isolation_tier.value, run.state.value,
                    run.revision, run.budget_ceiling.model_dump_json(),
                    dt_to_iso(run.created_at), dt_to_iso(run.updated_at),
                ),
            )
            self._outbox.append(
                OutboxEventInput(
                    run.run_id, "run.created", "kernel",
                    payload={"stage": run.stage, "state": run.state.value},
                ),
            )
        return self.get_run(run.run_id)

    def get_run(self, run_id: str) -> Run:
        """Fetch a persisted Run by ID or raise RunNotFoundError."""
        row = self._db.query_one("SELECT * FROM runs WHERE run_id = ?", (run_id,))
        if row is None:
            raise RunNotFoundError(f"Run not found: {run_id}")
        return _row_to_run(row)

    def update_run_state(self, run_id: str, state: TaskState, actor: str = "kernel") -> Run:
        """Update a run's lifecycle state and bump revision atomically."""
        with self._db.transaction() as conn:
            if conn.execute("SELECT 1 FROM runs WHERE run_id = ?", (run_id,)).fetchone() is None:
                raise RunNotFoundError(f"Run not found: {run_id}")
            conn.execute(
                "UPDATE runs SET state = ?, revision = revision + 1, updated_at = ? "
                "WHERE run_id = ?",
                (state.value, dt_to_iso(utc_now()), run_id),
            )
            self._outbox.append(
                OutboxEventInput(
                    run_id, "run.state_changed", actor, payload={"state": state.value}
                ),
            )
        return self.get_run(run_id)

    def create_task(self, task: Task) -> Task:
        """Insert a DAG task node and emit `task.created` atomically."""
        return self.create_tasks((task,))[0]

    def create_tasks(self, tasks: Sequence[Task]) -> list[Task]:
        """Insert multiple DAG tasks atomically in one transaction."""
        with self._db.transaction() as conn:
            for task in tasks:
                if task.task_id in task.depends_on:
                    raise ValueError(f"Task {task.task_id} cannot depend on itself")
                self._insert_task_row(conn, task)
        return [self.get_task(t.task_id) for t in tasks]

    def _insert_task_row(self, conn: sqlite3.Connection, t: Task) -> None:
        conn.execute(
            "INSERT INTO tasks (task_id, run_id, stage, role, title, state, depends_on_json, "
            "lease_owner, lease_expires_at, fencing_epoch, revision, budget_ceiling_json, "
            "max_content_attempts, max_infra_retries, created_at, updated_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?)",
            (
                t.task_id, t.run_id, t.stage, t.role.value, t.title, t.state.value,
                json_dumps_canonical(list(t.depends_on)), t.lease_owner, t.fencing_epoch,
                t.revision, t.budget_ceiling.model_dump_json(), t.max_content_attempts,
                t.max_infra_retries, dt_to_iso(t.created_at), dt_to_iso(t.updated_at),
            ),
        )
        self._outbox.append(
            OutboxEventInput(
                t.run_id, "task.created", "kernel", task_id=t.task_id,
                payload={"stage": t.stage, "role": t.role.value, "state": t.state.value},
            ),
        )

    def get_task(self, task_id: str) -> Task:
        """Fetch a task by ID or raise TaskNotFoundError."""
        row = self._db.query_one("SELECT * FROM tasks WHERE task_id = ?", (task_id,))
        if row is None:
            raise TaskNotFoundError(f"Task not found: {task_id}")
        return _row_to_task(row)

    def list_tasks(self, run_id: str, *, state: TaskState | None = None) -> list[Task]:
        """List all tasks for a run, optionally filtered by state."""
        if state is None:
            rows = self._db.query_all(
                "SELECT * FROM tasks WHERE run_id = ? ORDER BY created_at ASC, task_id ASC",
                (run_id,),
            )
        else:
            rows = self._db.query_all(
                "SELECT * FROM tasks WHERE run_id = ? AND state = ? "
                "ORDER BY created_at ASC, task_id ASC",
                (run_id, state.value),
            )
        return [_row_to_task(row) for row in rows]

    def list_ready_tasks(self, run_id: str) -> list[Task]:
        """Return all QUEUED tasks whose `depends_on` predecessors have all SUCCEEDED."""
        all_tasks = self.list_tasks(run_id)
        succeeded = {t.task_id for t in all_tasks if t.state is _S}
        return [t for t in all_tasks if t.state is _Q and all(d in succeeded for d in t.depends_on)]

    def lease_task(
        self, task_id: str, owner: str, *, ttl_seconds: int = RDK_TASK_LEASE_TTL_SECONDS
    ) -> Task:
        """Acquire a fenced lease on a ready QUEUED task, incrementing fencing_epoch."""
        now = utc_now()
        exp = dt_to_iso(now + timedelta(seconds=ttl_seconds))
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise TaskNotFoundError(f"Task not found: {task_id}")
            task = _row_to_task(row)
            if task.state is not _Q:
                raise InvalidTransitionError(f"Cannot lease task in state {task.state.value}")
            if not _deps_succeeded(conn, task.run_id, task.depends_on):
                raise InvalidTransitionError(f"Task {task_id} has unsatisfied dependencies")
            epoch = task.fencing_epoch + 1
            conn.execute(
                "UPDATE tasks SET state = ?, lease_owner = ?, lease_expires_at = ?, "
                "fencing_epoch = ?, revision = revision + 1, updated_at = ? WHERE task_id = ?",
                (_L.value, owner, exp, epoch, dt_to_iso(now), task_id),
            )
            self._outbox.append(
                OutboxEventInput(
                    task.run_id, "task.leased", owner, task_id=task_id,
                    payload={"fencing_epoch": epoch, "lease_owner": owner},
                ),
            )
        return self.get_task(task_id)

    def reclaim_expired_leases(self, run_id: str, *, now: datetime | None = None) -> list[Task]:
        """Return expired leased/running tasks to QUEUED so another worker can re-lease."""
        check_time = utc_now() if now is None else ensure_utc(now)
        reclaimed: list[str] = []
        with self._db.transaction() as conn:
            rows = conn.execute(
                "SELECT task_id, lease_owner, lease_expires_at FROM tasks "
                "WHERE run_id = ? AND state IN (?, ?) AND lease_expires_at IS NOT NULL",
                (run_id, _L.value, _R.value),
            ).fetchall()
            for row in rows:
                if iso_to_dt(str(row["lease_expires_at"])) > check_time:
                    continue
                tid = str(row["task_id"])
                conn.execute(
                    "UPDATE tasks SET state = ?, lease_owner = NULL, lease_expires_at = NULL, "
                    "revision = revision + 1, updated_at = ? WHERE task_id = ?",
                    (_Q.value, dt_to_iso(check_time), tid),
                )
                self._outbox.append(
                    OutboxEventInput(
                        run_id, "task.lease_reclaimed", "kernel", task_id=tid,
                        payload={"previous_owner": row["lease_owner"]},
                    ),
                )
                reclaimed.append(tid)
        return [self.get_task(tid) for tid in reclaimed]

    def transition_task(
        self, task_id: str, new_state: TaskState, *, fence: LeaseFence | None = None
    ) -> Task:
        """Advance a task along a valid state transition, enforcing fencing if provided."""
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise TaskNotFoundError(f"Task not found: {task_id}")
            task = _row_to_task(row)
            _check_fence(task, fence)
            if new_state not in _ALLOWED_TRANSITIONS[task.state]:
                raise InvalidTransitionError(
                    f"Illegal transition {task.state.value} -> {new_state.value}",
                )
            clear = int(new_state in _LEASE_CLEARING_STATES)
            conn.execute(
                "UPDATE tasks SET state = ?, "
                "lease_owner = CASE WHEN ? THEN NULL ELSE lease_owner END, "
                "lease_expires_at = CASE WHEN ? THEN NULL ELSE lease_expires_at END, "
                "revision = revision + 1, updated_at = ? WHERE task_id = ?",
                (new_state.value, clear, clear, dt_to_iso(utc_now()), task_id),
            )
            self._outbox.append(
                OutboxEventInput(
                    task.run_id, "task.state_changed", fence.owner if fence else "kernel",
                    task_id=task_id, payload={"from": task.state.value, "to": new_state.value},
                ),
            )
        return self.get_task(task_id)

    def suspend_for_input(
        self, task_id: str, reason: str, *, fence: LeaseFence | None = None
    ) -> Task:
        """Suspend task to zero-cost indefinite `input_required`, releasing its lease."""
        with self._db.transaction():
            task = self.transition_task(task_id, _I, fence=fence)
            self._outbox.append(
                OutboxEventInput(
                    task.run_id, "task.input_required", fence.owner if fence else "kernel",
                    task_id=task_id, payload={"reason": reason},
                ),
            )
        return task

    def resume_from_input(self, task_id: str, actor: str, *, reason: str = "") -> Task:
        """Resume a suspended `input_required` task back to `queued` for re-leasing."""
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (task_id,)).fetchone()
            if row is None:
                raise TaskNotFoundError(f"Task not found: {task_id}")
            task = _row_to_task(row)
            if task.state is not _I:
                raise InvalidTransitionError(f"Task {task_id} is not suspended in input_required")
            conn.execute(
                "UPDATE tasks SET state = ?, revision = revision + 1, updated_at = ? "
                "WHERE task_id = ?",
                (_Q.value, dt_to_iso(utc_now()), task_id),
            )
            self._outbox.append(
                OutboxEventInput(
                    task.run_id, "task.resumed", actor, task_id=task_id, payload={"reason": reason}
                ),
            )
        return self.get_task(task_id)

    def finish_validation_and_schedule_retry(
        self, outcome: ValidationOutcomeInput
    ) -> ValidationCommitResult:
        """Commit attempt verdict, budget entry, next retry/fail state, and outbox in ONE tx."""
        att = outcome.attempt
        verdict = ValidationVerdict.UNAVAILABLE if att.verdict is None else att.verdict
        now = utc_now()
        committed = att.model_copy(
            update={"verdict": verdict, "finished_at": att.finished_at or now},
        )
        with self._db.transaction() as conn:
            row = conn.execute("SELECT * FROM tasks WHERE task_id = ?", (att.task_id,)).fetchone()
            if row is None:
                raise TaskNotFoundError(f"Task not found: {att.task_id}")
            task = _row_to_task(row)
            _check_fence(task, LeaseFence(outcome.lease_owner, att.fencing_epoch))
            if task.state not in {_R, _V}:
                raise InvalidTransitionError(
                    f"Cannot finish validation from task state {task.state.value}",
                )
            self._insert_attempt_and_budget(conn, committed, outcome.is_infra_failure, now)
            sig_hits = self._count_failure_signature(conn, att.task_id, att.failure_signature)
            next_state, retry_sched, breaker, c_used, i_used = _resolve_next_state(
                row, outcome, verdict, sig_hits
            )
            conn.execute(
                "UPDATE tasks SET state = ?, lease_owner = NULL, lease_expires_at = NULL, "
                "revision = revision + 1, content_attempts_used = ?, infra_retries_used = ?, "
                "updated_at = ? WHERE task_id = ?",
                (next_state.value, c_used, i_used, dt_to_iso(now), att.task_id),
            )
            event = self._outbox.append(
                OutboxEventInput(
                    att.run_id, "task.validation_committed", outcome.actor, task_id=att.task_id,
                    payload={
                        "attempt_id": committed.attempt_id, "verdict": verdict.value,
                        "next_state": next_state.value, "retry_scheduled": retry_sched,
                        "breaker_tripped": breaker, "is_infra_failure": outcome.is_infra_failure,
                        "cost_display": committed.cost_display,
                    },
                ),
            )
        return ValidationCommitResult(
            self.get_task(att.task_id), committed, event, retry_sched, breaker
        )

    @staticmethod
    def _insert_attempt_and_budget(
        conn: sqlite3.Connection, a: Attempt, is_infra: bool, now: datetime
    ) -> None:
        conn.execute(
            "INSERT INTO attempts (attempt_id, task_id, run_id, fencing_epoch, infra_retry_count, "
            "content_attempt_count, human_wait_ms, agent_exec_ms, cost_usd, input_tokens, "
            "output_tokens, verdict, failure_signature, started_at, finished_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                a.attempt_id, a.task_id, a.run_id, a.fencing_epoch, a.infra_retry_count,
                a.content_attempt_count, a.human_wait_ms, a.agent_exec_ms,
                decimal_to_db(a.cost_usd), a.input_tokens, a.output_tokens,
                None if a.verdict is None else a.verdict.value, a.failure_signature,
                dt_to_iso(a.started_at),
                None if a.finished_at is None else dt_to_iso(a.finished_at),
            ),
        )
        conn.execute(
            "INSERT INTO budget_entries (entry_id, run_id, task_id, attempt_id, cost_usd, "
            "input_tokens, output_tokens, agent_exec_ms, human_wait_ms, infra_retry_delta, "
            "content_attempt_delta, recorded_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                f"bud_{secrets.token_hex(10)}", a.run_id, a.task_id, a.attempt_id,
                decimal_to_db(a.cost_usd), a.input_tokens, a.output_tokens, a.agent_exec_ms,
                a.human_wait_ms, int(is_infra), int(not is_infra), dt_to_iso(now),
            ),
        )

    @staticmethod
    def _count_failure_signature(conn: sqlite3.Connection, task_id: str, sig: str | None) -> int:
        if not sig:
            return 0
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM attempts WHERE task_id = ? AND failure_signature = ?",
            (task_id, sig),
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    def list_attempts(self, task_id: str) -> list[Attempt]:
        """List persisted execution attempts for a task in chronological order."""
        rows = self._db.query_all(
            "SELECT * FROM attempts WHERE task_id = ? ORDER BY started_at ASC, rowid ASC",
            (task_id,),
        )
        return [_row_to_attempt(row) for row in rows]
