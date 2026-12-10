"""Row mappers, validation transition resolver, and 3-color DFS DAG acyclicity check (L3)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Sequence
from typing import Protocol, cast

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    Run,
    SuspensionKind,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.kernel.db import db_to_decimal, iso_to_dt

VALID_SUSPENSION_KINDS: frozenset[str] = frozenset({
    "dor_blocked",
    "approval_gate",
    "manager_pause",
    "circuit_breaker",
    "external_harness",
    "manual",
})


class ValidationOutcomeLike(Protocol):
    """Structural protocol for `ValidationOutcomeInput` to avoid circular imports."""

    @property
    def attempt(self) -> Attempt: ...
    @property
    def is_infra_failure(self) -> bool: ...
    @property
    def failure_signature_cutoff(self) -> int: ...


def row_to_run(r: sqlite3.Row) -> Run:
    """Hydrate a Layer 1 `Run` contract from a SQLite `runs` row."""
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


def row_to_task(r: sqlite3.Row) -> Task:
    """Hydrate a Layer 1 `Task` contract from a SQLite `tasks` row."""
    deps = tuple(str(d) for d in json.loads(str(r["depends_on_json"])))
    row_cols = set(r.keys())
    raw_susp = r["suspension_kind"] if "suspension_kind" in row_cols else None
    susp: SuspensionKind | None = None
    if raw_susp is not None:
        susp_str = str(raw_susp)
        if susp_str not in VALID_SUSPENSION_KINDS:
            raise ValueError(f"Corrupt suspension_kind: {susp_str!r}")
        susp = cast(SuspensionKind, susp_str)
    return Task(
        task_id=str(r["task_id"]),
        run_id=str(r["run_id"]),
        stage=str(r["stage"]),
        role=AgentRole(str(r["role"])),
        title=str(r["title"]),
        state=TaskState(str(r["state"])),
        suspension_kind=susp,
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


def row_to_attempt(r: sqlite3.Row) -> Attempt:
    """Hydrate a Layer 1 `Attempt` contract from a SQLite `attempts` row."""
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


def resolve_next_state(
    task_row: sqlite3.Row,
    outcome: ValidationOutcomeLike,
    verdict: ValidationVerdict,
    sig_hits: int,
) -> tuple[TaskState, bool, bool, int, int]:
    """Resolve next task state, retry/breaker flags, and attempt counters."""
    c_used, i_used = int(task_row["content_attempts_used"]), int(task_row["infra_retries_used"])
    max_c, max_i = int(task_row["max_content_attempts"]), int(task_row["max_infra_retries"])
    if not outcome.is_infra_failure and verdict in {ValidationVerdict.PASS, ValidationVerdict.WARN}:
        return TaskState.SUCCEEDED, False, False, c_used + 1, i_used
    if outcome.is_infra_failure:
        new_i = i_used + 1
        retry = new_i <= max_i
        return (TaskState.QUEUED if retry else TaskState.FAILED, retry, False, c_used, new_i)
    new_c = c_used + 1
    if outcome.attempt.failure_signature and sig_hits >= outcome.failure_signature_cutoff:
        return TaskState.INPUT_REQUIRED, False, True, new_c, i_used
    if new_c < max_c:
        return TaskState.QUEUED, True, False, new_c, i_used
    return TaskState.FAILED, False, False, new_c, i_used


def _check_cross_run_deps(
    conn: sqlite3.Connection,
    run_id: str,
    dep_ids: set[str],
    incoming_runs: dict[str, str],
) -> None:
    for dep in sorted(dep_ids):
        if dep in incoming_runs and incoming_runs[dep] != run_id:
            raise ValueError(
                f"Cross-run dependency rejected: run {run_id!r} cannot depend on "
                f"task {dep!r} in run {incoming_runs[dep]!r}"
            )
    if not dep_ids:
        return
    ordered = sorted(dep_ids)
    marks = ",".join("?" for _ in ordered)
    foreign = conn.execute(
        f"SELECT task_id, run_id FROM tasks WHERE task_id IN ({marks}) AND run_id != ?",
        (*ordered, run_id),
    ).fetchone()
    if foreign is not None:
        raise ValueError(
            f"Cross-run dependency rejected: run {run_id!r} cannot depend on "
            f"task {foreign['task_id']!r} in run {foreign['run_id']!r}"
        )


def _assert_acyclic(deps_by_id: dict[str, tuple[str, ...]], run_id: str) -> None:
    color: dict[str, int] = {}  # 0=unvisited, 1=visiting, 2=visited

    def _visit(node: str) -> None:
        color[node] = 1
        for dep in deps_by_id.get(node, ()):
            state = color.get(dep, 0)
            if state == 1:
                raise ValueError(
                    f"Cycle detected in task DAG for run {run_id!r}: {node!r} -> {dep!r}"
                )
            if state == 0 and dep in deps_by_id:
                _visit(dep)
        color[node] = 2

    for tid in deps_by_id:
        if color.get(tid, 0) == 0:
            _visit(tid)


def validate_task_dag_acyclic(conn: sqlite3.Connection, incoming_tasks: Sequence[Task]) -> None:
    """Validate batch uniqueness, cross-run isolation, and 3-color DFS acyclicity per run."""
    if not incoming_tasks:
        return
    incoming_runs: dict[str, str] = {}
    by_run: dict[str, list[Task]] = {}
    for task in incoming_tasks:
        if task.task_id in incoming_runs:
            raise ValueError(f"Duplicate task_id in batch: {task.task_id!r}")
        if task.task_id in task.depends_on:
            raise ValueError(f"Task {task.task_id} cannot depend on itself")
        incoming_runs[task.task_id] = task.run_id
        by_run.setdefault(task.run_id, []).append(task)

    for run_id, batch in by_run.items():
        dep_ids = {dep for t in batch for dep in t.depends_on}
        _check_cross_run_deps(conn, run_id, dep_ids, incoming_runs)
        rows = conn.execute(
            "SELECT task_id, depends_on_json FROM tasks WHERE run_id = ?",
            (run_id,),
        ).fetchall()
        deps_by_id: dict[str, tuple[str, ...]] = {
            str(r["task_id"]): tuple(str(d) for d in json.loads(str(r["depends_on_json"])))
            for r in rows
        }
        for task in batch:
            deps_by_id[task.task_id] = task.depends_on
        _assert_acyclic(deps_by_id, run_id)
