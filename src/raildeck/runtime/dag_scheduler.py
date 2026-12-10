"""Parallel async TaskGroup DAG scheduler with atomic validation and retry commit (Layer 4)."""

from __future__ import annotations

import asyncio
import sys
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path

from raildeck.contracts import (
    DEFAULT_LIMIT_REGISTRY,
    RDK_FAILURE_SIGNATURE_CUTOFF,
    AgentRole,
    Attempt,
    BudgetCeiling,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.kernel import (
    InvalidTransitionError,
    TaskStore,
    ValidationCommitResult,
    ValidationOutcomeInput,
)
from raildeck.runtime.validator import ValidationRequest, ValidationRunner
from raildeck.runtime.worker import StepExecutor, TaskWorker, WorkerResult

ValidationBuilder = Callable[[Run, Task, WorkerResult], ValidationRequest]
PolicyBuilder = Callable[[Run, Task], PolicyContext]


@dataclass(frozen=True)
class SchedulerDeps:
    """Injected kernel store, governed worker, and independent validator for `DagScheduler`."""

    task_store: TaskStore
    worker: TaskWorker
    validator: ValidationRunner
    scheduler_id: str = "dag-scheduler"
    failure_signature_cutoff: int = RDK_FAILURE_SIGNATURE_CUTOFF


@dataclass(frozen=True)
class SchedulerRunResult:
    """Final snapshot returned after `DagScheduler.run()` drains a DAG."""

    run: Run
    tasks: tuple[Task, ...]
    commits: tuple[ValidationCommitResult, ...]
    suspended_tasks: tuple[str, ...]
    max_observed_concurrency: int
    suspended_attempts: tuple[Attempt, ...] = ()


@dataclass
class _RunTracker:
    semaphore: asyncio.Semaphore
    active: set[str]
    progress: asyncio.Event
    commits: list[ValidationCommitResult]
    suspended: list[str]
    suspended_attempts: list[Attempt] = field(default_factory=list)
    current_running: int = 0
    peak_concurrency: int = 0


def _default_validation_request(run: Run, task: Task, _result: WorkerResult) -> ValidationRequest:
    ctx = PolicyContext(
        run_id=run.run_id,
        task_id=task.task_id,
        stage=task.stage,
        actor_id="validator",
        role=AgentRole.VALIDATOR,
        autonomy_level=run.autonomy_level,
        isolation_tier=run.isolation_tier,
        budget_ceiling=BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ})),
        workspace_root=run.workspace_root,
        registered_tools=frozenset({"validator.run"}),
    )
    return ValidationRequest(
        run_id=run.run_id,
        task_id=task.task_id,
        check_name=f"validate:{task.task_id}",
        command=(sys.executable, "-c", "pass"),
        workspace_dir=Path(run.workspace_root),
        policy_ctx=ctx,
    )


def _attempt_counters(
    store: TaskStore,
    task_id: str,
    is_infra_failure: bool,
) -> tuple[int, int]:
    """Compute cumulative `(infra_retry_count, content_attempt_count)` separating `#626`."""
    prior = store.list_attempts(task_id)
    prev_infra = max((a.infra_retry_count for a in prior), default=0)
    prev_content = max((a.content_attempt_count for a in prior), default=0)
    if is_infra_failure:
        return prev_infra + 1, prev_content
    return prev_infra, prev_content + 1


def _resolve_final_run_state(tasks: list[Task]) -> TaskState:
    if not tasks or all(t.state is TaskState.SUCCEEDED for t in tasks):
        return TaskState.SUCCEEDED
    if any(t.state is TaskState.FAILED for t in tasks):
        return TaskState.FAILED
    if any(t.state is TaskState.INPUT_REQUIRED for t in tasks):
        return TaskState.INPUT_REQUIRED
    if all(t.state in {TaskState.SUCCEEDED, TaskState.CANCELLED} for t in tasks):
        return TaskState.CANCELLED
    return TaskState.FAILED


class DagScheduler:
    """Parallel async DAG executor powered by `asyncio.TaskGroup` and bounded semaphore."""

    def __init__(
        self,
        deps: SchedulerDeps,
        *,
        max_concurrent: int | None = None,
        env: Mapping[str, str] | None = None,
        lease_ttl_seconds: int | None = None,
    ) -> None:
        self._deps = deps
        self._max_concurrent = DEFAULT_LIMIT_REGISTRY.get("max_concurrent_tasks").resolve(
            call_value=max_concurrent,
            env=env,
        )
        self._lease_ttl = DEFAULT_LIMIT_REGISTRY.get("task_lease_ttl_seconds").resolve(
            call_value=lease_ttl_seconds,
            env=env,
        )

    @property
    def max_concurrent(self) -> int:
        """Return effective maximum concurrent tasks (`RDK_MAX_CONCURRENT_TASKS`)."""
        return self._max_concurrent

    def _try_lease(self, task_id: str, slot: int) -> Task | None:
        owner = f"{self._deps.scheduler_id}-slot-{slot}"
        try:
            return self._deps.task_store.lease_task(
                task_id,
                owner,
                ttl_seconds=self._lease_ttl,
            )
        except InvalidTransitionError:
            return None

    def _commit_outcome(
        self,
        leased: Task,
        attempt: Attempt,
        verdict: ValidationVerdict,
        is_infra_failure: bool,
    ) -> ValidationCommitResult:
        infra_cnt, content_cnt = _attempt_counters(
            self._deps.task_store,
            leased.task_id,
            is_infra_failure,
        )
        final_attempt = attempt.model_copy(
            update={
                "verdict": verdict,
                "infra_retry_count": infra_cnt,
                "content_attempt_count": content_cnt,
            }
        )
        outcome = ValidationOutcomeInput(
            attempt=final_attempt,
            lease_owner=leased.lease_owner or self._deps.scheduler_id,
            is_infra_failure=is_infra_failure,
            actor="validator",
            failure_signature_cutoff=self._deps.failure_signature_cutoff,
        )
        return self._deps.task_store.finish_validation_and_schedule_retry(outcome)

    async def _execute_one(
        self,
        run: Run,
        leased: Task,
        bundle: _TaskExecBundle,
        tracker: _RunTracker,
    ) -> None:
        try:
            async with tracker.semaphore:
                tracker.current_running += 1
                tracker.peak_concurrency = max(tracker.peak_concurrency, tracker.current_running)
                try:
                    await self._run_worker_and_validate(run, leased, bundle, tracker)
                finally:
                    tracker.current_running -= 1
        finally:
            tracker.active.discard(leased.task_id)
            tracker.progress.set()

    async def _run_worker_and_validate(
        self,
        run: Run,
        leased: Task,
        bundle: _TaskExecBundle,
        tracker: _RunTracker,
    ) -> None:
        policy_ctx = None if bundle.policy_builder is None else bundle.policy_builder(run, leased)
        worker_res = await self._deps.worker.execute_task(
            run,
            leased,
            bundle.executor,
            policy_ctx=policy_ctx,
        )
        if worker_res.suspended_for_input:
            tracker.suspended.append(leased.task_id)
            tracker.suspended_attempts.append(worker_res.attempt)
            return
        if worker_res.is_infra_failure:
            commit = self._commit_outcome(
                leased,
                worker_res.attempt,
                ValidationVerdict.UNAVAILABLE,
                True,
            )
            tracker.commits.append(commit)
            return
        if not worker_res.succeeded:
            commit = self._commit_outcome(
                leased,
                worker_res.attempt,
                ValidationVerdict.FAIL,
                False,
            )
            tracker.commits.append(commit)
            return

        val_req = bundle.validation_builder(run, leased, worker_res)
        val_res = await self._deps.validator.run_all(val_req)
        extra_ms = sum(item.elapsed_ms for item in val_res.outcomes)
        failure_sig = val_res.failure_signature or worker_res.attempt.failure_signature
        merged_attempt = worker_res.attempt.model_copy(
            update={
                "agent_exec_ms": worker_res.attempt.agent_exec_ms + extra_ms,
                "failure_signature": failure_sig,
            }
        )
        commit = self._commit_outcome(
            leased,
            merged_attempt,
            val_res.verdict,
            val_res.is_infra_failure,
        )
        tracker.commits.append(commit)

    async def run(
        self,
        run_id: str,
        executor: StepExecutor,
        *,
        validation_builder: ValidationBuilder | None = None,
        policy_builder: PolicyBuilder | None = None,
    ) -> SchedulerRunResult:
        """Schedule ready DAG tasks concurrently until succeeded, failed, or input_required."""
        store = self._deps.task_store
        store.reclaim_expired_leases(run_id)
        active_run = store.update_run_state(
            run_id,
            TaskState.RUNNING,
            actor=self._deps.scheduler_id,
        )
        bundle = _TaskExecBundle(
            executor=executor,
            validation_builder=validation_builder or _default_validation_request,
            policy_builder=policy_builder,
        )
        tracker = _RunTracker(
            semaphore=asyncio.Semaphore(self._max_concurrent),
            active=set(),
            progress=asyncio.Event(),
            commits=[],
            suspended=[],
        )
        slot_counter = 0

        async with asyncio.TaskGroup() as tg:
            while True:
                ready = [
                    t for t in store.list_ready_tasks(run_id) if t.task_id not in tracker.active
                ]
                for task in ready:
                    if len(tracker.active) >= self._max_concurrent:
                        break
                    slot_counter += 1
                    leased = self._try_lease(task.task_id, slot_counter)
                    if leased is None:
                        continue
                    tracker.active.add(leased.task_id)
                    tg.create_task(self._execute_one(active_run, leased, bundle, tracker))
                if not tracker.active:
                    if not store.list_ready_tasks(run_id):
                        break
                    continue
                tracker.progress.clear()
                await tracker.progress.wait()

        final_tasks = store.list_tasks(run_id)
        final_state = _resolve_final_run_state(final_tasks)
        final_run = store.update_run_state(run_id, final_state, actor=self._deps.scheduler_id)
        return SchedulerRunResult(
            run=final_run,
            tasks=tuple(final_tasks),
            commits=tuple(tracker.commits),
            suspended_tasks=tuple(tracker.suspended),
            max_observed_concurrency=tracker.peak_concurrency,
            suspended_attempts=tuple(tracker.suspended_attempts),
        )


@dataclass(frozen=True)
class _TaskExecBundle:
    executor: StepExecutor
    validation_builder: ValidationBuilder
    policy_builder: PolicyBuilder | None
