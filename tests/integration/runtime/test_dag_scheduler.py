"""Integration tests for Layer 4 parallel TaskGroup DagScheduler and atomic kernel commits."""

from __future__ import annotations

import asyncio
import sys
from dataclasses import dataclass
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    InboxMessage,
    IsolationTier,
    PolicyContext,
    Run,
    Task,
    TaskState,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel import BudgetLedger, EvidenceStore, InboxStore, KernelDatabase, TaskStore
from raildeck.runtime.dag_scheduler import DagScheduler, SchedulerDeps
from raildeck.runtime.validator import (
    SubprocessValidatorBackend,
    ValidationOutcome,
    ValidationRequest,
    ValidationRunner,
)
from raildeck.runtime.worker import (
    StepResult,
    TaskWorker,
    WorkerDeps,
    WorkerResult,
    WorkerStepContext,
)

pytestmark = pytest.mark.integration


@dataclass(frozen=True)
class _PassBackend:
    name: str = "test.pass"
    isolation_tier: IsolationTier = IsolationTier.TIER_0_WORKTREE

    async def validate(self, request: ValidationRequest) -> ValidationOutcome:
        return ValidationOutcome(
            check_name=request.check_name,
            verdict=ValidationVerdict.PASS,
            isolation_tier=self.isolation_tier,
            summary="pass",
        )


def _make_runtime(
    tmp_path: Path,
    *,
    validator: ValidationRunner | None = None,
    max_concurrent: int | None = 3,
    env: dict[str, str] | None = None,
) -> tuple[KernelDatabase, TaskStore, BudgetLedger, InboxStore, DagScheduler, Run]:
    db = KernelDatabase(tmp_path / "kernel.db")
    task_store = TaskStore(db)
    budget_ledger = BudgetLedger(db)
    inbox_store = InboxStore(db)
    evidence_store = EvidenceStore(tmp_path / "evidence", db=db)
    ws = tmp_path / "ws"
    ws.mkdir()
    ceiling = BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(ws),),
    )
    run = task_store.create_run(
        Run(
            run_id="run_dag",
            workspace_root=str(ws),
            spec_digest="sha256:dag",
            autonomy_level=AutonomyLevel.AUTO_PILOT,
            budget_ceiling=ceiling,
        )
    )
    worker = TaskWorker(
        WorkerDeps(
            task_store=task_store,
            broker=PolicyBroker(),
            evidence_store=evidence_store,
            inbox_store=inbox_store,
            registered_tools=frozenset({"fs.read", "validator.run"}),
        ),
        worker_id="dag-worker",
    )
    val_runner = validator if validator is not None else ValidationRunner((_PassBackend(),))
    scheduler = DagScheduler(
        SchedulerDeps(task_store=task_store, worker=worker, validator=val_runner),
        max_concurrent=max_concurrent,
        env=env,
    )
    return db, task_store, budget_ledger, inbox_store, scheduler, run


async def test_dag_scheduler_proves_parallel_overlap_and_dependency_order(tmp_path: Path) -> None:
    db, store, _ledger, _inbox, scheduler, run = _make_runtime(
        tmp_path,
        max_concurrent=None,
        env={"RDK_MAX_CONCURRENT_TASKS": "2"},
    )
    assert scheduler.max_concurrent == 2

    store.create_tasks(
        (
            Task(task_id="A", run_id=run.run_id, stage="plan", role=AgentRole.BUILDER, title="A"),
            Task(
                task_id="B",
                run_id=run.run_id,
                stage="build",
                role=AgentRole.BUILDER,
                title="B",
                depends_on=("A",),
            ),
            Task(
                task_id="C",
                run_id=run.run_id,
                stage="build",
                role=AgentRole.BUILDER,
                title="C",
                depends_on=("A",),
            ),
            Task(
                task_id="D",
                run_id=run.run_id,
                stage="verify",
                role=AgentRole.BUILDER,
                title="D",
                depends_on=("B", "C"),
            ),
        )
    )

    # Barrier(2) can ONLY release if B and C truly run concurrently in asyncio.TaskGroup!
    barrier = asyncio.Barrier(2)
    order: list[str] = []

    class _DiamondExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            tid = ctx.task.task_id
            order.append(f"start:{tid}")
            if tid in {"B", "C"}:
                await asyncio.wait_for(barrier.wait(), timeout=2.0)
            order.append(f"end:{tid}")
            return StepResult(summary=f"done {tid}", succeeded=True)

    try:
        result = await scheduler.run(run.run_id, _DiamondExecutor())
        assert result.run.state is TaskState.SUCCEEDED
        assert result.max_observed_concurrency == 2
        assert all(t.state is TaskState.SUCCEEDED for t in result.tasks)
        assert order.index("end:A") < order.index("start:B")
        assert order.index("end:A") < order.index("start:C")
        assert order.index("end:B") < order.index("start:D")
        assert order.index("end:C") < order.index("start:D")
    finally:
        db.close()


async def test_dag_scheduler_separates_infra_retries_from_content_attempts_626(
    tmp_path: Path,
) -> None:
    db, store, ledger, _inbox, scheduler, run = _make_runtime(tmp_path, max_concurrent=2)
    store.create_task(
        Task(
            task_id="T_INFRA",
            run_id=run.run_id,
            stage="build",
            role=AgentRole.BUILDER,
            title="Flaky infra then pass",
            max_content_attempts=1,
            max_infra_retries=2,
        )
    )
    calls = 0

    class _InfraFlakeExecutor:
        async def execute(self, _ctx: WorkerStepContext) -> StepResult:
            nonlocal calls
            calls += 1
            if calls <= 2:
                return StepResult(
                    summary=f"transient infra outage #{calls}",
                    succeeded=False,
                    error="503 upstream gateway",
                    is_infra_failure=True,
                )
            return StepResult(summary="recovered", succeeded=True)

    try:
        result = await scheduler.run(run.run_id, _InfraFlakeExecutor())
        assert calls == 3
        assert result.run.state is TaskState.SUCCEEDED
        assert store.get_task("T_INFRA").state is TaskState.SUCCEEDED
        summary = ledger.summarize(run.run_id, task_id="T_INFRA")
        assert summary.infra_retry_count == 2
        assert summary.content_attempt_count == 1
        attempts = store.list_attempts("T_INFRA")
        assert len(attempts) == 3
        assert attempts[0].infra_retry_count == 1 and attempts[0].content_attempt_count == 0
        assert attempts[1].infra_retry_count == 2 and attempts[1].content_attempt_count == 0
        assert attempts[2].infra_retry_count == 2 and attempts[2].content_attempt_count == 1
    finally:
        db.close()


async def test_dag_scheduler_atomic_retries_and_3x_breaker_via_subprocess_validator(
    tmp_path: Path,
) -> None:
    evidence_store = EvidenceStore(tmp_path / "val_evidence")
    sub_backend = SubprocessValidatorBackend(
        broker=PolicyBroker(),
        evidence_store=evidence_store,
    )
    db, store, _ledger, _inbox, scheduler, run = _make_runtime(
        tmp_path,
        validator=ValidationRunner((sub_backend,)),
        max_concurrent=1,
    )
    store.create_task(
        Task(
            task_id="T_BREAK",
            run_id=run.run_id,
            stage="verify",
            role=AgentRole.BUILDER,
            title="Deterministic validator failure",
            max_content_attempts=5,
        )
    )

    class _AlwaysOkWorker:
        async def execute(self, _ctx: WorkerStepContext) -> StepResult:
            return StepResult(summary="produced patch", succeeded=True)

    def _build_failing_val(r: Run, t: Task, _w: WorkerResult) -> ValidationRequest:
        return ValidationRequest(
            run_id=r.run_id,
            task_id=t.task_id,
            check_name="pytest_gate",
            command=(
                sys.executable,
                "-c",
                "import sys; sys.stderr.write('AssertionError\\n'); sys.exit(1)",
            ),
            workspace_dir=Path(r.workspace_root),
            policy_ctx=PolicyContext(
                run_id=r.run_id,
                task_id=t.task_id,
                stage=t.stage,
                actor_id="validator",
                role=AgentRole.VALIDATOR,
                budget_ceiling=BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ})),
                workspace_root=r.workspace_root,
                registered_tools=frozenset({"validator.run"}),
            ),
        )

    try:
        result = await scheduler.run(
            run.run_id,
            _AlwaysOkWorker(),
            validation_builder=_build_failing_val,
        )
        # 3 identical validator failures trip the circuit breaker BEFORE max_content_attempts=5.
        assert len(result.commits) == 3
        assert result.commits[0].retry_scheduled is True
        assert result.commits[1].retry_scheduled is True
        assert result.commits[2].breaker_tripped is True
        assert store.get_task("T_BREAK").state is TaskState.INPUT_REQUIRED
        assert result.run.state is TaskState.INPUT_REQUIRED
    finally:
        db.close()


async def test_dag_scheduler_input_required_suspends_without_burning_retries_and_resumes(
    tmp_path: Path,
) -> None:
    db, store, _ledger, inbox, scheduler, run = _make_runtime(tmp_path, max_concurrent=2)
    store.create_tasks(
        (
            Task(
                task_id="T_PAUSE",
                run_id=run.run_id,
                stage="build",
                role=AgentRole.BUILDER,
                title="Paused task",
                max_content_attempts=1,
            ),
            Task(
                task_id="T_DOWNSTREAM",
                run_id=run.run_id,
                stage="verify",
                role=AgentRole.BUILDER,
                title="Downstream",
                depends_on=("T_PAUSE",),
            ),
        )
    )
    inbox.send(
        InboxMessage(
            message_id="msg_pause_dag",
            run_id=run.run_id,
            sender="manager",
            recipient="T_PAUSE",
            direction="manager_to_agent",
            kind="pause",
            body="Wait for human approval",
        )
    )

    class _OkExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            return StepResult(summary=f"ok {ctx.task.task_id}", succeeded=True)

    try:
        paused_res = await scheduler.run(run.run_id, _OkExecutor())
        assert paused_res.run.state is TaskState.INPUT_REQUIRED
        assert store.get_task("T_PAUSE").state is TaskState.INPUT_REQUIRED
        assert store.get_task("T_DOWNSTREAM").state is TaskState.QUEUED
        # Zero retries/attempts burned on suspension.
        assert store.list_attempts("T_PAUSE") == []

        store.resume_from_input("T_PAUSE", actor="human", reason="approved")
        resumed_res = await scheduler.run(run.run_id, _OkExecutor())
        assert resumed_res.run.state is TaskState.SUCCEEDED
        assert all(t.state is TaskState.SUCCEEDED for t in resumed_res.tasks)
    finally:
        db.close()


async def test_dag_scheduler_marks_run_failed_when_attempts_exhausted(tmp_path: Path) -> None:
    db, store, _ledger, _inbox, scheduler, run = _make_runtime(tmp_path, max_concurrent=2)
    store.create_tasks(
        (
            Task(
                task_id="T_FAIL",
                run_id=run.run_id,
                stage="build",
                role=AgentRole.BUILDER,
                title="Always fails",
                max_content_attempts=2,
            ),
            Task(
                task_id="T_NEVER",
                run_id=run.run_id,
                stage="verify",
                role=AgentRole.BUILDER,
                title="Blocked downstream",
                depends_on=("T_FAIL",),
            ),
        )
    )
    attempt_num = 0

    class _DistinctFailures:
        async def execute(self, _ctx: WorkerStepContext) -> StepResult:
            nonlocal attempt_num
            attempt_num += 1
            return StepResult(
                summary=f"error variant {attempt_num}",
                succeeded=False,
                error=f"distinct_err_{'alpha' if attempt_num == 1 else 'beta'}",
            )

    try:
        res = await scheduler.run(run.run_id, _DistinctFailures())
        assert res.run.state is TaskState.FAILED
        assert store.get_task("T_FAIL").state is TaskState.FAILED
        assert store.get_task("T_NEVER").state is TaskState.QUEUED
    finally:
        db.close()
