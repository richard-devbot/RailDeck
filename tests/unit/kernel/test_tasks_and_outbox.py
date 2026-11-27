"""Unit tests for TaskStore DAG leases, atomic retry commits, and OutboxStore CAS."""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from pathlib import Path

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    CommandEnvelope,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
    utc_now,
)
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.outbox import (
    CommandConflictError,
    OutboxEventInput,
    OutboxStore,
    StaleRevisionError,
)
from raildeck.kernel.tasks import (
    InvalidTransitionError,
    LeaseFence,
    StaleFenceError,
    TaskStore,
    ValidationOutcomeInput,
)

pytestmark = pytest.mark.unit


def _make_run(run_id: str = "run-1") -> Run:
    return Run(run_id=run_id, workspace_root="/repo", spec_digest="sha256:abc")


def _make_task(
    task_id: str,
    run_id: str = "run-1",
    depends_on: tuple[str, ...] = (),
    *,
    max_content: int = 2,
    max_infra: int = 2,
) -> Task:
    return Task(
        task_id=task_id,
        run_id=run_id,
        stage="build",
        role=AgentRole.BUILDER,
        title=f"Task {task_id}",
        depends_on=depends_on,
        max_content_attempts=max_content,
        max_infra_retries=max_infra,
    )


def test_dag_readiness_leasing_and_stale_fence_rejection(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        tasks = TaskStore(db)
        tasks.create_run(_make_run())
        tasks.create_tasks(
            [_make_task("t1"), _make_task("t2"), _make_task("t3", depends_on=("t1", "t2"))],
        )

        ready = [t.task_id for t in tasks.list_ready_tasks("run-1")]
        assert ready == ["t1", "t2"]

        with pytest.raises(InvalidTransitionError):
            tasks.lease_task("t3", "worker-a")

        leased = tasks.lease_task("t1", "worker-a", ttl_seconds=30)
        assert leased.fencing_epoch == 1
        assert leased.lease_owner == "worker-a"

        # Reclaim after TTL expiry and re-lease with bumped epoch.
        reclaimed = tasks.reclaim_expired_leases("run-1", now=utc_now() + timedelta(seconds=60))
        assert [t.task_id for t in reclaimed] == ["t1"]
        re_leased = tasks.lease_task("t1", "worker-b")
        assert re_leased.fencing_epoch == 2

        # Old worker with stale epoch=1 is rejected.
        with pytest.raises(StaleFenceError):
            tasks.transition_task("t1", TaskState.RUNNING, fence=LeaseFence("worker-a", 1))

        # Active worker completes t1 and t2 -> unlocks t3.
        for tid, owner in (("t1", "worker-b"), ("t2", "worker-c")):
            cur = tasks.get_task(tid)
            if cur.state is TaskState.QUEUED:
                cur = tasks.lease_task(tid, owner)
            fence = LeaseFence(owner, cur.fencing_epoch)
            tasks.transition_task(tid, TaskState.RUNNING, fence=fence)
            tasks.transition_task(tid, TaskState.VALIDATING, fence=fence)
            res = tasks.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id=f"att-{tid}",
                        task_id=tid,
                        run_id="run-1",
                        fencing_epoch=cur.fencing_epoch,
                        verdict=ValidationVerdict.PASS,
                        agent_exec_ms=120,
                        cost_usd=Decimal("0.01"),
                    ),
                    lease_owner=owner,
                ),
            )
            assert res.task.state is TaskState.SUCCEEDED

        assert [t.task_id for t in tasks.list_ready_tasks("run-1")] == ["t3"]


def test_atomic_validation_retry_infra_separation_and_breaker(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        tasks = TaskStore(db)
        budgets = BudgetLedger(db)
        outbox = OutboxStore(db)
        tasks.create_run(_make_run())
        tasks.create_task(_make_task("t1", max_content=4, max_infra=1))

        # 1. Infra failure schedules retry WITHOUT burning content attempts (#626).
        t = tasks.lease_task("t1", "w1")
        tasks.transition_task("t1", TaskState.RUNNING, fence=LeaseFence("w1", t.fencing_epoch))
        res_infra = tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-infra-1",
                    task_id="t1",
                    run_id="run-1",
                    fencing_epoch=t.fencing_epoch,
                    infra_retry_count=1,
                    content_attempt_count=0,
                    verdict=ValidationVerdict.UNAVAILABLE,
                    cost_usd=None,
                ),
                lease_owner="w1",
                is_infra_failure=True,
            ),
        )
        assert res_infra.retry_scheduled is True
        assert res_infra.task.state is TaskState.QUEUED
        assert res_infra.event.payload["cost_display"] == "unpriced"

        summary = budgets.summarize("run-1", task_id="t1")
        assert summary.infra_retry_count == 1
        assert summary.content_attempt_count == 0
        assert summary.cost_display == "unpriced"

        # 2. Two identical content failure signatures trip cutoff=2 -> INPUT_REQUIRED.
        for idx in (1, 2):
            cur = tasks.lease_task("t1", f"w{idx + 1}")
            fence = LeaseFence(f"w{idx + 1}", cur.fencing_epoch)
            tasks.transition_task("t1", TaskState.RUNNING, fence=fence)
            tasks.transition_task("t1", TaskState.VALIDATING, fence=fence)
            res = tasks.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id=f"att-c-{idx}",
                        task_id="t1",
                        run_id="run-1",
                        fencing_epoch=cur.fencing_epoch,
                        verdict=ValidationVerdict.FAIL,
                        failure_signature="pytest:AssertionError:line42",
                        agent_exec_ms=250,
                        cost_usd=Decimal("0.02"),
                    ),
                    lease_owner=f"w{idx + 1}",
                    failure_signature_cutoff=2,
                ),
            )
            if idx == 1:
                assert res.retry_scheduled is True
                assert res.breaker_tripped is False
                assert res.task.state is TaskState.QUEUED
            else:
                assert res.retry_scheduled is False
                assert res.breaker_tripped is True
                assert res.task.state is TaskState.INPUT_REQUIRED
                assert res.task.lease_owner is None

        # Resume from zero-cost suspension returns task cleanly to QUEUED.
        resumed = tasks.resume_from_input("t1", actor="manager", reason="fixed env")
        assert resumed.state is TaskState.QUEUED
        events = outbox.list_events("run-1")
        assert [e.seq for e in events] == sorted(e.seq for e in events)
        assert len(tasks.list_attempts("t1")) == 3


def test_outbox_monotonic_seq_and_command_envelope_idempotency_cas(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        tasks.create_run(_make_run())

        e1 = outbox.append(OutboxEventInput("run-1", "custom.a", "tester"))
        e2 = outbox.append(OutboxEventInput("run-1", "custom.b", "tester"))
        assert e2.seq > e1.seq
        assert [e.seq for e in outbox.list_events("run-1", after_seq=e1.seq)] == [e2.seq]
        assert outbox.latest_seq("run-1") == e2.seq

        calls = 0

        def _handler(_conn: object) -> dict[str, str]:
            nonlocal calls
            calls += 1
            return {"applied": "yes"}

        env = CommandEnvelope(
            command_id="cmd-001",
            expected_revision=0,
            actor="manager",
            command_type="set_autonomy",
            payload={"level": "auto_pilot"},
        )
        r1 = outbox.apply_command("run-1", env, _handler)
        r2 = outbox.apply_command("run-1", env, _handler)
        assert r1.replayed is False and r1.revision == 1
        assert r2.replayed is True and r2.revision == 1 and r2.result == {"applied": "yes"}
        assert calls == 1

        # Same command_id with mutated payload raises CommandConflictError.
        conflict = env.model_copy(update={"payload": {"level": "read_only_recon"}})
        with pytest.raises(CommandConflictError):
            outbox.apply_command("run-1", conflict, _handler)

        # Stale expected_revision raises StaleRevisionError.
        stale = CommandEnvelope(
            command_id="cmd-002",
            expected_revision=0,
            actor="manager",
            command_type="set_autonomy",
            payload={"level": "read_only_recon"},
        )
        with pytest.raises(StaleRevisionError) as exc_info:
            outbox.apply_command("run-1", stale, _handler)
        assert exc_info.value.expected_revision == 0
        assert exc_info.value.actual_revision == 1
