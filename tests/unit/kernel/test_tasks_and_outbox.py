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

        # Old worker with stale epoch OR wrong owner is rejected.
        with pytest.raises(StaleFenceError):
            tasks.transition_task("t1", TaskState.RUNNING, fence=LeaseFence("worker-a", 1))
        with pytest.raises(StaleFenceError):
            tasks.transition_task(
                "t1", TaskState.RUNNING, fence=LeaseFence("wrong-owner", re_leased.fencing_epoch)
            )
        with pytest.raises(StaleFenceError):
            tasks.transition_task("t1", TaskState.RUNNING, fence=LeaseFence("worker-b", 1))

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
            assert res.task.suspension_kind is None
            assert res.attempt.finished_at is not None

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
        assert res_infra.task.suspension_kind is None
        assert res_infra.attempt.finished_at is not None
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
                assert res.task.suspension_kind is None
            else:
                assert res.retry_scheduled is False
                assert res.breaker_tripped is True
                assert res.task.state is TaskState.INPUT_REQUIRED
                assert res.task.suspension_kind == "circuit_breaker"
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


def test_outbox_hash_chain_verification_and_revision_increment(tmp_path: Path) -> None:
    from raildeck.kernel.outbox import OUTBOX_GENESIS_HASH

    with KernelDatabase(tmp_path / "k.db") as db:
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        tasks.create_run(_make_run("run-a"))
        tasks.create_run(_make_run("run-b"))

        a_events = outbox.list_events("run-a")
        assert len(a_events) == 1
        assert a_events[0].prev_hash == OUTBOX_GENESIS_HASH
        assert len(a_events[0].chain_sha256) == 64

        e2 = outbox.append(OutboxEventInput("run-a", "custom.next", "builder", payload={"k": 1}))
        assert e2.prev_hash == a_events[0].chain_sha256
        assert e2.chain_sha256 != e2.prev_hash

        # Independent run-b chain starts from genesis too.
        b_events = outbox.list_events("run-b")
        assert b_events[0].prev_hash == OUTBOX_GENESIS_HASH

        ver_a = outbox.verify_chain("run-a")
        ver_b = outbox.verify_chain("run-b")
        assert ver_a.ok is True and ver_a.event_count == 2 and ver_a.head_hash == e2.chain_sha256
        assert ver_b.ok is True and ver_b.event_count == 1

        # apply_command uses revision = revision + 1 so handler bumps are never clobbered.
        def _bumper(conn: object) -> dict[str, str]:
            tasks.update_run_state("run-a", TaskState.RUNNING, actor="manager")
            return {"bumped": "yes"}

        receipt = outbox.apply_command(
            "run-a",
            CommandEnvelope(
                command_id="cmd-bump",
                expected_revision=0,
                actor="manager",
                command_type="start",
            ),
            _bumper,
        )
        assert receipt.revision == 2
        assert tasks.get_run("run-a").revision == 2


def test_mandatory_fence_validating_reclaim_dag_cycles_and_suspension_kind(
    tmp_path: Path,
) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        tasks.create_run(_make_run("run-1"))
        tasks.create_run(_make_run("run-2"))

        # DAG acyclicity: self-loop, 2-node cycle, cross-batch cycle, duplicate ID, cross-run dep.
        with pytest.raises(ValueError, match="cannot depend on itself"):
            tasks.create_task(_make_task("self-loop", depends_on=("self-loop",)))
        with pytest.raises(ValueError, match="Cycle detected"):
            tasks.create_tasks([
                _make_task("cyc-a", depends_on=("cyc-b",)),
                _make_task("cyc-b", depends_on=("cyc-a",)),
            ])
        with pytest.raises(ValueError, match="Duplicate task_id"):
            tasks.create_tasks([_make_task("dup"), _make_task("dup")])

        tasks.create_tasks([
            _make_task("n1"),
            _make_task("n2", depends_on=("n1",)),
            _make_task("n3", depends_on=("n2",)),
        ])
        with pytest.raises(ValueError, match="Cross-run dependency"):
            tasks.create_task(_make_task("r2-t1", run_id="run-2", depends_on=("n1",)))
        with pytest.raises(ValueError, match="Cycle detected"):
            tasks.create_tasks([
                _make_task("c1", depends_on=("c2",)),
                _make_task("c2", depends_on=("c3",)),
                _make_task("c3", depends_on=("c1",)),
            ])

        # Mandatory LeaseFence on leased/running/validating exits.
        leased = tasks.lease_task("n1", "worker-1", ttl_seconds=10)
        with pytest.raises(StaleFenceError, match="LeaseFence required"):
            tasks.transition_task("n1", TaskState.RUNNING)
        with pytest.raises(StaleFenceError, match="LeaseFence required"):
            tasks.transition_task("n1", TaskState.RUNNING, allow_admin_override=True)

        fence = LeaseFence("worker-1", leased.fencing_epoch)
        tasks.transition_task("n1", TaskState.RUNNING, fence=fence)
        tasks.transition_task("n1", TaskState.VALIDATING, fence=fence)

        # Attempt with mismatched run_id is rejected fail-closed.
        with pytest.raises(ValueError, match="does not match task run_id"):
            tasks.finish_validation_and_schedule_retry(
                ValidationOutcomeInput(
                    attempt=Attempt(
                        attempt_id="att-bad-run",
                        task_id="n1",
                        run_id="run-2",
                        fencing_epoch=leased.fencing_epoch,
                        verdict=ValidationVerdict.PASS,
                    ),
                    lease_owner="worker-1",
                )
            )

        # Expired VALIDATING lease is reclaimed cleanly back to QUEUED.
        reclaimed = tasks.reclaim_expired_leases("run-1", now=utc_now() + timedelta(seconds=60))
        assert [t.task_id for t in reclaimed] == ["n1"]
        assert reclaimed[0].state is TaskState.QUEUED

        # Admin override allows suspending an active lease with typed suspension_kind.
        leased2 = tasks.lease_task("n1", "worker-2", ttl_seconds=60)
        tasks.transition_task(
            "n1",
            TaskState.RUNNING,
            fence=LeaseFence("worker-2", leased2.fencing_epoch),
        )
        suspended = tasks.suspend_for_input(
            "n1",
            "manager paused",
            suspension_kind="manager_pause",
            allow_admin_override=True,
        )
        assert suspended.state is TaskState.INPUT_REQUIRED
        assert suspended.suspension_kind == "manager_pause"
        susp_evts = [
            e for e in outbox.list_events("run-1") if e.event_type == "task.input_required"
        ]
        assert susp_evts[-1].payload["suspension_kind"] == "manager_pause"

        resumed = tasks.resume_from_input("n1", actor="manager")
        assert resumed.state is TaskState.QUEUED
        assert resumed.suspension_kind is None

        # Exiting INPUT_REQUIRED directly via transition_task also clears suspension_kind.
        leased3 = tasks.lease_task("n1", "worker-3", ttl_seconds=60)
        susp3 = tasks.suspend_for_input(
            "n1",
            "waiting for gate",
            fence=LeaseFence("worker-3", leased3.fencing_epoch),
            suspension_kind="approval_gate",
        )
        assert susp3.suspension_kind == "approval_gate"
        cleared = tasks.transition_task("n1", TaskState.QUEUED)
        assert cleared.state is TaskState.QUEUED
        assert cleared.suspension_kind is None


def test_input_required_direct_transitions_and_validating_attempt_guard(tmp_path: Path) -> None:
    with KernelDatabase(tmp_path / "k.db") as db:
        tasks = TaskStore(db)
        tasks.create_run(_make_run("run-1"))
        tasks.create_task(_make_task("t1"))

        leased1 = tasks.lease_task("t1", "w1")
        tasks.suspend_for_input(
            "t1", "hold", fence=LeaseFence("w1", leased1.fencing_epoch), suspension_kind="manual"
        )
        with pytest.raises(InvalidTransitionError):
            tasks.transition_task("t1", TaskState.LEASED)
        with pytest.raises(InvalidTransitionError):
            tasks.transition_task("t1", TaskState.RUNNING)
        assert tasks.transition_task("t1", TaskState.QUEUED).state is TaskState.QUEUED

        # VALIDATING -> SUCCEEDED rejects 0 attempts; VALIDATING -> QUEUED with 0 attempts succeeds.
        leased2 = tasks.lease_task("t1", "w2")
        fence2 = LeaseFence("w2", leased2.fencing_epoch)
        tasks.transition_task("t1", TaskState.RUNNING, fence=fence2)
        tasks.transition_task("t1", TaskState.VALIDATING, fence=fence2)
        with pytest.raises(InvalidTransitionError, match="0 attempts"):
            tasks.transition_task("t1", TaskState.SUCCEEDED, fence=fence2)
        assert tasks.transition_task("t1", TaskState.QUEUED, fence=fence2).state is TaskState.QUEUED

        # Once >=1 attempt is recorded, VALIDATING -> SUCCEEDED is allowed.
        leased3 = tasks.lease_task("t1", "w3")
        fence3 = LeaseFence("w3", leased3.fencing_epoch)
        tasks.transition_task("t1", TaskState.RUNNING, fence=fence3)
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-t1-retry",
                    task_id="t1",
                    run_id="run-1",
                    fencing_epoch=leased3.fencing_epoch,
                    verdict=ValidationVerdict.FAIL,
                ),
                lease_owner="w3",
            )
        )
        leased4 = tasks.lease_task("t1", "w4")
        fence4 = LeaseFence("w4", leased4.fencing_epoch)
        tasks.transition_task("t1", TaskState.RUNNING, fence=fence4)
        tasks.transition_task("t1", TaskState.VALIDATING, fence=fence4)
        assert tasks.transition_task("t1", TaskState.SUCCEEDED, fence=fence4).state is (
            TaskState.SUCCEEDED
        )


def test_breaker_hydrate_and_compute_policy_digest() -> None:
    from raildeck.contracts import (
        AutonomyLevel,
        BudgetCeiling,
        CrystallizedRuleRecord,
        PolicyContext,
        ToolEffect,
    )
    from raildeck.governance import (
        POLICY_ENGINE_VERSION,
        CircuitBreaker,
        compute_policy_digest,
    )

    breaker = CircuitBreaker(
        BudgetCeiling(max_cost_usd=Decimal("0.10"), max_tokens=100),
        failure_cutoff=2,
    )
    t1 = breaker.hydrate(spent_usd=Decimal("0.06"), used_tokens=40, failure_counts={"sig_x": 1})
    assert t1.tripped is False
    t2 = breaker.record_usage(cost_usd=Decimal("0.05"))
    assert t2.tripped is True and t2.rule_id == "COST_CAP_EXCEEDED"

    breaker2 = CircuitBreaker(BudgetCeiling(), failure_cutoff=2)
    t3 = breaker2.hydrate(failure_counts={"sig_dup": 2})
    assert t3.tripped is True and t3.rule_id == "FAILURE_SIGNATURE_CUTOFF"

    ctx = PolicyContext(
        run_id="r1",
        task_id="t1",
        stage="07-code",
        actor_id="builder",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
        registered_tools=frozenset({"fs.read", "fs.write"}),
    )
    d1 = compute_policy_digest(ctx)
    d2 = compute_policy_digest(ctx)
    assert POLICY_ENGINE_VERSION == "raildeck.policy.v1"
    assert d1 == d2 and d1.startswith("sha256:")
    rule = CrystallizedRuleRecord(
        rule_id="cryst_1",
        title="No env",
        reason="Secret protection",
        tool_name="fs.write",
        effect=ToolEffect.WRITE,
        path_globs=(".env*",),
        source_evidence_id="ev_1",
        source_run_id="r1",
    )
    assert compute_policy_digest(ctx, (rule,)) != d1
