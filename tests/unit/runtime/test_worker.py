"""Unit tests for Layer 4 governed TaskWorker: broker, breakers, inbox, redaction, evidence."""

from __future__ import annotations

from decimal import Decimal
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolAction,
    ToolEffect,
)
from raildeck.governance import PolicyBroker, SecretRedactor
from raildeck.kernel import EvidenceStore, InboxStore, KernelDatabase, TaskStore
from raildeck.runtime.worker import (
    StepResult,
    TaskWorker,
    WorkerDeps,
    WorkerStepContext,
)

pytestmark = pytest.mark.unit


def _setup_worker(
    tmp_path: Path,
    *,
    autonomy: AutonomyLevel = AutonomyLevel.AUTO_PILOT,
    ceiling: BudgetCeiling | None = None,
    registered_tools: frozenset[str] = frozenset({"fs.read", "fs.write"}),
) -> tuple[KernelDatabase, TaskStore, InboxStore, EvidenceStore, TaskWorker, Run, Task]:
    db = KernelDatabase(tmp_path / "kernel.db")
    task_store = TaskStore(db)
    inbox_store = InboxStore(db)
    evidence_store = EvidenceStore(tmp_path / "evidence", db=db)
    ws = tmp_path / "ws"
    ws.mkdir()
    task_ceiling = ceiling or BudgetCeiling(
        allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE}),
        allowed_paths=(str(ws),),
    )
    run = task_store.create_run(
        Run(
            run_id="run_w1",
            workspace_root=str(ws),
            spec_digest="sha256:spec",
            autonomy_level=autonomy,
            budget_ceiling=task_ceiling,
        )
    )
    task = task_store.create_task(
        Task(
            task_id="task_w1",
            run_id=run.run_id,
            stage="implement",
            role=AgentRole.BUILDER,
            title="Implement feature",
            budget_ceiling=task_ceiling,
        )
    )
    leased = task_store.lease_task(task.task_id, "worker-1")
    deps = WorkerDeps(
        task_store=task_store,
        broker=PolicyBroker(),
        evidence_store=evidence_store,
        inbox_store=inbox_store,
        redactor=SecretRedactor(known_secrets=("top-secret-token-xyz",)),
        registered_tools=registered_tools,
    )
    worker = TaskWorker(deps, worker_id="worker-1")
    return db, task_store, inbox_store, evidence_store, worker, run, leased


async def test_worker_broker_denial_blocks_execution_628(tmp_path: Path) -> None:
    db, _store, _inbox, evidence, worker, run, leased = _setup_worker(tmp_path)
    called = False

    class _DeniedExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            # Attempt an unregistered tool AND a HOST_PROTECTED governance path write.
            await ctx.invoke_tool(
                ToolAction(tool_name="evil.shell", effect=ToolEffect.EXEC),
                self._handler,
            )
            protected = str(Path(run.workspace_root) / ".raildeck" / "policy" / "p.cedar")
            await ctx.invoke_tool(
                ToolAction(
                    tool_name="fs.write",
                    effect=ToolEffect.WRITE,
                    target_paths=(protected,),
                ),
                self._handler,
            )
            return StepResult(summary="Blocked actions observed", succeeded=False, error="denied")

        def _handler(self, _action: ToolAction) -> dict[str, Any]:
            nonlocal called
            called = True
            return {"ran": True}

    try:
        res = await worker.execute_task(run, leased, _DeniedExecutor())
        assert not called
        assert len(res.tool_calls) == 2
        assert res.tool_calls[0].decision.is_denied
        assert res.tool_calls[0].decision.rule_id == "R6_UNREGISTERED_TOOL"
        assert res.tool_calls[1].decision.is_denied
        assert res.tool_calls[1].decision.rule_id == "HOST_PROTECTED_PATH"
        assert all(not tc.executed for tc in res.tool_calls)
        assert len(res.evidence_ids) == 3  # 2 tool calls + 1 attempt record
        rec = evidence.get_record(res.tool_calls[0].evidence_id or "")
        assert rec.normalized_result["outcome"] == "deny"
    finally:
        db.close()


async def test_worker_supervised_ask_suspends_to_input_required(tmp_path: Path) -> None:
    db, store, inbox, _evidence, worker, run, leased = _setup_worker(
        tmp_path,
        autonomy=AutonomyLevel.SUPERVISED_WRITES,
    )
    called = False

    class _WriteExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            nonlocal called
            call = await ctx.invoke_tool(
                ToolAction(
                    tool_name="fs.write",
                    effect=ToolEffect.WRITE,
                    target_paths=(str(Path(run.workspace_root) / "app.py"),),
                ),
                self._handler,
            )
            assert call.decision.requires_approval
            assert not call.executed
            return StepResult(summary="Waiting for write approval", succeeded=False)

        def _handler(self, _action: ToolAction) -> dict[str, Any]:
            nonlocal called
            called = True
            return {}

    try:
        res = await worker.execute_task(run, leased, _WriteExecutor())
        assert not called
        assert res.suspended_for_input is True
        assert store.get_task(leased.task_id).state is TaskState.INPUT_REQUIRED
        escalations = inbox.list_messages(run.run_id, recipient="manager")
        assert any(m.kind == "escalation" for m in escalations)
    finally:
        db.close()


async def test_worker_3x_failure_signature_trips_breaker_to_input_required(tmp_path: Path) -> None:
    db, store, inbox, _evidence, worker, run, leased = _setup_worker(tmp_path)

    class _FlakyLoopExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            ctx.record_failure("2026-11-27T10:00:01Z Connection refused on port 8001")
            ctx.record_failure("2026-11-27T10:00:02Z Connection refused on port 8002")
            trip = ctx.record_failure("2026-11-27T10:00:03Z Connection refused on port 8003")
            assert trip.tripped is True
            assert trip.rule_id == "FAILURE_SIGNATURE_CUTOFF"
            return StepResult(summary="Looped 3x", succeeded=False)

    try:
        res = await worker.execute_task(run, leased, _FlakyLoopExecutor())
        assert res.suspended_for_input is True
        assert res.breaker_tripped is True
        assert store.get_task(leased.task_id).state is TaskState.INPUT_REQUIRED
        escalations = inbox.list_messages(run.run_id, recipient="manager")
        assert any(m.kind == "escalation" for m in escalations)
    finally:
        db.close()


async def test_worker_budget_ceiling_trips_breaker_to_input_required(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    ceiling = BudgetCeiling(
        max_cost_usd=Decimal("0.50"),
        max_tokens=100,
        allowed_effects=frozenset({ToolEffect.READ}),
        allowed_paths=(str(ws),),
    )
    db, store, _inbox, _evidence, worker, run, leased = _setup_worker(tmp_path, ceiling=ceiling)

    class _ExpensiveExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            return StepResult(
                summary="Burned too many tokens",
                succeeded=True,
                cost_usd=Decimal("0.75"),
                input_tokens=80,
                output_tokens=50,
            )

    try:
        res = await worker.execute_task(run, leased, _ExpensiveExecutor())
        assert res.suspended_for_input is True
        assert res.breaker_tripped is True
        assert store.get_task(leased.task_id).state is TaskState.INPUT_REQUIRED
    finally:
        db.close()


async def test_worker_bidirectional_inbox_and_secret_redaction(tmp_path: Path) -> None:
    db, store, inbox, evidence, worker, run, leased = _setup_worker(tmp_path)
    inbox.send(
        InboxMessage(
            message_id="msg_in_1",
            run_id=run.run_id,
            sender="manager",
            recipient=leased.task_id,
            direction="manager_to_agent",
            kind="whisper",
            body="Prioritize security check",
        )
    )

    class _ChattyExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            assert len(ctx.unread_messages) == 1
            assert ctx.unread_messages[0].body == "Prioritize security check"
            call_res = await ctx.invoke_tool(
                ToolAction(
                    tool_name="fs.read",
                    effect=ToolEffect.READ,
                    target_paths=(str(Path(run.workspace_root) / "README.md"),),
                ),
                lambda _a: {"text": "leaked top-secret-token-xyz and Bearer abcdefghijkl12345"},
            )
            assert call_res.executed is True
            assert "top-secret-token-xyz" not in call_res.output["text"]
            assert "[REDACTED]" in call_res.output["text"]
            ctx.send_message(
                "manager",
                "status",
                "Read file with secret top-secret-token-xyz",
            )
            return StepResult(
                summary="Completed with top-secret-token-xyz",
                succeeded=True,
                output={"note": "top-secret-token-xyz"},
            )

    try:
        res = await worker.execute_task(run, leased, _ChattyExecutor())
        assert res.succeeded is True
        assert store.get_task(leased.task_id).state is TaskState.VALIDATING
        assert inbox.receive_unread(run.run_id, leased.task_id) == []
        outbound = inbox.list_messages(
            run.run_id, recipient="manager", direction="agent_to_manager"
        )
        assert len(outbound) >= 2
        assert all("top-secret-token-xyz" not in m.body for m in outbound)
        assert "top-secret-token-xyz" not in res.summary
        assert "top-secret-token-xyz" not in res.output["note"]
        for ev_id in res.evidence_ids:
            rec = evidence.get_record(ev_id)
            assert "top-secret-token-xyz" not in str(rec.normalized_result)
    finally:
        db.close()


async def test_worker_honors_inbox_pause_before_executing(tmp_path: Path) -> None:
    db, store, inbox, _evidence, worker, run, leased = _setup_worker(tmp_path)
    inbox.send(
        InboxMessage(
            message_id="msg_pause_1",
            run_id=run.run_id,
            sender="manager",
            recipient=leased.task_id,
            direction="manager_to_agent",
            kind="pause",
            body="Hold for review",
        )
    )
    executed = False

    class _NeverRunExecutor:
        async def execute(self, _ctx: WorkerStepContext) -> StepResult:
            nonlocal executed
            executed = True
            return StepResult(summary="should not run", succeeded=True)

    try:
        res = await worker.execute_task(run, leased, _NeverRunExecutor())
        assert not executed
        assert res.suspended_for_input is True
        assert store.get_task(leased.task_id).state is TaskState.INPUT_REQUIRED
        assert store.get_task(leased.task_id).suspension_kind == "manager_pause"
        replies = inbox.list_messages(run.run_id, recipient="manager")
        assert any(m.payload.get("paused") is True for m in replies)
    finally:
        db.close()


async def test_worker_replayable_tool_call_and_policy_replay(tmp_path: Path) -> None:
    from raildeck.contracts import Decision, PolicyContext
    from raildeck.governance import compute_policy_digest
    from raildeck.governance.broker import decide

    db, _store, _inbox, evidence, worker, run, leased = _setup_worker(tmp_path)

    class _ReadSecretArgExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            await ctx.invoke_tool(
                ToolAction(
                    tool_name="fs.read",
                    effect=ToolEffect.READ,
                    arguments={"path": "README.md", "note": "top-secret-token-xyz"},
                    target_paths=(str(Path(run.workspace_root) / "README.md"),),
                ),
                lambda _a: {"ok": True},
            )
            return StepResult(summary="Read completed", succeeded=True, output={"ok": True})

    try:
        res = await worker.execute_task(run, leased, _ReadSecretArgExecutor())
        assert len(res.tool_calls) == 1
        rec = evidence.get_record(res.tool_calls[0].evidence_id or "")
        assert rec.predicate_type == "raildeck.tool_call.v1"
        assert rec.subject["stage"] == "implement"
        params, norm = rec.parameters, rec.normalized_result
        assert params["arguments_redacted"] is True
        assert "top-secret-token-xyz" not in str(params["tool_action"])
        assert params["raw_action_digest"] != params["redacted_action_digest"]
        action = ToolAction.model_validate(params["tool_action"])
        pctx = PolicyContext.model_validate(params["policy_context"])
        recorded_dec = Decision.model_validate(norm["decision"])
        assert params["policy_digest"] == compute_policy_digest(pctx, ())
        replayed = decide(action, pctx)
        assert (replayed.outcome, replayed.rule_id, replayed.blast_radius) == (
            recorded_dec.outcome, recorded_dec.rule_id, recorded_dec.blast_radius
        )
    finally:
        db.close()


async def test_worker_hydrates_breaker_persists_suspended_spend_and_keeps_harness_submission(
    tmp_path: Path,
) -> None:
    from raildeck.kernel import BudgetLedger

    ws = tmp_path / "ws"
    ceiling = BudgetCeiling(
        max_cost_usd=Decimal("0.50"),
        max_tokens=100,
        allowed_effects=frozenset({ToolEffect.READ}),
        allowed_paths=(str(ws),),
    )
    db, store, inbox, _evidence, worker, run, leased = _setup_worker(tmp_path, ceiling=ceiling)
    inbox.send(
        InboxMessage(
            message_id="msg_hsub_keep",
            run_id=run.run_id,
            sender="harness:antigravity",
            recipient=leased.task_id,
            direction="agent_to_manager",
            kind="status",
            body="submission",
            payload={"kind": "harness_submission", "assignment_id": "assign_future"},
        )
    )
    exec_calls = 0

    class _ExpensiveOnce:
        async def execute(self, _ctx: WorkerStepContext) -> StepResult:
            nonlocal exec_calls
            exec_calls += 1
            return StepResult(
                summary="Burned budget",
                succeeded=True,
                cost_usd=Decimal("0.75"),
                input_tokens=80,
                output_tokens=50,
            )

    try:
        res1 = await worker.execute_task(run, leased, _ExpensiveOnce())
        assert res1.suspended_for_input is True
        assert res1.breaker_tripped is True
        assert store.get_task(leased.task_id).suspension_kind == "circuit_breaker"
        # harness_submission was NOT acked by _drain_inbox!
        unread = inbox.receive_unread(run.run_id, leased.task_id)
        assert [m.message_id for m in unread] == ["msg_hsub_keep"]
        # Suspended spend persisted to BudgetLedger.
        summary = BudgetLedger(db).summarize(run.run_id, task_id=leased.task_id)
        assert summary.total_cost_usd == Decimal("0.75")
        assert summary.total_tokens == 130

        # Resume without raising budget ceiling -> hydration immediately re-trips without executing!
        store.resume_from_input(leased.task_id, actor="human", reason="retry")
        leased2 = store.lease_task(leased.task_id, "worker-1")
        res2 = await worker.execute_task(run, leased2, _ExpensiveOnce())
        assert exec_calls == 1
        assert res2.suspended_for_input is True
        assert res2.breaker_tripped is True
        assert store.get_task(leased.task_id).suspension_kind == "circuit_breaker"
    finally:
        db.close()


async def test_worker_executor_exception_counts_single_failure(tmp_path: Path) -> None:
    db, store, inbox, evidence, _worker, run, leased = _setup_worker(tmp_path)
    # With cutoff=2, a single raised exception MUST count as 1 failure (not 2) and NOT trip.
    strict_worker = TaskWorker(
        WorkerDeps(
            task_store=store,
            broker=PolicyBroker(),
            evidence_store=evidence,
            inbox_store=inbox,
            failure_signature_cutoff=2,
        ),
        worker_id="worker-1",
    )
    observed_counts: list[dict[str, int]] = []

    class _BoomExecutor:
        async def execute(self, ctx: WorkerStepContext) -> StepResult:
            observed_counts.append(ctx.breaker.snapshot().failure_counts)
            raise RuntimeError("boom single error")

    try:
        res = await strict_worker.execute_task(run, leased, _BoomExecutor())
        assert observed_counts == [{}]
        assert res.succeeded is False
        assert res.breaker_tripped is False
        assert res.suspended_for_input is False
        assert store.get_task(leased.task_id).state is TaskState.VALIDATING
        assert res.failure_signature is not None
    finally:
        db.close()
