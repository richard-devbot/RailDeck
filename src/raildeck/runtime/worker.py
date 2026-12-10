"""Governed async DAG task worker with broker gating, breakers, inbox, and evidence (Layer 4)."""

from __future__ import annotations

import inspect
import secrets
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Protocol

from raildeck.contracts import (
    RDK_FAILURE_SIGNATURE_CUTOFF,
    Attempt,
    BlastRadius,
    Decision,
    DecisionOutcome,
    InboxMessage,
    PolicyContext,
    Run,
    SuspensionKind,
    Task,
    TaskState,
    ToolAction,
    utc_now,
)
from raildeck.governance import (
    BreakerTrip,
    CircuitBreaker,
    PolicyBroker,
    SecretRedactor,
    normalize_failure_signature,
)
from raildeck.governance.crystallizer import CrystallizedRule, decide_with_crystallized
from raildeck.kernel import EvidenceStore, InboxStore, LeaseFence, TaskStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.runtime._worker_support import (
    InboxKind,
    ToolCallEvidenceInput,
    build_tool_call_evidence,
    drain_control_inbox,
    hydrate_task_breaker,
    persist_suspended_spend,
    send_inbox_msg,
    store_worker_evidence,
)

ToolHandler = Callable[[ToolAction], Awaitable[dict[str, Any]] | dict[str, Any]]


@dataclass(frozen=True)
class ToolCallResult:
    """Result of routing one `ToolAction` through `PolicyBroker.decide()` and redaction."""

    action: ToolAction
    decision: Decision
    executed: bool
    output: dict[str, Any] = field(default_factory=dict)
    redacted_categories: tuple[str, ...] = ()
    evidence_id: str | None = None
    error: str | None = None


@dataclass(frozen=True)
class StepResult:
    """Outcome returned by a `StepExecutor` implementation."""

    summary: str
    succeeded: bool = True
    output: dict[str, Any] = field(default_factory=dict)
    cost_usd: Decimal | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    agent_exec_ms: int = 0
    human_wait_ms: int = 0
    error: str | None = None
    is_infra_failure: bool = False
    requires_input: bool = False
    suspension_kind: SuspensionKind | None = None


@dataclass(frozen=True)
class WorkerDeps:
    """Injected lower-layer stores and governance services for `TaskWorker`."""

    task_store: TaskStore
    broker: PolicyBroker
    evidence_store: EvidenceStore
    inbox_store: InboxStore | None = None
    redactor: SecretRedactor | None = None
    registered_tools: frozenset[str] = frozenset()
    failure_signature_cutoff: int = RDK_FAILURE_SIGNATURE_CUTOFF
    okf_db_path: Path | None = None
    crystallized_rules: tuple[CrystallizedRule, ...] | None = None


@dataclass(frozen=True)
class WorkerResult:
    """Complete governed execution result produced by `TaskWorker.execute_task`."""

    task: Task
    attempt: Attempt
    succeeded: bool
    suspended_for_input: bool
    breaker_tripped: bool
    is_infra_failure: bool
    summary: str
    output: dict[str, Any]
    tool_calls: tuple[ToolCallResult, ...] = ()
    evidence_ids: tuple[str, ...] = ()
    inbox_received: tuple[InboxMessage, ...] = ()
    inbox_sent: tuple[InboxMessage, ...] = ()
    failure_signature: str | None = None
    suspension_reason: str | None = None


class StepExecutor(Protocol):
    """Protocol implemented by task-execution backends run inside `TaskWorker`."""

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        """Execute one leased attempt using `ctx.invoke_tool` for every side effect."""


@dataclass(frozen=True)
class _FinalState:
    step: StepResult
    attempt: Attempt
    summary: str
    output: dict[str, Any]
    evidence_ids: tuple[str, ...]


@dataclass
class WorkerStepContext:
    """Governed execution surface handed to `StepExecutor.execute()`."""

    run: Run
    task: Task
    attempt_id: str
    policy_ctx: PolicyContext
    breaker: CircuitBreaker
    deps: WorkerDeps
    redactor: SecretRedactor
    unread_messages: tuple[InboxMessage, ...] = ()
    approval_reason: str | None = None
    _tool_calls: list[ToolCallResult] = field(default_factory=list, repr=False)
    _evidence_ids: list[str] = field(default_factory=list, repr=False)
    _sent_messages: list[InboxMessage] = field(default_factory=list, repr=False)

    @property
    def tool_calls(self) -> tuple[ToolCallResult, ...]:
        return tuple(self._tool_calls)

    @property
    def evidence_ids(self) -> tuple[str, ...]:
        return tuple(self._evidence_ids)

    @property
    def sent_messages(self) -> tuple[InboxMessage, ...]:
        return tuple(self._sent_messages)

    def record_usage(
        self,
        *,
        cost_usd: Decimal | None = None,
        tokens: int = 0,
        agent_exec_ms: int = 0,
    ) -> BreakerTrip:
        """Feed incremental usage into the task `CircuitBreaker`."""
        return self.breaker.record_usage(
            cost_usd=cost_usd, tokens=tokens, agent_exec_ms=agent_exec_ms
        )

    def record_failure(self, error_text: str) -> BreakerTrip:
        """Feed a normalized failure signature into the task `CircuitBreaker`."""
        return self.breaker.record_failure(self.redactor.redact(error_text))

    def send_message(
        self, recipient: str, kind: InboxKind, body: str, *, payload: dict[str, Any] | None = None,
    ) -> InboxMessage | None:
        """Write a redacted bidirectional message to `InboxStore` when configured."""
        stored = send_inbox_msg(
            self.deps.inbox_store, self.redactor,
            (self.run.run_id, self.task.task_id, recipient, kind), (body, payload or {}),
        )
        if stored is not None:
            self._sent_messages.append(stored)
        return stored

    def _record_tool_evidence(
        self, action: ToolAction, decision: Decision,
        rules: tuple[CrystallizedRule, ...], out_and_err: tuple[dict[str, Any], str | None],
    ) -> str:
        output, error = out_and_err
        subject, params, result = build_tool_call_evidence(
            ToolCallEvidenceInput(
                run_id=self.run.run_id, task=self.task, attempt_id=self.attempt_id,
                action=action, policy_ctx=self.policy_ctx, decision=decision,
                rules=rules, output=output, error=error,
            ),
            self.redactor,
        )
        ev_id = store_worker_evidence(
            self.deps.evidence_store, subject,
            (action.tool_name, "raildeck.tool_call.v1"), (params, result),
        )
        self._evidence_ids.append(ev_id)
        return ev_id

    def _resolve_crystallized_rules(self) -> tuple[CrystallizedRule, ...]:
        if self.deps.crystallized_rules is not None:
            return self.deps.crystallized_rules
        db_path = self.deps.okf_db_path
        if db_path is None and (ws := self.policy_ctx.workspace_root or self.run.workspace_root):
            db_path = Path(ws) / ".raildeck" / "okf.sqlite3"
        if db_path is None or not db_path.exists():
            return ()
        with CrystallizedRuleStore(db_path) as rule_store:
            return tuple(rule_store.list_rules())

    async def invoke_tool(self, action: ToolAction, handler: ToolHandler) -> ToolCallResult:
        """Gate every `ToolAction` through `PolicyBroker` + crystallized Cedar rules."""
        try:
            rules = self._resolve_crystallized_rules()
        except Exception as exc:  # noqa: BLE001
            decision = Decision(
                outcome=DecisionOutcome.DENY,
                reason=f"Fail-closed crystallized rule store error ({type(exc).__name__}): {exc}",
                rule_id="CRYSTALLIZED:FAIL_CLOSED_ERROR", blast_radius=BlastRadius.CRITICAL,
                enforcement_tier=self.policy_ctx.enforcement_tier,
            )
            return self._handle_non_allow(action, decision, ())
        decision = (
            decide_with_crystallized(action, self.policy_ctx, rules, broker=self.deps.broker)
            if rules else self.deps.broker.decide(action, self.policy_ctx)
        )
        if not decision.is_allowed:
            return self._handle_non_allow(action, decision, rules)
        return await self._execute_allowed(action, decision, handler, rules)

    def _handle_non_allow(
        self, action: ToolAction, decision: Decision, rules: tuple[CrystallizedRule, ...],
    ) -> ToolCallResult:
        reason = self.redactor.redact(decision.reason)
        if decision.is_denied:
            self.breaker.record_failure(f"{decision.rule_id}:{action.tool_name}")
        else:
            self.approval_reason = reason
            self.send_message(
                "manager", "escalation", f"Approval required for '{action.tool_name}': {reason}",
                payload={"rule_id": decision.rule_id, "tool_name": action.tool_name},
            )
        ev_id = self._record_tool_evidence(action, decision, rules, ({}, reason))
        res = ToolCallResult(action, decision, False, evidence_id=ev_id, error=reason)
        self._tool_calls.append(res)
        return res

    async def _execute_allowed(
        self, action: ToolAction, decision: Decision,
        handler: ToolHandler, rules: tuple[CrystallizedRule, ...],
    ) -> ToolCallResult:
        try:
            raw = handler(action)
            resolved = await raw if inspect.isawaitable(raw) else raw
        except Exception as exc:  # noqa: BLE001
            err = self.redactor.redact(f"{type(exc).__name__}: {exc}")
            self.breaker.record_failure(err)
            ev_id = self._record_tool_evidence(action, decision, rules, ({}, err))
            res = ToolCallResult(action, decision, True, evidence_id=ev_id, error=err)
            self._tool_calls.append(res)
            return res
        redacted, cats = self.redactor.redact_data(resolved)
        clean_out = redacted if isinstance(redacted, dict) else {"value": redacted}
        ev_id = self._record_tool_evidence(action, decision, rules, (clean_out, None))
        res = ToolCallResult(action, decision, True, clean_out, cats, ev_id)
        self._tool_calls.append(res)
        return res


class TaskWorker:
    """Executes one leased DAG task under broker, circuit-breaker, inbox, and redaction guards."""

    def __init__(self, deps: WorkerDeps, *, worker_id: str = "worker-1") -> None:
        self._deps = deps
        self._worker_id = worker_id
        self._redactor = deps.redactor if deps.redactor is not None else SecretRedactor()

    def _drain_inbox(self, run_id: str, task_id: str) -> tuple[InboxMessage, ...]:
        return drain_control_inbox(self._deps.inbox_store, run_id, task_id)

    def _suspend_for_pause(
        self, task: Task, fence: LeaseFence,
        pause_msg: InboxMessage, received: tuple[InboxMessage, ...],
    ) -> WorkerResult:
        reason = self._redactor.redact(f"Paused by inbox {pause_msg.message_id}: {pause_msg.body}")
        suspended = self._deps.task_store.suspend_for_input(
            task.task_id, reason, fence=fence, suspension_kind="manager_pause"
        )
        reply = send_inbox_msg(
            self._deps.inbox_store, self._redactor,
            (task.run_id, task.task_id, pause_msg.sender, "status"),
            (reason, {"paused": True, "reply_to": pause_msg.message_id}),
        )
        attempt = Attempt(
            attempt_id=f"att_{secrets.token_hex(8)}", task_id=task.task_id, run_id=task.run_id,
            fencing_epoch=task.fencing_epoch, content_attempt_count=0, finished_at=utc_now(),
        )
        return WorkerResult(
            task=suspended, attempt=attempt, succeeded=False, suspended_for_input=True,
            breaker_tripped=False, is_infra_failure=False, summary=reason, output={},
            inbox_received=received, inbox_sent=() if reply is None else (reply,),
            suspension_reason=reason,
        )

    def _suspend_pre_tripped(
        self, task: Task, fence: LeaseFence, step_ctx: WorkerStepContext, trip: BreakerTrip,
    ) -> WorkerResult:
        suspended = self._deps.task_store.suspend_for_input(
            task.task_id, trip.reason, fence=fence, suspension_kind="circuit_breaker"
        )
        step_ctx.send_message(
            "manager", "escalation", trip.reason,
            payload={"breaker_tripped": True, "rule_id": trip.rule_id},
        )
        attempt = Attempt(
            attempt_id=step_ctx.attempt_id, task_id=task.task_id, run_id=task.run_id,
            fencing_epoch=task.fencing_epoch, content_attempt_count=0,
            failure_signature=trip.signature, finished_at=utc_now(),
        )
        return WorkerResult(
            task=suspended, attempt=attempt, succeeded=False, suspended_for_input=True,
            breaker_tripped=True, is_infra_failure=False, summary=trip.reason, output={},
            inbox_received=step_ctx.unread_messages, inbox_sent=step_ctx.sent_messages,
            failure_signature=trip.signature, suspension_reason=trip.reason,
        )

    async def execute_task(
        self, run: Run, task: Task, executor: StepExecutor,
        *, policy_ctx: PolicyContext | None = None,
    ) -> WorkerResult:
        """Run a leased task with inbox check, broker gating, breaker checks, and evidence."""
        owner = task.lease_owner or self._worker_id
        fence = LeaseFence(owner=owner, fencing_epoch=task.fencing_epoch)
        active = (
            self._deps.task_store.transition_task(task.task_id, TaskState.RUNNING, fence=fence)
            if task.state is TaskState.LEASED
            else task
        )
        received = self._drain_inbox(run.run_id, active.task_id)
        pause_msg = next((m for m in received if m.kind == "pause"), None)
        if pause_msg is not None:
            return self._suspend_for_pause(active, fence, pause_msg, received)

        ctx_policy = policy_ctx or PolicyContext(
            run_id=run.run_id, task_id=active.task_id, stage=active.stage, actor_id=owner,
            role=active.role, autonomy_level=run.autonomy_level, isolation_tier=run.isolation_tier,
            budget_ceiling=active.budget_ceiling, parent_ceiling=run.budget_ceiling,
            workspace_root=run.workspace_root, registered_tools=self._deps.registered_tools,
        )
        breaker = CircuitBreaker(active.budget_ceiling, self._deps.failure_signature_cutoff)
        initial_trip = hydrate_task_breaker(self._deps.task_store, active, breaker)
        step_ctx = WorkerStepContext(
            run=run, task=active, attempt_id=f"att_{secrets.token_hex(8)}", policy_ctx=ctx_policy,
            breaker=breaker, deps=self._deps, redactor=self._redactor, unread_messages=received,
        )
        if initial_trip.tripped:
            return self._suspend_pre_tripped(active, fence, step_ctx, initial_trip)
        return await self._run_and_finalize(active, fence, executor, step_ctx)

    async def _run_and_finalize(
        self, task: Task, fence: LeaseFence, executor: StepExecutor, step_ctx: WorkerStepContext
    ) -> WorkerResult:
        started_at, t0 = utc_now(), time.monotonic()
        try:
            step = await executor.execute(step_ctx)
        except Exception as exc:  # noqa: BLE001
            err_msg = self._redactor.redact(f"{type(exc).__name__}: {exc}")
            step = StepResult(summary=err_msg, succeeded=False, error=err_msg)

        elapsed_ms = step.agent_exec_ms or max(0, int((time.monotonic() - t0) * 1000))
        step_ctx.breaker.record_usage(
            cost_usd=step.cost_usd,
            tokens=step.input_tokens + step.output_tokens,
            agent_exec_ms=elapsed_ms,
        )
        clean_summary = self._redactor.redact(step.summary)
        redacted_out, _ = self._redactor.redact_data(step.output)
        clean_out = redacted_out if isinstance(redacted_out, dict) else {"value": redacted_out}
        failure_sig = self._record_step_failure(step, step_ctx)
        attempt = Attempt(
            attempt_id=step_ctx.attempt_id, task_id=task.task_id, run_id=task.run_id,
            fencing_epoch=task.fencing_epoch, human_wait_ms=step.human_wait_ms,
            agent_exec_ms=elapsed_ms, cost_usd=step.cost_usd, input_tokens=step.input_tokens,
            output_tokens=step.output_tokens, failure_signature=failure_sig,
            started_at=started_at, finished_at=utc_now(),
        )
        att_subject = {
            "run_id": attempt.run_id,
            "task_id": attempt.task_id,
            "attempt_id": attempt.attempt_id,
        }
        att_ev = store_worker_evidence(
            self._deps.evidence_store,
            att_subject,
            ("execute_task", "raildeck.worker_attempt.v1"),
            ({}, {
                "summary": clean_summary, "output": clean_out, "agent_exec_ms": elapsed_ms,
                "human_wait_ms": attempt.human_wait_ms, "input_tokens": attempt.input_tokens,
                "output_tokens": attempt.output_tokens, "cost_display": attempt.cost_display,
            }),
        )
        all_ev = (*step_ctx.evidence_ids, att_ev)
        return self._finish_state(
            task, fence, step_ctx, _FinalState(step, attempt, clean_summary, clean_out, all_ev)
        )

    def _record_step_failure(self, step: StepResult, step_ctx: WorkerStepContext) -> str | None:
        if step.succeeded:
            return None
        clean_err = self._redactor.redact(step.error or step.summary)
        if not step.is_infra_failure:
            trip = step_ctx.breaker.record_failure(clean_err)
            if trip.signature is not None:
                return trip.signature
        return normalize_failure_signature(clean_err)

    def _finish_state(
        self, task: Task, fence: LeaseFence, step_ctx: WorkerStepContext, final: _FinalState
    ) -> WorkerResult:
        trip = step_ctx.breaker.check()
        needs_input = (
            trip.tripped or final.step.requires_input or step_ctx.approval_reason is not None
        )
        if needs_input:
            reason = trip.reason if trip.tripped else (step_ctx.approval_reason or final.summary)
            susp_kind: SuspensionKind = (
                "circuit_breaker"
                if trip.tripped
                else (
                    "approval_gate"
                    if step_ctx.approval_reason is not None
                    else (final.step.suspension_kind or "manual")
                )
            )
            suspended = self._deps.task_store.suspend_for_input(
                task.task_id, reason, fence=fence, suspension_kind=susp_kind
            )
            persist_suspended_spend(self._deps.task_store, final.attempt)
            step_ctx.send_message(
                "manager", "escalation", reason,
                payload={"breaker_tripped": trip.tripped, "rule_id": trip.rule_id},
            )
            return WorkerResult(
                task=suspended, attempt=final.attempt, succeeded=False, suspended_for_input=True,
                breaker_tripped=trip.tripped, is_infra_failure=False, summary=final.summary,
                output=final.output, tool_calls=step_ctx.tool_calls,
                evidence_ids=final.evidence_ids, inbox_received=step_ctx.unread_messages,
                inbox_sent=step_ctx.sent_messages,
                failure_signature=trip.signature or final.attempt.failure_signature,
                suspension_reason=reason,
            )

        validating = self._deps.task_store.transition_task(
            task.task_id, TaskState.VALIDATING, fence=fence
        )
        step_ctx.send_message(
            "manager", "status", final.summary,
            payload={"succeeded": final.step.succeeded, "attempt_id": final.attempt.attempt_id},
        )
        return WorkerResult(
            task=validating, attempt=final.attempt, succeeded=final.step.succeeded,
            suspended_for_input=False, breaker_tripped=False,
            is_infra_failure=final.step.is_infra_failure, summary=final.summary,
            output=final.output, tool_calls=step_ctx.tool_calls, evidence_ids=final.evidence_ids,
            inbox_received=step_ctx.unread_messages, inbox_sent=step_ctx.sent_messages,
            failure_signature=final.attempt.failure_signature,
        )


__all__ = [
    "InboxKind",
    "StepExecutor",
    "StepResult",
    "TaskWorker",
    "ToolCallResult",
    "ToolHandler",
    "WorkerDeps",
    "WorkerResult",
    "WorkerStepContext",
]
