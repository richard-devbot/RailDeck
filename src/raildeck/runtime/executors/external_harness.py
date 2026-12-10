"""Mode A external-harness control-plane StepExecutor (zero LLM keys, Layer 4)."""

from __future__ import annotations

import asyncio
import hashlib
import inspect
import secrets
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal
from typing import Any

from raildeck.contracts import InboxMessage, ToolAction, ToolEffect
from raildeck.runtime.executors.guards import PeerAntiLoopGuard
from raildeck.runtime.worker import StepResult, ToolCallResult, ToolHandler, WorkerStepContext

KNOWN_HARNESSES: frozenset[str] = frozenset(
    {"antigravity", "claude_code", "codex", "cursor", "gemini_cli", "sh"}
)


def derive_assignment_id(run_id: str, task_id: str, fencing_epoch: int) -> str:
    """Derive a deterministic assignment ID from `(run_id, task_id, fencing_epoch)`."""
    digest = hashlib.sha256(f"{run_id}:{task_id}:{fencing_epoch}".encode()).hexdigest()[:16]
    return f"assign_{digest}"


def _accepted_assignment_ids(ctx: WorkerStepContext) -> tuple[str, ...]:
    current = derive_assignment_id(ctx.run.run_id, ctx.task.task_id, ctx.task.fencing_epoch)
    if ctx.task.fencing_epoch > 1:
        prev = derive_assignment_id(ctx.run.run_id, ctx.task.task_id, ctx.task.fencing_epoch - 1)
        return (current, prev)
    return (current,)


@dataclass(frozen=True)
class HarnessAction:
    """Single broker-gated tool action declared in an `ExternalHarnessSubmission`."""

    tool_name: str
    effect: ToolEffect
    arguments: dict[str, Any] = field(default_factory=dict)
    target_paths: tuple[str, ...] = ()
    target_hosts: tuple[str, ...] = ()
    call_id: str | None = None

    def to_tool_action(self) -> ToolAction:
        """Convert to canonical L1 `ToolAction` for `PolicyBroker.decide()`."""
        return ToolAction(
            tool_name=self.tool_name,
            effect=self.effect,
            arguments=dict(self.arguments),
            target_paths=self.target_paths,
            target_hosts=self.target_hosts,
            call_id=self.call_id,
        )


@dataclass(frozen=True)
class ExternalHarnessSubmission:
    """Structured result submitted back by an external coding harness."""

    assignment_id: str
    harness_id: str
    summary: str
    succeeded: bool = True
    actions: tuple[HarnessAction, ...] = ()
    artifacts: dict[str, Any] = field(default_factory=dict)
    error: str | None = None
    requires_input: bool = False
    cost_usd: Decimal | None = None
    input_tokens: int = 0
    output_tokens: int = 0


SubmissionProvider = Callable[
    [dict[str, Any]],
    Awaitable[ExternalHarnessSubmission | None] | ExternalHarnessSubmission | None,
]


@dataclass(frozen=True)
class ExternalHarnessConfig:
    """Configuration for Mode A `ExternalHarnessStepExecutor`."""

    harness_id: str = "antigravity"
    poll_interval_seconds: float = 0.02
    wait_timeout_seconds: float = 30.0
    suspend_on_timeout: bool = True


def _missing_handler(action: ToolAction) -> dict[str, Any]:
    raise KeyError(f"No handler registered for tool '{action.tool_name}'")


def _parse_action_dict(raw: Mapping[str, Any]) -> HarnessAction:
    effect_raw = str(raw.get("effect", ToolEffect.EXEC.value))
    effect = ToolEffect(effect_raw)
    args = raw.get("arguments", {})
    paths = tuple(str(p) for p in raw.get("target_paths", ()))
    hosts = tuple(str(h) for h in raw.get("target_hosts", ()))
    call_id = None if raw.get("call_id") is None else str(raw["call_id"])
    return HarnessAction(
        tool_name=str(raw["tool_name"]),
        effect=effect,
        arguments=dict(args) if isinstance(args, Mapping) else {},
        target_paths=paths,
        target_hosts=hosts,
        call_id=call_id,
    )


def _submission_from_inbox(
    msg: InboxMessage,
    accepted_ids: str | tuple[str, ...],
) -> ExternalHarnessSubmission | None:
    payload = msg.payload
    if payload.get("kind") != "harness_submission":
        return None
    allowed = (accepted_ids,) if isinstance(accepted_ids, str) else accepted_ids
    raw_aid = payload.get("assignment_id")
    if not isinstance(raw_aid, str) or raw_aid not in allowed:
        return None
    raw_actions = payload.get("actions", ())
    parsed_actions = tuple(
        _parse_action_dict(item) for item in raw_actions if isinstance(item, Mapping)
    )
    raw_cost = payload.get("cost_usd")
    cost_usd = None if raw_cost is None else Decimal(str(raw_cost))
    artifacts = payload.get("artifacts", {})
    return ExternalHarnessSubmission(
        assignment_id=raw_aid,
        harness_id=str(payload.get("harness_id", msg.sender)),
        summary=str(payload.get("summary", msg.body)),
        succeeded=bool(payload.get("succeeded", True)),
        actions=parsed_actions,
        artifacts=dict(artifacts) if isinstance(artifacts, Mapping) else {},
        error=None if payload.get("error") is None else str(payload["error"]),
        requires_input=bool(payload.get("requires_input", False)),
        cost_usd=cost_usd,
        input_tokens=int(payload.get("input_tokens", 0)),
        output_tokens=int(payload.get("output_tokens", 0)),
    )


def _build_assignment_payload(
    ctx: WorkerStepContext,
    assignment_id: str,
    harness_id: str,
) -> dict[str, Any]:
    return {
        "event": "stage_assignment",
        "assignment_id": assignment_id,
        "direction": "kernel_to_harness",
        "kind": "stage_assignment",
        "harness_id": harness_id,
        "run_id": ctx.run.run_id,
        "task_id": ctx.task.task_id,
        "attempt_id": ctx.attempt_id,
        "stage": ctx.task.stage,
        "role": ctx.task.role.value,
        "title": ctx.task.title,
        "workspace_root": ctx.run.workspace_root,
        "allowed_effects": sorted(e.value for e in ctx.policy_ctx.budget_ceiling.allowed_effects),
        "registered_tools": sorted(ctx.policy_ctx.registered_tools),
    }


def _summarize_call(res: ToolCallResult) -> dict[str, Any]:
    return {
        "tool_name": res.action.tool_name,
        "outcome": res.decision.outcome.value,
        "rule_id": res.decision.rule_id,
        "executed": res.executed,
        "output": res.output,
        "error": res.error,
        "evidence_id": res.evidence_id,
    }


class ExternalHarnessStepExecutor:
    """Mode A default executor dispatching bounded stage assignments to external harnesses."""

    def __init__(
        self,
        config: ExternalHarnessConfig | None = None,
        *,
        tool_handlers: Mapping[str, ToolHandler] | None = None,
        submission_provider: SubmissionProvider | None = None,
        anti_loop: PeerAntiLoopGuard | None = None,
    ) -> None:
        self._config = config or ExternalHarnessConfig()
        self._tool_handlers: dict[str, ToolHandler] = dict(tool_handlers or {})
        self._provider = submission_provider
        self._anti_loop = anti_loop or PeerAntiLoopGuard()
        self._submissions: dict[str, ExternalHarnessSubmission] = {}
        self._by_task: dict[str, ExternalHarnessSubmission] = {}
        self._notify = asyncio.Event()

    def submit(
        self,
        submission: ExternalHarnessSubmission,
        *,
        task_id: str | None = None,
    ) -> None:
        """Accept a harness submission directly for an active or queued assignment."""
        self._submissions[submission.assignment_id] = submission
        if task_id is not None:
            self._by_task[task_id] = submission
        self._notify.set()

    def _dispatch_to_inbox(
        self,
        ctx: WorkerStepContext,
        assignment: dict[str, Any],
    ) -> InboxMessage | None:
        inbox = ctx.deps.inbox_store
        if inbox is None:
            return None
        clean_payload, _ = ctx.redactor.redact_data(assignment)
        # InboxMessage L1 contract uses manager_to_agent/status; payload carries stage_assignment.
        msg = InboxMessage(
            message_id=f"msg_{secrets.token_hex(8)}",
            run_id=ctx.run.run_id,
            sender="kernel",
            recipient=f"harness:{self._config.harness_id}",
            direction="manager_to_agent",
            kind="status",
            body=ctx.redactor.redact(
                f"[stage_assignment] {ctx.task.stage}: {ctx.task.title}"
            ),
            payload=clean_payload if isinstance(clean_payload, dict) else {},
        )
        return inbox.send(msg)

    def _poll_inbox_submission(
        self,
        ctx: WorkerStepContext,
        accepted_ids: tuple[str, ...],
    ) -> ExternalHarnessSubmission | None:
        inbox = ctx.deps.inbox_store
        if inbox is None:
            return None
        for msg in inbox.receive_unread(ctx.run.run_id, ctx.task.task_id):
            parsed = _submission_from_inbox(msg, accepted_ids)
            if parsed is not None:
                inbox.ack(msg.message_id)
                return parsed
        return None

    def _find_preexisting_submission(
        self,
        ctx: WorkerStepContext,
        accepted_ids: tuple[str, ...],
    ) -> ExternalHarnessSubmission | None:
        for aid in accepted_ids:
            direct = self._submissions.pop(aid, None)
            if direct is not None:
                return direct
        by_task = self._by_task.pop(ctx.task.task_id, None)
        if by_task is not None:
            return by_task
        for msg in ctx.unread_messages:
            parsed = _submission_from_inbox(msg, accepted_ids)
            if parsed is not None:
                if ctx.deps.inbox_store is not None:
                    ctx.deps.inbox_store.ack(msg.message_id)
                return parsed
        return self._poll_inbox_submission(ctx, accepted_ids)

    async def _await_submission(
        self,
        ctx: WorkerStepContext,
        assignment: dict[str, Any],
        accepted_ids: tuple[str, ...],
    ) -> ExternalHarnessSubmission | None:
        if self._provider is not None:
            raw = self._provider(assignment)
            provided = await raw if inspect.isawaitable(raw) else raw
            if provided is not None:
                return provided

        deadline = time.monotonic() + self._config.wait_timeout_seconds
        while True:
            for aid in accepted_ids:
                direct = self._submissions.pop(aid, None)
                if direct is not None:
                    return direct
            by_task = self._by_task.pop(ctx.task.task_id, None)
            if by_task is not None:
                return by_task
            from_inbox = self._poll_inbox_submission(ctx, accepted_ids)
            if from_inbox is not None:
                return from_inbox
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._notify.clear()
            sleep_s = min(self._config.poll_interval_seconds, remaining)
            try:
                await asyncio.wait_for(self._notify.wait(), timeout=sleep_s)
            except TimeoutError:
                continue

    async def _run_actions(
        self,
        ctx: WorkerStepContext,
        submission: ExternalHarnessSubmission,
    ) -> tuple[list[dict[str, Any]], bool, str | None, bool]:
        results: list[dict[str, Any]] = []
        for action in submission.actions:
            verdict = self._anti_loop.record_call(
                submission.harness_id, action.tool_name, action.arguments
            )
            if not verdict.allowed:
                return results, False, verdict.reason, True
            handler = self._tool_handlers.get(action.tool_name, _missing_handler)
            res = await ctx.invoke_tool(action.to_tool_action(), handler)
            results.append(_summarize_call(res))
            if res.decision.requires_approval:
                return results, False, res.error or "Approval required", True
            if res.decision.is_denied or res.error is not None:
                return results, False, res.error or "Tool action failed", False
        return results, True, None, False

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        """Dispatch assignment to external harness, await submission, and gate all actions."""
        accepted_ids = _accepted_assignment_ids(ctx)
        assignment_id = accepted_ids[0]
        assignment = _build_assignment_payload(ctx, assignment_id, self._config.harness_id)
        preexisting = self._find_preexisting_submission(ctx, accepted_ids)
        if preexisting is not None:
            dispatched: InboxMessage | None = None
            submission: ExternalHarnessSubmission | None = preexisting
            human_wait_ms = 0
        else:
            dispatched = self._dispatch_to_inbox(ctx, assignment)
            wait_t0 = time.monotonic()
            submission = await self._await_submission(ctx, assignment, accepted_ids)
            human_wait_ms = max(0, int((time.monotonic() - wait_t0) * 1000))

        if submission is None:
            msg = (
                f"Timed out waiting for harness '{self._config.harness_id}' "
                f"assignment '{assignment_id}'."
            )
            return StepResult(
                summary=msg,
                succeeded=False,
                output={
                    "assignment_id": assignment_id,
                    "harness_id": self._config.harness_id,
                    "dispatch_message_id": None if dispatched is None else dispatched.message_id,
                },
                human_wait_ms=human_wait_ms,
                error=msg,
                requires_input=self._config.suspend_on_timeout,
                suspension_kind="external_harness" if self._config.suspend_on_timeout else None,
            )

        exec_t0 = time.monotonic()
        action_results, actions_ok, action_err, action_needs_input = await self._run_actions(
            ctx, submission
        )
        agent_exec_ms = max(0, int((time.monotonic() - exec_t0) * 1000))

        clean_artifacts, _ = ctx.redactor.redact_data(submission.artifacts)
        clean_summary = ctx.redactor.redact(submission.summary)
        final_ok = submission.succeeded and actions_ok and not submission.requires_input
        final_err = action_err or submission.error
        return StepResult(
            summary=clean_summary,
            succeeded=final_ok,
            output={
                "assignment_id": assignment_id,
                "harness_id": submission.harness_id,
                "dispatch_message_id": None if dispatched is None else dispatched.message_id,
                "artifacts": clean_artifacts if isinstance(clean_artifacts, dict) else {},
                "action_results": action_results,
            },
            cost_usd=submission.cost_usd,
            input_tokens=submission.input_tokens,
            output_tokens=submission.output_tokens,
            agent_exec_ms=agent_exec_ms,
            human_wait_ms=human_wait_ms,
            error=None if final_err is None else ctx.redactor.redact(final_err),
            requires_input=submission.requires_input or action_needs_input,
        )
