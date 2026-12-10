"""Internal replay-evidence, breaker-hydration, and inbox helpers for TaskWorker (Layer 4)."""

from __future__ import annotations

import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Literal

import raildeck.contracts as rc
import raildeck.governance as rg
import raildeck.kernel as rk
from raildeck.governance.crystallizer import CrystallizedRule
from raildeck.kernel.db import ensure_utc

InboxKind = Literal["whisper", "pause", "resume", "question", "status", "escalation"]


@dataclass(frozen=True)
class ToolCallEvidenceInput:
    """Self-contained payload inputs for a replayable `raildeck.tool_call.v1` evidence record."""

    run_id: str
    task: rc.Task
    attempt_id: str
    action: rc.ToolAction
    policy_ctx: rc.PolicyContext
    decision: rc.Decision
    rules: tuple[CrystallizedRule, ...]
    output: dict[str, Any]
    error: str | None = None


def send_inbox_msg(
    inbox: rk.InboxStore | None, redactor: rg.SecretRedactor,
    msg_meta: tuple[str, str, str, InboxKind], body_and_payload: tuple[str, dict[str, Any]],
) -> rc.InboxMessage | None:
    """Write one redacted bidirectional message to `InboxStore` when configured."""
    if inbox is None:
        return None
    run_id, sender, recipient, kind = msg_meta
    body, payload = body_and_payload
    clean_payload, _ = redactor.redact_data(payload)
    direction: Literal["agent_to_manager", "agent_to_agent"] = (
        "agent_to_manager" if recipient == "manager" else "agent_to_agent"
    )
    msg = rc.InboxMessage(
        message_id=f"msg_{secrets.token_hex(8)}", run_id=run_id, sender=sender, recipient=recipient,
        direction=direction, kind=kind, body=redactor.redact(body),
        payload=clean_payload if isinstance(clean_payload, dict) else {},
    )
    return inbox.send(msg)


def store_worker_evidence(
    store: rk.EvidenceStore, subject: dict[str, Any],
    op_and_pred: tuple[str, str], params_and_result: tuple[dict[str, Any], dict[str, Any]],
) -> str:
    """Seal a worker `EvidenceRecord` into `EvidenceStore` and return its evidence ID."""
    operation, predicate_type = op_and_pred
    parameters, normalized_result = params_and_result
    rec = rc.EvidenceRecord(
        subject=subject, provider="raildeck.runtime.worker", predicate_type=predicate_type,
        operation=operation, parameters=parameters, normalized_result=normalized_result,
        authority=rc.EvidenceAuthority.CONTROLLED_REPLAY, recorded_at=rc.utc_now(),
    )
    return store.put_record(rec, run_id=str(subject["run_id"])).evidence_id


def build_tool_call_evidence(
    data: ToolCallEvidenceInput, redactor: rg.SecretRedactor,
) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    """Build replayable `raildeck.tool_call.v1` `(subject, parameters, normalized_result)`."""
    raw_digest = rg.action_digest(data.action)
    clean_args_raw, redaction_cats = redactor.redact_data(data.action.arguments)
    clean_args = clean_args_raw if isinstance(clean_args_raw, dict) else {}
    redacted_action = data.action.model_copy(update={"arguments": clean_args})
    subject = {
        "run_id": data.run_id, "task_id": data.task.task_id,
        "attempt_id": data.attempt_id, "stage": data.task.stage,
    }
    params = {
        "effect": data.action.effect.value, "arguments": clean_args,
        "tool_action": redacted_action.model_dump(mode="json"),
        "policy_context": data.policy_ctx.model_dump(mode="json"),
        "policy_digest": rg.compute_policy_digest(data.policy_ctx, data.rules),
        "crystallized_rules": [r.model_dump(mode="json") for r in data.rules],
        "raw_action_digest": raw_digest,
        "redacted_action_digest": rg.action_digest(redacted_action),
        "arguments_redacted": bool(redaction_cats) or (clean_args != data.action.arguments),
    }
    norm = {
        "outcome": data.decision.outcome.value, "rule_id": data.decision.rule_id,
        "decision": data.decision.model_dump(mode="json"),
        "output": data.output, "error": data.error,
    }
    return subject, params, norm


def drain_control_inbox(
    inbox: rk.InboxStore | None, run_id: str, task_id: str,
) -> tuple[rc.InboxMessage, ...]:
    """Drain control messages without acking `harness_submission` payloads; stop on `pause`."""
    if inbox is None:
        return ()
    drained: list[rc.InboxMessage] = []
    for msg in inbox.receive_unread(run_id, task_id):
        if msg.payload.get("kind") == "harness_submission":
            continue
        inbox.ack(msg.message_id)
        drained.append(msg)
        if msg.kind == "pause":
            break
    return tuple(drained)


def _breaker_reset_cutoff(
    db: rk.KernelDatabase, run_id: str, task_id: str,
) -> tuple[datetime | None, set[str]]:
    last_trip_seq, last_resumed_seq, last_resumed_at = 0, 0, None
    committed: list[tuple[int, str]] = []
    for evt in rk.OutboxStore(db).list_events(run_id, after_seq=0, limit=10_000):
        if evt.task_id != task_id:
            continue
        if evt.event_type == "task.input_required":
            if evt.payload.get("suspension_kind") == "circuit_breaker":
                last_trip_seq = evt.seq
        elif evt.event_type == "task.validation_committed":
            if isinstance(aid := evt.payload.get("attempt_id"), str):
                committed.append((evt.seq, aid))
            if evt.payload.get("breaker_tripped") is True:
                last_trip_seq = evt.seq
        elif evt.event_type == "task.resumed":
            last_resumed_seq, last_resumed_at = evt.seq, ensure_utc(evt.occurred_at)
    if last_trip_seq > 0 and last_resumed_seq > last_trip_seq:
        return last_resumed_at, {aid for seq, aid in committed if seq <= last_resumed_seq}
    return None, set()


def _count_prior_failures(
    attempts: Sequence[rc.Attempt], cutoff_at: datetime | None, excluded_ids: set[str],
) -> dict[str, int]:
    counts: dict[str, int] = {}
    for att in attempts:
        sig = att.failure_signature
        if not sig or att.verdict is rc.ValidationVerdict.UNAVAILABLE:
            continue
        if att.attempt_id in excluded_ids:
            continue
        if cutoff_at is not None and ensure_utc(att.finished_at or att.started_at) <= cutoff_at:
            continue
        counts[sig] = counts.get(sig, 0) + 1
    return counts


def hydrate_task_breaker(
    task_store: rk.TaskStore, task: rc.Task, breaker: rg.CircuitBreaker,
) -> rg.BreakerTrip:
    """Hydrate `CircuitBreaker` from persisted `BudgetLedger` spend and prior attempt failures."""
    attempts, db = task_store.list_attempts(task.task_id), getattr(task_store, "_db", None)
    if not isinstance(db, rk.KernelDatabase):
        return breaker.hydrate(failure_counts=_count_prior_failures(attempts, None, set()))
    summary = rk.BudgetLedger(db).summarize(task.run_id, task_id=task.task_id)
    cutoff_at, excluded_ids = _breaker_reset_cutoff(db, task.run_id, task.task_id)
    return breaker.hydrate(
        spent_usd=summary.total_cost_usd, used_tokens=summary.total_tokens,
        agent_exec_ms=summary.agent_exec_ms,
        failure_counts=_count_prior_failures(attempts, cutoff_at, excluded_ids),
    )


def persist_suspended_spend(task_store: rk.TaskStore, attempt: rc.Attempt) -> None:
    """Persist spend from a suspended attempt to `BudgetLedger` when nonzero usage occurred."""
    has_usage = (
        attempt.cost_usd is not None or attempt.input_tokens > 0 or attempt.output_tokens > 0
        or attempt.agent_exec_ms > 0 or attempt.human_wait_ms > 0
    )
    if not has_usage or not isinstance(db := getattr(task_store, "_db", None), rk.KernelDatabase):
        return
    rk.BudgetLedger(db).record_usage(rk.BudgetUsage(
        run_id=attempt.run_id, task_id=attempt.task_id, attempt_id=attempt.attempt_id,
        cost_usd=attempt.cost_usd, input_tokens=attempt.input_tokens,
        output_tokens=attempt.output_tokens, agent_exec_ms=attempt.agent_exec_ms,
        human_wait_ms=attempt.human_wait_ms, infra_retry_delta=0, content_attempt_delta=0,
    ))
