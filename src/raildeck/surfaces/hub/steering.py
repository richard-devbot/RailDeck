"""Live Mid-Flight Manager Steering backed by CommandEnvelope idempotency & SQLite WAL."""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass
from typing import Any, Literal

from raildeck.contracts import (
    Approval,
    AutonomyLevel,
    CommandEnvelope,
    GatePolicy,
    InboxMessage,
    OutboxEvent,
    TaskState,
    utc_now,
)
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import CommandReceipt, OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import InvalidTransitionError, TaskNotFoundError, TaskStore
from raildeck.profiles import load_default_profiles

_TERMINAL_STATES = frozenset({TaskState.SUCCEEDED, TaskState.FAILED, TaskState.CANCELLED})


@dataclass(frozen=True)
class SteeringStores:
    """Bundle of SQLite kernel stores required for manager steering commands."""

    db: KernelDatabase
    outbox: OutboxStore
    tasks: TaskStore
    inbox: InboxStore
    approvals: ApprovalStore

    @classmethod
    def from_db(cls, db: KernelDatabase) -> SteeringStores:
        """Construct all steering stores sharing one `KernelDatabase` and `OutboxStore`."""
        outbox = OutboxStore(db)
        return cls(
            db=db,
            outbox=outbox,
            tasks=TaskStore(db, outbox=outbox),
            inbox=InboxStore(db, outbox=outbox),
            approvals=ApprovalStore(db, outbox=outbox),
        )


@dataclass(frozen=True)
class PauseCommand:
    """Idempotent command suspending a task to `INPUT_REQUIRED`."""

    run_id: str
    task_id: str
    actor: str
    command_id: str
    expected_revision: int
    reason: str = ""


@dataclass(frozen=True)
class WhisperCommand:
    """Idempotent command injecting a manager whisper into a worker's inbox."""

    run_id: str
    task_id: str
    actor: str
    message: str
    command_id: str
    expected_revision: int


@dataclass(frozen=True)
class AutonomyCommand:
    """Idempotent command updating a run's live autonomy dial."""

    run_id: str
    actor: str
    autonomy_level: AutonomyLevel | str
    command_id: str
    expected_revision: int


@dataclass(frozen=True)
class ApproveCommand:
    """Digest-bound named-principal gate decision enforcing cross-gate SoD."""

    run_id: str
    gate_id: str
    principal_id: str
    secret: str
    role: str
    artifact_digest: str
    decision: Literal["approved", "rejected"] = "approved"
    reason: str = ""
    policy: GatePolicy | None = None
    builder_principal_id: str | None = None
    distinct_from_gates: tuple[str, ...] = ()


@dataclass(frozen=True)
class SteeringResult:
    """Result of applying or replaying a steering command."""

    receipt: CommandReceipt
    event: OutboxEvent | None


def _default_gate_policy(
    gate_id: str,
    distinct_override: tuple[str, ...] = (),
) -> GatePolicy:
    profiles = load_default_profiles()
    for stage_entry in profiles.get("stages", []):
        gp = stage_entry.get("gate_policy")
        if isinstance(gp, dict) and gp.get("gate_id") == gate_id:
            base = GatePolicy.model_validate(gp)
            if distinct_override:
                merged = tuple(dict.fromkeys((*base.distinct_from_gates, *distinct_override)))
                return base.model_copy(update={"distinct_from_gates": merged})
            return base
    distinct = distinct_override
    if not distinct and gate_id in {"G3", "G3_RELEASE"}:
        distinct = ("G2", "G2_REVIEW")
    return GatePolicy(
        gate_id=gate_id,
        stage="review",
        required_roles=(),
        distinct_from_gates=distinct,
        forbid_builder_self_approval=True,
        require_digest_binding=True,
    )


def steer_pause(stores: SteeringStores, cmd: PauseCommand) -> SteeringResult:
    """Suspend `cmd.task_id` to `INPUT_REQUIRED` and emit `manager.pause` atomically."""
    envelope = CommandEnvelope(
        command_id=cmd.command_id,
        expected_revision=cmd.expected_revision,
        actor=cmd.actor,
        command_type="manager.pause",
        payload={"task_id": cmd.task_id, "reason": cmd.reason},
    )
    emitted: list[OutboxEvent] = []

    def _apply(conn: sqlite3.Connection) -> dict[str, Any]:
        task = stores.tasks.get_task(cmd.task_id)
        if task.run_id != cmd.run_id:
            raise TaskNotFoundError(f"Task {cmd.task_id} does not belong to run {cmd.run_id}")
        if task.state in _TERMINAL_STATES:
            raise InvalidTransitionError(f"Cannot pause terminal task in state {task.state.value}")
        if task.state is TaskState.QUEUED:
            conn.execute(
                "UPDATE tasks SET state = ?, lease_owner = NULL, lease_expires_at = NULL, "
                "suspension_kind = 'manager_pause', revision = revision + 1, updated_at = ? "
                "WHERE task_id = ?",
                (TaskState.INPUT_REQUIRED.value, dt_to_iso(utc_now()), cmd.task_id),
            )
        elif task.state is not TaskState.INPUT_REQUIRED:
            stores.tasks.suspend_for_input(
                cmd.task_id,
                cmd.reason or "Paused by manager",
                suspension_kind="manager_pause",
                allow_admin_override=True,
            )
        evt = stores.outbox.append(
            OutboxEventInput(
                run_id=cmd.run_id,
                task_id=cmd.task_id,
                event_type="manager.pause",
                actor=cmd.actor,
                payload={
                    "task_id": cmd.task_id,
                    "reason": cmd.reason,
                    "state": TaskState.INPUT_REQUIRED.value,
                },
            ),
        )
        emitted.append(evt)
        return {"task_id": cmd.task_id, "state": TaskState.INPUT_REQUIRED.value, "seq": evt.seq}

    receipt = stores.outbox.apply_command(cmd.run_id, envelope, _apply)
    return SteeringResult(receipt=receipt, event=emitted[0] if emitted else None)


def steer_whisper(stores: SteeringStores, cmd: WhisperCommand) -> SteeringResult:
    """Inject a manager whisper into `InboxStore` for worker drain and emit `manager.whisper`."""
    if not cmd.message.strip():
        raise ValueError("Whisper message must be non-empty")
    envelope = CommandEnvelope(
        command_id=cmd.command_id,
        expected_revision=cmd.expected_revision,
        actor=cmd.actor,
        command_type="manager.whisper",
        payload={"task_id": cmd.task_id, "message": cmd.message},
    )
    emitted: list[OutboxEvent] = []

    def _apply(_conn: sqlite3.Connection) -> dict[str, Any]:
        task = stores.tasks.get_task(cmd.task_id)
        if task.run_id != cmd.run_id:
            raise TaskNotFoundError(f"Task {cmd.task_id} does not belong to run {cmd.run_id}")
        # InboxMessage contract uses direction="manager_to_agent" drained by TaskWorker by task_id.
        msg = InboxMessage(
            message_id=f"msg_{secrets.token_hex(8)}",
            run_id=cmd.run_id,
            sender=cmd.actor,
            recipient=cmd.task_id,
            direction="manager_to_agent",
            kind="whisper",
            body=cmd.message,
            payload={"command_id": cmd.command_id, "task_id": cmd.task_id},
        )
        saved = stores.inbox.send(msg)
        evt = stores.outbox.append(
            OutboxEventInput(
                run_id=cmd.run_id,
                task_id=cmd.task_id,
                event_type="manager.whisper",
                actor=cmd.actor,
                payload={
                    "message_id": saved.message_id,
                    "task_id": cmd.task_id,
                    "message": cmd.message,
                },
            ),
        )
        emitted.append(evt)
        return {"message_id": saved.message_id, "task_id": cmd.task_id, "seq": evt.seq}

    receipt = stores.outbox.apply_command(cmd.run_id, envelope, _apply)
    return SteeringResult(receipt=receipt, event=emitted[0] if emitted else None)


def steer_autonomy(stores: SteeringStores, cmd: AutonomyCommand) -> SteeringResult:
    """Update `runs.autonomy_level` atomically and emit `manager.autonomy`."""
    level = (
        cmd.autonomy_level
        if isinstance(cmd.autonomy_level, AutonomyLevel)
        else AutonomyLevel(str(cmd.autonomy_level))
    )
    envelope = CommandEnvelope(
        command_id=cmd.command_id,
        expected_revision=cmd.expected_revision,
        actor=cmd.actor,
        command_type="manager.autonomy",
        payload={"autonomy_level": level.value},
    )
    emitted: list[OutboxEvent] = []

    def _apply(conn: sqlite3.Connection) -> dict[str, Any]:
        run = stores.tasks.get_run(cmd.run_id)
        prev = run.autonomy_level.value
        conn.execute(
            "UPDATE runs SET autonomy_level = ?, updated_at = ? WHERE run_id = ?",
            (level.value, dt_to_iso(utc_now()), cmd.run_id),
        )
        evt = stores.outbox.append(
            OutboxEventInput(
                run_id=cmd.run_id,
                event_type="manager.autonomy",
                actor=cmd.actor,
                payload={"from": prev, "to": level.value, "autonomy_level": level.value},
            ),
        )
        emitted.append(evt)
        return {"from": prev, "autonomy_level": level.value, "seq": evt.seq}

    receipt = stores.outbox.apply_command(cmd.run_id, envelope, _apply)
    return SteeringResult(receipt=receipt, event=emitted[0] if emitted else None)


def steer_approve(stores: SteeringStores, cmd: ApproveCommand) -> Approval:
    """Record a digest-bound named-principal gate decision enforcing cross-gate SoD."""
    policy = (
        cmd.policy
        if cmd.policy is not None
        else _default_gate_policy(cmd.gate_id, cmd.distinct_from_gates)
    )
    req = ApprovalRequest(
        run_id=cmd.run_id,
        policy=policy,
        principal_id=cmd.principal_id,
        secret=cmd.secret,
        role=cmd.role,
        artifact_digest=cmd.artifact_digest,
        decision=cmd.decision,
        reason=cmd.reason,
        builder_principal_id=cmd.builder_principal_id,
    )
    return stores.approvals.record_approval(req)
