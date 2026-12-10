"""Workflow state machine, honest telemetry, approvals, and IPC contracts (Layer 1)."""

from __future__ import annotations

from collections.abc import Iterable
from datetime import datetime
from decimal import Decimal
from enum import StrEnum
from typing import Any, Literal

from pydantic import Field, field_validator

from raildeck.contracts._base import ContractModel, check_finite_json, utc_now
from raildeck.contracts.governance import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    VisibilityScope,
)


class TaskState(StrEnum):
    """Canonical DAG task and run lifecycle states."""

    QUEUED = "queued"
    LEASED = "leased"
    RUNNING = "running"
    VALIDATING = "validating"
    INPUT_REQUIRED = "input_required"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    CANCELLED = "cancelled"


SuspensionKind = Literal[
    "dor_blocked",
    "approval_gate",
    "manager_pause",
    "circuit_breaker",
    "external_harness",
    "manual",
]


class ValidationVerdict(StrEnum):
    """Independent validation verdict with strict fail-dominant ordering."""

    PASS = "pass"
    WARN = "warn"
    UNAVAILABLE = "unavailable"
    FAIL = "fail"

    @classmethod
    def combine(cls, verdicts: Iterable[ValidationVerdict]) -> ValidationVerdict:
        """Reduce verdicts fail-dominantly (`fail > unavailable > warn > pass`)."""
        return reduce_verdicts(verdicts)


VERDICT_SEVERITY: dict[ValidationVerdict, int] = {
    ValidationVerdict.PASS: 0,
    ValidationVerdict.WARN: 1,
    ValidationVerdict.UNAVAILABLE: 2,
    ValidationVerdict.FAIL: 3,
}


def reduce_verdicts(verdicts: Iterable[ValidationVerdict]) -> ValidationVerdict:
    """Return the most severe verdict; empty input fails closed as `unavailable`."""
    worst: ValidationVerdict | None = None
    for verdict in verdicts:
        if worst is None or VERDICT_SEVERITY[verdict] > VERDICT_SEVERITY[worst]:
            worst = verdict
    return ValidationVerdict.UNAVAILABLE if worst is None else worst


class Run(ContractModel):
    """Top-level governed SDLC run state."""

    run_id: str = Field(min_length=1)
    workspace_root: str = Field(min_length=1)
    spec_digest: str = Field(min_length=1)
    stage: str = Field(default="plan", min_length=1)
    autonomy_level: AutonomyLevel = AutonomyLevel.SUPERVISED_WRITES
    isolation_tier: IsolationTier = IsolationTier.TIER_0_WORKTREE
    state: TaskState = TaskState.QUEUED
    revision: int = Field(default=0, ge=0)
    budget_ceiling: BudgetCeiling = Field(default_factory=BudgetCeiling)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Task(ContractModel):
    """Single parallel-eligible DAG task node."""

    task_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    stage: str = Field(min_length=1)
    role: AgentRole
    title: str = Field(min_length=1)
    state: TaskState = TaskState.QUEUED
    suspension_kind: SuspensionKind | None = None
    depends_on: tuple[str, ...] = ()
    lease_owner: str | None = None
    fencing_epoch: int = Field(default=0, ge=0)
    revision: int = Field(default=0, ge=0)
    budget_ceiling: BudgetCeiling = Field(default_factory=BudgetCeiling)
    max_content_attempts: int = Field(default=3, ge=1)
    max_infra_retries: int = Field(default=3, ge=0)
    created_at: datetime = Field(default_factory=utc_now)
    updated_at: datetime = Field(default_factory=utc_now)


class Attempt(ContractModel):
    """Execution attempt separating infra retries, content attempts, wait time, and pricing."""

    attempt_id: str = Field(min_length=1)
    task_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    fencing_epoch: int = Field(default=0, ge=0)
    infra_retry_count: int = Field(default=0, ge=0)
    content_attempt_count: int = Field(default=1, ge=0)
    human_wait_ms: int = Field(default=0, ge=0)
    agent_exec_ms: int = Field(default=0, ge=0)
    cost_usd: Decimal | None = Field(default=None, ge=Decimal("0"))
    input_tokens: int = Field(default=0, ge=0)
    output_tokens: int = Field(default=0, ge=0)
    verdict: ValidationVerdict | None = None
    failure_signature: str | None = None
    started_at: datetime = Field(default_factory=utc_now)
    finished_at: datetime | None = None

    @field_validator("cost_usd")
    @classmethod
    def _validate_cost(cls, value: Decimal | None) -> Decimal | None:
        if value is not None and not value.is_finite():
            raise ValueError("cost_usd must be finite")
        return value

    @property
    def cost_display(self) -> str:
        """Render None honestly as `unpriced`, never fabricating `$0.00`."""
        if self.cost_usd is None:
            return "unpriced"
        return f"${self.cost_usd:.4f}"


class Approval(ContractModel):
    """Digest-bound, expiring human or adjudicator gate approval record."""

    approval_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    gate_id: str = Field(min_length=1)
    principal_id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    artifact_digest: str = Field(min_length=1)
    decision: Literal["approved", "rejected"] = "approved"
    reason: str = ""
    created_at: datetime = Field(default_factory=utc_now)
    expires_at: datetime

    def is_valid_for(self, artifact_digest: str, now: datetime | None = None) -> bool:
        """Return True iff approved, bound to the exact digest, and unexpired."""
        check_time = utc_now() if now is None else now
        return (
            self.decision == "approved"
            and self.artifact_digest == artifact_digest
            and check_time < self.expires_at
        )


class GatePolicy(ContractModel):
    """Cross-gate Separation of Duties (SoD) and digest-binding rules for a stage gate."""

    gate_id: str = Field(min_length=1)
    stage: str = Field(min_length=1)
    required_roles: tuple[str, ...] = ()
    distinct_from_gates: tuple[str, ...] = ()
    forbid_builder_self_approval: bool = True
    require_digest_binding: bool = True
    min_verdict: ValidationVerdict = ValidationVerdict.PASS
    max_approval_ttl_seconds: int = Field(default=86_400, ge=60)


class CommandEnvelope(ContractModel):
    """Idempotent compare-and-set command envelope for kernel mutations."""

    command_id: str = Field(min_length=1)
    expected_revision: int = Field(ge=0)
    actor: str = Field(min_length=1)
    command_type: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    issued_at: datetime = Field(default_factory=utc_now)

    @field_validator("payload")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value


class InboxMessage(ContractModel):
    """Bidirectional typed message between AI Manager and governed DAG workers."""

    message_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    sender: str = Field(min_length=1)
    recipient: str = Field(min_length=1)
    direction: Literal["manager_to_agent", "agent_to_manager", "agent_to_agent"]
    kind: Literal["whisper", "pause", "resume", "question", "status", "escalation"]
    body: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    visibility: VisibilityScope = "public"
    owner_role: str = "agent"
    created_at: datetime = Field(default_factory=utc_now)
    acked_at: datetime | None = None

    @field_validator("payload")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value


class OutboxEvent(ContractModel):
    """Strictly monotonic persisted kernel event feeding Studio projections and attestations."""

    seq: int = Field(ge=1)
    event_id: str = Field(min_length=1)
    run_id: str = Field(min_length=1)
    task_id: str | None = None
    event_type: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    payload: dict[str, Any] = Field(default_factory=dict)
    visibility: VisibilityScope = "public"
    owner_role: str = "kernel"
    prev_hash: str = ""
    chain_sha256: str = ""
    occurred_at: datetime = Field(default_factory=utc_now)

    @field_validator("payload")
    @classmethod
    def _validate_payload(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value
