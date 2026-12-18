"""Governance, capability broker, autonomy, and isolation contracts (Layer 1)."""

from __future__ import annotations

from decimal import Decimal
from typing import Any, Literal

from pydantic import Field, field_validator

from raildeck.contracts._base import ContractModel, check_finite_json
from raildeck.contracts._ceiling_math import meet_allowed_hosts, meet_allowed_paths
from raildeck.contracts._enums import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    DecisionOutcome,
    EnforcementTier,
    IsolationTier,
    ToolEffect,
)
from raildeck.contracts._policy_types import BudgetCeilingLike, ceiling_fits_within

VisibilityScope = Literal["public", "validator_only", "human_only"]
VALID_VISIBILITIES: frozenset[str] = frozenset({"public", "validator_only", "human_only"})


def _min_optional[T: (int, Decimal)](left: T | None, right: T | None) -> T | None:
    if left is None:
        return right
    if right is None:
        return left
    return left if left <= right else right


class ToolAction(ContractModel):
    """Proposed tool, hook, subagent, or GUI action submitted to `broker.decide()`."""

    tool_name: str = Field(min_length=1)
    effect: ToolEffect
    arguments: dict[str, Any] = Field(default_factory=dict)
    target_paths: tuple[str, ...] = ()
    target_hosts: tuple[str, ...] = ()
    call_id: str | None = None
    is_third_party: bool = False

    @field_validator("arguments")
    @classmethod
    def _validate_arguments(cls, value: dict[str, Any]) -> dict[str, Any]:
        check_finite_json(value)
        return value


class BudgetCeiling(ContractModel):
    """Monotonic capability and resource ceiling (Rule R8 never-widen lattice)."""

    max_cost_usd: Decimal | None = Field(default=None, ge=Decimal("0"))
    max_tokens: int | None = Field(default=None, ge=0)
    max_agent_exec_ms: int | None = Field(default=None, ge=0)
    allowed_effects: frozenset[ToolEffect] = Field(
        default_factory=lambda: frozenset({ToolEffect.READ}),
    )
    allowed_paths: tuple[str, ...] = ()
    allowed_hosts: tuple[str, ...] = ()

    @field_validator("max_cost_usd")
    @classmethod
    def _validate_cost(cls, value: Decimal | None) -> Decimal | None:
        if value is not None and not value.is_finite():
            raise ValueError("max_cost_usd must be finite")
        return value

    def meet(self, other: BudgetCeiling) -> BudgetCeiling:
        """Return the greatest lower bound ceiling (strictly monotonic narrowing)."""
        merged_paths, disjoint = meet_allowed_paths(self.allowed_paths, other.allowed_paths)
        merged_effects = (
            frozenset() if disjoint else (self.allowed_effects & other.allowed_effects)
        )
        return BudgetCeiling(
            max_cost_usd=_min_optional(self.max_cost_usd, other.max_cost_usd),
            max_tokens=_min_optional(self.max_tokens, other.max_tokens),
            max_agent_exec_ms=_min_optional(self.max_agent_exec_ms, other.max_agent_exec_ms),
            allowed_effects=merged_effects,
            allowed_paths=merged_paths,
            allowed_hosts=meet_allowed_hosts(self.allowed_hosts, other.allowed_hosts),
        )

    def fits_within(
        self, parent: BudgetCeilingLike, *, workspace_root: str | None = None
    ) -> bool:
        """Return True iff this ceiling never widens `parent` (Rule R8)."""
        return ceiling_fits_within(self, parent, workspace_root=workspace_root)


class PolicyContext(ContractModel):
    """Complete deterministic context supplied to `broker.decide(action, ctx)`."""

    run_id: str = Field(min_length=1)
    task_id: str | None = None
    stage: str = Field(min_length=1)
    actor_id: str = Field(min_length=1)
    role: AgentRole
    autonomy_level: AutonomyLevel = AutonomyLevel.SUPERVISED_WRITES
    isolation_tier: IsolationTier = IsolationTier.TIER_0_WORKTREE
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL
    budget_ceiling: BudgetCeiling = Field(default_factory=BudgetCeiling)
    parent_ceiling: BudgetCeiling | None = None
    workspace_root: str | None = None
    registered_tools: frozenset[str] = Field(default_factory=frozenset)
    approved_digests: frozenset[str] = Field(default_factory=frozenset)


class Decision(ContractModel):
    """Deterministic authorization decision produced by the capability broker."""

    outcome: DecisionOutcome
    reason: str = Field(min_length=1)
    rule_id: str = Field(min_length=1)
    blast_radius: BlastRadius = BlastRadius.LOW
    redacted_fields: tuple[str, ...] = ()
    enforcement_tier: EnforcementTier = EnforcementTier.TIER_1_KERNEL

    @property
    def is_allowed(self) -> bool:
        """Return True only when the broker explicitly allowed the action."""
        return self.outcome is DecisionOutcome.ALLOW

    @property
    def is_denied(self) -> bool:
        """Return True when the broker denied the action."""
        return self.outcome is DecisionOutcome.DENY

    @property
    def requires_approval(self) -> bool:
        """Return True when the action requires explicit human approval."""
        return self.outcome is DecisionOutcome.ASK


__all__ = [
    "AgentRole",
    "AutonomyLevel",
    "BlastRadius",
    "BudgetCeiling",
    "Decision",
    "DecisionOutcome",
    "EnforcementTier",
    "IsolationTier",
    "PolicyContext",
    "ToolAction",
    "ToolEffect",
    "VALID_VISIBILITIES",
    "VisibilityScope",
]
