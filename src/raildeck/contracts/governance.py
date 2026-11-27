"""Governance, capability broker, autonomy, and isolation contracts (Layer 1)."""

from __future__ import annotations

from decimal import Decimal
from enum import StrEnum
from typing import Any

from pydantic import Field, field_validator

from raildeck.contracts._base import ContractModel, check_finite_json


class AgentRole(StrEnum):
    """Canonical agent roles across governed SDLC tracks."""

    ORCHESTRATOR = "orchestrator"
    BUILDER = "builder"
    VALIDATOR = "validator"
    ADJUDICATOR = "adjudicator"
    REDTEAM = "redteam"


class AutonomyLevel(StrEnum):
    """Live autonomy dial levels governing side-effect authorization."""

    AUTO_PILOT = "auto_pilot"
    SUPERVISED_WRITES = "supervised_writes"
    READ_ONLY_RECON = "read_only_recon"


class IsolationTier(StrEnum):
    """Pluggable execution sandbox isolation tiers recorded in attestations."""

    TIER_0_WORKTREE = "tier_0_worktree"
    TIER_1_LOCAL_MICROVM = "tier_1_local_microvm"
    TIER_2_CONTAINER = "tier_2_container"
    TIER_3_WASI = "tier_3_wasi"
    TIER_4_VIRTUAL_DESKTOP = "tier_4_virtual_desktop"


class EnforcementTier(StrEnum):
    """Honest reporting of how governance enforcement is wired on the host."""

    TIER_1_KERNEL = "tier_1_kernel"
    TIER_2_HOST_HOOK = "tier_2_host_hook"
    TIER_3_ADVISORY = "tier_3_advisory"


class ToolEffect(StrEnum):
    """Effect classes evaluated by the pure capability broker."""

    READ = "read"
    WRITE = "write"
    EXEC = "exec"
    NETWORK = "network"
    GUI = "gui"
    META = "meta"


class DecisionOutcome(StrEnum):
    """Tri-state capability broker decision outcome."""

    ALLOW = "allow"
    DENY = "deny"
    ASK = "ask"


class BlastRadius(StrEnum):
    """Structured impact classification surfaced to the Visual Office UI."""

    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


def _min_optional[T: (int, Decimal)](left: T | None, right: T | None) -> T | None:
    if left is None:
        return right
    if right is None:
        return left
    return left if left <= right else right


def _within_optional[T: (int, Decimal)](child: T | None, parent: T | None) -> bool:
    if parent is None:
        return True
    if child is None:
        return False
    return child <= parent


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
        other_paths = set(other.allowed_paths)
        other_hosts = set(other.allowed_hosts)
        if self.allowed_paths and other.allowed_paths:
            merged_paths = tuple(p for p in self.allowed_paths if p in other_paths)
        else:
            merged_paths = self.allowed_paths or other.allowed_paths
        return BudgetCeiling(
            max_cost_usd=_min_optional(self.max_cost_usd, other.max_cost_usd),
            max_tokens=_min_optional(self.max_tokens, other.max_tokens),
            max_agent_exec_ms=_min_optional(self.max_agent_exec_ms, other.max_agent_exec_ms),
            allowed_effects=self.allowed_effects & other.allowed_effects,
            allowed_paths=merged_paths,
            allowed_hosts=tuple(h for h in self.allowed_hosts if h in other_hosts),
        )

    def fits_within(self, parent: BudgetCeiling) -> bool:
        """Return True iff this ceiling never widens `parent` (Rule R8)."""
        if not _within_optional(self.max_cost_usd, parent.max_cost_usd):
            return False
        if not _within_optional(self.max_tokens, parent.max_tokens):
            return False
        if not _within_optional(self.max_agent_exec_ms, parent.max_agent_exec_ms):
            return False
        if not self.allowed_effects.issubset(parent.allowed_effects):
            return False
        if parent.allowed_paths and (
            not self.allowed_paths or not set(self.allowed_paths).issubset(parent.allowed_paths)
        ):
            return False
        return not (
            parent.allowed_hosts and not set(self.allowed_hosts).issubset(parent.allowed_hosts)
        )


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
