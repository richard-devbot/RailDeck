"""Pure-stdlib zero-dataclass policy protocols and immutable slots value types (Layer 1)."""

from __future__ import annotations

import json
from collections.abc import Mapping
from decimal import Decimal
from typing import TYPE_CHECKING, Any, NamedTuple, NotRequired, Protocol, TypedDict, Unpack

from raildeck.contracts._canonical import check_finite_json
from raildeck.contracts._ceiling_math import hosts_fit_within, paths_fit_within
from raildeck.contracts._enums import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    DecisionOutcome,
    EnforcementTier,
    IsolationTier,
    ToolEffect,
)

_DEFAULT_READ_ONLY_EFFECTS: frozenset[ToolEffect] = frozenset({ToolEffect.READ})


class ToolActionLike(Protocol):
    @property
    def tool_name(self) -> str: ...
    @property
    def effect(self) -> ToolEffect: ...
    @property
    def arguments(self) -> Mapping[str, Any]: ...
    @property
    def target_paths(self) -> tuple[str, ...]: ...
    @property
    def target_hosts(self) -> tuple[str, ...]: ...
    @property
    def call_id(self) -> str | None: ...
    @property
    def is_third_party(self) -> bool: ...


class BudgetCeilingLike(Protocol):
    @property
    def max_cost_usd(self) -> Decimal | None: ...
    @property
    def max_tokens(self) -> int | None: ...
    @property
    def max_agent_exec_ms(self) -> int | None: ...
    @property
    def allowed_effects(self) -> frozenset[ToolEffect]: ...
    @property
    def allowed_paths(self) -> tuple[str, ...]: ...
    @property
    def allowed_hosts(self) -> tuple[str, ...]: ...
    def fits_within(self, parent: BudgetCeilingLike) -> bool: ...


class PolicyContextLike(Protocol):
    @property
    def run_id(self) -> str: ...
    @property
    def task_id(self) -> str | None: ...
    @property
    def stage(self) -> str: ...
    @property
    def actor_id(self) -> str: ...
    @property
    def role(self) -> AgentRole: ...
    @property
    def autonomy_level(self) -> AutonomyLevel: ...
    @property
    def isolation_tier(self) -> IsolationTier: ...
    @property
    def enforcement_tier(self) -> EnforcementTier: ...
    @property
    def budget_ceiling(self) -> BudgetCeilingLike: ...
    @property
    def parent_ceiling(self) -> BudgetCeilingLike | None: ...
    @property
    def workspace_root(self) -> str | None: ...
    @property
    def registered_tools(self) -> frozenset[str]: ...
    @property
    def approved_digests(self) -> frozenset[str]: ...


class CrystallizedRuleLike(Protocol):
    @property
    def rule_id(self) -> str: ...
    @property
    def title(self) -> str: ...
    @property
    def reason(self) -> str: ...
    @property
    def tool_name(self) -> str: ...
    @property
    def effect(self) -> ToolEffect | None: ...
    @property
    def role(self) -> AgentRole | None: ...
    @property
    def path_globs(self) -> tuple[str, ...]: ...
    @property
    def host_globs(self) -> tuple[str, ...]: ...
    @property
    def source_evidence_id(self) -> str: ...
    @property
    def source_run_id(self) -> str: ...


if TYPE_CHECKING:

    class _ActionSpec(TypedDict):
        tool_name: str
        effect: ToolEffect
        arguments: NotRequired[dict[str, Any]]
        target_paths: NotRequired[tuple[str, ...]]
        target_hosts: NotRequired[tuple[str, ...]]
        call_id: NotRequired[str | None]
        is_third_party: NotRequired[bool]

    class _CeilingSpec(TypedDict, total=False):
        max_cost_usd: Decimal | None
        max_tokens: int | None
        max_agent_exec_ms: int | None
        allowed_effects: frozenset[ToolEffect]
        allowed_paths: tuple[str, ...]
        allowed_hosts: tuple[str, ...]

    class _ContextSpec(TypedDict):
        run_id: str
        stage: str
        actor_id: str
        role: AgentRole
        task_id: NotRequired[str | None]
        autonomy_level: NotRequired[AutonomyLevel]
        isolation_tier: NotRequired[IsolationTier]
        enforcement_tier: NotRequired[EnforcementTier]
        budget_ceiling: NotRequired[BudgetCeilingLike]
        parent_ceiling: NotRequired[BudgetCeilingLike | None]
        workspace_root: NotRequired[str | None]
        registered_tools: NotRequired[frozenset[str]]
        approved_digests: NotRequired[frozenset[str]]

    class _DecisionSpec(TypedDict):
        outcome: DecisionOutcome
        reason: str
        rule_id: str
        blast_radius: NotRequired[BlastRadius]
        redacted_fields: NotRequired[tuple[str, ...]]
        enforcement_tier: NotRequired[EnforcementTier]


def _within_optional[T: (int, Decimal)](child: T | None, parent: T | None) -> bool:
    return True if parent is None else (False if child is None else child <= parent)


def ceiling_fits_within(
    child: BudgetCeilingLike,
    parent: BudgetCeilingLike,
    *,
    workspace_root: str | None = None,
) -> bool:
    """Return True iff `child` never widens `parent` (Rule R8: empty paths=ws, hosts=none)."""
    if not (
        _within_optional(child.max_cost_usd, parent.max_cost_usd)
        and _within_optional(child.max_tokens, parent.max_tokens)
        and _within_optional(child.max_agent_exec_ms, parent.max_agent_exec_ms)
        and child.allowed_effects.issubset(parent.allowed_effects)
    ):
        return False
    return paths_fit_within(
        child.allowed_paths, parent.allowed_paths, workspace_root=workspace_root
    ) and hosts_fit_within(child.allowed_hosts, parent.allowed_hosts)


class _FrozenSlots:
    """Lightweight immutable base class backed exclusively by `__slots__`."""

    __slots__ = ()

    def _set_fields(self, values: Mapping[str, Any]) -> None:
        for key, val in values.items():
            object.__setattr__(self, key, val)

    def to_canonical_dict(self) -> dict[str, Any]:
        slots: tuple[str, ...] = type(self).__slots__
        return {k: getattr(self, k) for k in slots}

    def __setattr__(self, name: str, value: Any) -> None:
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __delattr__(self, name: str) -> None:
        raise AttributeError(f"{type(self).__name__} is immutable")


class HookToolAction(_FrozenSlots):
    """Zero-Pydantic immutable tool action for hot-path hook evaluation."""

    __slots__ = (
        "arguments", "call_id", "effect", "is_third_party",
        "target_hosts", "target_paths", "tool_name",
    )
    tool_name: str
    effect: ToolEffect
    arguments: dict[str, Any]
    target_paths: tuple[str, ...]
    target_hosts: tuple[str, ...]
    call_id: str | None
    is_third_party: bool

    def __init__(self, **kwargs: Unpack[_ActionSpec]) -> None:
        if not kwargs["tool_name"]:
            raise ValueError("tool_name must be non-empty")
        args_dict: dict[str, Any] = dict(kwargs.get("arguments") or {})
        check_finite_json(args_dict)
        self._set_fields({
            "tool_name": kwargs["tool_name"], "effect": kwargs["effect"], "arguments": args_dict,
            "target_paths": tuple(kwargs.get("target_paths", ())),
            "target_hosts": tuple(kwargs.get("target_hosts", ())),
            "call_id": kwargs.get("call_id"), "is_third_party": bool(kwargs.get("is_third_party")),
        })


class HookBudgetCeiling(_FrozenSlots):
    """Zero-Pydantic immutable capability ceiling implementing Rule R8 `fits_within`."""

    __slots__ = (
        "allowed_effects", "allowed_hosts", "allowed_paths",
        "max_agent_exec_ms", "max_cost_usd", "max_tokens",
    )
    max_cost_usd: Decimal | None
    max_tokens: int | None
    max_agent_exec_ms: int | None
    allowed_effects: frozenset[ToolEffect]
    allowed_paths: tuple[str, ...]
    allowed_hosts: tuple[str, ...]

    def __init__(self, **kwargs: Unpack[_CeilingSpec]) -> None:
        max_cost = kwargs.get("max_cost_usd")
        if max_cost is not None and (not max_cost.is_finite() or max_cost < Decimal("0")):
            raise ValueError("max_cost_usd must be finite and >= 0")
        eff = frozenset(kwargs.get("allowed_effects", _DEFAULT_READ_ONLY_EFFECTS))
        self._set_fields({
            "max_cost_usd": max_cost, "max_tokens": kwargs.get("max_tokens"),
            "max_agent_exec_ms": kwargs.get("max_agent_exec_ms"), "allowed_effects": eff,
            "allowed_paths": tuple(kwargs.get("allowed_paths", ())),
            "allowed_hosts": tuple(kwargs.get("allowed_hosts", ())),
        })

    def fits_within(self, parent: BudgetCeilingLike) -> bool:
        return ceiling_fits_within(self, parent)


class HookPolicyContext(_FrozenSlots):
    """Zero-Pydantic immutable policy evaluation context for hot-path hooks."""

    __slots__ = (
        "actor_id", "approved_digests", "autonomy_level", "budget_ceiling",
        "enforcement_tier", "isolation_tier", "parent_ceiling", "registered_tools",
        "role", "run_id", "stage", "task_id", "workspace_root",
    )
    run_id: str
    task_id: str | None
    stage: str
    actor_id: str
    role: AgentRole
    autonomy_level: AutonomyLevel
    isolation_tier: IsolationTier
    enforcement_tier: EnforcementTier
    budget_ceiling: BudgetCeilingLike
    parent_ceiling: BudgetCeilingLike | None
    workspace_root: str | None
    registered_tools: frozenset[str]
    approved_digests: frozenset[str]

    def __init__(self, **kwargs: Unpack[_ContextSpec]) -> None:
        ceiling = kwargs.get("budget_ceiling")
        self._set_fields({
            "run_id": kwargs["run_id"], "task_id": kwargs.get("task_id"),
            "stage": kwargs["stage"], "actor_id": kwargs["actor_id"], "role": kwargs["role"],
            "autonomy_level": kwargs.get("autonomy_level", AutonomyLevel.SUPERVISED_WRITES),
            "isolation_tier": kwargs.get("isolation_tier", IsolationTier.TIER_0_WORKTREE),
            "enforcement_tier": kwargs.get("enforcement_tier", EnforcementTier.TIER_1_KERNEL),
            "budget_ceiling": HookBudgetCeiling() if ceiling is None else ceiling,
            "parent_ceiling": kwargs.get("parent_ceiling"),
            "workspace_root": kwargs.get("workspace_root"),
            "registered_tools": frozenset(kwargs.get("registered_tools", frozenset())),
            "approved_digests": frozenset(kwargs.get("approved_digests", frozenset())),
        })

    def with_approved_digests(self, approved_digests: frozenset[str]) -> HookPolicyContext:
        data: Any = self.to_canonical_dict()
        data["approved_digests"] = frozenset(approved_digests)
        return HookPolicyContext(**data)


class HookDecision(_FrozenSlots):
    """Zero-Pydantic immutable decision with structural equality compatible with `Decision`."""

    __slots__ = (
        "blast_radius", "enforcement_tier", "outcome", "reason", "redacted_fields", "rule_id",
    )
    outcome: DecisionOutcome
    reason: str
    rule_id: str
    blast_radius: BlastRadius
    redacted_fields: tuple[str, ...]
    enforcement_tier: EnforcementTier

    def __init__(self, **kwargs: Unpack[_DecisionSpec]) -> None:
        self._set_fields({
            "outcome": kwargs["outcome"], "reason": kwargs["reason"], "rule_id": kwargs["rule_id"],
            "blast_radius": kwargs.get("blast_radius", BlastRadius.LOW),
            "redacted_fields": tuple(kwargs.get("redacted_fields", ())),
            "enforcement_tier": kwargs.get("enforcement_tier", EnforcementTier.TIER_1_KERNEL),
        })

    @property
    def is_allowed(self) -> bool:
        return self.outcome is DecisionOutcome.ALLOW

    @property
    def is_denied(self) -> bool:
        return self.outcome is DecisionOutcome.DENY

    @property
    def requires_approval(self) -> bool:
        return self.outcome is DecisionOutcome.ASK

    def to_json(self) -> str:
        payload = {
            "outcome": self.outcome.value, "reason": self.reason, "rule_id": self.rule_id,
            "blast_radius": self.blast_radius.value, "redacted_fields": list(self.redacted_fields),
            "enforcement_tier": self.enforcement_tier.value,
        }
        return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def from_json(cls, raw: str) -> HookDecision:
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise ValueError("Decision JSON must decode to an object")
        raw_redacted = data.get("redacted_fields", ())
        if not isinstance(raw_redacted, (list, tuple)):
            raise ValueError("redacted_fields must be a list")
        tier = str(data.get("enforcement_tier", EnforcementTier.TIER_1_KERNEL.value))
        blast = str(data.get("blast_radius", BlastRadius.LOW.value))
        return cls(
            outcome=DecisionOutcome(str(data["outcome"])), reason=str(data["reason"]),
            rule_id=str(data["rule_id"]), blast_radius=BlastRadius(blast),
            redacted_fields=tuple(str(item) for item in raw_redacted),
            enforcement_tier=EnforcementTier(tier),
        )

    def _as_tuple(self) -> tuple[Any, ...]:
        return (
            self.outcome, self.reason, self.rule_id, self.blast_radius,
            self.redacted_fields, self.enforcement_tier,
        )

    def __eq__(self, other: object) -> bool:
        if other is self:
            return True
        if not all(hasattr(other, f) for f in self.__slots__):
            return NotImplemented
        o: Any = other
        rhs = (
            o.outcome, o.reason, o.rule_id, o.blast_radius,
            tuple(o.redacted_fields), o.enforcement_tier,
        )
        return self._as_tuple() == rhs

    def __hash__(self) -> int:
        return hash(self._as_tuple())

    def __repr__(self) -> str:
        return f"HookDecision(outcome={self.outcome!r}, rule_id={self.rule_id!r})"


class CrystallizedRuleRecord(NamedTuple):
    """Zero-Pydantic immutable DENY-only guardrail loaded by `kernel.okf_reader`."""

    rule_id: str
    title: str
    reason: str
    tool_name: str
    source_evidence_id: str
    source_run_id: str
    effect: ToolEffect | None = None
    role: AgentRole | None = None
    path_globs: tuple[str, ...] = ()
    host_globs: tuple[str, ...] = ()
    approved_by: str = ""
    created_at: str = ""
    cedar_forbid_expr: str = ""

    def with_tool_name(self, tool_name: str) -> CrystallizedRuleRecord:
        return self._replace(tool_name=tool_name)
