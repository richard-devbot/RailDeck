"""Single choke-point default-deny capability broker (Layer 2, Law 4)."""

from __future__ import annotations

from collections import OrderedDict
from collections.abc import Sequence

from raildeck.contracts._canonical import canonical_sha256
from raildeck.contracts._enums import BlastRadius, DecisionOutcome, EnforcementTier
from raildeck.contracts._policy_types import CrystallizedRuleLike
from raildeck.contracts.governance import Decision, PolicyContext, ToolAction
from raildeck.governance.policy import evaluate_policy, to_pydantic_decision
from raildeck.governance.policy_core import (
    BROKER_ENFORCED_RULES,
    action_digest,
    check_pre_policy_core,
    evaluate_crystallized_core,
)


def evaluate_crystallized_guardrails(
    action: ToolAction,
    ctx: PolicyContext,
    rules: Sequence[CrystallizedRuleLike],
) -> Decision | None:
    """Evaluate DENY-only compiled Cedar guardrails; returns DENY on first match or None."""
    result = evaluate_crystallized_core(action, ctx, rules)
    return None if result is None else to_pydantic_decision(result)


def _decide_checked(
    action: ToolAction,
    ctx: PolicyContext,
    crystallized_rules: Sequence[CrystallizedRuleLike] = (),
) -> Decision:
    pre_denial = check_pre_policy_core(action, ctx)
    if pre_denial is not None:
        return to_pydantic_decision(pre_denial)
    base = evaluate_policy(action, ctx)
    if base.is_denied or not crystallized_rules:
        return base
    cryst_denial = evaluate_crystallized_guardrails(action, ctx, crystallized_rules)
    return cryst_denial if cryst_denial is not None else base


def _extract_tier(ctx: object) -> EnforcementTier:
    if isinstance(ctx, PolicyContext):
        return ctx.enforcement_tier
    return EnforcementTier.TIER_1_KERNEL


def _validate_inputs(
    action: object,
    ctx: object,
) -> tuple[ToolAction, PolicyContext] | None:
    if isinstance(action, ToolAction) and isinstance(ctx, PolicyContext):
        return action, ctx
    return None


def decide(
    action: ToolAction,
    ctx: PolicyContext,
    *,
    crystallized_rules: Sequence[CrystallizedRuleLike] = (),
) -> Decision:
    """Single fail-closed capability gate for every tool, hook, subagent, and GUI call."""
    tier = _extract_tier(ctx)
    try:
        validated = _validate_inputs(action, ctx)
        if validated is None:
            return Decision(
                outcome=DecisionOutcome.DENY,
                reason="Fail-closed: action must be ToolAction and ctx must be PolicyContext.",
                rule_id="FAIL_CLOSED_ERROR",
                blast_radius=BlastRadius.CRITICAL,
                enforcement_tier=tier,
            )
        return _decide_checked(*validated, crystallized_rules)
    except Exception as exc:  # noqa: BLE001
        return Decision(
            outcome=DecisionOutcome.DENY,
            reason=f"Fail-closed broker error ({type(exc).__name__}): {exc}",
            rule_id="FAIL_CLOSED_ERROR",
            blast_radius=BlastRadius.CRITICAL,
            enforcement_tier=tier,
        )


# Sentinel for hook bridge test-spy compatibility (`broker.decide is not _DEFAULT_DECIDE`).
_DEFAULT_DECIDE = decide


class CallDeduplicator:
    """Bounded LRU cache deduplicating repeated hook/broker checks per call_id (#627)."""

    def __init__(self, capacity: int = 1024) -> None:
        if capacity < 1:
            raise ValueError("CallDeduplicator capacity must be >= 1")
        self._capacity = capacity
        self._cache: OrderedDict[tuple[str, str, str], Decision] = OrderedDict()

    def get(self, run_id: str, call_id: str, digest: str) -> Decision | None:
        """Return cached decision for an identical (run_id, call_id, digest) triple."""
        key = (run_id, call_id, digest)
        decision = self._cache.get(key)
        if decision is not None:
            self._cache.move_to_end(key)
        return decision

    def put(self, key: tuple[str, str, str], decision: Decision) -> None:
        """Store a decision in the bounded LRU cache."""
        self._cache[key] = decision
        self._cache.move_to_end(key)
        while len(self._cache) > self._capacity:
            self._cache.popitem(last=False)

    def __len__(self) -> int:
        return len(self._cache)


def _decision_cache_digest(
    action: ToolAction,
    ctx: PolicyContext,
    rules: Sequence[CrystallizedRuleLike] = (),
) -> str:
    """Bind call-ID deduplication to both the exact action and all policy-relevant context."""
    return canonical_sha256(
        {
            "action_digest": action_digest(action),
            "stage": ctx.stage,
            "role": ctx.role.value,
            "autonomy_level": ctx.autonomy_level.value,
            "isolation_tier": ctx.isolation_tier.value,
            "enforcement_tier": ctx.enforcement_tier.value,
            "budget_ceiling": ctx.budget_ceiling,
            "parent_ceiling": ctx.parent_ceiling,
            "workspace_root": ctx.workspace_root,
            "registered_tools": ctx.registered_tools,
            "approved_digests": ctx.approved_digests,
            "crystallized_rule_ids": tuple(r.rule_id for r in rules),
        }
    )


class PolicyBroker:
    """Stateful wrapper adding call-ID deduplication around pure `decide()`."""

    def __init__(
        self,
        deduplicator: CallDeduplicator | None = None,
        *,
        crystallized_rules: Sequence[CrystallizedRuleLike] = (),
    ) -> None:
        self._dedup = CallDeduplicator() if deduplicator is None else deduplicator
        self._crystallized_rules: tuple[CrystallizedRuleLike, ...] = tuple(crystallized_rules)

    def decide(
        self,
        action: ToolAction,
        ctx: PolicyContext,
        *,
        crystallized_rules: Sequence[CrystallizedRuleLike] | None = None,
    ) -> Decision:
        """Evaluate `action` through `decide()`, deduplicating identical call_id retries."""
        effective_rules = (
            self._crystallized_rules if crystallized_rules is None else tuple(crystallized_rules)
        )
        if (
            isinstance(action, ToolAction)
            and isinstance(ctx, PolicyContext)
            and action.call_id is not None
        ):
            digest = _decision_cache_digest(action, ctx, effective_rules)
            cached = self._dedup.get(ctx.run_id, action.call_id, digest)
            if cached is not None:
                return cached
            decision = decide(action, ctx, crystallized_rules=effective_rules)
            self._dedup.put((ctx.run_id, action.call_id, digest), decision)
            return decision
        return decide(action, ctx, crystallized_rules=effective_rules)


__all__ = [
    "BROKER_ENFORCED_RULES",
    "CallDeduplicator",
    "CrystallizedRuleLike",
    "PolicyBroker",
    "decide",
    "evaluate_crystallized_guardrails",
]
