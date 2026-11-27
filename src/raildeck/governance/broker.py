"""Single choke-point default-deny capability broker (Layer 2, Law 4)."""

from __future__ import annotations

from collections import OrderedDict

from raildeck.contracts import (
    BlastRadius,
    Decision,
    DecisionOutcome,
    EnforcementTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
    canonical_sha256,
)
from raildeck.governance.paths import is_credential_path, is_host_protected
from raildeck.governance.policy import action_digest, evaluate_policy, is_human_only_mutation

_PROTECTED_MUTATION_EFFECTS: frozenset[ToolEffect] = frozenset(
    {ToolEffect.WRITE, ToolEffect.EXEC, ToolEffect.GUI}
)


def _check_host_protected(action: ToolAction, ctx: PolicyContext) -> Decision | None:
    if not action.target_paths:
        return None
    check_fn = (
        is_host_protected
        if action.effect in _PROTECTED_MUTATION_EFFECTS
        else is_credential_path
    )
    blocked = [p for p in action.target_paths if check_fn(p, ctx.workspace_root)]
    if not blocked:
        return None
    if action_digest(action) in ctx.approved_digests:
        return None
    return Decision(
        outcome=DecisionOutcome.DENY,
        reason=f"Target path {blocked[0]!r} is protected by HOST_PROTECTED firewall.",
        rule_id="HOST_PROTECTED_PATH",
        blast_radius=BlastRadius.CRITICAL,
        enforcement_tier=ctx.enforcement_tier,
    )


def _decide_checked(action: ToolAction, ctx: PolicyContext) -> Decision:
    # Rule R6 (Closed World): unregistered tools, aliases, and unknown GUI actions are denied.
    if action.tool_name not in ctx.registered_tools:
        return Decision(
            outcome=DecisionOutcome.DENY,
            reason=f"Tool '{action.tool_name}' is not in registered_tools (Rule R6 closed world).",
            rule_id="R6_UNREGISTERED_TOOL",
            blast_radius=BlastRadius.HIGH,
            enforcement_tier=ctx.enforcement_tier,
        )

    # Rule R8 (Never-Widen Ceilings): child ceiling must strictly fit within parent ceiling.
    if ctx.parent_ceiling is not None and not ctx.budget_ceiling.fits_within(ctx.parent_ceiling):
        return Decision(
            outcome=DecisionOutcome.DENY,
            reason="budget_ceiling widens parent_ceiling (Rule R8 never-widen violation).",
            rule_id="R8_CEILING_WIDENING",
            blast_radius=BlastRadius.CRITICAL,
            enforcement_tier=ctx.enforcement_tier,
        )

    # Human-only governance mutations can never be bypassed by digest overrides or roles.
    if is_human_only_mutation(action):
        return Decision(
            outcome=DecisionOutcome.DENY,
            reason=f"Action '{action.tool_name}' is reserved for authenticated human surfaces.",
            rule_id="HUMAN_ONLY_MUTATION",
            blast_radius=BlastRadius.CRITICAL,
            enforcement_tier=ctx.enforcement_tier,
        )

    protected_denial = _check_host_protected(action, ctx)
    if protected_denial is not None:
        return protected_denial

    return evaluate_policy(action, ctx)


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


def decide(action: ToolAction, ctx: PolicyContext) -> Decision:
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
        return _decide_checked(*validated)
    except Exception as exc:  # noqa: BLE001
        return Decision(
            outcome=DecisionOutcome.DENY,
            reason=f"Fail-closed broker error ({type(exc).__name__}): {exc}",
            rule_id="FAIL_CLOSED_ERROR",
            blast_radius=BlastRadius.CRITICAL,
            enforcement_tier=tier,
        )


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


def _decision_cache_digest(action: ToolAction, ctx: PolicyContext) -> str:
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
        }
    )


class PolicyBroker:
    """Stateful wrapper adding call-ID deduplication around pure `decide()`."""

    def __init__(self, deduplicator: CallDeduplicator | None = None) -> None:
        self._dedup = CallDeduplicator() if deduplicator is None else deduplicator

    def decide(self, action: ToolAction, ctx: PolicyContext) -> Decision:
        """Evaluate `action` through `decide()`, deduplicating identical call_id retries."""
        if (
            isinstance(action, ToolAction)
            and isinstance(ctx, PolicyContext)
            and action.call_id is not None
        ):
            digest = _decision_cache_digest(action, ctx)
            cached = self._dedup.get(ctx.run_id, action.call_id, digest)
            if cached is not None:
                return cached
            decision = decide(action, ctx)
            self._dedup.put((ctx.run_id, action.call_id, digest), decision)
            return decision
        return decide(action, ctx)
