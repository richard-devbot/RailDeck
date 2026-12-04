"""Single choke-point default-deny capability broker (Layer 2, Law 4)."""

from __future__ import annotations

import fnmatch
from collections import OrderedDict
from collections.abc import Sequence
from typing import Protocol

from raildeck.contracts import (
    AgentRole,
    BlastRadius,
    Decision,
    DecisionOutcome,
    EnforcementTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
    canonical_sha256,
)
from raildeck.governance.paths import (
    is_host_protected,
    is_read_protected_path,
    normalize_path,
)
from raildeck.governance.policy import action_digest, evaluate_policy, is_human_only_mutation

_PROTECTED_MUTATION_EFFECTS: frozenset[ToolEffect] = frozenset(
    {ToolEffect.WRITE, ToolEffect.EXEC, ToolEffect.GUI}
)

BROKER_ENFORCED_RULES: tuple[str, ...] = (
    "R6_UNREGISTERED_TOOL",
    "HOST_PROTECTED_PATH",
    "HOST_NOT_ALLOWED",
    "PATH_OUT_OF_SCOPE",
    "HUMAN_ONLY_MUTATION",
    "SHELL_OBFUSCATION_DENY",
    "CRYSTALLIZED_DENY",
    "AUTONOMY_SUPERVISED_ASK",
    "APPROVED_DIGEST_ALLOW",
)


class CrystallizedRuleLike(Protocol):
    """Structural contract for DENY-only compiled Cedar guardrails (avoids L2 import cycle)."""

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


def _normalize_glob_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _path_candidates(raw_path: str, workspace_root: str | None) -> tuple[str, ...]:
    candidates: list[str] = [_normalize_glob_path(raw_path)]
    try:
        resolved = normalize_path(raw_path, workspace_root=workspace_root)
    except (OSError, ValueError):
        return tuple(candidates)
    if resolved not in candidates:
        candidates.append(resolved)
    if workspace_root is not None:
        try:
            ws = normalize_path(workspace_root).rstrip("/")
            prefix = f"{ws}/"
            if resolved.lower().startswith(prefix.lower()):
                rel = resolved[len(prefix) :]
                if rel and rel not in candidates:
                    candidates.append(rel)
        except (OSError, ValueError):
            pass
    return tuple(candidates)


def _matches_path_globs(
    target_paths: tuple[str, ...],
    path_globs: tuple[str, ...],
    workspace_root: str | None,
) -> bool:
    if not path_globs:
        return True
    if not target_paths:
        return False
    norm_globs = tuple(_normalize_glob_path(g).lower() for g in path_globs if g.strip())
    for raw_path in target_paths:
        for candidate in _path_candidates(raw_path, workspace_root):
            lowered = candidate.lower()
            if any(fnmatch.fnmatchcase(lowered, glob) for glob in norm_globs):
                return True
    return False


def _matches_host_globs(target_hosts: tuple[str, ...], host_globs: tuple[str, ...]) -> bool:
    if not host_globs:
        return True
    if not target_hosts:
        return False
    norm_globs = tuple(g.strip().lower().rstrip(".") for g in host_globs if g.strip())
    for raw_host in target_hosts:
        host = raw_host.strip().lower().rstrip(".")
        if host and any(fnmatch.fnmatchcase(host, glob) for glob in norm_globs):
            return True
    return False


def _rule_matches(action: ToolAction, ctx: PolicyContext, rule: CrystallizedRuleLike) -> bool:
    if rule.tool_name != "*" and rule.tool_name != action.tool_name:
        return False
    if rule.effect is not None and rule.effect is not action.effect:
        return False
    if rule.role is not None and rule.role is not ctx.role:
        return False
    if not _matches_path_globs(action.target_paths, rule.path_globs, ctx.workspace_root):
        return False
    return _matches_host_globs(action.target_hosts, rule.host_globs)


def evaluate_crystallized_guardrails(
    action: ToolAction,
    ctx: PolicyContext,
    rules: Sequence[CrystallizedRuleLike],
) -> Decision | None:
    """Evaluate DENY-only compiled Cedar guardrails; returns DENY on first match or None."""
    for rule in rules:
        if _rule_matches(action, ctx, rule):
            return Decision(
                outcome=DecisionOutcome.DENY,
                reason=(
                    f"Blocked by crystallized guardrail '{rule.title}' ({rule.rule_id}): "
                    f"{rule.reason} [evidence={rule.source_evidence_id}, run={rule.source_run_id}]"
                ),
                rule_id=f"CRYSTALLIZED:{rule.rule_id}",
                blast_radius=BlastRadius.HIGH,
                enforcement_tier=ctx.enforcement_tier,
            )
    return None


def _check_host_protected(action: ToolAction, ctx: PolicyContext) -> Decision | None:
    if not action.target_paths:
        return None
    check_fn = (
        is_host_protected
        if action.effect in _PROTECTED_MUTATION_EFFECTS
        else is_read_protected_path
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


def _decide_checked(
    action: ToolAction,
    ctx: PolicyContext,
    crystallized_rules: Sequence[CrystallizedRuleLike] = (),
) -> Decision:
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
