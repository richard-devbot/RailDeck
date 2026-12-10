"""Pydantic boundary wrapper over pure-stdlib `policy_core` (Layer 2)."""

from __future__ import annotations

from collections.abc import Sequence

from raildeck.contracts._canonical import canonical_sha256
from raildeck.contracts._policy_types import CrystallizedRuleLike, HookDecision
from raildeck.contracts.governance import Decision, PolicyContext, ToolAction
from raildeck.governance.policy_core import (
    BROKER_ENFORCED_RULES,
    HUMAN_ONLY_ACTIONS,
    ROLE_ALLOWED_EFFECTS,
    action_digest,
    classify_blast_radius,
    evaluate_policy_core,
    is_human_only_mutation,
)

POLICY_ENGINE_VERSION = "raildeck.policy.v1"


def compute_policy_digest(
    ctx: PolicyContext,
    crystallized_rules: Sequence[CrystallizedRuleLike] = (),
) -> str:
    """Compute SHA-256 binding policy engine rules, context policy knobs, and Cedar forbids."""
    rules_spec = sorted(
        (
            {
                "rule_id": r.rule_id,
                "tool_name": r.tool_name,
                "effect": None if r.effect is None else r.effect.value,
                "role": None if r.role is None else r.role.value,
                "path_globs": list(r.path_globs),
                "host_globs": list(r.host_globs),
                "source_evidence_id": r.source_evidence_id,
                "source_run_id": r.source_run_id,
            }
            for r in crystallized_rules
        ),
        key=lambda item: str(item["rule_id"]),
    )
    return "sha256:" + canonical_sha256({
        "engine_version": POLICY_ENGINE_VERSION,
        "enforced_rules": list(BROKER_ENFORCED_RULES),
        "human_only_actions": sorted(HUMAN_ONLY_ACTIONS),
        "role_allowed_effects": {
            role.value: sorted(e.value for e in effs)
            for role, effs in sorted(ROLE_ALLOWED_EFFECTS.items(), key=lambda kv: kv[0].value)
        },
        "autonomy_level": ctx.autonomy_level.value,
        "isolation_tier": ctx.isolation_tier.value,
        "enforcement_tier": ctx.enforcement_tier.value,
        "registered_tools": sorted(ctx.registered_tools),
        "crystallized_rules": rules_spec,
    })


def to_pydantic_decision(decision: HookDecision) -> Decision:
    """Convert a pure-stdlib `HookDecision` into a Pydantic Layer 1 `Decision`."""
    return Decision(
        outcome=decision.outcome,
        reason=decision.reason,
        rule_id=decision.rule_id,
        blast_radius=decision.blast_radius,
        redacted_fields=decision.redacted_fields,
        enforcement_tier=decision.enforcement_tier,
    )


def evaluate_policy(action: ToolAction, ctx: PolicyContext) -> Decision:
    """Deterministically evaluate principal, effect, resource scope, and autonomy dial."""
    return to_pydantic_decision(evaluate_policy_core(action, ctx))


__all__ = [
    "HUMAN_ONLY_ACTIONS",
    "POLICY_ENGINE_VERSION",
    "ROLE_ALLOWED_EFFECTS",
    "action_digest",
    "classify_blast_radius",
    "compute_policy_digest",
    "evaluate_policy",
    "is_human_only_mutation",
    "to_pydantic_decision",
]
