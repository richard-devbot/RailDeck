"""Pydantic boundary wrapper over pure-stdlib `policy_core` (Layer 2)."""

from __future__ import annotations

from raildeck.contracts._policy_types import HookDecision
from raildeck.contracts.governance import Decision, PolicyContext, ToolAction
from raildeck.governance.policy_core import (
    HUMAN_ONLY_ACTIONS,
    ROLE_ALLOWED_EFFECTS,
    action_digest,
    classify_blast_radius,
    evaluate_policy_core,
    is_human_only_mutation,
)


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
    "ROLE_ALLOWED_EFFECTS",
    "action_digest",
    "classify_blast_radius",
    "evaluate_policy",
    "is_human_only_mutation",
    "to_pydantic_decision",
]
