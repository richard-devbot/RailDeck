"""Cedar-inspired deterministic policy evaluator and autonomy dial (Layer 2)."""

from __future__ import annotations

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    Decision,
    DecisionOutcome,
    PolicyContext,
    ToolAction,
    ToolEffect,
    canonical_sha256,
)
from raildeck.governance.paths import is_host_protected, is_within_allowed_paths

# Governance mutations reserved strictly for authenticated human surfaces (never model-invokable).
HUMAN_ONLY_ACTIONS: frozenset[str] = frozenset(
    {
        "approve_gate",
        "reject_gate",
        "override_gate",
        "force_override",
        "relax_policy",
        "update_policy",
        "set_policy",
        "set_autonomy",
        "elevate_autonomy",
        "authorize_secret",
        "authorize_credential",
        "raise_budget",
        "widen_budget",
        "bypass_broker",
        "disable_guard",
    }
)

_ALL_EFFECTS: frozenset[ToolEffect] = frozenset(ToolEffect)

ROLE_ALLOWED_EFFECTS: dict[AgentRole, frozenset[ToolEffect]] = {
    AgentRole.VALIDATOR: frozenset({ToolEffect.READ}),
    AgentRole.ADJUDICATOR: frozenset({ToolEffect.READ, ToolEffect.META}),
    AgentRole.ORCHESTRATOR: _ALL_EFFECTS,
    AgentRole.BUILDER: _ALL_EFFECTS,
    AgentRole.REDTEAM: _ALL_EFFECTS,
}

_MUTATING_EFFECTS: frozenset[ToolEffect] = frozenset(
    {ToolEffect.WRITE, ToolEffect.EXEC, ToolEffect.NETWORK, ToolEffect.GUI}
)


def action_digest(action: ToolAction) -> str:
    """Return canonical SHA-256 digest binding a human gate approval to one exact action."""
    return canonical_sha256(
        {
            "tool_name": action.tool_name,
            "effect": action.effect.value,
            "arguments": action.arguments,
            "target_paths": list(action.target_paths),
            "target_hosts": list(action.target_hosts),
            "is_third_party": action.is_third_party,
        }
    )


def _normalize_tool_key(tool_name: str) -> str:
    lowered = tool_name.strip().lower().replace("-", "_")
    return lowered.rsplit(".", maxsplit=1)[-1]


def is_human_only_mutation(action: ToolAction) -> bool:
    """Return True if a model is attempting a human-only governance mutation."""
    if _normalize_tool_key(action.tool_name) in HUMAN_ONLY_ACTIONS:
        return True
    if action.effect is ToolEffect.META:
        op = action.arguments.get("operation")
        if isinstance(op, str) and _normalize_tool_key(op) in HUMAN_ONLY_ACTIONS:
            return True
    return False


def classify_blast_radius(
    action: ToolAction,
    workspace_root: str | None = None,
) -> BlastRadius:
    """Classify deterministic impact level for decisions and Visual Office radar rings."""
    if is_human_only_mutation(action):
        return BlastRadius.CRITICAL
    if any(is_host_protected(p, workspace_root) for p in action.target_paths):
        return BlastRadius.CRITICAL
    if action.effect in {ToolEffect.EXEC, ToolEffect.GUI}:
        return BlastRadius.HIGH
    if action.effect in {ToolEffect.WRITE, ToolEffect.NETWORK}:
        if action.is_third_party or len(action.target_paths) > 5:
            return BlastRadius.HIGH
        return BlastRadius.MEDIUM
    if action.effect is ToolEffect.META:
        return BlastRadius.LOW
    return BlastRadius.NONE


def _host_matches(target: str, pattern: str) -> bool:
    host = target.strip().lower().rstrip(".")
    pat = pattern.strip().lower().rstrip(".")
    if not host or not pat:
        return False
    if pat.startswith("*."):
        suffix = pat[1:]
        return host.endswith(suffix) and len(host) > len(suffix)
    return host == pat


def _check_host_scope(action: ToolAction, ctx: PolicyContext) -> str | None:
    allowed = ctx.budget_ceiling.allowed_hosts
    if action.effect is ToolEffect.NETWORK and not action.target_hosts:
        return "Network effect requires explicit target_hosts under default-deny policy."
    if not action.target_hosts:
        return None
    if not allowed:
        return f"No allowed_hosts granted for target hosts {action.target_hosts!r}."
    for host in action.target_hosts:
        if not any(_host_matches(host, pat) for pat in allowed):
            return f"Target host {host!r} is outside allowed_hosts."
    return None


def _check_path_scope(action: ToolAction, ctx: PolicyContext) -> str | None:
    allowed = ctx.budget_ceiling.allowed_paths
    for path in action.target_paths:
        if not is_within_allowed_paths(path, allowed, ctx.workspace_root):
            return f"Target path {path!r} escapes allowed path scope."
    return None


def _make_decision(
    outcome: DecisionOutcome,
    reason: str,
    rule_id: str,
    ctx_and_blast: tuple[PolicyContext, BlastRadius],
) -> Decision:
    ctx, blast = ctx_and_blast
    return Decision(
        outcome=outcome,
        reason=reason,
        rule_id=rule_id,
        blast_radius=blast,
        enforcement_tier=ctx.enforcement_tier,
    )


def _evaluate_autonomy(
    action: ToolAction,
    ctx: PolicyContext,
    blast: BlastRadius,
) -> Decision:
    pair = (ctx, blast)
    if action.effect not in _MUTATING_EFFECTS:
        return _make_decision(
            DecisionOutcome.ALLOW,
            f"Read/non-mutating action '{action.tool_name}' permitted.",
            "POLICY_ALLOW",
            pair,
        )
    if ctx.autonomy_level is AutonomyLevel.READ_ONLY_RECON:
        return _make_decision(
            DecisionOutcome.DENY,
            f"Autonomy level 'read_only_recon' forbids '{action.effect.value}' side effects.",
            "AUTONOMY_READ_ONLY_DENY",
            pair,
        )
    if ctx.autonomy_level is AutonomyLevel.SUPERVISED_WRITES:
        if action_digest(action) in ctx.approved_digests:
            return _make_decision(
                DecisionOutcome.ALLOW,
                f"Digest-approved action '{action.tool_name}' permitted under supervised_writes.",
                "APPROVED_DIGEST_ALLOW",
                pair,
            )
        return _make_decision(
            DecisionOutcome.ASK,
            f"Autonomy level 'supervised_writes' requires human approval for '{action.tool_name}'.",
            "AUTONOMY_SUPERVISED_ASK",
            pair,
        )
    return _make_decision(
        DecisionOutcome.ALLOW,
        f"Autonomy level 'auto_pilot' permitted '{action.tool_name}'.",
        "POLICY_ALLOW",
        pair,
    )


def evaluate_policy(action: ToolAction, ctx: PolicyContext) -> Decision:
    """Deterministically evaluate principal, effect, resource scope, and autonomy dial."""
    blast = classify_blast_radius(action, ctx.workspace_root)
    pair = (ctx, blast)

    if is_human_only_mutation(action):
        return _make_decision(
            DecisionOutcome.DENY,
            f"Action '{action.tool_name}' is a human-only governance mutation.",
            "HUMAN_ONLY_MUTATION",
            pair,
        )
    if action.effect not in ROLE_ALLOWED_EFFECTS[ctx.role]:
        return _make_decision(
            DecisionOutcome.DENY,
            f"Role '{ctx.role.value}' is forbidden from effect '{action.effect.value}'.",
            "ROLE_EFFECT_FORBIDDEN",
            pair,
        )
    if action.effect not in ctx.budget_ceiling.allowed_effects:
        return _make_decision(
            DecisionOutcome.DENY,
            f"Effect '{action.effect.value}' is not granted in budget_ceiling.allowed_effects.",
            "EFFECT_NOT_GRANTED",
            pair,
        )
    path_error = _check_path_scope(action, ctx)
    if path_error is not None:
        return _make_decision(DecisionOutcome.DENY, path_error, "PATH_OUT_OF_SCOPE", pair)
    host_error = _check_host_scope(action, ctx)
    if host_error is not None:
        return _make_decision(DecisionOutcome.DENY, host_error, "HOST_NOT_ALLOWED", pair)
    return _evaluate_autonomy(action, ctx, blast)
