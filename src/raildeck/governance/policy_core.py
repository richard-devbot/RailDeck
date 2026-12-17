"""Pure-stdlib single-source-of-truth policy, Cedar guardrail & broker engine (Layer 2)."""

from __future__ import annotations

import fnmatch
import posixpath
from collections.abc import Sequence

from raildeck.contracts._canonical import canonical_sha256
from raildeck.contracts._enums import (
    AgentRole,
    AutonomyLevel,
    BlastRadius,
    DecisionOutcome,
    EnforcementTier,
    ToolEffect,
)
from raildeck.contracts._policy_types import (
    CrystallizedRuleLike,
    HookDecision,
    PolicyContextLike,
    ToolActionLike,
    ceiling_fits_within,
)
from raildeck.governance.paths import (
    fold_path_text,
    is_host_protected,
    is_read_protected_path,
    is_within_allowed_paths,
    normalize_path,
)

# Governance mutations reserved strictly for authenticated human surfaces (never model-invokable).
HUMAN_ONLY_ACTIONS: frozenset[str] = frozenset({
    "approve_gate", "reject_gate", "override_gate", "force_override",
    "relax_policy", "update_policy", "set_policy", "set_autonomy",
    "elevate_autonomy", "authorize_secret", "authorize_credential",
    "raise_budget", "widen_budget", "bypass_broker", "disable_guard",
    "approve_skill", "reject_skill", "deprecate_skill", "approve_workspace_skill",
})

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
_PROTECTED_MUTATION_EFFECTS: frozenset[ToolEffect] = frozenset(
    {ToolEffect.WRITE, ToolEffect.EXEC, ToolEffect.GUI}
)

BROKER_ENFORCED_RULES: tuple[str, ...] = (
    "R6_UNREGISTERED_TOOL", "HOST_PROTECTED_PATH", "HOST_NOT_ALLOWED",
    "PATH_OUT_OF_SCOPE", "HUMAN_ONLY_MUTATION", "SHELL_OBFUSCATION_DENY",
    "CRYSTALLIZED_DENY", "AUTONOMY_SUPERVISED_ASK", "APPROVED_DIGEST_ALLOW",
)

_ACTION_ATTRS = (
    "tool_name", "effect", "arguments", "target_paths", "target_hosts", "is_third_party",
)
_CTX_ATTRS = (
    "role", "autonomy_level", "enforcement_tier", "budget_ceiling",
    "parent_ceiling", "workspace_root", "registered_tools", "approved_digests",
)


def action_digest(action: ToolActionLike) -> str:
    """Return canonical SHA-256 digest binding a human gate approval to one exact action."""
    return canonical_sha256({
        "tool_name": action.tool_name,
        "effect": action.effect.value,
        "arguments": action.arguments,
        "target_paths": list(action.target_paths),
        "target_hosts": list(action.target_hosts),
        "is_third_party": action.is_third_party,
    })


def _normalize_tool_key(tool_name: str) -> str:
    return tool_name.strip().lower().replace("-", "_").rsplit(".", maxsplit=1)[-1]


def is_human_only_mutation(action: ToolActionLike) -> bool:
    """Return True if a model is attempting a human-only governance mutation."""
    if _normalize_tool_key(action.tool_name) in HUMAN_ONLY_ACTIONS:
        return True
    if action.effect is ToolEffect.META:
        op = action.arguments.get("operation")
        if isinstance(op, str) and _normalize_tool_key(op) in HUMAN_ONLY_ACTIONS:
            return True
    return False


def classify_blast_radius(
    action: ToolActionLike,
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


def _check_host_scope(action: ToolActionLike, ctx: PolicyContextLike) -> str | None:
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


def _check_path_scope(action: ToolActionLike, ctx: PolicyContextLike) -> str | None:
    allowed = ctx.budget_ceiling.allowed_paths
    for path in action.target_paths:
        if not is_within_allowed_paths(path, allowed, ctx.workspace_root):
            return f"Target path {path!r} escapes allowed path scope."
    return None


def _make_decision(
    outcome: DecisionOutcome,
    reason: str,
    rule_id: str,
    ctx_and_blast: tuple[PolicyContextLike, BlastRadius],
) -> HookDecision:
    ctx, blast = ctx_and_blast
    return HookDecision(
        outcome=outcome, reason=reason, rule_id=rule_id,
        blast_radius=blast, enforcement_tier=ctx.enforcement_tier,
    )


def _evaluate_autonomy(
    action: ToolActionLike,
    ctx: PolicyContextLike,
    blast: BlastRadius,
) -> HookDecision:
    pair = (ctx, blast)
    if action.effect not in _MUTATING_EFFECTS:
        return _make_decision(
            DecisionOutcome.ALLOW, f"Read/non-mutating action '{action.tool_name}' permitted.",
            "POLICY_ALLOW", pair,
        )
    if ctx.autonomy_level is AutonomyLevel.READ_ONLY_RECON:
        msg = f"Autonomy level 'read_only_recon' forbids '{action.effect.value}' side effects."
        return _make_decision(DecisionOutcome.DENY, msg, "AUTONOMY_READ_ONLY_DENY", pair)
    if ctx.autonomy_level is AutonomyLevel.SUPERVISED_WRITES:
        if action_digest(action) in ctx.approved_digests:
            msg = f"Digest-approved action '{action.tool_name}' permitted under supervised_writes."
            return _make_decision(DecisionOutcome.ALLOW, msg, "APPROVED_DIGEST_ALLOW", pair)
        msg = (
            f"Autonomy level 'supervised_writes' requires human approval for '{action.tool_name}'."
        )
        return _make_decision(DecisionOutcome.ASK, msg, "AUTONOMY_SUPERVISED_ASK", pair)
    msg = f"Autonomy level 'auto_pilot' permitted '{action.tool_name}'."
    return _make_decision(DecisionOutcome.ALLOW, msg, "POLICY_ALLOW", pair)


def evaluate_policy_core(action: ToolActionLike, ctx: PolicyContextLike) -> HookDecision:
    """Deterministically evaluate principal, effect, resource scope, and autonomy dial."""
    blast = classify_blast_radius(action, ctx.workspace_root)
    pair = (ctx, blast)
    if is_human_only_mutation(action):
        msg = f"Action '{action.tool_name}' is a human-only governance mutation."
        return _make_decision(DecisionOutcome.DENY, msg, "HUMAN_ONLY_MUTATION", pair)
    if action.effect not in ROLE_ALLOWED_EFFECTS[ctx.role]:
        msg = f"Role '{ctx.role.value}' is forbidden from effect '{action.effect.value}'."
        return _make_decision(DecisionOutcome.DENY, msg, "ROLE_EFFECT_FORBIDDEN", pair)
    if action.effect not in ctx.budget_ceiling.allowed_effects:
        msg = f"Effect '{action.effect.value}' is not granted in budget_ceiling.allowed_effects."
        return _make_decision(DecisionOutcome.DENY, msg, "EFFECT_NOT_GRANTED", pair)
    path_error = _check_path_scope(action, ctx)
    if path_error is not None:
        return _make_decision(DecisionOutcome.DENY, path_error, "PATH_OUT_OF_SCOPE", pair)
    host_error = _check_host_scope(action, ctx)
    if host_error is not None:
        return _make_decision(DecisionOutcome.DENY, host_error, "HOST_NOT_ALLOWED", pair)
    return _evaluate_autonomy(action, ctx, blast)


def _normalize_glob_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _fold_and_collapse_glob(raw: str) -> str:
    folded = fold_path_text(raw).strip().replace("\\", "/")
    if folded:
        folded = posixpath.normpath(folded)
    return _normalize_glob_path(folded)


def _path_candidates(raw_path: str, workspace_root: str | None) -> tuple[str, ...]:
    candidates: list[str] = [_normalize_glob_path(raw_path)]
    folded_raw = _fold_and_collapse_glob(raw_path)
    if folded_raw and folded_raw not in candidates:
        candidates.append(folded_raw)
    try:
        resolved = normalize_path(raw_path, workspace_root=workspace_root)
    except (OSError, ValueError):
        return tuple(candidates)
    if resolved not in candidates:
        candidates.append(resolved)
    if workspace_root is not None:
        try:
            ws = normalize_path(workspace_root).rstrip("/")
            prefix_folded = f"{posixpath.normpath(fold_path_text(ws).replace(chr(92), '/'))}/"
            res_folded = posixpath.normpath(fold_path_text(resolved).replace("\\", "/"))
            if res_folded.startswith(prefix_folded):
                rel = res_folded[len(prefix_folded) :]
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
    norm_globs = tuple(_fold_and_collapse_glob(g) for g in path_globs if g.strip())
    for raw_path in target_paths:
        for candidate in _path_candidates(raw_path, workspace_root):
            folded = _fold_and_collapse_glob(candidate)
            if any(fnmatch.fnmatchcase(folded, glob) for glob in norm_globs):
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


def _rule_matches(
    action: ToolActionLike,
    ctx: PolicyContextLike,
    rule: CrystallizedRuleLike,
) -> bool:
    if rule.tool_name != "*" and rule.tool_name != action.tool_name:
        return False
    if rule.effect is not None and rule.effect is not action.effect:
        return False
    if rule.role is not None and rule.role is not ctx.role:
        return False
    if not _matches_path_globs(action.target_paths, rule.path_globs, ctx.workspace_root):
        return False
    return _matches_host_globs(action.target_hosts, rule.host_globs)


def evaluate_crystallized_core(
    action: ToolActionLike,
    ctx: PolicyContextLike,
    rules: Sequence[CrystallizedRuleLike],
) -> HookDecision | None:
    """Evaluate DENY-only compiled Cedar guardrails; returns DENY on first match or None."""
    for rule in rules:
        if _rule_matches(action, ctx, rule):
            return HookDecision(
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


def _deny(
    reason: str,
    rule_id: str,
    tier: EnforcementTier,
    blast: BlastRadius = BlastRadius.CRITICAL,
) -> HookDecision:
    return HookDecision(
        outcome=DecisionOutcome.DENY, reason=reason, rule_id=rule_id,
        blast_radius=blast, enforcement_tier=tier,
    )


def _check_host_protected(action: ToolActionLike, ctx: PolicyContextLike) -> HookDecision | None:
    if not action.target_paths:
        return None
    check_fn = (
        is_host_protected
        if action.effect in _PROTECTED_MUTATION_EFFECTS
        else is_read_protected_path
    )
    blocked = [p for p in action.target_paths if check_fn(p, ctx.workspace_root)]
    if not blocked or action_digest(action) in ctx.approved_digests:
        return None
    return _deny(
        f"Target path {blocked[0]!r} is protected by HOST_PROTECTED firewall.",
        "HOST_PROTECTED_PATH", ctx.enforcement_tier,
    )


def check_pre_policy_core(action: ToolActionLike, ctx: PolicyContextLike) -> HookDecision | None:
    """Enforce Rule R6, Rule R8, HUMAN_ONLY_MUTATION, and HOST_PROTECTED before policy."""
    if action.tool_name not in ctx.registered_tools:
        return _deny(
            f"Tool '{action.tool_name}' is not in registered_tools (Rule R6 closed world).",
            "R6_UNREGISTERED_TOOL", ctx.enforcement_tier, BlastRadius.HIGH,
        )
    if ctx.parent_ceiling is not None and not ceiling_fits_within(
        ctx.budget_ceiling, ctx.parent_ceiling, workspace_root=ctx.workspace_root
    ):
        return _deny(
            "budget_ceiling widens parent_ceiling (Rule R8 never-widen violation).",
            "R8_CEILING_WIDENING", ctx.enforcement_tier,
        )
    if is_human_only_mutation(action):
        return _deny(
            f"Action '{action.tool_name}' is reserved for authenticated human surfaces.",
            "HUMAN_ONLY_MUTATION", ctx.enforcement_tier,
        )
    return _check_host_protected(action, ctx)


def _extract_tier(ctx: object) -> EnforcementTier:
    tier = getattr(ctx, "enforcement_tier", None)
    return tier if isinstance(tier, EnforcementTier) else EnforcementTier.TIER_1_KERNEL


def _has_structural_inputs(action: object, ctx: object) -> bool:
    return (
        all(hasattr(action, k) for k in _ACTION_ATTRS)
        and all(hasattr(ctx, k) for k in _CTX_ATTRS)
    )


def decide_core(
    action: ToolActionLike,
    ctx: PolicyContextLike,
    *,
    crystallized_rules: Sequence[CrystallizedRuleLike] = (),
) -> HookDecision:
    """Pure-stdlib fail-closed capability gate for hooks and the Pydantic broker wrapper."""
    tier = _extract_tier(ctx)
    try:
        if not _has_structural_inputs(action, ctx):
            return _deny(
                "Fail-closed: action and ctx must satisfy structural policy protocols.",
                "FAIL_CLOSED_ERROR", tier,
            )
        pre_denial = check_pre_policy_core(action, ctx)
        if pre_denial is not None:
            return pre_denial
        base = evaluate_policy_core(action, ctx)
        if base.is_denied or not crystallized_rules:
            return base
        cryst_denial = evaluate_crystallized_core(action, ctx, crystallized_rules)
        return cryst_denial if cryst_denial is not None else base
    except Exception as exc:  # noqa: BLE001
        return _deny(
            f"Fail-closed broker error ({type(exc).__name__}): {exc}",
            "FAIL_CLOSED_ERROR", tier,
        )
