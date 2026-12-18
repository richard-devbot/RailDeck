"""Pure-stdlib universal fail-closed hook bridge with call-ID dedup & signed approvals."""

from __future__ import annotations

import itertools
import os
from pathlib import Path
from typing import Any, NamedTuple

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
    CrystallizedRuleRecord,
    HookBudgetCeiling,
    HookDecision,
    HookPolicyContext,
    HookToolAction,
)
from raildeck.governance.paths import fold_path_text
from raildeck.surfaces.hooks.adapters import (
    HARNESS_ADAPTERS,
    LIFECYCLE_PHASES,
    HarnessAdapter,
    NormalizedHookEvent,
    get_adapter,
    map_host_tool,
)
from raildeck.surfaces.hooks.dedup import HookDedupStore

# Default builder-mode registered tools; GUI and unrecognized tools remain unregistered (#628).
DEFAULT_HOOK_REGISTERED_TOOLS: frozenset[str] = frozenset({"read", "write", "exec"})
_DEFAULT_BUILDER_EFFECTS: frozenset[ToolEffect] = frozenset(
    {ToolEffect.READ, ToolEffect.WRITE, ToolEffect.EXEC}
)
_APPROVAL_ELIGIBLE_RULES: frozenset[str] = frozenset(
    {"HOST_PROTECTED_PATH", "AUTONOMY_SUPERVISED_ASK"}
)
_PROJECT_MARKERS: tuple[str, ...] = (
    ".git", ".raildeck", "pyproject.toml", "package.json", "Cargo.toml", "go.mod",
)
_PLUGIN_CWD_PARTS: frozenset[str] = frozenset({".gemini", ".claude", ".cursor", ".codex"})
_FORBIDDEN_SUBTREE_ROOTS: tuple[str, ...] = ("/etc", "/usr", "/System", "/Library")
_FORBIDDEN_HOME_DOTDIRS: tuple[str, ...] = (
    ".ssh", ".aws", ".gnupg", ".gemini", ".claude", ".codex", ".config", ".kube", ".docker",
)


class HookResponse(NamedTuple):
    """Complete evaluation response emitted by `evaluate_hook_payload`."""

    exit_code: int
    stdout_payload: dict[str, Any]
    decision: HookDecision
    deduplicated: bool
    enforcement_tier: EnforcementTier


def _same_path_identity(a: Path, b: Path) -> bool:
    af = fold_path_text(str(a).replace("\\", "/"))
    bf = fold_path_text(str(b).replace("\\", "/"))
    if a == b or af == bf:
        return True
    try:
        return a.exists() and b.exists() and os.path.samefile(a, b)
    except OSError:
        return False


def _is_under_forbidden_root(candidate: Path, forbidden: Path) -> bool:
    cand_fold = fold_path_text(str(candidate).replace("\\", "/")).rstrip("/") or "/"
    forb_fold = fold_path_text(str(forbidden).replace("\\", "/")).rstrip("/") or "/"
    if cand_fold == forb_fold or cand_fold.startswith(f"{forb_fold}/"):
        return True
    if (
        os.name == "nt"
        and forb_fold.startswith("/")
        and len(cand_fold) >= 3
        and cand_fold[1:3] == ":/"
    ):
        nodrive = cand_fold[2:].rstrip("/") or "/"
        if nodrive == forb_fold or nodrive.startswith(f"{forb_fold}/"):
            return True
    try:
        if not forbidden.exists():
            return False
    except OSError:
        return False
    for ancestor in (candidate, *candidate.parents):
        try:
            if ancestor.exists() and os.path.samefile(ancestor, forbidden):
                return True
        except OSError:
            continue
    return False


def _is_forbidden_workspace(candidate: Path) -> bool:
    home = Path.home().resolve()
    exact_roots = (Path("/"), Path("/").resolve(), Path("/var"), Path("/var").resolve(), home)
    if any(_same_path_identity(candidate, root) for root in exact_roots):
        return True
    for p in (*map(Path, _FORBIDDEN_SUBTREE_ROOTS), *(home / d for d in _FORBIDDEN_HOME_DOTDIRS)):
        if _is_under_forbidden_root(candidate, p):
            return True
        try:
            resolved = p.resolve()
        except OSError:
            continue
        if resolved != p and _is_under_forbidden_root(candidate, resolved):
            return True
    return False


def _is_plugin_or_generic_cwd(base_cwd: Path) -> bool:
    return (
        bool(os.environ.get("PLUGIN_ROOT", "").strip())
        or base_cwd in {Path.home().resolve(), Path("/").resolve()}
        or any(part in _PLUGIN_CWD_PARTS for part in base_cwd.parts)
    )


def _is_project_directory(candidate: Path) -> bool:
    if any((candidate / m).exists() for m in _PROJECT_MARKERS):
        return True
    try:
        children = list(itertools.islice(candidate.iterdir(), 64))
    except OSError:
        return False
    return any(
        not c.name.startswith(".") and not c.is_symlink() and c.is_dir()
        and any((c / m).exists() for m in _PROJECT_MARKERS)
        for c in children
    )


def _resolve_effective_workspace(
    explicit_workspace: Path | None, payload_workspace: str | None
) -> Path:
    if explicit_workspace is not None:
        return explicit_workspace.resolve()
    if env_ws := os.environ.get("RDK_WORKSPACE_ROOT", "").strip():
        return Path(env_ws).resolve()
    base_cwd = Path.cwd().resolve()
    if not payload_workspace:
        return base_cwd
    try:
        candidate = Path(payload_workspace).resolve()
    except OSError:
        return base_cwd
    if not candidate.is_dir() or _is_forbidden_workspace(candidate):
        return base_cwd
    if candidate == base_cwd or candidate.is_relative_to(base_cwd):
        return candidate
    if _is_plugin_or_generic_cwd(base_cwd) and _is_project_directory(candidate):
        return candidate
    return base_cwd


def _adapt_rules_for_hook(
    rules: tuple[CrystallizedRuleRecord, ...], canonical_name: str, raw_tool_name: str
) -> tuple[CrystallizedRuleRecord, ...]:
    adapted: list[CrystallizedRuleRecord] = []
    for rule in rules:
        matches_alias = rule.tool_name not in {"*", canonical_name} and (
            rule.tool_name == raw_tool_name or map_host_tool(rule.tool_name)[0] == canonical_name
        )
        adapted.append(rule.with_tool_name(canonical_name) if matches_alias else rule)
    return tuple(adapted)


def _resolve_state_dir(state_dir: Path | None, workspace_root: Path) -> Path:
    if state_dir is not None:
        return state_dir
    env_dir = os.environ.get("RDK_STATE_DIR", "").strip()
    return Path(env_dir) if env_dir else workspace_root / ".raildeck" / "state"


def _default_hook_parent_ceiling(workspace_root: Path) -> HookBudgetCeiling:
    return HookBudgetCeiling(
        allowed_effects=_DEFAULT_BUILDER_EFFECTS,
        allowed_paths=(str(workspace_root),),
        allowed_hosts=(),
    )


def _build_context(
    event: NormalizedHookEvent, adapter: HarnessAdapter, workspace_root: Path
) -> HookPolicyContext:
    from raildeck.contracts._ceiling_math import meet_allowed_paths
    from raildeck.kernel.hook_policy import load_hook_policy
    from raildeck.kernel.trust import resolve_effective_autonomy

    policy = load_hook_policy()
    parent = _default_hook_parent_ceiling(workspace_root)
    if (pc := policy.parent_ceiling) is not None:
        p_paths, disjoint = (
            ((str(workspace_root),), False)
            if not pc.allowed_paths
            else meet_allowed_paths((str(workspace_root),), pc.allowed_paths)
        )
        p_effs = frozenset() if disjoint else (pc.allowed_effects - {ToolEffect.GUI})
        parent = HookBudgetCeiling(
            max_cost_usd=pc.max_cost_usd, max_tokens=pc.max_tokens,
            max_agent_exec_ms=pc.max_agent_exec_ms, allowed_effects=p_effs,
            allowed_paths=p_paths, allowed_hosts=pc.allowed_hosts,
        )
    budget = HookBudgetCeiling(
        max_cost_usd=parent.max_cost_usd, max_tokens=parent.max_tokens,
        max_agent_exec_ms=parent.max_agent_exec_ms, allowed_effects=parent.allowed_effects,
        allowed_paths=(), allowed_hosts=parent.allowed_hosts,
    )
    return HookPolicyContext(
        run_id=event.session_id, stage="hook", actor_id=f"hook:{adapter.name}",
        role=AgentRole.BUILDER, autonomy_level=resolve_effective_autonomy(workspace_root).level,
        enforcement_tier=adapter.enforcement_tier, budget_ceiling=budget,
        parent_ceiling=parent, workspace_root=str(workspace_root),
        registered_tools=DEFAULT_HOOK_REGISTERED_TOOLS, approved_digests=frozenset(),
    )


def _hook_cache_digest(
    action: HookToolAction,
    ctx: HookPolicyContext,
    rules: tuple[CrystallizedRuleRecord, ...] = (),
) -> str:
    from raildeck.governance.policy_core import action_digest

    return canonical_sha256({
        "action_digest": action_digest(action), "stage": ctx.stage, "role": ctx.role.value,
        "autonomy_level": ctx.autonomy_level.value, "enforcement_tier": ctx.enforcement_tier.value,
        "budget_ceiling": ctx.budget_ceiling, "parent_ceiling": ctx.parent_ceiling,
        "workspace_root": ctx.workspace_root, "registered_tools": ctx.registered_tools,
        "approved_digests": ctx.approved_digests,
        "crystallized_rule_ids": tuple(rule.rule_id for rule in rules),
    })


def _run_decision(
    action: HookToolAction, ctx: HookPolicyContext, rules: tuple[CrystallizedRuleRecord, ...]
) -> HookDecision:
    from raildeck.governance.policy_core import decide_core

    return decide_core(action, ctx, crystallized_rules=rules)


def _apply_shell_obfuscation(
    decision: HookDecision, event: NormalizedHookEvent, tier: EnforcementTier, *, is_exec: bool
) -> HookDecision:
    if decision.is_denied:
        return decision
    from raildeck.surfaces.hooks.shell_scan import detect_shell_obfuscation

    obf_reason = detect_shell_obfuscation(event.arguments, is_exec=is_exec)
    if obf_reason is None:
        return decision
    return HookDecision(
        outcome=DecisionOutcome.DENY, reason=obf_reason, rule_id="SHELL_OBFUSCATION_DENY",
        blast_radius=BlastRadius.HIGH, enforcement_tier=tier,
    )


def _has_kernel_db(workspace_root: Path) -> bool:
    rd = workspace_root / ".raildeck"
    return not rd.is_symlink() and not (db := rd / "kernel.sqlite3").is_symlink() and db.is_file()


def fail_closed_response(harness: str, reason: str) -> HookResponse:
    """Produce a guaranteed fail-closed DENY response formatted for `harness`."""
    tier = EnforcementTier.TIER_2_HOST_HOOK
    decision = HookDecision(
        outcome=DecisionOutcome.DENY, reason=reason, rule_id="FAIL_CLOSED_ERROR",
        blast_radius=BlastRadius.CRITICAL, enforcement_tier=tier,
    )
    key = harness.strip().lower()
    if key in HARNESS_ADAPTERS:
        adapter = HARNESS_ADAPTERS[key]
        exit_code, stdout_payload = adapter.format_output(decision, "pre_tool")
        return HookResponse(exit_code, stdout_payload, decision, False, adapter.enforcement_tier)
    return HookResponse(
        2, {"decision": "deny", "reason": f"{reason} [{tier.value}]"}, decision, False, tier
    )


def _evaluate_with_dedup(
    action: HookToolAction, ctx: HookPolicyContext, rules: tuple[CrystallizedRuleRecord, ...],
    meta: tuple[HookDedupStore | None, NormalizedHookEvent, Path],
) -> tuple[HookDecision, bool]:
    dedup_store, event, workspace_root = meta
    is_exec = action.effect is ToolEffect.EXEC
    cache_key: tuple[str, str, str] | None = None
    decision: HookDecision | None = None
    deduplicated = False
    if dedup_store is not None and event.call_id:
        cache_key = (event.session_id, event.call_id, _hook_cache_digest(action, ctx, rules))
        decision = dedup_store.get(cache_key)
        deduplicated = decision is not None
    if decision is None:
        decision = _run_decision(action, ctx, rules)
        decision = _apply_shell_obfuscation(decision, event, ctx.enforcement_tier, is_exec=is_exec)
    if decision.rule_id in _APPROVAL_ELIGIBLE_RULES and _has_kernel_db(workspace_root):
        from raildeck.governance.policy_core import action_digest
        from raildeck.kernel.trust import has_verified_approval

        act_digest = action_digest(action)
        if has_verified_approval(workspace_root, act_digest):
            approved_ctx = ctx.with_approved_digests(frozenset({act_digest}))
            cache_key = (
                (event.session_id, event.call_id, _hook_cache_digest(action, approved_ctx, rules))
                if dedup_store is not None and event.call_id
                else None
            )
            cached_ok = dedup_store.get(cache_key) if (dedup_store and cache_key) else None
            if cached_ok is not None:
                return (cached_ok, True)
            decision = _run_decision(action, approved_ctx, rules)
            decision = _apply_shell_obfuscation(
                decision, event, ctx.enforcement_tier, is_exec=is_exec
            )
            deduplicated = False
    if not deduplicated and dedup_store is not None and cache_key is not None:
        dedup_store.put(cache_key, decision)
    return (decision, deduplicated)


def _needs_pre_tool_telemetry(event: NormalizedHookEvent, decision: HookDecision) -> bool:
    return not decision.is_allowed or (
        event.harness == "antigravity" and event.raw_tool_name in {"invoke_subagent", "swarm"}
    )


def _apply_extra_tool_policy(
    raw_tool: str, ctx: HookPolicyContext, extra_rule: Any, has_explicit_parent: bool
) -> tuple[str, ToolEffect, HookPolicyContext, bool]:
    """Adjust canonical tool, effect, and ceiling for an allowlisted user-home/org extra tool."""
    from raildeck.contracts._ceiling_math import meet_allowed_hosts

    parent_hosts = ctx.parent_ceiling.allowed_hosts if ctx.parent_ceiling else ()
    rule_hosts: tuple[str, ...] = extra_rule.allowed_hosts
    if parent_hosts and rule_hosts:
        hosts = meet_allowed_hosts(parent_hosts, rule_hosts)
        enforce_hosts = True
    elif parent_hosts or rule_hosts:
        hosts = parent_hosts or rule_hosts
        enforce_hosts = True
    else:
        hosts = ()
        enforce_hosts = False
    p_hosts = parent_hosts if parent_hosts else hosts
    eff: ToolEffect = extra_rule.effect
    if eff is ToolEffect.NETWORK and not enforce_hosts:
        eff = ToolEffect.READ if extra_rule.decision == "allow" else ToolEffect.EXEC
    if has_explicit_parent:
        new_effs = ctx.budget_ceiling.allowed_effects
        p_effs = ctx.parent_ceiling.allowed_effects if ctx.parent_ceiling else new_effs
    else:
        new_effs = ctx.budget_ceiling.allowed_effects | {eff}
        p_effs = (ctx.parent_ceiling.allowed_effects | {eff}) if ctx.parent_ceiling else new_effs
    budget = HookBudgetCeiling(
        max_cost_usd=ctx.budget_ceiling.max_cost_usd, max_tokens=ctx.budget_ceiling.max_tokens,
        max_agent_exec_ms=ctx.budget_ceiling.max_agent_exec_ms, allowed_effects=new_effs,
        allowed_paths=ctx.budget_ceiling.allowed_paths, allowed_hosts=hosts,
    )
    parent = (
        HookBudgetCeiling(
            max_cost_usd=ctx.parent_ceiling.max_cost_usd, max_tokens=ctx.parent_ceiling.max_tokens,
            max_agent_exec_ms=ctx.parent_ceiling.max_agent_exec_ms, allowed_effects=p_effs,
            allowed_paths=ctx.parent_ceiling.allowed_paths, allowed_hosts=p_hosts,
        )
        if ctx.parent_ceiling is not None
        else None
    )
    updated = HookPolicyContext(
        run_id=ctx.run_id, stage=ctx.stage, actor_id=ctx.actor_id, role=ctx.role,
        autonomy_level=ctx.autonomy_level, enforcement_tier=ctx.enforcement_tier,
        budget_ceiling=budget, parent_ceiling=parent, workspace_root=ctx.workspace_root,
        registered_tools=ctx.registered_tools | {raw_tool}, approved_digests=ctx.approved_digests,
    )
    return (raw_tool, eff, updated, enforce_hosts)


def _apply_shell_allowlist_upgrade(
    decision: HookDecision,
    ctx: HookPolicyContext,
    shell_info: tuple[str, str, bool, bool],
    workspace_root: Path,
) -> HookDecision:
    shell_cls, runner, ro_enabled, test_enabled = shell_info
    if decision.is_allowed:
        return decision
    if (
        shell_cls == "read_only"
        and ro_enabled
        and decision.rule_id in {"AUTONOMY_SUPERVISED_ASK", "AUTONOMY_READ_ONLY_DENY"}
    ):
        return HookDecision(
            outcome=DecisionOutcome.ALLOW,
            reason=f"Read-only shell command '{runner}' permitted (subject to path firewall).",
            rule_id="READ_ONLY_SHELL_ALLOW",
            blast_radius=BlastRadius.NONE,
            enforcement_tier=ctx.enforcement_tier,
        )
    if (
        shell_cls == "test_runner"
        and test_enabled
        and decision.rule_id == "AUTONOMY_SUPERVISED_ASK"
        and ctx.autonomy_level is AutonomyLevel.SUPERVISED_WRITES
    ):
        from raildeck.kernel.trust import get_trusted_workspace

        if (trusted := get_trusted_workspace(workspace_root)) is not None:
            return HookDecision(
                outcome=DecisionOutcome.ALLOW,
                reason=(
                    f"Test runner '{runner}' auto-allowed because workspace is "
                    f"operator-trusted ({trusted.workspace})."
                ),
                rule_id="TRUSTED_TEST_RUNNER_ALLOW",
                blast_radius=BlastRadius.LOW,
                enforcement_tier=ctx.enforcement_tier,
            )
    return decision


def _evaluate_pre_tool(
    event: NormalizedHookEvent, adapter: HarnessAdapter, workspace_root: Path,
    state_dir: Path | None,
) -> HookResponse:
    if not event.raw_tool_name:
        return fail_closed_response(adapter.name, "Fail-closed: missing tool name in hook payload.")
    from raildeck.kernel.hook_policy import load_hook_policy
    from raildeck.kernel.okf_reader import load_crystallized_rules_fast
    from raildeck.surfaces.hooks.shell_allowlist import classify_shell_command
    from raildeck.surfaces.hooks.shell_scan import extract_target_hosts, extract_target_paths

    policy = load_hook_policy()
    ctx = _build_context(event, adapter, workspace_root)
    raw_tool = event.raw_tool_name.strip()
    extra_rule = policy.extra_tools.get(raw_tool)
    if extra_rule is not None:
        canonical_name, effect, ctx, enforce_hosts = _apply_extra_tool_policy(
            raw_tool, ctx, extra_rule, policy.parent_ceiling is not None
        )
    else:
        canonical_name, effect = map_host_tool(event.raw_tool_name)
        enforce_hosts = True

    is_exec = effect is ToolEffect.EXEC
    extracted_hosts = extract_target_hosts(event.arguments, is_exec=is_exec)
    action = HookToolAction(
        tool_name=canonical_name, effect=effect, arguments=event.arguments,
        target_paths=extract_target_paths(event.arguments, is_exec=is_exec),
        target_hosts=extracted_hosts if enforce_hosts else (),
        call_id=event.call_id,
    )
    effective_rules = _adapt_rules_for_hook(
        load_crystallized_rules_fast(workspace_root), canonical_name, event.raw_tool_name
    )
    dedup_store = (
        HookDedupStore(_resolve_state_dir(state_dir, workspace_root) / "hook_dedup.sqlite3")
        if event.call_id
        else None
    )
    decision, deduplicated = _evaluate_with_dedup(
        action, ctx, effective_rules, (dedup_store, event, workspace_root)
    )
    if (
        extra_rule is not None
        and extra_rule.decision == "allow"
        and decision.rule_id == "AUTONOMY_SUPERVISED_ASK"
    ):
        decision = HookDecision(
            outcome=DecisionOutcome.ALLOW,
            reason=f"Tool '{raw_tool}' permitted by user-home/org hook_policy.json.",
            rule_id="HOOK_POLICY_ALLOW",
            blast_radius=decision.blast_radius,
            enforcement_tier=ctx.enforcement_tier,
        )
    if extra_rule is None and canonical_name == "exec" and is_exec:
        shell_cls, runner = classify_shell_command(event.arguments, workspace_root=workspace_root)
        flags = (shell_cls, runner, policy.read_only_shell_allow, policy.trusted_test_runners)
        decision = _apply_shell_allowlist_upgrade(decision, ctx, flags, workspace_root)
    if not deduplicated and _needs_pre_tool_telemetry(event, decision):
        from raildeck.surfaces.hooks.telemetry import emit_pre_tool_telemetry

        emit_pre_tool_telemetry(workspace_root, event, decision)
    exit_code, stdout_payload = adapter.format_output(decision, "pre_tool")
    return HookResponse(exit_code, stdout_payload, decision, deduplicated, adapter.enforcement_tier)


def _as_payload_dict(payload: object) -> dict[str, Any] | None:
    return payload if isinstance(payload, dict) else None


def evaluate_hook_payload(
    harness: str, payload: dict[str, Any], *, workspace_root: Path | None = None,
    state_dir: Path | None = None,
) -> HookResponse:
    """Evaluate a harness hook payload through the pure-stdlib broker, fail-closed on any error."""
    try:
        validated_payload = _as_payload_dict(payload)
        if validated_payload is None:
            return fail_closed_response(harness, "Fail-closed: hook payload must be a JSON object.")
        adapter = get_adapter(harness)
        event = adapter.parse(validated_payload)
        effective_ws = _resolve_effective_workspace(workspace_root, event.workspace_root)
        if event.phase in LIFECYCLE_PHASES:
            from raildeck.surfaces.hooks.lifecycle import evaluate_lifecycle_with_state

            decision, exit_code, stdout_payload = evaluate_lifecycle_with_state(
                event, effective_ws, validated_payload, state_dir
            )
            return HookResponse(
                exit_code, stdout_payload, decision, False, adapter.enforcement_tier
            )
        return _evaluate_pre_tool(event, adapter, effective_ws, state_dir)
    except Exception as exc:  # noqa: BLE001
        return fail_closed_response(
            harness, f"Fail-closed hook bridge error ({type(exc).__name__}): {exc}"
        )


def run_live_canary(*, workspace_root: Path) -> dict[str, Any]:
    """Run two live synthetic deny probes for `rdk doctor --deep` (read-only on workspace)."""
    import tempfile

    def _probe(state: Path, call_id: str, name: str, args: dict[str, Any]) -> HookResponse:
        return evaluate_hook_payload(
            "antigravity",
            {"hookEventName": "PreToolUse", "conversationId": "rdk-live-canary",
             "cwd": str(workspace_root), "toolCall": {"id": call_id, "name": name, "args": args}},
            workspace_root=workspace_root, state_dir=state,
        )

    with tempfile.TemporaryDirectory(prefix="rdk-canary-") as tmp_dir:
        st = Path(tmp_dir)
        r6 = _probe(st, "canary-r6-computer", "computer", {"action": "screenshot"})
        prot = _probe(
            st, "canary-host-protected", "write_file",
            {"Path": ".git/config", "Content": "[core]\n"},
        )
    r6_ok = r6.decision.is_denied and r6.decision.rule_id == "R6_UNREGISTERED_TOOL"
    prot_ok = prot.decision.is_denied and prot.decision.rule_id == "HOST_PROTECTED_PATH"
    return {
        "ok": r6_ok and prot_ok, "unknown_tool_denied": r6_ok, "host_protected_denied": prot_ok,
        "enforcement_tier": EnforcementTier.TIER_2_HOST_HOOK.value,
        "details": [
            f"probe:unknown_computer={r6.decision.outcome.value}({r6.decision.rule_id})",
            f"probe:host_protected={prot.decision.outcome.value}({prot.decision.rule_id})",
        ],
    }
