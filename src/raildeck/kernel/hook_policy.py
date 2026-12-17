"""User-home & org hook policy loader under `RDK_HOME` (never repo `.raildeck/`, Layer 3)."""

from __future__ import annotations

import json
import os
import stat
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import NamedTuple

from raildeck.contracts._ceiling_math import meet_allowed_hosts, meet_allowed_paths
from raildeck.contracts._enums import ToolEffect
from raildeck.contracts._policy_types import HookBudgetCeiling
from raildeck.governance.policy_core import HUMAN_ONLY_ACTIONS
from raildeck.kernel.operator_custody import check_home_chain
from raildeck.kernel.trust import resolve_raildeck_home

_FORBIDDEN_TOOLS: frozenset[str] = frozenset({"gui", "computer", "computer_use"})
_ALLOWED_POLICY_EFFECTS: frozenset[str] = frozenset({"read", "write", "exec", "network"})
_ORG_DEFAULT_PATH = Path("/etc/raildeck/hook_policy.json")


class ExtraToolRule(NamedTuple):
    """Allowlist entry for one non-default or MCP tool granted by user-home/org policy."""

    effect: ToolEffect
    decision: str  # "allow" | "ask"
    allowed_hosts: tuple[str, ...] = ()


class HookPolicyConfig(NamedTuple):
    """Effective monotonic hook policy merged from optional org + `<RDK_HOME>/hook_policy.json`."""

    read_only_shell_allow: bool = True
    trusted_test_runners: bool = True
    extra_tools: Mapping[str, ExtraToolRule] = {}
    parent_ceiling: HookBudgetCeiling | None = None
    loaded_paths: tuple[str, ...] = ()


def _norm_tool_key(name: str) -> str:
    return name.strip().lower().replace("-", "_").rsplit(".", maxsplit=1)[-1]


def _is_forbidden_tool(name: str) -> bool:
    low = name.strip().lower()
    return (
        not low
        or low in _FORBIDDEN_TOOLS
        or low.startswith("browser_")
        or _norm_tool_key(low) in HUMAN_ONLY_ACTIONS
    )


def _check_org_file(path: Path) -> bool:
    if path.is_symlink() or path.parent.is_symlink():
        raise PermissionError(f"Refusing symlinked org hook policy: {path}")
    if not path.exists():
        return False
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Org hook policy must be a regular file: {path}")
    if os.name == "posix":
        euid = os.geteuid()
        if st.st_uid not in {0, euid}:
            raise PermissionError(f"Foreign owner on org hook policy: {path}")
        if st.st_mode & 0o022:
            raise PermissionError(f"Group/world-writable org hook policy: {path}")
    return True


def _parse_extra_tools(raw: object) -> tuple[dict[str, ExtraToolRule], bool]:
    if raw is None:
        return ({}, False)
    if not isinstance(raw, Mapping):
        raise ValueError("extra_tools must be a JSON object")
    rules: dict[str, ExtraToolRule] = {}
    for key, val in raw.items():
        if not isinstance(key, str) or not key.strip():
            continue
        k = key.strip()
        if k.lower() in _ALLOWED_POLICY_EFFECTS and isinstance(val, list):
            eff = ToolEffect(k.lower())
            dec = "allow" if eff is ToolEffect.READ else "ask"
            for item in val:
                if isinstance(item, str) and not _is_forbidden_tool(item):
                    rules[item.strip()] = ExtraToolRule(eff, dec)
            continue
        if _is_forbidden_tool(k):
            continue
        if isinstance(val, str) and val.strip().lower() in {"allow", "ask"}:
            dec = val.strip().lower()
            eff = ToolEffect.READ if dec == "allow" else ToolEffect.EXEC
            rules[k] = ExtraToolRule(eff, dec)
        elif isinstance(val, Mapping):
            dec = str(val.get("decision", "ask")).strip().lower()
            eff_str = str(val.get("effect", "read" if dec == "allow" else "exec")).strip().lower()
            if dec in {"allow", "ask"} and eff_str in _ALLOWED_POLICY_EFFECTS:
                hosts = tuple(
                    str(h).strip()
                    for h in (val.get("allowed_hosts") or ())
                    if isinstance(h, str) and h.strip()
                )
                rules[k] = ExtraToolRule(ToolEffect(eff_str), dec, hosts)
    return (rules, True)


def _parse_ceiling(raw: object) -> HookBudgetCeiling | None:
    if raw is None:
        return None
    if not isinstance(raw, Mapping):
        raise ValueError("parent_ceiling must be a JSON object")
    raw_eff = raw.get("allowed_effects")
    effects = (
        frozenset(
            ToolEffect(str(e).strip().lower())
            for e in raw_eff
            if isinstance(e, str) and e.strip().lower() in _ALLOWED_POLICY_EFFECTS
        )
        if isinstance(raw_eff, list)
        else frozenset({ToolEffect.READ, ToolEffect.WRITE, ToolEffect.EXEC})
    )
    max_cost = Decimal(str(raw["max_cost_usd"])) if raw.get("max_cost_usd") is not None else None
    max_tok = int(raw["max_tokens"]) if raw.get("max_tokens") is not None else None
    max_ms = int(raw["max_agent_exec_ms"]) if raw.get("max_agent_exec_ms") is not None else None
    paths = tuple(str(p) for p in (raw.get("allowed_paths") or ()) if isinstance(p, str) and p)
    hosts = tuple(str(h) for h in (raw.get("allowed_hosts") or ()) if isinstance(h, str) and h)
    return HookBudgetCeiling(
        max_cost_usd=max_cost, max_tokens=max_tok, max_agent_exec_ms=max_ms,
        allowed_effects=effects, allowed_paths=paths, allowed_hosts=hosts,
    )


def _min_opt[T: (int, Decimal)](a: T | None, b: T | None) -> T | None:
    return b if a is None else (a if b is None else (a if a <= b else b))


def meet_hook_ceilings(a: HookBudgetCeiling, b: HookBudgetCeiling) -> HookBudgetCeiling:
    """Monotonic greatest lower bound for two `HookBudgetCeiling` instances."""
    paths, disjoint = meet_allowed_paths(a.allowed_paths, b.allowed_paths)
    effects = frozenset() if disjoint else (a.allowed_effects & b.allowed_effects)
    return HookBudgetCeiling(
        max_cost_usd=_min_opt(a.max_cost_usd, b.max_cost_usd),
        max_tokens=_min_opt(a.max_tokens, b.max_tokens),
        max_agent_exec_ms=_min_opt(a.max_agent_exec_ms, b.max_agent_exec_ms),
        allowed_effects=effects,
        allowed_paths=paths,
        allowed_hosts=meet_allowed_hosts(a.allowed_hosts, b.allowed_hosts),
    )


def _parse_policy_file(path: Path) -> tuple[HookPolicyConfig, bool]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema_version") != 1:
        raise ValueError(f"Invalid hook_policy.json schema in {path}")
    ro_allow = bool(data.get("read_only_shell_allow", True))
    test_allow = bool(data.get("trusted_test_runners", True))
    extra, has_extra = _parse_extra_tools(data.get("extra_tools") or data.get("allowed_tools"))
    ceiling = _parse_ceiling(data.get("parent_ceiling"))
    return (
        HookPolicyConfig(ro_allow, test_allow, extra, ceiling, (str(path),)),
        has_extra,
    )


def _merge_org_and_user(
    org: HookPolicyConfig, org_has_extra: bool, user: HookPolicyConfig
) -> HookPolicyConfig:
    if org_has_extra:
        merged_extra: dict[str, ExtraToolRule] = {}
        for name, org_rule in org.extra_tools.items():
            user_rule = user.extra_tools.get(name)
            if user_rule is None:
                continue
            dec = "ask" if (org_rule.decision == "ask" or user_rule.decision == "ask") else "allow"
            eff = (
                ToolEffect.EXEC
                if dec == "ask" and org_rule.effect is ToolEffect.READ
                else org_rule.effect
            )
            if org_rule.allowed_hosts and user_rule.allowed_hosts:
                hosts = meet_allowed_hosts(org_rule.allowed_hosts, user_rule.allowed_hosts)
                if not hosts:
                    continue
            else:
                hosts = org_rule.allowed_hosts or user_rule.allowed_hosts
            merged_extra[name] = ExtraToolRule(eff, dec, hosts)
    else:
        merged_extra = dict(user.extra_tools)
    ceil = (
        meet_hook_ceilings(org.parent_ceiling, user.parent_ceiling)
        if (org.parent_ceiling is not None and user.parent_ceiling is not None)
        else (org.parent_ceiling or user.parent_ceiling)
    )
    return HookPolicyConfig(
        read_only_shell_allow=org.read_only_shell_allow and user.read_only_shell_allow,
        trusted_test_runners=org.trusted_test_runners and user.trusted_test_runners,
        extra_tools=merged_extra,
        parent_ceiling=ceil,
        loaded_paths=(*org.loaded_paths, *user.loaded_paths),
    )


def resolve_org_policy_path() -> Path:
    env_org = os.environ.get("RDK_ORG_POLICY_PATH", "").strip()
    return Path(env_org).expanduser() if env_org else _ORG_DEFAULT_PATH


def load_hook_policy() -> HookPolicyConfig:
    """Load and monotonically merge optional org + `<RDK_HOME>/hook_policy.json` (fail-closed)."""
    fail_closed = HookPolicyConfig(False, False, {}, None, ("__fail_closed__",))
    org_cfg: HookPolicyConfig | None = None
    org_has_extra = False
    try:
        org_path = resolve_org_policy_path()
        if _check_org_file(org_path):
            org_cfg, org_has_extra = _parse_policy_file(org_path)
    except (OSError, PermissionError, ValueError):
        return fail_closed

    user_cfg: HookPolicyConfig | None = None
    try:
        home = resolve_raildeck_home()
        user_path = home / "hook_policy.json"
        check_home_chain(home, user_path)
        if user_path.is_file():
            user_cfg, _ = _parse_policy_file(user_path)
    except (OSError, PermissionError, ValueError):
        return fail_closed

    if org_cfg is not None and user_cfg is not None:
        return _merge_org_and_user(org_cfg, org_has_extra, user_cfg)
    if org_cfg is not None:
        return org_cfg
    if user_cfg is not None:
        return user_cfg
    return HookPolicyConfig()
