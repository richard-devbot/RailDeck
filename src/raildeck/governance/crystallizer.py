"""One-click Cedar Policy Crystallizer: strictly narrowing DENY-only guardrails (Layer 2)."""

from __future__ import annotations

import fnmatch
import json
import re
from collections.abc import Sequence
from datetime import datetime
from typing import NotRequired, TypedDict, Unpack

from pydantic import Field, field_validator

from raildeck.contracts import (
    AgentRole,
    BlastRadius,
    ContractModel,
    Decision,
    DecisionOutcome,
    EnforcementTier,
    PolicyContext,
    ToolAction,
    ToolEffect,
    canonical_sha256,
    utc_now,
)
from raildeck.governance.broker import PolicyBroker, decide
from raildeck.governance.paths import normalize_path


class GuardrailRejectionSpec(TypedDict):
    """Typed keyword specification for compiling a rejected ToolAction into a guardrail."""

    title: str
    reason: str
    action: ToolAction
    approved_by: str
    source_run_id: str
    source_evidence_id: str
    role: NotRequired[AgentRole | None]
    path_globs: NotRequired[tuple[str, ...]]
    host_globs: NotRequired[tuple[str, ...]]
    created_at: NotRequired[datetime]


def _require_non_empty(value: str, field_name: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{field_name} must be a non-empty string")
    return cleaned


def _normalize_glob_path(raw: str) -> str:
    cleaned = raw.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _normalize_glob_host(raw: str) -> str:
    return raw.strip().lower().rstrip(".")


_CEDAR_STR_RE = re.compile(r'"(?:\\.|[^"\\])*"')
_CEDAR_PERMIT_RE = re.compile(r"\bpermit\s*\(", flags=re.IGNORECASE)


def _cedar_literal(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _as_str_tuple(raw: object) -> tuple[str, ...]:
    if isinstance(raw, (list, tuple)):
        return tuple(str(item) for item in raw)
    return ()


def render_cedar_forbid(rule_fields: dict[str, object]) -> str:
    """Render a deterministic Cedar `forbid(...)` statement (strictly DENY-only)."""
    role = rule_fields.get("role")
    effect = rule_fields.get("effect")
    tool_name = str(rule_fields["tool_name"])
    path_globs = _as_str_tuple(rule_fields.get("path_globs"))
    host_globs = _as_str_tuple(rule_fields.get("host_globs"))

    principal = (
        f"principal == Raildeck::Role::{_cedar_literal(role.value)}"
        if isinstance(role, AgentRole)
        else "principal"
    )
    action = (
        f"action == Raildeck::Action::{_cedar_literal(effect.value)}"
        if isinstance(effect, ToolEffect)
        else "action"
    )
    clauses: list[str] = []
    if tool_name != "*":
        clauses.append(f"context.tool_name == {_cedar_literal(tool_name)}")
    if path_globs:
        path_checks = " || ".join(
            f"context.target_path like {_cedar_literal(p)}" for p in sorted(path_globs)
        )
        clauses.append(f"({path_checks})" if len(path_globs) > 1 else path_checks)
    if host_globs:
        host_checks = " || ".join(
            f"context.target_host like {_cedar_literal(h)}" for h in sorted(host_globs)
        )
        clauses.append(f"({host_checks})" if len(host_globs) > 1 else host_checks)

    header = f"forbid(\n  {principal},\n  {action},\n  resource\n)"
    if not clauses:
        return f"{header};"
    joined = " &&\n  ".join(clauses)
    return f"{header} when {{\n  {joined}\n}};"


class CrystallizedRule(ContractModel):
    """Immutable, strictly narrowing DENY-only guardrail compiled from a rejected action."""

    rule_id: str = Field(min_length=1)
    title: str = Field(min_length=1)
    reason: str = Field(min_length=1)
    tool_name: str = Field(min_length=1)
    effect: ToolEffect | None = None
    role: AgentRole | None = None
    path_globs: tuple[str, ...] = ()
    host_globs: tuple[str, ...] = ()
    source_evidence_id: str = Field(min_length=1)
    source_run_id: str = Field(min_length=1)
    approved_by: str = Field(min_length=1)
    created_at: datetime = Field(default_factory=utc_now)
    cedar_forbid_expr: str = Field(min_length=1)

    @field_validator("rule_id")
    @classmethod
    def _validate_rule_id(cls, value: str) -> str:
        cleaned = _require_non_empty(value, "rule_id")
        if not cleaned.startswith("cryst_"):
            raise ValueError("rule_id must start with 'cryst_'")
        return cleaned

    @field_validator(
        "title",
        "reason",
        "tool_name",
        "source_evidence_id",
        "source_run_id",
        "approved_by",
    )
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        return _require_non_empty(value, "field")

    @field_validator("cedar_forbid_expr")
    @classmethod
    def _validate_cedar_forbid(cls, value: str) -> str:
        cleaned = value.strip()
        stripped = _CEDAR_STR_RE.sub('""', cleaned)
        # Security invariant (Rule R8): crystallized guardrails can ONLY be a single forbid(...);.
        if (
            not stripped.startswith("forbid(")
            or not stripped.endswith(";")
            or stripped.count(";") != 1
            or "permit(" in stripped.lower()
            or _CEDAR_PERMIT_RE.search(stripped) is not None
        ):
            raise ValueError("cedar_forbid_expr must be a single Cedar forbid(...); statement")
        return cleaned


def compile_guardrail_from_rejection(
    **kwargs: Unpack[GuardrailRejectionSpec],
) -> CrystallizedRule:
    """Compile a manager-rejected ToolAction into a deterministic DENY-only CrystallizedRule."""
    action = kwargs.get("action")
    if not isinstance(action, ToolAction):
        raise ValueError("action must be a ToolAction instance")
    title = _require_non_empty(str(kwargs.get("title", "")), "title")
    reason = _require_non_empty(str(kwargs.get("reason", "")), "reason")
    approved_by = _require_non_empty(str(kwargs.get("approved_by", "")), "approved_by")
    source_run_id = _require_non_empty(str(kwargs.get("source_run_id", "")), "source_run_id")
    source_evidence_id = _require_non_empty(
        str(kwargs.get("source_evidence_id", "")),
        "source_evidence_id",
    )
    role = kwargs.get("role")
    if role is not None and not isinstance(role, AgentRole):
        raise ValueError("role must be an AgentRole or None")

    raw_paths = kwargs.get("path_globs")
    if raw_paths is None:
        raw_paths = action.target_paths
    path_globs = tuple(sorted({_normalize_glob_path(p) for p in raw_paths if p.strip()}))

    raw_hosts = kwargs.get("host_globs")
    if raw_hosts is None:
        raw_hosts = action.target_hosts
    host_globs = tuple(sorted({_normalize_glob_host(h) for h in raw_hosts if h.strip()}))

    tool_name = _require_non_empty(action.tool_name, "tool_name")
    digest = canonical_sha256(
        {
            "tool_name": tool_name,
            "effect": action.effect.value,
            "role": None if role is None else role.value,
            "path_globs": list(path_globs),
            "host_globs": list(host_globs),
            "source_evidence_id": source_evidence_id,
            "source_run_id": source_run_id,
        }
    )
    cedar_expr = render_cedar_forbid(
        {
            "tool_name": tool_name,
            "effect": action.effect,
            "role": role,
            "path_globs": path_globs,
            "host_globs": host_globs,
        }
    )
    return CrystallizedRule(
        rule_id=f"cryst_{digest[:12]}",
        title=title,
        reason=reason,
        tool_name=tool_name,
        effect=action.effect,
        role=role,
        path_globs=path_globs,
        host_globs=host_globs,
        source_evidence_id=source_evidence_id,
        source_run_id=source_run_id,
        approved_by=approved_by,
        created_at=kwargs.get("created_at", utc_now()),
        cedar_forbid_expr=cedar_expr,
    )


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
            if resolved.startswith(prefix):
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
    norm_globs = tuple(_normalize_glob_path(g) for g in path_globs if g.strip())
    for raw_path in target_paths:
        for candidate in _path_candidates(raw_path, workspace_root):
            if any(fnmatch.fnmatchcase(candidate, glob) for glob in norm_globs):
                return True
    return False


def _matches_host_globs(target_hosts: tuple[str, ...], host_globs: tuple[str, ...]) -> bool:
    if not host_globs:
        return True
    if not target_hosts:
        return False
    norm_globs = tuple(_normalize_glob_host(g) for g in host_globs if g.strip())
    for raw_host in target_hosts:
        host = _normalize_glob_host(raw_host)
        if host and any(fnmatch.fnmatchcase(host, glob) for glob in norm_globs):
            return True
    return False


def _rule_matches(action: ToolAction, ctx: PolicyContext, rule: CrystallizedRule) -> bool:
    if rule.tool_name != "*" and rule.tool_name != action.tool_name:
        return False
    if rule.effect is not None and rule.effect is not action.effect:
        return False
    if rule.role is not None and rule.role is not ctx.role:
        return False
    if not _matches_path_globs(action.target_paths, rule.path_globs, ctx.workspace_root):
        return False
    return _matches_host_globs(action.target_hosts, rule.host_globs)


def evaluate_crystallized_rules(
    action: ToolAction,
    ctx: PolicyContext,
    rules: Sequence[CrystallizedRule],
) -> Decision | None:
    """Evaluate DENY-only crystallized rules; returns DENY on first match or None."""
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


def _fail_closed_decision(ctx: object, exc: Exception) -> Decision:
    tier = ctx.enforcement_tier if isinstance(ctx, PolicyContext) else EnforcementTier.TIER_1_KERNEL
    return Decision(
        outcome=DecisionOutcome.DENY,
        reason=f"Fail-closed crystallized policy error ({type(exc).__name__}): {exc}",
        rule_id="CRYSTALLIZED:FAIL_CLOSED_ERROR",
        blast_radius=BlastRadius.CRITICAL,
        enforcement_tier=tier,
    )


def decide_with_crystallized(
    action: ToolAction,
    ctx: PolicyContext,
    rules: Sequence[CrystallizedRule],
    *,
    broker: PolicyBroker | None = None,
) -> Decision:
    """Run broker.decide() AND crystallized guardrails with fail-dominant DENY (never widens)."""
    try:
        base = broker.decide(action, ctx) if broker is not None else decide(action, ctx)
        if base.is_denied:
            return base
        crystallized = evaluate_crystallized_rules(action, ctx, rules)
        if crystallized is not None:
            return crystallized
        return base
    except Exception as exc:  # noqa: BLE001
        return _fail_closed_decision(ctx, exc)


__all__ = [
    "CrystallizedRule",
    "GuardrailRejectionSpec",
    "compile_guardrail_from_rejection",
    "decide_with_crystallized",
    "evaluate_crystallized_rules",
    "render_cedar_forbid",
]
