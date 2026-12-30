"""Unified 5-state semantic badge taxonomy & actionable empty states (Layer 5, VIZ-04 / ERR-04)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from raildeck.surfaces.hub.ui.vdom import Node, el

BADGE_STATE_CLASSES: dict[str, str] = {
    "ok": "pill badge pill-ok badge-ok",
    "critical": "pill badge pill-critical badge-critical",
    "warn": "pill badge pill-warn badge-warn",
    "info": "pill badge pill-tier badge-info",
    "neutral": "pill badge badge-neutral",
}

BADGES_CSS: str = "".join(
    (
        ".badge-ok{border-color:var(--ok-bd);color:var(--ok);background:var(--ok-bg)}",
        ".badge-critical{border-color:var(--danger-bd);color:var(--cr);background:var(--cr-bg)}",
        ".badge-warn{border-color:var(--warn-bd);color:var(--wn);background:var(--wn-bg)}",
        ".badge-info{border-color:var(--accent-bd);color:var(--cy);background:var(--cy-bg)}",
        ".badge-neutral{border-color:var(--line-default);color:var(--m);background:var(--c2)}",
        ".table-wrap{width:100%;overflow-x:auto}",
        ".rdk-empty-state{padding:16px 18px;border:1px dashed var(--line-default);",
        "border-radius:10px;background:var(--c2);display:grid;gap:8px}",
        ".rdk-empty-cli{display:flex;align-items:center;justify-content:space-between;gap:8px;",
        "flex-wrap:wrap;padding:6px 10px;border:1px solid var(--line-subtle);border-radius:6px;",
        "background:var(--s);font:12px var(--font-mono);color:var(--f2)}",
        ".rdk-error-banner{padding:10px 14px;border:1px solid var(--danger-bd);border-radius:8px;",
        "background:var(--cr-bg);color:var(--cr);display:flex;align-items:center;",
        "justify-content:space-between;gap:8px;flex-wrap:wrap}",
    )
)


def badge_class(state: str, *, extra: str = "") -> str:
    """Return canonical `.pill` + `.badge-*` class string for one of the 5 semantic states."""
    base = BADGE_STATE_CLASSES.get(state.strip().lower(), BADGE_STATE_CLASSES["neutral"])
    return f"{base} {extra}".strip() if extra else base


def badge(
    text: str,
    state: str = "neutral",
    *,
    attrs: Mapping[str, Any] | None = None,
) -> Node:
    """Build a semantic status badge `<span>` using the unified 5-state taxonomy."""
    merged: dict[str, Any] = dict(attrs) if attrs else {}
    extra = str(merged.pop("class_", "") or "")
    merged["class_"] = badge_class(state, extra=extra)
    merged.setdefault("data-badge-state", state.strip().lower() or "neutral")
    return el("span", merged, text)


def verdict_badge(verdict: str, *, is_infra_failure: bool = False) -> Node:
    """Render an honest validation/test verdict badge separating infra unavailability from fails."""
    low = verdict.strip().lower()
    if low == "unavailable" or is_infra_failure:
        return badge(
            "UNAVAILABLE (FAIL-CLOSED INFRA)",
            "warn",
            attrs={"data-verdict": "unavailable", "data-infra-failure": "true"},
        )
    if low == "pass":
        return badge("PASS", "ok", attrs={"data-verdict": "pass"})
    if low == "fail":
        return badge("FAIL", "critical", attrs={"data-verdict": "fail"})
    if low == "skipped":
        return badge("SKIPPED", "neutral", attrs={"data-verdict": "skipped"})
    return badge(verdict.upper() if verdict else "UNKNOWN", "neutral")


def sandbox_tier_badge(
    tier: str,
    *,
    driver: str = "",
    downgraded: bool = False,
) -> Node:
    """Render an isolation tier / driver badge with amber downgrade visibility."""
    clean_tier = tier.strip() or "tier_0_worktree"
    label = f"{clean_tier} · {driver}" if driver else clean_tier
    if downgraded:
        return badge(f"Downgraded: {label}", "warn", attrs={"data-sandbox-downgraded": "true"})
    isolated = {"tier_1_local_microvm", "tier_2_container", "tier_3_wasi"}
    state = "info" if clean_tier in isolated else "neutral"
    return badge(label, state, attrs={"data-isolation-tier": clean_tier})


def enforcement_tier_badge(tier: str) -> Node:
    """Render an honest client enforcement tier badge (`tier_1_kernel` / `tier_2` / `tier_3`)."""
    low = tier.strip().lower()
    if low == "tier_1_kernel":
        return badge("tier_1_kernel", "ok", attrs={"data-enforcement-tier": low})
    if low == "tier_2_host_hook":
        return badge("tier_2_host_hook", "info", attrs={"data-enforcement-tier": low})
    if low == "tier_3_advisory":
        return badge("tier_3_advisory", "warn", attrs={"data-enforcement-tier": low})
    return badge(tier or "unknown", "neutral")


def empty_state_card(
    title: str,
    reason: str,
    cli_hint: str,
    *,
    id_: str = "",
) -> Node:
    """Render a consistent `.rdk-empty-state` card with plain-English cause & copyable CLI hint."""
    attrs: dict[str, Any] = {"class_": "rdk-empty-state"}
    if id_:
        attrs["id"] = id_
    cli_row = el(
        "div",
        {"class_": "rdk-empty-cli"},
        el("code", {"class_": "mono"}, cli_hint),
        el(
            "button",
            {
                "type": "button",
                "class_": "btn btn-ghost t-xs",
                "data-copy-text": cli_hint,
                "aria-label": f"Copy CLI command: {cli_hint}",
            },
            "Copy CLI",
        ),
    )
    return el(
        "div",
        attrs,
        el("strong", None, title),
        el("p", {"class_": "muted t-sm"}, reason),
        cli_row,
    )


__all__ = [
    "BADGES_CSS",
    "BADGE_STATE_CLASSES",
    "badge",
    "badge_class",
    "empty_state_card",
    "enforcement_tier_badge",
    "sandbox_tier_badge",
    "verdict_badge",
]
