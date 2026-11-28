"""SVG Blast-Radius Radar and honest budget/breaker meter (unpriced != $0.00)."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from raildeck.surfaces.hub.ui.vdom import Node, el

SEVERITY_ORDER: tuple[str, ...] = ("none", "low", "medium", "high", "critical")

SEVERITY_STYLES: dict[str, tuple[str, str, int]] = {
    "none": ("var(--ok,#34d399)", "Contained", 18),
    "low": ("var(--cy,#38bdf8)", "Low Scope", 34),
    "medium": ("var(--wn,#fbbf24)", "Elevated", 52),
    "high": ("var(--hi,#fb923c)", "High Impact", 70),
    "critical": ("var(--cr,#f87171)", "Critical Blast", 86),
}


def normalize_severity(raw: Any) -> str:
    """Normalize any blast-radius value into one of the 5 canonical severities."""
    text = str(raw or "none").strip().lower()
    return text if text in SEVERITY_STYLES else "none"


def peak_blast_radius(projection: Mapping[str, Any]) -> str:
    """Compute highest blast-radius severity across projection and all desks."""
    rank = {name: idx for idx, name in enumerate(SEVERITY_ORDER)}
    best = normalize_severity(projection.get("blast_radius"))
    desks = projection.get("desks")
    if isinstance(desks, (list, tuple)):
        for desk in desks:
            if isinstance(desk, Mapping):
                sev = normalize_severity(desk.get("blast_radius"))
                if rank[sev] > rank[best]:
                    best = sev
    return best


def format_honest_cost(budget: Mapping[str, Any] | None) -> str:
    """Render cost honestly: None/missing -> `unpriced`, never fabricating `$0.00`."""
    if not isinstance(budget, Mapping):
        return "unpriced"
    explicit = budget.get("cost_display")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    raw_cost = budget.get("cost_usd")
    if raw_cost is None or raw_cost == "":
        return "unpriced"
    try:
        numeric = float(raw_cost)
    except (TypeError, ValueError):
        return "unpriced"
    suffix = " (+unpriced)" if budget.get("has_unpriced") else ""
    return f"${numeric:.4f}{suffix}"


def _radar_ring(sev: str, severity: str, active_idx: int, idx: int) -> Node:
    ring_color, _, radius = SEVERITY_STYLES[sev]
    is_active = idx <= active_idx
    attrs: dict[str, Any] = {
        "cx": "100",
        "cy": "100",
        "r": str(radius),
        "fill": ring_color if sev == severity else "none",
        "stroke": ring_color if is_active else "var(--b,#243247)",
        "stroke-width": "2.4" if sev == severity else "1.1",
        "data-ring-severity": sev,
        "data-ring-active": "true" if is_active else "false",
    }
    if sev == severity:
        attrs["fill-opacity"] = "0.16"
    return el("circle", attrs)


def _radar_svg(severity: str, compact: bool) -> Node:
    color, label, active_r = SEVERITY_STYLES[severity]
    size = 120 if compact else 188
    active_idx = SEVERITY_ORDER.index(severity)
    base: list[Node] = [
        el(
            "circle",
            {
                "cx": "100",
                "cy": "100",
                "r": "92",
                "fill": "var(--c2,#0d1420)",
                "stroke": "var(--b,#243247)",
                "stroke-width": "1.5",
            },
        ),
        el(
            "path",
            {
                "d": "M100 8V192M8 100H192",
                "stroke": "var(--b,#1e2a3c)",
                "stroke-dasharray": "3 3",
            },
        ),
    ]
    rings = [_radar_ring(sev, severity, active_idx, i) for i, sev in enumerate(SEVERITY_ORDER)]
    center = [
        el("circle", {"cx": "100", "cy": "100", "r": "4.5", "fill": color}),
        el(
            "text",
            {
                "x": "100",
                "y": str(max(26, 100 - active_r + 14)),
                "text-anchor": "middle",
                "fill": color,
                "font-size": "11",
                "font-weight": "700",
            },
            severity.upper(),
        ),
    ]
    return el(
        "svg",
        {
            "viewBox": "0 0 200 200",
            "width": str(size),
            "height": str(size),
            "role": "img",
            "aria-label": f"Blast-Radius Radar: {severity} ({label})",
            "class_": "radar-svg",
            "data-severity": severity,
        },
        *base,
        *rings,
        *center,
    )


def _budget_meter(projection: Mapping[str, Any]) -> Node:
    raw_budget = projection.get("budget")
    budget = raw_budget if isinstance(raw_budget, Mapping) else {}
    cost_text = format_honest_cost(budget)
    tokens = int(budget.get("total_tokens", 0) or 0)
    max_tokens = budget.get("max_tokens")
    token_label = f"{tokens:,} / {int(max_tokens):,}" if max_tokens else f"{tokens:,}"
    breaker_tripped = bool(budget.get("breaker_tripped", False))
    desks = projection.get("desks")
    if not breaker_tripped and isinstance(desks, (list, tuple)):
        breaker_tripped = any(
            isinstance(d, Mapping)
            and (bool(d.get("breaker_tripped")) or str(d.get("state", "")).lower() == "failed")
            for d in desks
        )
    breaker_text = "TRIPPED" if breaker_tripped else "ARMED"
    breaker_cls = "pill pill-critical" if breaker_tripped else "pill pill-ok"
    return el(
        "dl",
        {"class_": "meter-grid", "data-breaker": "tripped" if breaker_tripped else "armed"},
        el("dt", None, "Spend"),
        el("dd", {"class_": "mono", "data-cost-display": cost_text}, cost_text),
        el("dt", None, "Tokens"),
        el("dd", {"class_": "mono"}, token_label),
        el("dt", None, "Breaker"),
        el("dd", None, el("span", {"class_": breaker_cls}, breaker_text)),
    )


def render_blast_radius_radar(
    projection: Mapping[str, Any],
    *,
    severity_override: str | None = None,
    compact: bool = False,
) -> Node:
    """Render the SVG Blast-Radius Radar panel with concentric rings and honest budget meter."""
    severity = (
        normalize_severity(severity_override)
        if severity_override is not None
        else peak_blast_radius(projection)
    )
    color, label, _ = SEVERITY_STYLES[severity]
    legend = el(
        "ul",
        {"class_": "radar-legend"},
        *(
            el(
                "li",
                {
                    "class_": "legend-item active" if sev == severity else "legend-item",
                    "data-severity": sev,
                },
                el("span", {"class_": "dot", "style": f"background:{SEVERITY_STYLES[sev][0]}"}),
                sev,
            )
            for sev in SEVERITY_ORDER
        ),
    )
    children: list[Node] = [
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Blast-Radius Radar"),
            el("span", {"class_": "pill", "style": f"border-color:{color};color:{color}"}, label),
        ),
        el("div", {"class_": "radar-body"}, _radar_svg(severity, compact), legend),
    ]
    if not compact:
        children.append(_budget_meter(projection))
    return el(
        "section",
        {
            "id": "blast-radius-radar",
            "class_": "panel radar-panel",
            "aria-label": "Blast-Radius Radar",
            "data-severity": severity,
        },
        *children,
    )
