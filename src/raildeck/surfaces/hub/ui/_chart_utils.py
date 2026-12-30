"""Shared pure-SVG chart math: deduplicated integer ticks, safe X clamping & helpers."""

from __future__ import annotations

import math
from collections.abc import Callable, Mapping, Sequence
from decimal import Decimal, InvalidOperation
from typing import Any

from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, STAGE_META_15
from raildeck.surfaces.hub.ui.studio2d import normalize_stage_id
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el

_NICE_STEPS: tuple[float, ...] = (1.0, 2.0, 2.5, 3.0, 5.0, 10.0)
_STAGE_RANK: dict[str, int] = {
    "running": 8, "validating": 7, "leased": 6, "input_required": 5,
    "queued": 4, "failed": 3, "succeeded": 2, "cancelled": 1,
}
STAGE_ABBR: dict[str, str] = {
    "00-environment": "Env", "01-transcript": "Trans", "02-requirements": "Reqs",
    "03-documentation": "Docs", "04-planning": "Plan", "05-jira": "Jira",
    "06-architecture": "Arch", "07-code": "Code", "08-testing": "Test",
    "09-deployment": "Deploy", "10-summary": "Sum", "11-feedback-loop": "Feed",
    "12-security-threat-model": "Sec", "13-compliance-checker": "GRC",
    "14-cost-estimation": "FinOps",
}


def stage_abbr(stage_id: str, fallback: str = "") -> str:
    """Return short human-readable stage abbreviation for compact chart axes."""
    return (
        STAGE_ABBR.get(stage_id)
        or STAGE_ABBR.get(normalize_stage_id(stage_id))
        or (fallback or stage_id)[:8]
    )


def int_ticks(peak: int, max_steps: int = 4) -> list[int]:
    """Return strictly increasing, deduplicated integer axis ticks from 0 to >=1 peak."""
    p = max(1, int(peak))
    cap = max(2, int(max_steps))
    if p <= 1:
        return [0, 1]
    if p == 2:
        return [0, 1, 2]
    if p <= cap:
        return list(range(0, p + 1))

    raw = p / max(1, cap - 1)
    mag = 10.0 ** math.floor(math.log10(raw))
    step = max(1, math.ceil(raw))
    for mult in _NICE_STEPS:
        cand = int(round(mult * mag))
        if cand >= raw and cand >= 1:
            step = cand
            break

    ticks: list[int] = [0]
    cur = step
    while cur < p:
        ticks.append(cur)
        cur += step
    if ticks[-1] != p:
        if len(ticks) > 1 and (p - ticks[-1]) < (step * 0.35):
            ticks[-1] = p
        else:
            ticks.append(p)
    return ticks


_int_ticks = int_ticks


def x_axis_bounds(width: int, pad_l: float = 52.0, pad_r: float = 38.0) -> tuple[float, float]:
    """Return safe (x_left, x_right) plot bounds with right padding to avoid label clipping."""
    safe_r = max(36.0, float(pad_r))
    return float(pad_l), max(float(pad_l) + 20.0, float(width) - safe_r)


def x_tick_anchor(
    idx: int, total: int, x: float, bounds: tuple[float, int]
) -> tuple[float, str]:
    """Clamp X-axis tick position and choose SVG text-anchor so right/left edges never clip."""
    pad_r, width = bounds
    safe_x = min(float(x), float(width) - 8.0)
    if total > 1 and (idx == total - 1 or safe_x > float(width) - max(36.0, pad_r)):
        return safe_x, "end"
    if total > 1 and idx == 0 and safe_x < 56.0:
        return max(safe_x, 44.0), "start"
    return safe_x, "middle"


def build_y_grid(
    bounds: tuple[float, float, int],
    peak: int,
    fmt_fn: Callable[[int], str],
    max_steps: int = 4,
) -> list[Node]:
    """Render horizontal SVG gridlines with strictly unique integer Y-axis ticks."""
    y_top, y_bot, x_end = bounds
    hi = max(1, int(peak))
    nodes: list[Node] = []
    for val in int_ticks(hi, max_steps=max_steps):
        y = y_bot - min(1.0, val / hi) * (y_bot - y_top)
        nodes.append(el("line", {"x1": "44", "y1": f"{y:.1f}", "x2": str(x_end),
                                 "y2": f"{y:.1f}", "class_": "pl-g", "opacity": ".55"}))
        nodes.append(el("text", {"x": "38", "y": f"{y + 3:.1f}", "class_": "pl-t t-num"},
                        fmt_fn(val)))
    return nodes


def build_x_grid(
    bounds: tuple[float, float, float, float],
    peak: int,
    fmt_fn: Callable[[int], str],
    width: int = 560,
) -> list[Node]:
    """Render vertical SVG gridlines with deduplicated ticks for horizontal waterfall bars."""
    x_l, x_r, y_top, y_bot = bounds
    hi = max(1, int(peak))
    ticks = int_ticks(hi, max_steps=4)
    nodes: list[Node] = []
    for idx, val in enumerate(ticks):
        x = x_l + min(1.0, val / hi) * (x_r - x_l)
        nodes.append(el("line", {"x1": f"{x:.1f}", "y1": f"{y_top:.1f}", "x2": f"{x:.1f}",
                                 "y2": f"{y_bot:.1f}", "class_": "pl-g", "opacity": ".55"}))
        tx, anchor = x_tick_anchor(idx, len(ticks), x, (36.0, width))
        nodes.append(el("text", {"x": f"{tx:.1f}", "y": f"{y_bot + 14:.1f}", "text-anchor": anchor,
                                 "fill": "var(--m)", "font-size": "9", "class_": "mono t-num"},
                        fmt_fn(val)))
    return nodes


def plot_head(
    title: str, summary: str, *, width: int = 560, extra: Mapping[str, Any] | None = None
) -> list[Node]:
    """Render standard top-left title + top-right tabular summary inside an SVG plot."""
    x_l, x_r = ("14", str(width - 14)) if width >= 900 else ("12", str(width - 12))
    t_a: dict[str, Any] = {
        "x": x_r, "y": "18", "text-anchor": "end", "fill": "var(--m)",
        "font-size": "10", "class_": "mono t-num", **(extra or {}),
    }
    return [
        el("text", {"x": x_l, "y": "18", "fill": "var(--f)", "font-size": "11.5",
                    "font-weight": "600"}, title),
        el("text", t_a, summary),
    ]


def plot_empty_state(
    message: str,
    *,
    subtitle: str = "",
    x_end: int = 548,
    y_base: float = 172.0,
) -> list[Node]:
    """Render an understated, vertically centered editorial telemetry empty frame."""
    x_l, y_top = 12.0, 34.0
    width = max(40.0, float(x_end) - x_l)
    height = max(48.0, float(y_base) - y_top)
    cx, cy = x_l + width / 2.0, y_top + height / 2.0
    nodes: list[Node] = [
        el("rect", {"x": "12", "y": "34", "width": f"{width:g}",
                    "height": f"{height:g}", "rx": "8", "class_": "pl-ef"}),
    ]
    if subtitle:
        nodes.append(el("text", {"x": f"{cx:g}", "y": f"{cy - 4.0:g}",
                                 "class_": "pl-et"}, message))
        nodes.append(el("text", {"x": f"{cx:g}", "y": f"{cy + 13.0:g}",
                                 "class_": "pl-es"}, subtitle))
    else:
        nodes.append(el("text", {"x": f"{cx:g}", "y": f"{cy + 4.0:g}",
                                 "class_": "pl-et"}, message))
    return nodes


def plot_legend(entries: Sequence[tuple[str, str]]) -> Node:
    """Render compact HTML swatch legend row above a chart card."""
    items = [
        el("span", {"class_": "rdk-lg-item"},
           el("span", {"class_": "rdk-lg-sw", "style": f"background:{color}"}), label)
        for label, color in entries
    ]
    return el("div", {"class_": "rdk-plot-legend", "aria-label": "Chart Legend"}, *items)


def adaptive_plot_card(
    key: str,
    legend_entries: Sequence[tuple[str, str]],
    strip_spec: tuple[str, str, str, bool],
    svg_markup: str,
) -> Node:
    """Render a plot card that toggles between a compact sparse strip and full SVG plot."""
    title, headline, detail, sparse = strip_spec
    strip_a: dict[str, Any] = {
        "id": f"sparse-{key}", "class_": "rdk-sparse-strip", "data-sparse-for": key,
    }
    if not sparse:
        strip_a["hidden"] = True
    wrap_a: dict[str, Any] = {"data-svg-wrap": key}
    if sparse:
        wrap_a["hidden"] = True
    strip = el(
        "div", strip_a,
        el("div", {"class_": "rdk-sparse-head"},
           el("strong", {"class_": "t-sm"}, title),
           el("span", {"class_": "mono t-xs t-num", "data-sparse-val": key}, headline)),
        el("div", {"class_": "muted t-xs", "data-sparse-detail": key}, detail),
    )
    return el(
        "article", {"class_": "panel rdk-plot-card", "data-plot": key.replace("-", "_")},
        plot_legend(legend_entries), strip, el("div", wrap_a, RawSvg(svg_markup)),
    )


def fmt_ms(ms: float) -> str:
    """Format milliseconds into compact human-readable duration."""
    val = max(0, int(round(float(ms))))
    if val < 1_000:
        return f"{val}ms"
    secs = val / 1_000.0
    if secs < 60.0:
        return f"{secs:.1f}s"
    mins, rem = divmod(int(round(secs)), 60)
    return f"{mins}m {rem:02d}s"


def fmt_tok(n: int) -> str:
    """Format token count cleanly with k/M suffixes."""
    val = max(0, int(n))
    if val >= 1_000_000:
        return f"{val / 1_000_000:.1f}M"
    return f"{val / 1_000:.1f}k" if val >= 1_000 else str(val)


def parse_finite_decimal(raw: Any) -> Decimal | None:
    """Parse finite Decimal cost; reject None, bool, blank, NaN, and Infinity."""
    if raw is None or isinstance(raw, bool):
        return None
    text = str(raw).strip()
    if not text:
        return None
    try:
        dec = Decimal(text)
    except InvalidOperation:
        return None
    return dec if dec.is_finite() else None


def dedupe_tick_indices(total: int, max_labels: int = 8) -> Sequence[int]:
    """Return evenly spaced indices including first and last tick without crowding."""
    if total <= 0:
        return ()
    if total <= max_labels:
        return tuple(range(total))
    step = max(2, math.ceil((total - 1) / max(1, max_labels - 1)))
    idxs = list(range(0, total - 1, step))
    if idxs[-1] != total - 1:
        idxs.append(total - 1)
    return tuple(idxs)


def derive_gate_rail(projection: Mapping[str, Any]) -> dict[str, Any]:
    """Derive 15-stage progress rail and G0..G4 gate statuses from raw projection fallback."""
    raw_desks = projection.get("desks")
    by_stage: dict[str, Mapping[str, Any]] = {}
    for desk in raw_desks if isinstance(raw_desks, Sequence) else ():
        if not isinstance(desk, Mapping):
            continue
        sid = normalize_stage_id(desk.get("stage"), desk.get("role"))
        prev = by_stage.get(sid)
        cur_r = _STAGE_RANK.get(str(desk.get("state") or "").strip().lower(), 0)
        prev_r = -1 if prev is None else _STAGE_RANK.get(
            str(prev.get("state") or "").strip().lower(), 0
        )
        if cur_r > prev_r:
            by_stage[sid] = desk
    pend = {str(p.get("gate_id") if isinstance(p, Mapping) else p)
            for p in (projection.get("pending_approvals") or ())}
    stages = [
        {"stage_id": s.stage_id, "short_label": s.short_label, "title": s.title, "gate": s.gate,
         "state": str(by_stage[s.stage_id].get("state", "idle")) if s.stage_id in by_stage else "idle",  # noqa: E501
         "task_id": str(by_stage[s.stage_id].get("task_id", "")) or None if s.stage_id in by_stage else None}  # noqa: E501
        for s in STAGE_META_15
    ]
    gates = [
        {"gate_id": g.gate_id, "title": g.title, "stage_id": g.stage_id,
         "status": "pending" if any(p == g.gate_id or p.startswith(f"{g.gate_id}_") for p in pend) else "locked",  # noqa: E501
         "artifact_digest": None, "decided_by": None}
        for g in CANONICAL_GATE_SPECS
    ]
    return {"stages": stages, "gates": gates}


__all__ = [
    "STAGE_ABBR",
    "_int_ticks",
    "adaptive_plot_card",
    "build_x_grid",
    "build_y_grid",
    "dedupe_tick_indices",
    "derive_gate_rail",
    "fmt_ms",
    "fmt_tok",
    "int_ticks",
    "parse_finite_decimal",
    "plot_empty_state",
    "plot_head",
    "plot_legend",
    "stage_abbr",
    "x_axis_bounds",
    "x_tick_anchor",
]
