"""Zero-dependency pure-SVG charts for Evals & Cross-Run Tracking (Layer 5, E4 / VIZ-03)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chart_utils import (
    build_y_grid,
    dedupe_tick_indices,
    fmt_ms,
    parse_finite_decimal,
    x_axis_bounds,
    x_tick_anchor,
)
from raildeck.surfaces.hub.ui.vdom import Node, el, render


def format_eval_cost(summary: Mapping[str, Any]) -> str:
    """Format honest eval cost string; never coerces `None` to `$0.00`."""
    explicit = str(summary.get("cost_display") or "").strip()
    if explicit and explicit != "$0.00":
        return explicit
    unpriced = int(summary.get("unpriced_trials", 0) or 0)
    dec = parse_finite_decimal(summary.get("total_cost_usd"))
    if dec is None:
        return f"{unpriced} unpriced" if unpriced > 0 else "unpriced"
    return f"${dec:.4f} (+{unpriced} unpriced)" if unpriced > 0 else f"${dec:.4f}"


def _head(title: str, summary: str, *, width: int = 560) -> list[Node]:
    return [
        el("text", {"x": "12", "y": "16", "fill": "var(--f)", "font-size": "11.5",
                    "font-weight": "600"}, title),
        el("text", {"x": str(width - 12), "y": "16", "text-anchor": "end", "fill": "var(--m)",
                    "font-size": "10", "class_": "mono t-num"}, summary),
    ]


def _legend(
    items: Sequence[tuple[str, str, str]], *, y: float = 34.0
) -> list[Node]:
    """Render legend cleanly in top strip (`y=34`) with clear vertical gap above `y_top=56`."""
    nodes: list[Node] = []
    x = 12.0
    for label, color, kind in items:
        if kind == "ring":
            nodes.append(el("circle", {"cx": f"{x + 4:.1f}", "cy": f"{y - 3:.1f}", "r": "3.8",
                                       "fill": "var(--c)", "stroke": color, "stroke-width": "1.6"}))
        else:
            nodes.append(el("rect", {"x": f"{x:.1f}", "y": f"{y - 7:.1f}", "width": "8",
                                     "height": "8", "rx": "2", "fill": color}))
        nodes.append(el("text", {"x": f"{x + 13:.1f}", "y": f"{y:.1f}", "fill": "var(--m)",
                                 "font-size": "9.5"}, label))
        x += 26.0 + len(label) * 5.6
    return nodes


def _empty(msg: str, *, width: int = 560, y_base: float = 172.0) -> list[Node]:
    x_end = width - 16
    return [
        el("line", {"x1": "44", "y1": f"{y_base:.1f}", "x2": str(x_end), "y2": f"{y_base:.1f}",
                    "stroke": "var(--b)", "stroke-dasharray": "4 4",
                    "vector-effect": "non-scaling-stroke"}),
        el("text", {"x": f"{(44.0 + x_end) / 2.0:.1f}", "y": f"{y_base - 44:.1f}",
                    "text-anchor": "middle", "fill": "var(--m)", "font-size": "11.5"}, msg),
    ]


def _pct_grid(y_top: float, y_bot: float, x_end: int) -> list[Node]:
    labels = ("0%", "33%", "67%", "100%")
    nodes: list[Node] = []
    for idx, lbl in enumerate(labels):
        y = y_bot - (idx / 3.0) * (y_bot - y_top)
        nodes.append(el("line", {"x1": "44", "y1": f"{y:.1f}", "x2": str(x_end),
                                 "y2": f"{y:.1f}", "class_": "pl-g"}))
        nodes.append(el("text", {"x": "38", "y": f"{y + 3:.1f}",
                                 "class_": "pl-t t-num"}, lbl))
    return nodes


def _short_id(run: Mapping[str, Any], idx: int) -> str:
    rid = str(run.get("eval_run_id") or f"run-{idx + 1}")
    return rid[-8:] if len(rid) > 10 else rid


def _trend_series(
    runs: Sequence[Mapping[str, Any]],
    key: str,
    color: str,
    geom: tuple[float, float, float, float],
) -> list[Node]:
    x_l, x_r, y_top, y_bot = geom
    n = len(runs)
    pts: list[tuple[float, float, float, str]] = []
    for i, run in enumerate(runs):
        val = run.get(key)
        if val is None:
            continue
        ratio = max(0.0, min(1.0, float(val)))
        x = x_l + (i / max(1, n - 1)) * (x_r - x_l) if n > 1 else (x_l + x_r) / 2.0
        y = y_bot - ratio * (y_bot - y_top)
        pts.append((x, y, ratio, _short_id(run, i)))
    if not pts:
        return []
    out: list[Node] = []
    if len(pts) > 1:
        seg = [f"{'M' if i == 0 else 'L'}{x:.1f},{y:.1f}" for i, (x, y, _, _) in enumerate(pts)]
        out.append(el("path", {"d": " ".join(seg), "fill": "none", "stroke": color,
                               "stroke-width": "1.8", "data-series": key}))
    for x, y, ratio, rid in pts:
        out.append(el("circle", {"cx": f"{x:.1f}", "cy": f"{y:.1f}", "r": "3.2", "fill": color,
                                 "data-series": key},
                      el("title", None, f"{rid} · {key}: {ratio * 100:.1f}%")))
    return out


def render_eval_trend_svg(
    runs: Sequence[Mapping[str, Any]],
    *,
    min_pass_rate: float | None = None,
) -> str:
    """Render cross-run pass_rate, pass@k, and pass^k trend lines with safe right padding."""
    items = [r for r in runs if isinstance(r, Mapping)]
    latest = items[-1] if items else {}
    rate = float(latest.get("pass_rate", 0.0) or 0.0) * 100.0 if items else 0.0
    summary = f"Latest {rate:.1f}% · {len(items)} runs" if items else "0 runs"
    head = _head("Quality Trend (pass_rate · pass@k · pass^k)", summary)
    leg = _legend((
        ("pass_rate", "var(--ok)", "box"),
        ("pass@k", "var(--cy)", "box"),
        ("pass^k", "var(--purple)", "box"),
    ))
    svg_a = {"id": "plot-eval-trend", "viewBox": "0 0 560 208", "role": "img",
             "aria-label": f"Eval Quality Trend: {summary}", "class_": "rdk-plot-svg"}
    if not items:
        return render(el("svg", svg_a, *head, *leg, *_empty("Awaiting first eval run")))
    y_top, y_bot = 56.0, 172.0
    x_l, x_r = x_axis_bounds(560, pad_l=52.0, pad_r=38.0)
    layers: list[Node] = [*_pct_grid(y_top, y_bot, 546)]
    if min_pass_rate is not None:
        thr = max(0.0, min(1.0, float(min_pass_rate)))
        ty = y_bot - thr * (y_bot - y_top)
        layers.append(el("line", {"x1": "44", "y1": f"{ty:.1f}", "x2": "546", "y2": f"{ty:.1f}",
                                  "stroke": "var(--wn)", "stroke-dasharray": "4 3",
                                  "data-threshold": "min_pass_rate"}))
    geom = (x_l, x_r, y_top, y_bot)
    layers.extend(_trend_series(items, "pass_rate", "var(--ok)", geom))
    layers.extend(_trend_series(items, "pass_at_k", "var(--cy)", geom))
    layers.extend(_trend_series(items, "pass_pow_k", "var(--purple)", geom))
    n = len(items)
    for i in dedupe_tick_indices(n, max_labels=7):
        x = x_l + (i / max(1, n - 1)) * (x_r - x_l) if n > 1 else (x_l + x_r) / 2.0
        tx, anchor = x_tick_anchor(i, n, x, (38.0, 560))
        layers.append(el("text", {"x": f"{tx:.1f}", "y": "192", "text-anchor": anchor,
                                  "fill": "var(--m)", "font-size": "9", "class_": "mono"},
                         _short_id(items[i], i)))
    return render(el("svg", svg_a, *head, *leg, *layers))


def _whisker_node(run: Mapping[str, Any], geom: tuple[float, float, int, int]) -> Node:
    cx, peak, idx, total = geom
    p50 = max(0.0, float(run.get("p50_ms", 0.0) or 0.0))
    p95 = max(p50, float(run.get("p95_ms", p50) or p50))
    p99 = max(p95, float(run.get("p99_ms", p95) or p95))
    y_top, y_bot = 56.0, 172.0

    def _to_y(v: float) -> float:
        return y_bot - (v / peak) * (y_bot - y_top)

    y50, y95, y99 = _to_y(p50), _to_y(p95), _to_y(p99)
    rid = _short_id(run, idx)
    tx, anchor = x_tick_anchor(idx, total, cx, (38.0, 560))
    tip = f"{rid} · p50 {fmt_ms(p50)} · p95 {fmt_ms(p95)} · p99 {fmt_ms(p99)}"
    return el(
        "g",
        {"data-eval-run": str(run.get("eval_run_id") or rid)},
        el("title", None, tip),
        el("line", {"x1": f"{cx:.1f}", "y1": f"{y99:.1f}", "x2": f"{cx:.1f}", "y2": f"{y50:.1f}",
                    "stroke": "var(--m)", "stroke-width": "1.6"}),
        el("line", {"x1": f"{cx - 7:.1f}", "y1": f"{y99:.1f}", "x2": f"{cx + 7:.1f}",
                    "y2": f"{y99:.1f}", "stroke": "var(--cr)", "stroke-width": "2"}),
        el("rect", {"x": f"{cx - 8:.1f}", "y": f"{y95:.1f}", "width": "16",
                    "height": f"{max(3.0, y50 - y95):.1f}", "rx": "2", "fill": "var(--cy)",
                    "fill-opacity": "0.65", "stroke": "var(--cy)"}),
        el("circle", {"cx": f"{cx:.1f}", "cy": f"{y50:.1f}", "r": "3", "fill": "var(--ok)"}),
        el("text", {"x": f"{tx:.1f}", "y": "192", "text-anchor": anchor, "fill": "var(--m)",
                    "font-size": "9", "class_": "mono"}, rid),
    )


def render_eval_latency_svg(
    runs: Sequence[Mapping[str, Any]],
    *,
    max_p95_ms: float | None = None,
) -> str:
    """Render p50 / p95 / p99 latency whisker bars with deduplicated ticks & safe margins."""
    items = [r for r in runs if isinstance(r, Mapping)]
    latest_p95 = float(items[-1].get("p95_ms", 0.0) or 0.0) if items else 0.0
    summary = f"Latest p95 {fmt_ms(latest_p95)}" if items else "0 runs"
    head = _head("Latency Percentiles (p50 · p95 · p99)", summary)
    leg = _legend((
        ("p50", "var(--ok)", "box"),
        ("p95 band", "var(--cy)", "box"),
        ("p99 cap", "var(--cr)", "box"),
    ))
    svg_a = {"id": "plot-eval-latency", "viewBox": "0 0 560 208", "role": "img",
             "aria-label": f"Eval Latency Percentiles: {summary}", "class_": "rdk-plot-svg"}
    if not items:
        return render(el("svg", svg_a, *head, *leg, *_empty("Awaiting latency samples")))
    peak_f = max(
        1.0,
        float(max_p95_ms or 0.0),
        max(float(r.get("p99_ms", r.get("p95_ms", 0.0)) or 0.0) for r in items),
    )
    peak_int = max(1, int(round(peak_f)))
    layers: list[Node] = [*build_y_grid((56.0, 172.0, 546), peak_int, fmt_ms)]
    if max_p95_ms is not None and max_p95_ms > 0:
        ty = 172.0 - (float(max_p95_ms) / peak_int) * (172.0 - 56.0)
        layers.append(el("line", {"x1": "44", "y1": f"{ty:.1f}", "x2": "546", "y2": f"{ty:.1f}",
                                  "stroke": "var(--cr)", "stroke-dasharray": "4 3",
                                  "data-threshold": "max_p95_ms"}))
    x_l, x_r = x_axis_bounds(560, pad_l=52.0, pad_r=38.0)
    slot = (x_r - x_l) / max(1, len(items))
    for i, run in enumerate(items):
        layers.append(_whisker_node(run, (x_l + i * slot + slot / 2.0, float(peak_int),
                                          i, len(items))))
    return render(el("svg", svg_a, *head, *leg, *layers))


def render_eval_error_cost_svg(runs: Sequence[Mapping[str, Any]]) -> str:
    """Render infra vs capability error split with deduplicated ticks, slim bars & legend."""
    items = [r for r in runs if isinstance(r, Mapping)]
    infra_tot = sum(int(r.get("infra_error_trials", 0) or 0) for r in items)
    cap_tot = sum(int(r.get("capability_error_trials", 0) or 0) for r in items)
    cost_lbl = format_eval_cost(items[-1]) if items else "unpriced"
    summary = f"Infra {infra_tot} · Cap {cap_tot} · Latest {cost_lbl}"
    head = _head("Infra vs Capability Error Split & Honest Cost", summary, width=960)
    leg = _legend((
        ("Infra Error", "var(--wn)", "box"),
        ("Capability Fail", "var(--cr)", "box"),
        ("Unpriced Cost Marker", "var(--wn)", "ring"),
    ))
    svg_a = {"id": "plot-eval-errors", "viewBox": "0 0 960 198", "role": "img",
             "aria-label": f"Eval Error Split and Honest Cost: {summary}", "class_": "rdk-plot-svg"}
    if not items:
        return render(el("svg", svg_a, *head, *leg,
                         *_empty("Awaiting eval error/cost telemetry", width=960, y_base=164.0)))
    peak = max(
        1,
        max(int(r.get("infra_error_trials", 0) or 0) + int(r.get("capability_error_trials", 0) or 0)
            for r in items),
    )
    y_top, y_bot = 56.0, 164.0
    layers: list[Node] = [*build_y_grid((y_top, y_bot, 946), peak, str)]
    x_l, x_r = x_axis_bounds(960, pad_l=52.0, pad_r=38.0)
    slot = (x_r - x_l) / max(1, len(items))
    bar_w = min(32.0, max(10.0, slot * 0.36))
    for i, run in enumerate(items):
        cx = x_l + i * slot + slot / 2.0
        bx = cx - bar_w / 2.0
        inf = max(0, int(run.get("infra_error_trials", 0) or 0))
        cap = max(0, int(run.get("capability_error_trials", 0) or 0))
        rid = _short_id(run, i)
        cost_txt = format_eval_cost(run)
        parts: list[Node] = [el("title", None, f"{rid} · infra {inf} · cap {cap} · {cost_txt}")]
        y_cur = y_bot
        if cap > 0:
            h = max(3.0, (cap / peak) * (y_bot - y_top))
            y_cur -= h
            parts.append(el("rect", {"x": f"{bx:.1f}", "y": f"{y_cur:.1f}", "width": f"{bar_w:.1f}",
                                     "height": f"{h:.1f}", "rx": "2", "fill": "var(--cr)",
                                     "data-metric": "capability_errors"}))
        if inf > 0:
            h = max(3.0, (inf / peak) * (y_bot - y_top))
            y_cur = max(y_top, y_cur - h)
            parts.append(el("rect", {"x": f"{bx:.1f}", "y": f"{y_cur:.1f}", "width": f"{bar_w:.1f}",
                                     "height": f"{h:.1f}", "rx": "2", "fill": "var(--wn)",
                                     "data-metric": "infra_errors"}))
        if int(run.get("unpriced_trials", 0) or 0) > 0 or run.get("total_cost_usd") is None:
            ring_y = max(y_top + 6.0, y_cur - 9.0) if (inf + cap) > 0 else y_bot - 12.0
            parts.append(el("circle", {"cx": f"{cx:.1f}", "cy": f"{ring_y:.1f}", "r": "4",
                                       "fill": "var(--c)", "stroke": "var(--wn)",
                                       "stroke-width": "1.6", "data-unpriced": "true"}))
        tx, anchor = x_tick_anchor(i, len(items), cx, (38.0, 960))
        parts.append(el("text", {"x": f"{tx:.1f}", "y": "182", "text-anchor": anchor,
                                 "fill": "var(--m)", "font-size": "9", "class_": "mono"}, rid))
        layers.append(el("g", {"data-eval-run": str(run.get("eval_run_id") or rid)}, *parts))
    return render(el("svg", svg_a, *head, *leg, *layers))


__all__ = [
    "format_eval_cost",
    "render_eval_error_cost_svg",
    "render_eval_latency_svg",
    "render_eval_trend_svg",
]
