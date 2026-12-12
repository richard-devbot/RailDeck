"""Zero-dependency pure-SVG telemetry plots for Raildeck OS Manager Dashboard (Layer 5)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from decimal import Decimal, InvalidOperation
from typing import Any

from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, STAGE_META_15
from raildeck.surfaces.hub.ui.studio2d import normalize_stage_id
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render

_STAGE_FILL: dict[str, str] = {
    "succeeded": "var(--ok)", "running": "var(--cy)", "leased": "var(--cy)",
    "validating": "var(--wn)", "input_required": "var(--wn)", "failed": "var(--cr)",
    "queued": "var(--b)", "cancelled": "var(--b)", "idle": "var(--b)",
}
_STAGE_STATE_RANK: dict[str, int] = {
    "running": 8, "validating": 7, "leased": 6, "input_required": 5,
    "queued": 4, "failed": 3, "succeeded": 2, "cancelled": 1,
}
_GATE_COLOR: dict[str, str] = {
    "approved": "var(--ok)", "unlocked": "var(--ok)", "pending": "var(--wn)",
    "rejected": "var(--cr)", "locked": "var(--m)",
}
_GATE_SHORT: dict[str, str] = {"G-action": "G-act"}
_STAGE_ABBR: dict[str, str] = {
    "00-environment": "Env", "01-transcript": "Trans", "02-requirements": "Reqs",
    "03-documentation": "Docs", "04-planning": "Plan", "05-jira": "Jira",
    "06-architecture": "Arch", "07-code": "Code", "08-testing": "Test",
    "09-deployment": "Deploy", "10-summary": "Sum", "11-feedback-loop": "Feed",
    "12-security-threat-model": "Sec", "13-compliance-checker": "GRC",
    "14-cost-estimation": "FinOps",
}
_TREND_METRICS: tuple[tuple[str, str], ...] = (
    ("first_pass", "var(--ok)"), ("content_retries", "var(--wn)"),
    ("infra_retries", "var(--purple)"), ("guardrail_blocks", "var(--cr)"),
)


def _stage_abbr(stage_id: str, fallback: str = "") -> str:
    return _STAGE_ABBR.get(stage_id) or _STAGE_ABBR.get(normalize_stage_id(stage_id)) or (fallback or stage_id)[:8]  # noqa: E501


def _fmt_ms(ms: int) -> str:
    val = max(0, int(ms))
    if val < 1_000:
        return f"{val}ms"
    secs = val / 1_000.0
    if secs < 60.0:
        return f"{secs:.1f}s"
    mins, rem = divmod(int(round(secs)), 60)
    return f"{mins}m {rem:02d}s"


def _fmt_tok(n: int) -> str:
    val = max(0, int(n))
    return f"{val / 1_000_000:.1f}M" if val >= 1_000_000 else (f"{val / 1_000:.1f}k" if val >= 1_000 else str(val))  # noqa: E501


def _parse_finite_decimal(raw: Any) -> Decimal | None:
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


def _honest_burn_badge(token_burn: Mapping[str, Any]) -> str:
    unpriced = int(token_burn.get("unpriced_count", 0) or 0)
    dec = _parse_finite_decimal(token_burn.get("priced_cost_usd"))
    if dec is None:
        return f"{unpriced} unpriced" if unpriced > 0 else "unpriced"
    return f"${dec:.4f} (+{unpriced} unpriced)" if unpriced > 0 else f"${dec:.4f}"


def _plot_head(
    title: str, summary: str, *, width: int = 560, extra: Mapping[str, Any] | None = None
) -> list[Node]:
    x_l, x_r = ("16", str(width - 16)) if width >= 900 else ("12", str(width - 14))
    t_a: dict[str, Any] = {"x": x_r, "y": "18", "text-anchor": "end", "fill": "var(--m)",
                           "font-size": "10", "class_": "mono t-num", **(extra or {})}
    return [el("text", {"x": x_l, "y": "18", "fill": "var(--f)", "font-size": "11.5",
                        "font-weight": "600"}, title), el("text", t_a, summary)]


def _grid_lines(bounds: tuple[float, float, int], max_val: float, fmt_fn: Any) -> list[Node]:
    y_top, y_bot, x_end = bounds
    nodes: list[Node] = []
    for step in range(4):
        frac = step / 3.0
        y = y_bot - frac * (y_bot - y_top)
        nodes.append(el("line", {"x1": "44", "y1": f"{y:.1f}", "x2": str(x_end), "y2": f"{y:.1f}", "class_": "pl-g"}))  # noqa: E501
        nodes.append(el("text", {"x": "38", "y": f"{y + 3:.1f}", "class_": "pl-t t-num"}, fmt_fn(int(round(max_val * frac)))))  # noqa: E501
    return nodes


def _empty_state(message: str, *, x_end: int = 546, y_base: float = 154.0) -> list[Node]:
    return [
        el("line", {"x1": "44", "y1": f"{y_base:.1f}", "x2": str(x_end), "y2": f"{y_base:.1f}",
                    "stroke": "var(--b)", "stroke-dasharray": "4 4", "vector-effect": "non-scaling-stroke"}),  # noqa: E501
        el("text", {"x": f"{(44.0 + x_end) / 2.0:.1f}", "y": f"{y_base - 36:.1f}",
                    "text-anchor": "middle", "fill": "var(--m)", "font-size": "11.5"}, message),
    ]


def _normalize_gate_lock(status: str) -> str:
    low = status.strip().lower()
    if low in {"approved", "unlocked"}:
        return "unlocked"
    return low if low in {"pending", "rejected"} else "locked"


def _rail_stage_node(meta: Any, entry: Mapping[str, Any], cx: float) -> Node:
    state = str(entry.get("state") or "idle").lower()
    task_id = str(entry.get("task_id") or "")
    fill = _STAGE_FILL.get(state, "var(--b)")
    g_a: dict[str, Any] = {
        "class_": "rail-stage-node", "tabindex": "0",
        "data-stage": meta.stage_id, "data-state": state,
    }
    if task_id:
        g_a["data-task-id"] = task_id
    tip = f"{meta.short_label} ({meta.title}) — {state}" + (f" · {task_id}" if task_id else "")
    return el(
        "g", g_a, el("title", None, tip),
        el("rect", {"x": f"{cx - 18:.1f}", "y": "28", "width": "36", "height": "16",
                    "rx": "6", "class_": "rs-r", "stroke": fill}),
        el("circle", {"cx": f"{cx - 9:.1f}", "cy": "36", "r": "3", "fill": fill}),
        el("text", {"x": f"{cx + 3:.1f}", "y": "39.5", "class_": "rs-n t-num"}, f"{meta.order:02d}"),  # noqa: E501
        el("text", {"x": f"{cx:.1f}", "y": "57", "class_": "rs-l"},
           _stage_abbr(meta.stage_id, meta.short_label)),
    )


def _rail_gate_node(spec: Any, entry: Mapping[str, Any], gx: float) -> Node:
    status = str(entry.get("status") or "locked").lower()
    lock_state = _normalize_gate_lock(status)
    color = _GATE_COLOR.get(status, "var(--m)")
    decided_by = str(entry.get("decided_by") or "")
    tip = f"Gate {spec.gate_id} ({spec.title}): {status}" + (f" by {decided_by}" if decided_by else "")  # noqa: E501
    pts = f"{gx:.1f},6 {gx + 7:.1f},13 {gx:.1f},20 {gx - 7:.1f},13"
    g_a = {
        "class_": f"gate-milestone gate-lock-glyph gate-{lock_state}",
        "data-gate-id": spec.gate_id, "data-gate-status": status,
        "data-gate-lock": lock_state, "data-open-os-drawer": "decisions", "tabindex": "0",
    }
    return el(
        "g", g_a, el("title", None, tip),
        el("polygon", {"points": pts, "fill": "var(--c)", "stroke": color, "stroke-width": "1.6"}),
        el("text", {"x": f"{gx + 10:.1f}", "y": "16", "fill": color, "font-size": "9",
                    "font-weight": "700", "class_": "mono"},
           _GATE_SHORT.get(spec.gate_id, spec.gate_id)),
    )


def render_run_progress_rail_svg(gate_rail: Mapping[str, Any]) -> str:
    """Render Plot 4: compact 68px 15-stage progress rail with clickable G0..G4 gate diamonds."""
    raw_st, raw_g = gate_rail.get("stages"), gate_rail.get("gates")
    by_sid = {
        str(s.get("stage_id")): s for s in (raw_st if isinstance(raw_st, Sequence) else ())
        if isinstance(s, Mapping) and s.get("stage_id")
    }
    by_gid = {
        str(g.get("gate_id")): g for g in (raw_g if isinstance(raw_g, Sequence) else ())
        if isinstance(g, Mapping) and g.get("gate_id")
    }
    step = (926.0 - 34.0) / max(1, len(STAGE_META_15) - 1)
    xs = {m.stage_id: 34.0 + i * step for i, m in enumerate(STAGE_META_15)}
    track = el("line", {"x1": "34", "y1": "36", "x2": "926", "y2": "36", "stroke": "var(--b)",
                        "stroke-width": "2", "vector-effect": "non-scaling-stroke"})
    stages = [_rail_stage_node(m, by_sid.get(m.stage_id, {}), xs[m.stage_id]) for m in STAGE_META_15]  # noqa: E501
    gates = [_rail_gate_node(sp, by_gid.get(sp.gate_id, {}), xs.get(sp.stage_id, 34.0)) for sp in CANONICAL_GATE_SPECS]  # noqa: E501
    svg = el(
        "svg",
        {"id": "plot-gate-rail", "viewBox": "0 0 960 68", "role": "img",
         "aria-label": "Run Progress and Gate Readiness Timeline", "class_": "rdk-plot-svg"},
        track, *stages, el("g", {"id": "humans-at-gates", "aria-label": "Humans at the Gates"}, *gates),  # noqa: E501
    )
    return render(svg)


def _velocity_bar(item: Mapping[str, Any], geom: tuple[float, float, int]) -> Node:
    cx, bar_w, peak = geom
    sid = str(item.get("stage_id") or "")
    lbl = _stage_abbr(sid, str(item.get("label") or ""))
    ex, wt = max(0, int(item.get("agent_exec_ms", 0) or 0)), max(0, int(item.get("human_wait_ms", 0) or 0))  # noqa: E501
    bx, y_top, y_bot, height = cx - bar_w / 2.0, 34.0, 154.0, 120.0
    ex_h, wt_h = (ex / peak) * height, (wt / peak) * height
    segs: list[Node] = [el("title", None, f"{lbl}: Exec {_fmt_ms(ex)}, Human Wait {_fmt_ms(wt)}")]
    if ex > 0:
        eh = max(2.0, ex_h)
        segs.append(el("rect", {"x": f"{bx:.1f}", "y": f"{y_bot - eh:.1f}", "width": f"{bar_w:.1f}",
                                "height": f"{eh:.1f}", "rx": "2", "fill": "var(--cy)"}))
    if wt > 0:
        wh = max(2.0, wt_h)
        wy = max(y_top, y_bot - max(2.0, ex_h) - 2.0 - wh) if ex > 0 else y_bot - wh
        segs.append(el("rect", {"x": f"{bx:.1f}", "y": f"{wy:.1f}", "width": f"{bar_w:.1f}",
                                "height": f"{wh:.1f}", "rx": "2", "fill": "var(--wn)"}))
    segs.append(el("text", {"x": f"{cx:.1f}", "y": "172", "text-anchor": "middle",
                            "fill": "var(--m)", "font-size": "9", "class_": "mono"}, lbl))
    return el("g", {"data-stage": sid, "data-exec-ms": str(ex), "data-wait-ms": str(wt)}, *segs)


def render_stage_velocity_svg(stage_velocity: Sequence[Mapping[str, Any]]) -> str:
    """Render Plot 1: stacked Agent Exec (--cy) vs Human Wait (--wn) stage velocity bars."""
    items = [dict(s) for s in stage_velocity if isinstance(s, Mapping)]
    tot_ex = sum(int(s.get("agent_exec_ms", 0) or 0) for s in items)
    tot_wt = sum(int(s.get("human_wait_ms", 0) or 0) for s in items)
    summary = f"Exec {_fmt_ms(tot_ex)} · Human Wait {_fmt_ms(tot_wt)}"
    head = _plot_head("Stage Velocity", summary)
    svg_a = {"id": "plot-stage-velocity", "viewBox": "0 0 560 190", "role": "img",
             "aria-label": f"Pipeline Stage Velocity: {summary}", "class_": "rdk-plot-svg"}
    if not items or (tot_ex + tot_wt) == 0:
        return render(el("svg", svg_a, *head, *_empty_state("Awaiting first stage attempt")))
    peak = max(1, max(int(s.get("agent_exec_ms", 0) or 0) + int(s.get("human_wait_ms", 0) or 0) for s in items))  # noqa: E501
    slot = (546.0 - 52.0) / max(1, len(items))
    bar_w = min(36.0, max(10.0, slot * 0.56))
    bars = [_velocity_bar(it, (52.0 + i * slot + slot / 2.0, bar_w, peak)) for i, it in enumerate(items)]  # noqa: E501
    return render(el("svg", svg_a, *head, *_grid_lines((34.0, 154.0, 546), float(peak), _fmt_ms), *bars))  # noqa: E501


def _burn_point_node(x: float, yt: float, pt: Mapping[str, Any]) -> Node:
    dec = None if bool(pt.get("unpriced")) else _parse_finite_decimal(pt.get("cost_usd"))
    is_unpriced = dec is None
    seq = int(pt.get("seq", 0) or 0)
    cost_lbl = "unpriced" if dec is None else f"${dec:.4f}"
    tip = f"#{seq} · {int(pt.get('cumulative_tokens', 0)):,} cumulative tok · {cost_lbl}"
    c_a = (
        {"cx": f"{x:.1f}", "cy": f"{yt:.1f}", "r": "4.2", "fill": "var(--c)",
         "stroke": "var(--wn)", "stroke-width": "1.6", "data-unpriced": "true", "data-seq": str(seq)}  # noqa: E501
        if is_unpriced
        else {"cx": f"{x:.1f}", "cy": f"{yt:.1f}", "r": "3", "fill": "var(--cy)",
              "data-priced": "true", "data-seq": str(seq)}
    )
    return el("circle", c_a, el("title", None, tip))


def render_token_burn_svg(token_burn: Mapping[str, Any]) -> str:
    """Render Plot 2: cumulative token area (--cy), output line (--purple) & unpriced rings."""
    raw_pts = token_burn.get("points")
    points = [p for p in raw_pts if isinstance(p, Mapping)] if isinstance(raw_pts, Sequence) else []
    badge = _honest_burn_badge(token_burn)
    tot_tok = int(token_burn.get("total_tokens", 0) or 0) or (
        int(points[-1].get("cumulative_tokens", 0) or 0) if points else 0
    )
    head = _plot_head("Token & Honest Cost Burn", f"{_fmt_tok(tot_tok)} tok · {badge}",
                      extra={"data-honest-cost": badge})
    svg_a = {"id": "plot-token-burn", "viewBox": "0 0 560 190", "role": "img",
             "aria-label": f"Token and Honest Cost Burn: {badge}", "class_": "rdk-plot-svg"}
    if not points:
        return render(el("svg", svg_a, *head, *_empty_state("Awaiting first token usage")))
    ceiling = token_burn.get("budget_ceiling")
    max_cfg = int(ceiling.get("max_tokens") or 0) if isinstance(ceiling, Mapping) else 0
    peak = max(1, max_cfg, max(int(p.get("cumulative_tokens", 0) or 0) for p in points))
    y_bot, span_y, x_l, x_r, n = 154.0, 120.0, 48.0, 542.0, len(points)
    coords = [
        (x_l + (i / max(1, n - 1)) * (x_r - x_l) if n > 1 else (x_l + x_r) / 2.0,
         y_bot - (int(p.get("cumulative_tokens", 0) or 0) / peak) * span_y,
         y_bot - (int(p.get("cumulative_output_tokens", 0) or 0) / peak) * span_y, p)
        for i, p in enumerate(points)
    ]
    line_d = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{yt:.1f}" for i, (x, yt, _, _) in enumerate(coords))  # noqa: E501
    area_d = f"{line_d} L{coords[-1][0]:.1f},{y_bot:.1f} L{coords[0][0]:.1f},{y_bot:.1f} Z"
    out_d = " ".join(f"{'M' if i == 0 else 'L'}{x:.1f},{yo:.1f}" for i, (x, _, yo, _) in enumerate(coords))  # noqa: E501
    defs = el("defs", None, el(
        "linearGradient", {"id": "rdk-burn-grad", "x1": "0", "y1": "0", "x2": "0", "y2": "1"},
        el("stop", {"offset": "0%", "stop-color": "var(--cy)", "stop-opacity": "0.20"}),
        el("stop", {"offset": "100%", "stop-color": "var(--cy)", "stop-opacity": "0"}),
    ))
    layers: list[Node] = [
        defs, *_grid_lines((34.0, y_bot, 546), float(peak), _fmt_tok),
        el("path", {"d": area_d, "fill": "url(#rdk-burn-grad)"}),
        el("path", {"d": line_d, "fill": "none", "stroke": "var(--cy)", "stroke-width": "1.6"}),
        el("path", {"d": out_d, "fill": "none", "stroke": "var(--purple)",
                    "stroke-width": "1.25", "stroke-dasharray": "4 3"}),
    ]
    if max_cfg > 0:
        cy = y_bot - (max_cfg / peak) * span_y
        layers.append(el("line", {"x1": f"{x_l:.1f}", "y1": f"{cy:.1f}", "x2": f"{x_r:.1f}",
                                  "y2": f"{cy:.1f}", "stroke": "var(--cr)",
                                  "stroke-dasharray": "4 3", "vector-effect": "non-scaling-stroke"}))  # noqa: E501
    layers.extend(_burn_point_node(x, yt, pt) for x, yt, _, pt in coords)
    return render(el("svg", svg_a, *head, *layers))


def _trend_column(st: Mapping[str, Any], geom: tuple[float, float, int]) -> Node:
    cx, bar_w, peak = geom
    sid = str(st.get("stage_id") or "")
    lbl = _stage_abbr(sid, str(st.get("label") or ""))
    bx, cur_y = cx - bar_w / 2.0, 150.0
    tip = (
        f"{lbl}: {int(st.get('first_pass', 0))} pass, {int(st.get('content_retries', 0))} content "
        f"retries, {int(st.get('infra_retries', 0))} infra retries, "
        f"{int(st.get('guardrail_blocks', 0))} blocks"
    )
    pieces: list[Node] = [el("title", None, tip)]
    for key, fill in _TREND_METRICS:
        cnt = max(0, int(st.get(key, 0) or 0))
        if cnt <= 0:
            continue
        h = max(3.0, (cnt / peak) * 116.0)
        cur_y = max(34.0, cur_y - h)
        pieces.append(el("rect", {"x": f"{bx:.1f}", "y": f"{cur_y:.1f}", "width": f"{bar_w:.1f}",
                                  "height": f"{h:.1f}", "rx": "2", "fill": fill,
                                  "data-metric": key}))
    pieces.append(el("text", {"x": f"{cx:.1f}", "y": "168", "text-anchor": "middle",
                              "fill": "var(--m)", "font-size": "9.5", "class_": "mono"}, lbl))
    return el("g", {"data-stage": sid}, *pieces)


def render_validation_trend_svg(validation_trend: Mapping[str, Any]) -> str:
    """Render Plot 3: full-width 960x185 First-Pass, Content/Infra Retries & Guardrail Blocks."""
    raw_st = validation_trend.get("stages")
    stages = [s for s in raw_st if isinstance(s, Mapping)] if isinstance(raw_st, Sequence) else []
    rate = float(validation_trend.get("first_pass_rate_pct", 0.0) or 0.0)
    retries, blocks = int(validation_trend.get("total_retries", 0) or 0), int(validation_trend.get("total_blocks", 0) or 0)  # noqa: E501
    headline = (
        f"First-Pass Rate {rate:.0f}% · {retries} {'Retry' if retries == 1 else 'Retries'}"
        f" · {blocks} Guardrail {'Block' if blocks == 1 else 'Blocks'}"
    )
    head = _plot_head("Validation & Guardrail Trend", headline, width=960)
    svg_a = {"id": "plot-validation-trend", "viewBox": "0 0 960 185", "role": "img",
             "aria-label": f"Validation and Guardrail Trend: {headline}", "class_": "rdk-plot-svg"}
    totals = [sum(int(s.get(k, 0) or 0) for k, _ in _TREND_METRICS) for s in stages]
    if not stages or max(totals, default=0) == 0:
        return render(el("svg", svg_a, *head, *_empty_state("Awaiting first validation commit", x_end=944, y_base=150.0)))  # noqa: E501
    peak = max(1, max(totals))
    slot = (944.0 - 52.0) / max(1, len(stages))
    bar_w = min(46.0, max(14.0, slot * 0.42))
    cols = [_trend_column(s, (52.0 + i * slot + slot / 2.0, bar_w, peak)) for i, s in enumerate(stages)]  # noqa: E501
    return render(el("svg", svg_a, *head, *_grid_lines((34.0, 150.0, 944), float(peak), str), *cols))  # noqa: E501


def _derive_gate_rail_from_projection(projection: Mapping[str, Any]) -> dict[str, Any]:
    raw_desks = projection.get("desks")
    by_stage: dict[str, Mapping[str, Any]] = {}
    for desk in raw_desks if isinstance(raw_desks, Sequence) else ():
        if not isinstance(desk, Mapping):
            continue
        sid = normalize_stage_id(desk.get("stage"), desk.get("role"))
        prev = by_stage.get(sid)
        cur_r = _STAGE_STATE_RANK.get(str(desk.get("state") or "").strip().lower(), 0)
        prev_r = -1 if prev is None else _STAGE_STATE_RANK.get(str(prev.get("state") or "").strip().lower(), 0)  # noqa: E501
        if cur_r > prev_r:
            by_stage[sid] = desk
    pend_raw = projection.get("pending_approvals")
    pend_ids = {
        str(p.get("gate_id") if isinstance(p, Mapping) else p)
        for p in (pend_raw if isinstance(pend_raw, Sequence) else ())
    }
    stages = [
        {"stage_id": s.stage_id, "short_label": s.short_label, "title": s.title, "gate": s.gate,
         "state": str(by_stage[s.stage_id].get("state", "idle")) if s.stage_id in by_stage else "idle",  # noqa: E501
         "task_id": str(by_stage[s.stage_id].get("task_id", "")) or None if s.stage_id in by_stage else None}  # noqa: E501
        for s in STAGE_META_15
    ]
    gates = [
        {"gate_id": g.gate_id, "title": g.title, "stage_id": g.stage_id,
         "status": "pending" if any(p == g.gate_id or p.startswith(f"{g.gate_id}_") for p in pend_ids) else "locked",  # noqa: E501
         "artifact_digest": None, "decided_by": None}
        for g in CANONICAL_GATE_SPECS
    ]
    return {"stages": stages, "gates": gates}


def render_all_dashboard_plots(os_summary: Mapping[str, Any], projection: Mapping[str, Any]) -> str:
    """Render all 4 calm pure-SVG plots with automatic `projection` fallback for unit tests."""
    raw_charts = os_summary.get("charts") if isinstance(os_summary, Mapping) else None
    charts = raw_charts if isinstance(raw_charts, Mapping) else {}
    gate_rail = charts.get("gate_rail")
    if not isinstance(gate_rail, Mapping):
        gate_rail = _derive_gate_rail_from_projection(projection)
    vel, burn, trend = charts.get("stage_velocity"), charts.get("token_burn"), charts.get("validation_trend")  # noqa: E501
    p4 = el("article", {"class_": "panel rdk-plot-card", "data-plot": "gate_rail"},
            RawSvg(render_run_progress_rail_svg(gate_rail)))
    p1 = el("article", {"class_": "panel rdk-plot-card", "data-plot": "stage_velocity"},
            RawSvg(render_stage_velocity_svg(vel if isinstance(vel, Sequence) else [])))
    p2 = el("article", {"class_": "panel rdk-plot-card", "data-plot": "token_burn"},
            RawSvg(render_token_burn_svg(burn if isinstance(burn, Mapping) else {})))
    p3 = el("article", {"class_": "panel rdk-plot-card", "data-plot": "validation_trend"},
            RawSvg(render_validation_trend_svg(trend if isinstance(trend, Mapping) else {})))
    return render(el(
        "section",
        {"id": "rdk-dashboard-plots", "class_": "rdk-plots-layout", "aria-label": "Telemetry Plots"},  # noqa: E501
        p4, el("div", {"class_": "sub-grid rdk-plots-two"}, p1, p2), p3,
    ))


__all__ = [
    "render_all_dashboard_plots", "render_run_progress_rail_svg",
    "render_stage_velocity_svg", "render_token_burn_svg", "render_validation_trend_svg",
]
