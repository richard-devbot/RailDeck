"""Zero-dependency pure-SVG telemetry plots for Raildeck OS Manager Dashboard (Layer 5)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chart_utils import (
    adaptive_plot_card,
    build_x_grid,
    build_y_grid,
    derive_gate_rail,
    fmt_ms,
    fmt_tok,
    parse_finite_decimal,
    plot_empty_state,
    plot_head,
    stage_abbr,
    x_tick_anchor,
)
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, STAGE_META_15
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render

_parse_finite_decimal = parse_finite_decimal
_derive_gate_rail_from_projection = derive_gate_rail
_STAGE_FILL: dict[str, str] = {
    "succeeded": "var(--ok)", "running": "var(--cy)", "leased": "var(--cy)",
    "validating": "var(--wn)", "input_required": "var(--wn)", "failed": "var(--cr)",
    "queued": "var(--b)", "cancelled": "var(--b)", "idle": "var(--b)",
}
_GATE_COLOR: dict[str, str] = {
    "approved": "var(--ok)", "unlocked": "var(--ok)", "pending": "var(--wn)",
    "rejected": "var(--cr)", "locked": "var(--m)",
}
_TREND_METRICS: tuple[tuple[str, str], ...] = (
    ("first_pass", "var(--ok)"), ("content_retries", "var(--wn)"),
    ("infra_retries", "var(--purple)"), ("guardrail_blocks", "var(--cr)"),
)
_VEL_LEGEND = (("Agent Exec", "var(--cy)"), ("Human Wait", "var(--wn)"))
_BURN_LEGEND = (("Total", "var(--cy)"), ("Output", "var(--purple)"),
                ("Unpriced", "var(--wn)"), ("Ceiling", "var(--cr)"))
_TREND_LEGEND = (("First-Pass", "var(--ok)"), ("Content Retry", "var(--wn)"),
                 ("Infra Retry", "var(--purple)"), ("Guardrail Block", "var(--cr)"))


def _honest_burn_badge(token_burn: Mapping[str, Any]) -> str:
    unpriced = int(token_burn.get("unpriced_count", 0) or 0)
    dec = _parse_finite_decimal(token_burn.get("priced_cost_usd"))
    if dec is None:
        return f"{unpriced} unpriced" if unpriced > 0 else "unpriced"
    return f"${dec:.4f} (+{unpriced} unpriced)" if unpriced > 0 else f"${dec:.4f}"


def _n(val: float) -> str:
    return f"{round(val, 1):g}"


def _rail_stage_node(meta: Any, entry: Mapping[str, Any], cx: float) -> Node:
    state = str(entry.get("state") or "idle").lower()
    tid = str(entry.get("task_id") or "")
    fill = _STAGE_FILL.get(state, "var(--b)")
    attrs: dict[str, Any] = {
        "class_": "rail-stage-node", "tabindex": "0",
        "data-stage": meta.stage_id, "data-stage-id": meta.stage_id, "data-state": state,
    }
    if tid:
        attrs["data-task-id"] = tid
    return el(
        "g", attrs, el("title", None, f"{meta.short_label} — {state}"),
        el("rect", {"x": _n(cx - 21), "y": "39", "width": "42", "height": "22",
                    "rx": "6", "class_": "rs-r", "stroke": fill}),
        el("circle", {"cx": _n(cx - 10), "cy": "50", "r": "3", "fill": fill}),
        el("text", {"x": _n(cx + 4.5), "y": "53.3", "class_": "rs-n"}, f"{meta.order:02d}"),
        el("text", {"x": _n(cx), "y": "76.5", "class_": "rs-l"},
           stage_abbr(meta.stage_id, meta.short_label)),
    )


def _rail_gate_node(spec: Any, entry: Mapping[str, Any], gx: float) -> Node:
    status = str(entry.get("status") or "locked").strip().lower()
    lock = "unlocked" if status in {"approved", "unlocked"} else (
        status if status in {"pending", "rejected"} else "locked"
    )
    color = _GATE_COLOR.get(status, "var(--m)")
    who = str(entry.get("decided_by") or "")
    tip = f"{spec.gate_id} ({spec.title}): {status}" + (f" by {who}" if who else "")
    pts = f"{_n(gx)},8.5 {_n(gx + 6.5)},15 {_n(gx)},21.5 {_n(gx - 6.5)},15"
    g_a = {
        "class_": f"gate-milestone gate-lock-glyph gate-{lock}", "data-gate-id": spec.gate_id,
        "data-gate-status": status, "data-gate-lock": lock,
        "data-open-os-drawer": "decisions", "tabindex": "0",
    }
    short_gid = "G-act" if spec.gate_id == "G-action" else spec.gate_id
    return el(
        "g", g_a, el("title", None, tip),
        el("line", {"x1": _n(gx), "y1": "22", "x2": _n(gx), "y2": "39",
                    "class_": "gm-t", "stroke": color}),
        el("polygon", {"points": pts, "class_": "gm-d", "stroke": color}),
        el("text", {"x": _n(gx + 10), "y": "18.2", "fill": color, "class_": "gm-l"}, short_gid),
    )


def render_run_progress_rail_svg(gate_rail: Mapping[str, Any]) -> str:
    """Render Plot 4: architectural 88px 15-stage progress rail with anchored G0..G4 gates."""
    raw_st, raw_g = gate_rail.get("stages"), gate_rail.get("gates")
    by_sid = {str(s["stage_id"]): s for s in (raw_st if isinstance(raw_st, Sequence) else ())
              if isinstance(s, Mapping) and s.get("stage_id")}
    by_gid = {str(g["gate_id"]): g for g in (raw_g if isinstance(raw_g, Sequence) else ())
              if isinstance(g, Mapping) and g.get("gate_id")}
    step = (924.0 - 36.0) / max(1, len(STAGE_META_15) - 1)
    xs = {m.stage_id: 36.0 + i * step for i, m in enumerate(STAGE_META_15)}
    track = el("line", {"x1": "36", "y1": "50", "x2": "924", "y2": "50",
                        "stroke": "var(--line-default)", "stroke-width": "1.5",
                        "vector-effect": "non-scaling-stroke"})
    stages = [_rail_stage_node(m, by_sid.get(m.stage_id, {}), xs[m.stage_id])
              for m in STAGE_META_15]
    gates = [_rail_gate_node(sp, by_gid.get(sp.gate_id, {}), xs.get(sp.stage_id, 36.0))
             for sp in CANONICAL_GATE_SPECS]
    return render(el(
        "svg",
        {"id": "plot-gate-rail", "viewBox": "0 0 960 88", "role": "img",
         "aria-label": "Run Progress and Gate Readiness Timeline", "class_": "rdk-plot-svg"},
        track, *stages, el("g", {"id": "humans-at-gates", "aria-label": "Humans at the Gates"},
                           *gates),
    ))


def _waterfall_row(
    item: Mapping[str, Any], geom: tuple[float, float, int], *, compact: bool = False
) -> Node:
    row_y, bar_h, peak = geom
    sid = str(item.get("stage_id") or "")
    lbl = stage_abbr(sid, str(item.get("label") or ""))
    tick_lbl = sid[:2] if compact and len(sid) >= 2 and sid[:2].isdigit() else lbl
    ex = max(0, int(item.get("agent_exec_ms", 0) or 0))
    wt = max(0, int(item.get("human_wait_ms", 0) or 0))
    x_l, span_x, by = 68.0, 412.0, row_y - bar_h / 2.0
    segs: list[Node] = [
        el("title", None, f"{lbl}: Exec {fmt_ms(ex)}, Wait {fmt_ms(wt)}"),
        el("text", {"x": "60", "y": _n(row_y + 3.4), "text-anchor": "end",
                    "fill": "var(--f2)", "font-size": "10", "class_": "mono"}, tick_lbl),
        el("rect", {"x": "68", "y": _n(by), "width": "412", "height": _n(bar_h),
                    "rx": "4", "fill": "var(--c2)"}),
    ]
    cur_x = x_l
    if ex > 0:
        ew = max(6.0, min(span_x, (ex / peak) * span_x))
        segs.append(el("rect", {"x": _n(cur_x), "y": _n(by), "width": _n(ew),
                                "height": _n(bar_h), "rx": "4", "fill": "var(--cy)"}))
        cur_x += ew + 2.0
    if wt > 0:
        rem_x = max(0.0, x_l + span_x - cur_x)
        if rem_x > 1.0:
            ww = max(min(6.0, rem_x), min(rem_x, (wt / peak) * span_x))
            segs.append(el("rect", {"x": _n(cur_x), "y": _n(by), "width": _n(ww),
                                    "height": _n(bar_h), "rx": "4", "fill": "var(--wn)"}))
    segs.append(el("text", {"x": "548", "y": _n(row_y + 3.4), "text-anchor": "end",
                            "fill": "var(--m)", "font-size": "9.5", "class_": "mono t-num"},
                   fmt_ms(ex + wt)))
    return el("g", {"data-stage": sid, "data-exec-ms": str(ex), "data-wait-ms": str(wt)}, *segs)


def render_stage_velocity_svg(stage_velocity: Sequence[Mapping[str, Any]]) -> str:
    """Render Plot 1: crisp Horizontal Stage Velocity Waterfall (Exec --cy + Wait --wn)."""
    items = [dict(s) for s in stage_velocity if isinstance(s, Mapping)]
    tot_ex = sum(int(s.get("agent_exec_ms", 0) or 0) for s in items)
    tot_wt = sum(int(s.get("human_wait_ms", 0) or 0) for s in items)
    summary = f"Exec {fmt_ms(tot_ex)} · Human Wait {fmt_ms(tot_wt)}"
    head = plot_head("Stage Velocity", summary)
    vb_h = 190 if len(items) <= 6 else min(306, 58 + len(items) * 16)
    svg_a = {"id": "plot-stage-velocity", "viewBox": f"0 0 560 {vb_h}", "role": "img",
             "aria-label": f"Pipeline Stage Velocity: {summary}", "class_": "rdk-plot-svg",
             "data-layout": "horizontal-waterfall"}
    if not items or (tot_ex + tot_wt) == 0:
        return render(el("svg", svg_a, *head, *plot_empty_state(
            "Awaiting first stage attempt",
            subtitle="Execution and wait pills appear once stage tasks run")))
    peak = max(1, max(int(s.get("agent_exec_ms", 0) or 0) + int(s.get("human_wait_ms", 0) or 0)
                      for s in items))
    y_top, y_bot = 36.0, float(vb_h - 26)
    row_h = min(30.0, (y_bot - y_top) / max(1, len(items)))
    start_y = y_top + max(0.0, (y_bot - y_top - row_h * len(items)) / 2.0)
    bar_h = min(10.0, max(7.5, row_h * 0.46))
    grid = build_x_grid((68.0, 480.0, y_top, y_bot), peak, fmt_ms, width=560)
    rows = [_waterfall_row(it, (start_y + i * row_h + row_h / 2.0, bar_h, peak),
                           compact=len(items) > 8) for i, it in enumerate(items)]
    return render(el("svg", svg_a, *head, *grid, *rows))


def _burn_point_node(x: float, yt: float, pt: Mapping[str, Any]) -> Node:
    dec = None if bool(pt.get("unpriced")) else _parse_finite_decimal(pt.get("cost_usd"))
    seq = int(pt.get("seq", 0) or 0)
    tip = (f"#{seq} · {int(pt.get('cumulative_tokens', 0)):,} cumulative tok · "
           f"{'unpriced' if dec is None else f'${dec:.4f}'}")
    c_a = (
        {"cx": _n(x), "cy": _n(yt), "r": "4.2", "fill": "var(--c)", "stroke": "var(--wn)",
         "stroke-width": "1.8", "data-unpriced": "true", "data-seq": str(seq)}
        if dec is None
        else {"cx": _n(x), "cy": _n(yt), "r": "3.2", "fill": "var(--cy)", "stroke": "var(--c)",
              "stroke-width": "1.2", "data-priced": "true", "data-seq": str(seq)}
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
    head = plot_head("Token & Honest Cost Burn", f"{fmt_tok(tot_tok)} tok · {badge}",
                     extra={"data-honest-cost": badge})
    svg_a = {"id": "plot-token-burn", "viewBox": "0 0 560 190", "role": "img",
             "aria-label": f"Token and Honest Cost Burn: {badge}", "class_": "rdk-plot-svg"}
    if not points:
        return render(el("svg", svg_a, *head, *plot_empty_state(
            "Awaiting first token usage",
            subtitle="Unpriced runs remain honestly unpriced until metered")))
    ceiling = token_burn.get("budget_ceiling")
    max_cfg = int(ceiling.get("max_tokens") or 0) if isinstance(ceiling, Mapping) else 0
    peak = max(1, max_cfg, max(int(p.get("cumulative_tokens", 0) or 0) for p in points))
    y_bot, span_y, x_l, x_r, n = 156.0, 120.0, 48.0, 526.0, len(points)
    coords = [
        (x_l + (i / max(1, n - 1)) * (x_r - x_l) if n > 1 else (x_l + x_r) / 2.0,
         y_bot - (int(p.get("cumulative_tokens", 0) or 0) / peak) * span_y,
         y_bot - (int(p.get("cumulative_output_tokens", 0) or 0) / peak) * span_y, p)
        for i, p in enumerate(points)
    ]
    line_d = " ".join(f"{'M' if i == 0 else 'L'}{_n(x)},{_n(yt)}"
                      for i, (x, yt, _, _) in enumerate(coords))
    area_d = f"{line_d} L{_n(coords[-1][0])},{_n(y_bot)} L{_n(coords[0][0])},{_n(y_bot)} Z"
    out_d = " ".join(f"{'M' if i == 0 else 'L'}{_n(x)},{_n(yo)}"
                     for i, (x, _, yo, _) in enumerate(coords))
    defs = el("defs", None, el(
        "linearGradient", {"id": "rdk-burn-grad", "x1": "0", "y1": "0", "x2": "0", "y2": "1"},
        el("stop", {"offset": "0%", "stop-color": "var(--cy)", "stop-opacity": "0.18"}),
        el("stop", {"offset": "100%", "stop-color": "var(--cy)", "stop-opacity": "0.01"}),
    ))
    layers: list[Node] = [
        defs, *build_y_grid((36.0, y_bot, 548), peak, fmt_tok),
        el("line", {"x1": "44", "y1": "156", "x2": "548", "y2": "156",
                    "stroke": "var(--line-default)", "vector-effect": "non-scaling-stroke"}),
        el("path", {"d": area_d, "fill": "url(#rdk-burn-grad)"}),
        el("path", {"d": line_d, "fill": "none", "stroke": "var(--cy)", "stroke-width": "2",
                    "stroke-linecap": "round", "stroke-linejoin": "round"}),
        el("path", {"d": out_d, "fill": "none", "stroke": "var(--purple)", "stroke-width": "1.4",
                    "stroke-dasharray": "4 3", "stroke-linecap": "round"}),
    ]
    if max_cfg > 0:
        cy = y_bot - (max_cfg / peak) * span_y
        layers.append(el("line", {"x1": "48", "y1": _n(cy), "x2": "526", "y2": _n(cy),
                                  "stroke": "var(--cr)", "stroke-dasharray": "4 3",
                                  "vector-effect": "non-scaling-stroke"}))
    layers.extend(_burn_point_node(x, yt, pt) for x, yt, _, pt in coords)
    tick_idxs = sorted({0, n // 2, n - 1}) if n > 1 else [0]
    for pos, tidx in enumerate(tick_idxs):
        tx, _, _, tpt = coords[tidx]
        cx_t, anchor = x_tick_anchor(pos, len(tick_idxs), tx, (36.0, 560))
        layers.append(el("text", {"x": _n(cx_t), "y": "174", "text-anchor": anchor,
                                  "fill": "var(--m)", "font-size": "9", "class_": "mono"},
                         f"#{int(tpt.get('seq', tidx + 1) or (tidx + 1))}"))
    return render(el("svg", svg_a, *head, *layers))


def _trend_column(st: Mapping[str, Any], geom: tuple[float, float, int]) -> Node:
    cx, bar_w, peak = geom
    sid = str(st.get("stage_id") or "")
    lbl = stage_abbr(sid, str(st.get("label") or ""))
    y_top, y_bot = 36.0, 152.0
    bx, cur_y = cx - bar_w / 2.0, y_bot
    tip = (f"{lbl}: {int(st.get('first_pass', 0))} pass, {int(st.get('content_retries', 0))} "
           f"content, {int(st.get('infra_retries', 0))} infra, "
           f"{int(st.get('guardrail_blocks', 0))} blocks")
    pieces: list[Node] = [
        el("title", None, tip),
        el("rect", {"x": _n(bx), "y": "36", "width": _n(bar_w), "height": "116",
                    "rx": "4", "fill": "var(--c2)", "opacity": ".55"}),
    ]
    active = [(k, fill, max(0, int(st.get(k, 0) or 0))) for k, fill in _TREND_METRICS
              if max(0, int(st.get(k, 0) or 0)) > 0]
    gap = 2.0 if len(active) > 1 else 0.0
    usable_h = max(24.0, (y_bot - y_top) - gap * max(0, len(active) - 1))
    for idx, (key, fill, cnt) in enumerate(active):
        if idx > 0:
            cur_y = max(y_top, cur_y - gap)
        seg_y = max(y_top, cur_y - max(5.0, (cnt / peak) * usable_h))
        pieces.append(el("rect", {"x": _n(bx), "y": _n(seg_y), "width": _n(bar_w),
                                  "height": _n(max(3.0, cur_y - seg_y)), "rx": "4",
                                  "fill": fill, "data-metric": key}))
        cur_y = seg_y
    pieces.append(el("text", {"x": _n(cx), "y": "170", "text-anchor": "middle",
                              "fill": "var(--m)", "font-size": "9.5", "class_": "mono"}, lbl))
    return el("g", {"data-stage": sid}, *pieces)


def render_validation_trend_svg(validation_trend: Mapping[str, Any]) -> str:
    """Render Plot 3: full-width 960x185 slim-column First-Pass, Retries & Guardrail Blocks."""
    raw_st = validation_trend.get("stages")
    stages = [s for s in raw_st if isinstance(s, Mapping)] if isinstance(raw_st, Sequence) else []
    rate = float(validation_trend.get("first_pass_rate_pct", 0.0) or 0.0)
    ret = int(validation_trend.get("total_retries", 0) or 0)
    blk = int(validation_trend.get("total_blocks", 0) or 0)
    headline = (f"First-Pass Rate {rate:.0f}% · {ret} {'Retry' if ret == 1 else 'Retries'}"
                f" · {blk} Guardrail {'Block' if blk == 1 else 'Blocks'}")
    head = plot_head("Validation & Guardrail Trend", headline, width=960)
    svg_a = {"id": "plot-validation-trend", "viewBox": "0 0 960 185", "role": "img",
             "aria-label": f"Validation and Guardrail Trend: {headline}", "class_": "rdk-plot-svg"}
    totals = [sum(int(s.get(k, 0) or 0) for k, _ in _TREND_METRICS) for s in stages]
    if not stages or max(totals, default=0) == 0:
        return render(el("svg", svg_a, *head, *plot_empty_state(
            "Awaiting first validation commit",
            subtitle="First-pass rate, retries, and guardrail blocks appear after verification",
            x_end=946, y_base=168.0)))
    peak = max(1, max(totals))
    slot = (920.0 - 52.0) / max(1, len(stages))
    bar_w = min(24.0, max(10.0, slot * 0.28))
    cols = [_trend_column(s, (52.0 + i * slot + slot / 2.0, bar_w, peak))
            for i, s in enumerate(stages)]
    base = el("line", {"x1": "44", "y1": "152", "x2": "946", "y2": "152",
                       "stroke": "var(--line-default)", "vector-effect": "non-scaling-stroke"})
    grid = build_y_grid((36.0, 152.0, 946), peak, str)
    return render(el("svg", svg_a, *head, *grid, base, *cols))


def _sparse_specs(
    vel: Sequence[Mapping[str, Any]], burn: Mapping[str, Any], trend: Mapping[str, Any]
) -> tuple[tuple[str, str, str, bool], tuple[str, str, str, bool], tuple[str, str, str, bool]]:
    ex = sum(int(s.get("agent_exec_ms", 0) or 0) for s in vel)
    wt = sum(int(s.get("human_wait_ms", 0) or 0) for s in vel)
    v_sp = len(vel) <= 1 or (ex + wt) == 0
    v_hl = f"Exec {fmt_ms(ex)} · Wait {fmt_ms(wt)}" if vel else "0ms"
    v_det = ("Awaiting first stage attempt." if not vel or (ex + wt) == 0
             else f"Single stage ({stage_abbr(str(vel[0].get('stage_id') or ''))}) · compact.")
    raw_p = burn.get("points")
    pts = [p for p in raw_p if isinstance(p, Mapping)] if isinstance(raw_p, Sequence) else []
    tok = int(burn.get("total_tokens", 0) or 0) or (
        int(pts[-1].get("cumulative_tokens", 0) or 0) if pts else 0
    )
    b_sp = len(pts) <= 1 or tok == 0
    b_hl = f"{fmt_tok(tok)} tok · {_honest_burn_badge(burn)}"
    b_det = ("0 tokens metered — cost stays honestly unpriced." if tok == 0
             else f"{len(pts)} metering sample · curve expands at >=2 samples.")
    raw_s = trend.get("stages")
    stgs = [s for s in raw_s if isinstance(s, Mapping)] if isinstance(raw_s, Sequence) else []
    rate = float(trend.get("first_pass_rate_pct", 0.0) or 0.0)
    ret, blk = int(trend.get("total_retries", 0) or 0), int(trend.get("total_blocks", 0) or 0)
    t_tot = [sum(int(s.get(k, 0) or 0) for k, _ in _TREND_METRICS) for s in stgs]
    t_sp = len(stgs) <= 1 or max(t_tot, default=0) == 0
    t_hl = f"First-Pass {rate:.0f}% · {ret} Retries · {blk} Blocks"
    t_det = ("Awaiting first validation commit." if max(t_tot, default=0) == 0
             else f"Single stage ({stage_abbr(str(stgs[0].get('stage_id') or ''))}) · compact.")
    return (
        ("Stage Velocity", v_hl, v_det, v_sp),
        ("Token & Honest Cost Burn", b_hl, b_det, b_sp),
        ("Validation & Guardrail Trend", t_hl, t_det, t_sp),
    )


def render_all_dashboard_plots(os_summary: Mapping[str, Any], projection: Mapping[str, Any]) -> str:
    """Render all 4 pure-SVG plots with honest sparse-data strips for N=0/N=1/0-token runs."""
    raw_c = os_summary.get("charts") if isinstance(os_summary, Mapping) else None
    charts = raw_c if isinstance(raw_c, Mapping) else {}
    gate_rail = charts.get("gate_rail")
    if not isinstance(gate_rail, Mapping):
        gate_rail = _derive_gate_rail_from_projection(projection)
    raw_v = charts.get("stage_velocity")
    vel = [s for s in raw_v if isinstance(s, Mapping)] if isinstance(raw_v, Sequence) else []
    raw_b = charts.get("token_burn")
    burn: Mapping[str, Any] = raw_b if isinstance(raw_b, Mapping) else {}
    raw_t = charts.get("validation_trend")
    trend: Mapping[str, Any] = raw_t if isinstance(raw_t, Mapping) else {}
    sp1, sp2, sp3 = _sparse_specs(vel, burn, trend)
    p4 = el("article", {"class_": "panel rdk-plot-card", "data-plot": "gate_rail"},
            RawSvg(render_run_progress_rail_svg(gate_rail)))
    p1 = adaptive_plot_card("stage-velocity", _VEL_LEGEND, sp1, render_stage_velocity_svg(vel))
    p2 = adaptive_plot_card("token-burn", _BURN_LEGEND, sp2, render_token_burn_svg(burn))
    p3 = adaptive_plot_card("validation-trend", _TREND_LEGEND, sp3,
                            render_validation_trend_svg(trend))
    return render(el(
        "section", {"id": "rdk-dashboard-plots", "class_": "rdk-plots-layout",
                    "aria-label": "Telemetry Plots"},
        p4, el("div", {"class_": "sub-grid rdk-plots-two"}, p1, p2), p3,
    ))


__all__ = [
    "render_all_dashboard_plots", "render_run_progress_rail_svg",
    "render_stage_velocity_svg", "render_token_burn_svg", "render_validation_trend_svg",
]
