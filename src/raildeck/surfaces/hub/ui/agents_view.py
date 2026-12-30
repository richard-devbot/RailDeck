"""Dedicated /agents Master-Detail Execution Trace Inspector (Zero-Node VDOM, <=400L)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.radar import format_honest_cost
from raildeck.surfaces.hub.ui.stage_meta import STAGE_META_15, resolve_stage_info
from raildeck.surfaces.hub.ui.studio2d import beacon_for_desk
from raildeck.surfaces.hub.ui.vdom import Node, el

_ROLES: tuple[str, ...] = ("orchestrator", "builder", "validator", "adjudicator", "redteam")
_STATES: tuple[str, ...] = (
    "running",
    "leased",
    "validating",
    "input_required",
    "failed",
    "succeeded",
    "queued",
    "cancelled",
)

_AGENTS_EXTRA_CSS = "".join(
    (
        ".agents-filters{display:flex;flex-wrap:wrap;gap:8px;align-items:center}",
        ".agents-filters input[type=search]{flex:1 1 220px;min-width:180px}",
        ".rdk-master-detail{display:grid;grid-template-columns:340px minmax(0,1fr);",
        "min-height:540px;height:calc(100dvh - 236px);overflow:hidden;background:var(--c);",
        "border:1px solid var(--line-subtle,var(--b));border-radius:var(--r-md,8px);",
        "box-shadow:var(--edge-top,none)}",
        "@media(max-width:980px){.rdk-master-detail{grid-template-columns:1fr;height:auto}}",
        ".ag-master-pane{display:flex;flex-direction:column;min-height:0;overflow:hidden;",
        "background:var(--nav,var(--s));border-right:1px solid var(--line-subtle,var(--b))}",
        ".ag-pane-head{display:flex;align-items:center;justify-content:space-between;gap:8px;",
        "padding:10px 12px;border-bottom:1px solid var(--line-subtle,var(--b));",
        "background:var(--s);flex-shrink:0}",
        ".ag-list{flex:1 1 auto;overflow:auto;overscroll-behavior:contain;padding:8px;",
        "display:flex;flex-direction:column;gap:6px}",
        ".ag-task-item{display:grid;gap:5px;width:100%;padding:9px 10px;text-align:left;",
        "background:var(--c);border:1px solid var(--line-subtle,var(--b));",
        "border-radius:var(--r-sm,4px);cursor:pointer;color:var(--f);flex-shrink:0;",
        "transition:background 120ms ease,border-color 120ms ease}",
        ".ag-task-item:hover{background:var(--hover)}",
        ".ag-task-item[aria-selected=true]{background:var(--s2);border-color:var(--cy)}",
        ".ag-task-top,.ag-task-meta{display:flex;align-items:center;justify-content:space-between;",
        "gap:6px;flex-wrap:wrap}",
        ".ag-detail-pane{display:flex;flex-direction:column;min-height:0;overflow:hidden}",
        ".ag-detail-body{flex:1 1 auto;overflow:auto;overscroll-behavior:contain;",
        "padding:14px;display:grid;gap:12px;align-content:start}",
        ".ag-section{display:grid;gap:8px;padding-bottom:12px;",
        "border-bottom:1px solid var(--line-subtle,var(--b))}",
        ".ag-section:last-child{border-bottom:0;padding-bottom:0}",
        ".wf-list{display:grid;gap:8px}",
        ".wf-row{display:grid;gap:6px;padding:10px;background:var(--c2);",
        "border-radius:var(--r-sm,4px)}",
        ".wf-bar-track{display:flex;width:100%;height:10px;border-radius:var(--r-xs,2px);",
        "overflow:hidden;background:var(--s2)}",
        ".wf-bar-exec{background:var(--cy);height:100%}",
        ".wf-bar-wait{background:var(--wn);height:100%}",
        ".ag-split-grid{display:grid;gap:12px;grid-template-columns:1fr 1fr;align-items:start}",
        "@media(max-width:860px){.ag-split-grid{grid-template-columns:1fr}}",
        ".ag-well{background:var(--c2);border-radius:var(--r-sm,4px);padding:10px;display:grid;gap:6px}",
        ".ag-steer-bar{display:flex;flex-wrap:wrap;gap:6px;align-items:center;padding:10px 12px;",
        "border-top:1px solid var(--line-subtle,var(--b));background:var(--s);flex-shrink:0}",
        ".ag-steer-bar input{flex:1 1 220px}",
        ".evidence-preview{margin:0;padding:10px;border-radius:var(--r-sm,4px);",
        "border:1px solid var(--line-subtle,var(--b));background:var(--c2);color:var(--f);",
        "max-height:260px;overflow:auto;white-space:pre-wrap;overflow-wrap:anywhere}",
    )
)


def _format_ms(ms: int) -> str:
    if ms >= 1_000:
        return f"{ms / 1_000:.2f}s"
    return f"{ms}ms"


def _kpi_card(card_id: str, label: str, value: str, sub: str) -> Node:
    return el(
        "article",
        {"class_": "rdk-kpi-card"},
        el("span", {"class_": "muted t-xs"}, label),
        el("strong", {"id": card_id, "class_": "t-lg mono t-num"}, value),
        el("span", {"class_": "muted t-xs"}, sub),
    )


def _render_kpi_strip(
    projection: Mapping[str, Any], summary: Mapping[str, Any]
) -> Node:
    raw_desks = projection.get("desks")
    desk_count = len(raw_desks) if isinstance(raw_desks, (list, tuple)) else 0
    task_count = int(summary.get("task_count", desk_count) or 0)
    attempt_count = int(summary.get("attempt_count", 0) or 0)
    in_tok = int(
        summary.get("total_input_tokens", projection.get("total_input_tokens", 0)) or 0
    )
    out_tok = int(
        summary.get("total_output_tokens", projection.get("total_output_tokens", 0)) or 0
    )
    raw_budget = projection.get("budget")
    budget_map = raw_budget if isinstance(raw_budget, Mapping) else {}
    cost_disp = str(summary.get("cost_display") or format_honest_cost(budget_map))
    exec_ms = int(summary.get("agent_exec_ms", projection.get("agent_exec_ms", 0)) or 0)
    wait_ms = int(summary.get("human_wait_ms", projection.get("human_wait_ms", 0)) or 0)
    return el(
        "section",
        {"id": "agents-kpi-strip", "class_": "rdk-kpi-grid", "aria-label": "Agent Fleet Summary"},
        _kpi_card("agents-kpi-tasks", "Tasks & Attempts", f"{task_count} / {attempt_count}",
                  "Tracked tasks and execution attempts"),
        _kpi_card("agents-kpi-tokens", "Tokens (In / Out)", f"{in_tok:,} / {out_tok:,}",
                  f"Total {in_tok + out_tok:,} tokens"),
        _kpi_card("agents-kpi-cost", "Honest Spend", cost_disp,
                  "Unpriced entries never coerced to $0.00"),
        _kpi_card("agents-kpi-timing", "Exec vs Human Wait",
                  f"{_format_ms(exec_ms)} / {_format_ms(wait_ms)}",
                  "Active agent compute vs gate wait time"),
    )


def _render_filter_bar() -> Node:
    role_opts = [el("option", {"value": ""}, "All roles")] + [
        el("option", {"value": role}, role) for role in _ROLES
    ]
    stage_opts = [el("option", {"value": ""}, "All 15 stages")] + [
        el("option", {"value": s.stage_id}, f"{s.short_label} — {s.persona}")
        for s in STAGE_META_15
    ]
    state_opts = [el("option", {"value": ""}, "All states")] + [
        el("option", {"value": st}, st) for st in _STATES
    ]
    return el(
        "section",
        {"id": "agents-filter-bar", "class_": "panel", "aria-label": "Agent Trace Filters"},
        el(
            "div",
            {"class_": "agents-filters"},
            el(
                "input",
                {
                    "id": "agent-filter-input",
                    "type": "search",
                    "placeholder": "Filter by task, persona, stage, or verdict (press /)",
                    "aria-label": "Filter agents",
                },
            ),
            el("select", {"id": "agent-filter-role", "aria-label": "Filter role"}, *role_opts),
            el("select", {"id": "agent-filter-stage", "aria-label": "Filter stage"}, *stage_opts),
            el("select", {"id": "agent-filter-state", "aria-label": "Filter state"}, *state_opts),
            el("button", {"type": "button", "id": "agents-refresh-btn", "class_": "btn"}, "Sync"),
            el("span", {"id": "agents-status-pill", "class_": "pill pill-ok"}, "Live"),
        ),
    )


def _render_sub_nav() -> Node:
    links = el(
        "div",
        {"class_": "rdk-sublinks", "aria-label": "Related Agent Views"},
        el("a", {"href": "/arena", "class_": "rdk-sublink"}, "Arena"),
        el("a", {"href": "/pip", "class_": "rdk-sublink"}, "Live PiP"),
    )
    return el(
        "div",
        {"class_": "rdk-subbar"},
        el("span", {"class_": "muted t-xs"},
           "Master-detail execution waterfall, sandbox telemetry & steering"),
        links,
    )


def _ssr_master_item(item: Mapping[str, Any], *, selected: bool) -> Node:
    task_id = str(item.get("task_id") or "")
    stage = str(item.get("stage") or "07-code")
    role = str(item.get("role") or "builder")
    state = str(item.get("state") or "queued")
    info = resolve_stage_info(stage, role)
    label, accent = beacon_for_desk(item)
    verdict = str(item.get("latest_verdict") or "—")
    raw_b = item.get("budget")
    budget = raw_b if isinstance(raw_b, Mapping) else {}
    exec_ms = int(budget.get("agent_exec_ms", 0) or 0)
    wait_ms = int(budget.get("human_wait_ms", 0) or 0)
    status_dot = el(
        "span",
        {"class_": "sdot"},
        el("span", {"class_": "sdot-b", "style": f"background:{accent}", "aria-hidden": "true"}),
        label,
    )
    return el(
        "button",
        {
            "type": "button",
            "class_": "ag-task-item",
            "role": "option",
            "aria-selected": "true" if selected else "false",
            "data-task-id": task_id,
            "data-stage": stage,
            "data-role": role,
            "data-state": state,
        },
        el(
            "div",
            {"class_": "ag-task-top"},
            el("strong", {"class_": "t-sm"}, f"{info.short_label} · {info.persona}"),
            el("span", {"class_": "badge badge-neutral mono t-xs"}, role),
        ),
        el("div", {"class_": "mono t-xs muted", "translate": "no"},
           f"{task_id} {str(item.get('title') or '')}".strip()),
        el(
            "div",
            {"class_": "ag-task-meta"},
            status_dot,
            el("span", {"class_": "mono t-xs t-num muted"},
               f"{_format_ms(exec_ms)} / {_format_ms(wait_ms)}"),
            el("span", {"class_": "badge badge-neutral mono t-xs"}, verdict),
        ),
    )


def _render_steer_bar() -> Node:
    return el(
        "form",
        {"id": "agents-steer-whisper-form", "class_": "ag-steer-bar"},
        el("input", {"type": "hidden", "id": "agents-steer-task-id", "name": "task_id"}),
        el("button", {"type": "button", "id": "agents-steer-pause", "class_": "btn btn-warn t-xs"},
           "Pause"),
        el("button", {"type": "button", "id": "agents-steer-resume", "class_": "btn btn-ok t-xs"},
           "Resume"),
        el(
            "input",
            {
                "type": "text",
                "id": "agents-steer-whisper-msg",
                "name": "message",
                "placeholder": "Whisper guidance to selected agent...",
                "aria-label": "Whisper message",
                "required": True,
            },
        ),
        el("button", {"type": "submit", "class_": "btn t-xs"}, "Whisper"),
        el("span", {"id": "agents-steer-status", "class_": "muted t-xs", "aria-live": "polite"}),
    )


def _render_master_detail(
    projection: Mapping[str, Any], agents: Sequence[Mapping[str, Any]]
) -> Node:
    rows_src: list[Mapping[str, Any]] = [a for a in agents if isinstance(a, Mapping)]
    if not rows_src:
        raw_desks = projection.get("desks")
        if isinstance(raw_desks, (list, tuple)):
            rows_src = [d for d in raw_desks if isinstance(d, Mapping)]
    list_nodes: list[Node] = (
        [_ssr_master_item(item, selected=(idx == 0)) for idx, item in enumerate(rows_src)]
        if rows_src
        else [el("p", {"class_": "muted t-xs"}, "No agent tasks recorded for this run yet.")]
    )
    master = el(
        "aside",
        {"id": "agents-trace-table", "class_": "ag-master-pane", "aria-label": "Agent Task List"},
        el(
            "div",
            {"class_": "ag-pane-head"},
            el("strong", {"class_": "t-sm"}, "Tasks"),
            el("span", {"id": "agents-count-pill", "class_": "pill mono t-xs t-num"},
               f"{len(rows_src)} agents"),
        ),
        el(
            "div",
            {
                "id": "agents-trace-rows",
                "class_": "ag-list",
                "role": "listbox",
                "aria-label": "Agent Execution Tasks",
            },
            *list_nodes,
        ),
    )
    detail_empty = (
        "Hydrating live execution trace for selected task..."
        if rows_src
        else "No agent tasks in this run yet. Run rdk run to populate execution traces."
    )
    detail = el(
        "section",
        {"id": "agents-detail-pane", "class_": "ag-detail-pane", "aria-label": "Trace Inspector"},
        el(
            "div",
            {"class_": "ag-pane-head"},
            el("h2", {"id": "agents-detail-title", "class_": "mono t-sm", "translate": "no"},
               "Trace Inspector"),
            el("div", {"id": "agents-detail-badges", "class_": "pill-row"}),
        ),
        el(
            "div",
            {"id": "agents-detail-body", "class_": "ag-detail-body"},
            el("p", {"class_": "muted t-sm"}, detail_empty),
        ),
        _render_steer_bar(),
    )
    return el(
        "section",
        {
            "id": "agents-trace-panel",
            "class_": "rdk-master-detail",
            "aria-label": "Agent Execution Trace Master Detail",
        },
        master,
        detail,
    )


def _render_evidence_drawer() -> Node:
    return el(
        "section",
        {
            "id": "agents-evidence-panel",
            "class_": "panel",
            "aria-label": "Evidence Preview",
            "hidden": True,
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", {"id": "agents-evidence-title", "class_": "mono t-sm"},
               "Sealed Evidence Preview"),
            el("button", {"type": "button", "id": "agents-evidence-close",
                          "class_": "btn btn-ghost t-xs"}, "Close"),
        ),
        el("pre", {"id": "agents-evidence-preview", "class_": "evidence-preview mono"}, ""),
    )


def render_agents_html(
    projection: Mapping[str, Any],
    *,
    runs: Sequence[Mapping[str, Any]] = (),
    data: Mapping[str, Any] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render the dedicated `/agents` Master-Detail Trace Inspector view."""
    payload = data if isinstance(data, Mapping) else {}
    summary = payload.get("summary")
    summary_map = summary if isinstance(summary, Mapping) else {}
    raw_agents = payload.get("agents")
    agents = (
        [a for a in raw_agents if isinstance(a, Mapping)]
        if isinstance(raw_agents, Sequence) and not isinstance(raw_agents, (str, bytes))
        else []
    )
    cfg = chrome_config_from_projection(
        "/agents",
        "Agents",
        projection,
        extra={
            "runs": runs,
            "has_studio3d": bool(payload.get("has_studio3d", False)),
            "csrf_hint": csrf_hint,
            "extra_scripts": ("/static/agents-panel.js",),
            "extra_css": _AGENTS_EXTRA_CSS,
            "inline_boot_json": {
                "run_id": str(projection.get("run_id") or ""),
                "revision": int(projection.get("revision", 0) or 0),
            },
        },
    )
    return render_chrome_page(
        cfg,
        _render_sub_nav(),
        _render_kpi_strip(projection, summary_map),
        _render_filter_bar(),
        _render_master_detail(projection, agents),
        _render_evidence_drawer(),
    )


__all__ = ["render_agents_html"]
