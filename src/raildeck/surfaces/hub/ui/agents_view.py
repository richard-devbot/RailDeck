"""Dedicated /agents Agent Fleet & Execution Trace view (Zero-Node VDOM, <=360L)."""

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
        ".trace-wrap{overflow-x:auto}.trace-row{cursor:pointer}",
        ".trace-row[data-expanded=true] td{background:var(--s2)}",
        ".trace-detail-cell{padding:12px!important;background:var(--c2)!important;",
        "border-bottom:1px solid var(--bh)}",
        ".trace-detail-grid{display:grid;gap:10px}",
        ".attempt-list{display:grid;gap:8px;grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}",
        ".attempt-card{background:var(--c);border:1px solid var(--b);border-radius:8px;",
        "padding:10px;display:grid;gap:6px}",
        ".trace-subcols{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}",
        ".trace-whisper-form{display:flex;flex-wrap:wrap;gap:6px;align-items:center;",
        "padding:8px;background:var(--c);border:1px solid var(--b);border-radius:8px}",
        ".trace-whisper-form input{flex:1 1 240px}",
        ".agent-steer-drawer{display:grid;gap:8px;border-color:var(--accent-bd)}",
        ".agent-steer-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center}",
        ".agent-steer-row input{flex:1 1 220px}",
        ".evidence-preview{margin:0;padding:10px;border-radius:8px;border:1px solid var(--b);",
        "background:var(--c2);color:var(--f);max-height:260px;overflow:auto;",
        "white-space:pre-wrap;overflow-wrap:anywhere}",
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
        el("strong", {"id": card_id, "class_": "t-lg mono"}, value),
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
        _kpi_card(
            "agents-kpi-tasks",
            "Tasks & Attempts",
            f"{task_count} / {attempt_count}",
            "Tracked tasks and execution attempts",
        ),
        _kpi_card(
            "agents-kpi-tokens",
            "Tokens (In / Out)",
            f"{in_tok:,} / {out_tok:,}",
            f"Total {in_tok + out_tok:,} tokens",
        ),
        _kpi_card(
            "agents-kpi-cost",
            "Honest Spend",
            cost_disp,
            "Unpriced entries never coerced to $0.00",
        ),
        _kpi_card(
            "agents-kpi-timing",
            "Exec vs Human Wait",
            f"{_format_ms(exec_ms)} / {_format_ms(wait_ms)}",
            "Active agent compute vs gate wait time",
        ),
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
    search_in = el(
        "input",
        {
            "id": "agent-filter-input",
            "type": "search",
            "placeholder": "Filter by task, persona, stage, or verdict (press /)",
            "aria-label": "Filter agents",
        },
    )
    return el(
        "section",
        {"id": "agents-filter-bar", "class_": "panel", "aria-label": "Agent Trace Filters"},
        el(
            "div",
            {"class_": "agents-filters"},
            search_in,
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
        el("a", {"href": "/arena", "class_": "rdk-sublink"}, "⚡ Arena"),
        el("a", {"href": "/pip", "class_": "rdk-sublink"}, "◫ Live PiP"),
    )
    return el(
        "div",
        {"class_": "rdk-subbar"},
        el("span", {"class_": "muted t-xs"}, "Live per-agent execution trace, attempts & steering"),
        links,
    )


def _render_steer_drawer() -> Node:
    sec_a = {
        "id": "agents-steer-drawer",
        "class_": "panel agent-steer-drawer",
        "aria-label": "Agent Steering Drawer",
        "hidden": True,
    }
    head = el(
        "div",
        {"class_": "panel-head"},
        el("h3", {"id": "agents-steer-title", "class_": "mono"}, "Steer Agent"),
        el(
            "div",
            {"class_": "action-row"},
            el("button", {"type": "button", "id": "agents-steer-pause", "class_": "btn btn-warn"},
               "Pause"),
            el("button", {"type": "button", "id": "agents-steer-resume", "class_": "btn btn-ok"},
               "Resume"),
            el("button", {"type": "button", "id": "agents-steer-close",
                          "class_": "btn btn-ghost"}, "Close"),
        ),
    )
    form = el(
        "form",
        {"id": "agents-steer-whisper-form", "class_": "agent-steer-row"},
        el("input", {"type": "hidden", "id": "agents-steer-task-id", "name": "task_id"}),
        el("input", {"type": "text", "id": "agents-steer-whisper-msg", "name": "message",
                     "placeholder": "Whisper guidance to selected agent...",
                     "aria-label": "Whisper message", "required": True}),
        el("button", {"type": "submit", "class_": "btn"}, "Send Whisper"),
        el("span", {"id": "agents-steer-status", "class_": "muted t-xs",
                    "aria-live": "polite"}, ""),
    )
    return el("section", sec_a, head, form)


def _ssr_agent_row(item: Mapping[str, Any]) -> Node:
    task_id = str(item.get("task_id") or "")
    stage = str(item.get("stage") or "07-code")
    role = str(item.get("role") or "builder")
    state = str(item.get("state") or "queued")
    info = resolve_stage_info(stage, role)
    label, accent = beacon_for_desk(item)
    attempts = int(item.get("attempt_count", item.get("active_attempt", 0)) or 0)
    verdict = str(item.get("latest_verdict") or "—")
    raw_b = item.get("budget")
    budget = raw_b if isinstance(raw_b, Mapping) else {}
    in_t = int(budget.get("input_tokens", 0) or 0)
    out_t = int(budget.get("output_tokens", 0) or 0)
    cost_disp = str(budget.get("cost_display") or format_honest_cost(budget))
    exec_ms = int(budget.get("agent_exec_ms", 0) or 0)
    wait_ms = int(budget.get("human_wait_ms", 0) or 0)
    status_dot = el(
        "span",
        {"class_": "sdot"},
        el("span", {"class_": "sdot-b", "style": f"background:{accent}", "aria-hidden": "true"}),
        label,
    )
    stage_td = el(
        "td", None, el("strong", None, info.short_label), " ",
        el("span", {"class_": "muted"}, info.persona),
    )
    task_td = el(
        "td", None, el("span", {"class_": "mono"}, task_id), " ",
        el("span", {"class_": "muted"}, str(item.get("title") or "")),
    )
    return el(
        "tr",
        {
            "class_": "trace-row",
            "data-task-id": task_id,
            "data-stage": stage,
            "data-role": role,
            "data-state": state,
            "data-expanded": "false",
        },
        stage_td,
        task_td,
        el("td", {"class_": "mono muted"}, role),
        el("td", None, status_dot),
        el("td", {"class_": "mono t-num"}, f"{attempts} · {verdict}"),
        el("td", {"class_": "mono t-num"}, f"{in_t:,} / {out_t:,}"),
        el("td", {"class_": "mono t-num"}, cost_disp),
        el("td", {"class_": "mono t-num"}, f"{_format_ms(exec_ms)} / {_format_ms(wait_ms)}"),
        el(
            "td",
            None,
            el(
                "button",
                {
                    "type": "button",
                    "class_": "btn btn-ghost",
                    "data-expand-task": task_id,
                    "aria-expanded": "false",
                },
                "Inspect",
            ),
        ),
    )


def _render_trace_table(
    projection: Mapping[str, Any], agents: Sequence[Mapping[str, Any]]
) -> Node:
    rows_src: list[Mapping[str, Any]] = [a for a in agents if isinstance(a, Mapping)]
    if not rows_src:
        raw_desks = projection.get("desks")
        if isinstance(raw_desks, (list, tuple)):
            rows_src = [d for d in raw_desks if isinstance(d, Mapping)]
    body_rows: list[Node] = (
        [_ssr_agent_row(item) for item in rows_src]
        if rows_src
        else [
            el(
                "tr",
                None,
                el(
                    "td",
                    {"colspan": "9", "class_": "muted"},
                    "No agent tasks recorded for this run yet.",
                ),
            )
        ]
    )
    head_row = el(
        "tr",
        None,
        el("th", None, "Stage & Persona"),
        el("th", None, "Task"),
        el("th", None, "Role"),
        el("th", None, "State"),
        el("th", None, "Attempts / Verdict"),
        el("th", None, "Tokens (In/Out)"),
        el("th", None, "Honest Cost"),
        el("th", None, "Exec / Wait"),
        el("th", None, "Trace"),
    )
    cnt_a = {"id": "agents-count-pill", "class_": "pill mono"}
    cnt_badge = el("span", cnt_a, f"{len(rows_src)} agents")
    return el(
        "section",
        {"id": "agents-trace-panel", "class_": "panel", "aria-label": "Agent Execution Trace"},
        el("div", {"class_": "panel-head"}, el("h2", None, "Agent Execution Trace"), cnt_badge),
        el(
            "div",
            {"class_": "trace-wrap"},
            el(
                "table",
                {"id": "agents-trace-table"},
                el("thead", None, head_row),
                el("tbody", {"id": "agents-trace-rows"}, *body_rows),
            ),
        ),
    )


def _render_evidence_drawer() -> Node:
    close_a = {"type": "button", "id": "agents-evidence-close", "class_": "btn btn-ghost"}
    sec_a = {
        "id": "agents-evidence-panel",
        "class_": "panel",
        "aria-label": "Evidence Preview",
        "hidden": True,
    }
    return el(
        "section",
        sec_a,
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", {"id": "agents-evidence-title", "class_": "mono"}, "Sealed Evidence Preview"),
            el("button", close_a, "Close"),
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
    """Render the dedicated `/agents` Agent Fleet & Execution Trace multi-page view."""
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
        _render_steer_drawer(),
        _render_trace_table(projection, agents),
        _render_evidence_drawer(),
    )


__all__ = ["render_agents_html"]
