"""Dedicated Approvals & Alerts (/inbox, /decisions) view: Milestone Stepper, Inbox & Gates."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS
from raildeck.surfaces.hub.ui.studio2d import render_gate_lock_glyph
from raildeck.surfaces.hub.ui.vdom import Node, el

_GOV_CSS = "".join(
    (
        ".gov-grid{display:grid;gap:12px;grid-template-columns:1.45fr 1fr;align-items:start}",
        "@media(max-width:1020px){.gov-grid{grid-template-columns:1fr}}",
        ".gov-stepper-wrap{display:flex;align-items:center;gap:0;overflow-x:auto;",
        "padding:10px 12px;background:var(--c);border:1px solid var(--line-subtle,var(--b));",
        "border-radius:var(--r-md,8px);box-shadow:var(--edge-top,none)}",
        ".gov-step{display:flex;align-items:center;gap:8px;flex:1 1 0;min-width:130px;",
        "padding:6px 10px;border:1px solid transparent;border-radius:var(--r-sm,4px);",
        "background:none;color:var(--f);cursor:pointer;text-align:left;",
        "transition:background 120ms ease,border-color 120ms ease}",
        ".gov-step:hover{background:var(--hover)}",
        ".gov-step[data-step-state=pending]{background:var(--wn-bg);border-color:var(--warn-bd)}",
        ".gov-step[data-step-state=approved],.gov-step[data-step-state=consumed]{",
        "border-color:var(--ok-bd)}.gov-step[data-step-state=rejected]{border-color:var(--danger-bd)}",
        ".gov-step-sep{color:var(--m);font:600 12px var(--font-mono);padding:0 4px;flex-shrink:0}",
        ".gov-step-meta{display:grid;gap:1px;min-width:0}.gov-step-title{font-size:11px;",
        "color:var(--m);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}",
        ".gate-board{display:grid;gap:10px;grid-template-columns:repeat(auto-fit,minmax(230px,1fr))}",
        ".gate-card{display:grid;gap:6px;padding:10px;border:1px solid var(--line-subtle,",
        "var(--b));border-radius:var(--r-sm,4px);background:var(--c2)}",
        ".gate-card[data-gate-state=pending]{border-color:var(--warn-bd)}",
        ".gate-card[data-gate-state=approved],.gate-card[data-gate-state=consumed]{",
        "border-color:var(--ok-bd)}.gate-card[data-gate-state=rejected]{border-color:var(--danger-bd)}",
        ".review-drawer{margin-top:8px;padding:10px;border:1px solid var(--accent-bd);",
        "border-radius:var(--r-sm,4px);background:var(--s2);display:grid;gap:8px}",
        ".review-pre{margin:0;padding:8px;border-radius:var(--r-sm,4px);background:var(--c2);",
        "border:1px solid var(--line-subtle,var(--b));overflow:auto;max-height:220px;",
        "white-space:pre-wrap}.inbox-item{display:flex;justify-content:space-between;",
        "align-items:center;gap:8px;padding:8px;border:0;border-bottom:1px solid ",
        "var(--line-subtle,var(--b));border-radius:var(--r-sm,4px);background:var(--c2)}",
        ".gov-disclosure{background:var(--c);border:1px solid var(--line-subtle,var(--b));",
        "border-radius:var(--r-md,8px);padding:10px 12px}.gov-disclosure summary{cursor:pointer;",
        "display:flex;align-items:center;justify-content:space-between;gap:8px;font-weight:600;",
        "font-size:13.5px;color:var(--f-hi);list-style:none}.gov-disclosure[open] summary{",
        "margin-bottom:10px;padding-bottom:8px;",
        "border-bottom:1px solid var(--line-subtle,var(--b))}",
    )
)

_LOCK_GLYPH_MAP: dict[str, str] = {
    "pending": "pending", "approved": "unlocked", "consumed": "unlocked",
    "unlocked": "unlocked", "rejected": "rejected", "locked": "locked",
}


def _as_list(val: Any) -> list[Mapping[str, Any]]:
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return []
    return [item for item in val if isinstance(item, Mapping)]


def _norm_gate_state(raw: str) -> str:
    low = raw.strip().lower()
    if low in {"pending", "approved", "consumed", "rejected", "locked"}:
        return low
    return "approved" if low == "unlocked" else "locked"


def _gate_pill_class(state: str) -> str:
    if state in {"approved", "consumed"}:
        return "pill pill-ok"
    if state == "pending":
        return "pill pill-warn"
    return "pill pill-critical" if state == "rejected" else "pill"


def _resolve_gate_rows(
    projection: Mapping[str, Any], data: Mapping[str, Any]
) -> list[dict[str, str]]:
    approvals = _as_list(data.get("approvals"))
    pending_raw = projection.get("pending_approvals")
    pending_ids = {
        str(p.get("gate_id", "")) if isinstance(p, Mapping) else str(p)
        for p in (pending_raw if isinstance(pending_raw, (list, tuple)) else ())
    }
    by_gate = {str(a.get("gate_id") or ""): a for a in approvals}
    rows: list[dict[str, str]] = []
    for spec in CANONICAL_GATE_SPECS:
        app = by_gate.get(spec.gate_id)
        if spec.gate_id in pending_ids:
            state = "pending"
        elif app is not None:
            dec = str(app.get("decision") or "approved").lower()
            state = "consumed" if bool(app.get("consumed", False)) and dec == "approved" else dec
        else:
            state = "locked"
        dig = str((app.get("artifact_digest") if app else None)
                  or projection.get("spec_digest") or "unbound")
        rows.append({
            "gate_id": spec.gate_id, "title": spec.title, "stage_id": spec.stage_id,
            "sod_rule": spec.sod_rule, "state": _norm_gate_state(state), "digest": dig,
            "principal": str(app.get("principal_id") or "—") if app else "—",
        })
    return rows


def _collect_action_inbox(
    projection: Mapping[str, Any], data: Mapping[str, Any]
) -> list[dict[str, str]]:
    items: list[dict[str, str]] = []
    for gate in _as_list(data.get("pending_gates")):
        gid = str(gate.get("gate_id") or "G2")
        items.append({
            "kind": "gate", "severity": "warn", "id": gid,
            "title": f"Gate {gid}: {gate.get('title') or 'Human sign-off required'}",
            "detail": str(gate.get("reason") or gate.get("artifact_digest") or "Pending"),
            "task_id": str(gate.get("task_id") or ""),
        })
    if not items and isinstance(projection.get("pending_approvals"), (list, tuple)):
        for entry in projection["pending_approvals"]:
            gid = str(entry.get("gate_id", "")) if isinstance(entry, Mapping) else str(entry)
            if gid:
                items.append({
                    "kind": "gate", "severity": "warn", "id": gid,
                    "title": f"Gate {gid} awaiting human decision",
                    "detail": "Digest-bound approval required", "task_id": "",
                })
    for msg in _as_list(data.get("inbox")):
        if str(msg.get("direction") or "") == "agent_to_manager" and not msg.get("acked_at"):
            items.append({
                "kind": "escalation", "severity": "warn", "id": str(msg.get("message_id") or ""),
                "title": f"Agent escalation from {msg.get('sender') or 'agent'}",
                "detail": str(msg.get("body") or "Awaiting operator acknowledgement"),
                "task_id": str(msg.get("sender") or ""),
            })
    for q in _as_list(data.get("decisions")):
        if q.get("answer") is None and bool(q.get("blocking", True)):
            st = str(q.get("stage") or "plan")
            items.append({
                "kind": "dor", "severity": "warn", "id": str(q.get("question_id") or ""),
                "title": f"Blocking DoR ({st}): {q.get('question') or ''}",
                "detail": f"Asked by {q.get('asked_by') or 'agent'}", "task_id": "",
            })
    for desk in _as_list(projection.get("desks")):
        st = str(desk.get("state") or "").lower()
        if st == "failed":
            tid = str(desk.get("task_id") or "")
            items.append({
                "kind": "task", "severity": "critical", "id": tid,
                "title": f"Task {tid} ({desk.get('stage') or 'build'}) — {st}",
                "detail": str(desk.get("title") or "Requires operator inspection"), "task_id": tid,
            })
    return items


def _kpi_card(key: str, label: str, value: str, sub: tuple[str, str]) -> Node:
    sub_text, badge_cls = sub
    return el(
        "div", {"class_": "rdk-kpi-card"},
        el("span", {"class_": "muted t-xs"}, label),
        el("strong", {"id": f"gov-kpi-{key}", "class_": "t-lg mono t-num"}, value),
        el("span", {"id": f"gov-kpi-{key}-sub", "class_": f"{badge_cls} t-xs"}, sub_text),
    )


def _render_kpi_strip(
    inbox_items: list[dict[str, str]], data: Mapping[str, Any], projection: Mapping[str, Any]
) -> Node:
    sod_raw = data.get("sod_status")
    sod: Mapping[str, Any] = sod_raw if isinstance(sod_raw, Mapping) else {}
    sod_clean = bool(sod.get("clean", True))
    pending_gates = sum(1 for item in inbox_items if item["kind"] == "gate")
    open_dor = int(projection.get("open_decisions_count", projection.get("open_decisions", 0)) or 0)
    return el(
        "section", {"class_": "rdk-kpi-grid", "aria-label": "Approvals Summary KPIs"},
        _kpi_card("inbox", "Action Inbox", str(len(inbox_items)), (
            "Needs intervention" if inbox_items else "Inbox clear",
            "pill pill-warn" if inbox_items else "pill pill-ok",
        )),
        _kpi_card("gates", "Pending Human Gates", str(pending_gates), (
            "Digest-bound approval", "pill pill-warn" if pending_gates else "pill pill-ok",
        )),
        _kpi_card("dor", "Open DoR Questions", str(open_dor), (
            "Definition of Ready", "pill pill-warn" if open_dor else "pill pill-ok",
        )),
        _kpi_card("sod", "Separation of Duties", "Clean" if sod_clean else "Conflict", (
            "Distinct approvers (G2 != G3)", "pill pill-ok" if sod_clean else "pill pill-critical",
        )),
    )


def _render_milestone_stepper(gate_rows: list[dict[str, str]]) -> Node:
    children: list[Node] = []
    for idx, row in enumerate(gate_rows):
        if idx > 0:
            children.append(el("span", {"class_": "gov-step-sep", "aria-hidden": "true"}, "→"))
        gid, st = row["gate_id"], row["state"]
        glyph = render_gate_lock_glyph(_LOCK_GLYPH_MAP.get(st, "locked"), gid)
        dig = "" if row["digest"] == "unbound" else row["digest"]
        children.append(el(
            "button",
            {"type": "button", "class_": "gov-step", "data-step-gate": gid,
             "data-step-state": st, "data-select-gate": gid, "data-select-digest": dig},
            glyph,
            el("span", {"class_": "gov-step-meta"},
               el("span", {"class_": "pill-row"}, el("strong", {"class_": "mono t-xs"}, gid),
                  el("span", {"class_": f"{_gate_pill_class(st)} t-xs", "data-step-badge": gid},
                     st)),
               el("span", {"class_": "gov-step-title"}, row["title"])),
        ))
    return el(
        "nav", {"id": "gov-milestone-stepper", "class_": "gov-stepper-wrap",
                "aria-label": "G0 to G4 Gate Milestone Stepper"}, *children,
    )


def _render_inbox_panel(inbox_items: list[dict[str, str]]) -> Node:
    rows: list[Node] = []
    for item in inbox_items:
        pcls = "pill pill-critical" if item["severity"] == "critical" else "pill pill-warn"
        btn_a = {
            "type": "button", "class_": "btn btn-ghost", "data-inbox-kind": item["kind"],
            "data-inbox-id": item["id"], "data-review-task": item["task_id"],
        }
        lbl = ("Acknowledge" if item["kind"] == "escalation"
               else "Answer" if item["kind"] == "dor" else "Inspect")
        top = el("div", {"class_": "pill-row"}, el("span", {"class_": pcls}, item["kind"]),
                 el("strong", None, item["title"]))
        rows.append(el(
            "li", {"class_": "inbox-item", "data-inbox-kind": item["kind"]},
            el("div", None, top, el("div", {"class_": "muted t-xs"}, item["detail"])),
            el("button", btn_a, lbl),
        ))
    empty = el("li", {"class_": "muted"}, "No pending gates, escalations, or blocking questions.")
    body = el("ul", {"id": "gov-inbox-list"}, *(rows if rows else [empty]))
    head = el(
        "div", {"class_": "panel-head"}, el("h2", None, "Action Inbox"),
        el("div", {"class_": "pill-row"},
           el("span", {"id": "gov-status", "class_": "pill pill-ok"}, "Live"),
           el("button", {"type": "button", "id": "gov-refresh-btn", "class_": "btn btn-ghost"},
              "Refresh")),
    )
    return el("section", {"id": "action-inbox", "class_": "panel", "aria-label": "Action Inbox"},
              head, body)


def _gate_card_node(row: Mapping[str, str], facts_str: str) -> Node:
    gid, state, digest = row["gate_id"], row["state"], row["digest"]
    glyph = render_gate_lock_glyph(_LOCK_GLYPH_MAP.get(state, "locked"), gid)
    distinct = "distinct_from_gates: G2" if gid == "G3" else "Builder != Approver"
    sod_txt = f"{distinct} · {row['sod_rule']}"
    dec_a = {"type": "button", "class_": "btn", "data-select-gate": gid,
             "data-select-digest": "" if digest == "unbound" else digest}
    rev_a = {"type": "button", "class_": "btn btn-ghost", "data-review-gate": gid,
             "data-review-task": ""}
    card_a = {"class_": "gate-card", "data-gate-id": gid, "data-gate-state": state,
              "data-gate-digest": "" if digest == "unbound" else digest}
    return el(
        "article", card_a,
        el("div", {"class_": "panel-head"},
           el("div", {"class_": "pill-row"}, glyph, el("strong", {"class_": "mono"}, gid)),
           el("span", {"class_": _gate_pill_class(state), "data-gate-badge": gid}, state)),
        el("div", {"class_": "t-sm"}, row["title"]),
        el("dl", None,
           el("dt", None, "Stage"), el("dd", {"class_": "mono"}, row["stage_id"]),
           el("dt", None, "Digest"),
           el("dd", {"class_": "mono truncate", "title": digest, "translate": "no"}, digest),
           el("dt", None, "Bound Facts"), el("dd", {"class_": "mono t-xs"}, facts_str),
           el("dt", None, "Approver"), el("dd", {"class_": "mono"}, row["principal"]),
           el("dt", None, "SoD"), el("dd", {"class_": "t-xs"}, sod_txt)),
        el("div", {"class_": "action-row"},
           el("button", dec_a, "Decide Gate"), el("button", rev_a, "Review Evidence")),
    )


def _render_gate_board(projection: Mapping[str, Any], gate_rows: list[dict[str, str]]) -> Node:
    rev = int(projection.get("revision", 0) or 0)
    iso = str(projection.get("isolation_tier") or "tier_0_worktree")
    facts_str = f"rev={rev} · {iso} · {projection.get('autonomy_level') or 'supervised_writes'}"
    drawer = el(
        "section",
        {"id": "inline-review-panel", "class_": "review-drawer", "hidden": True,
         "aria-label": "Inline Review Material"},
        el("div", {"class_": "panel-head"},
           el("h3", {"id": "review-drawer-title"}, "Review Evidence"),
           el("button", {"type": "button", "id": "close-review-btn", "class_": "btn btn-ghost"},
              "Close")),
        el("div", {"id": "review-drawer-body", "class_": "ops-stack"},
           el("p", {"class_": "muted"}, "Select a gate or task to inspect live evidence.")),
    )
    return el("section", {"id": "gate-board-panel", "class_": "panel", "aria-label": "Human Gates"},
              el("div", {"class_": "panel-head"}, el("h2", None, "Human Gates (G0–G4)"),
                 el("span", {"class_": "pill pill-tier"}, "Digest-Bound Approval")),
              el("div", {"id": "gov-gate-board", "class_": "gate-board"},
                 *[_gate_card_node(row, facts_str) for row in gate_rows]), drawer)


def _field(fid: str, name: str, label: str, attrs: Mapping[str, Any]) -> list[Node]:
    return [el("label", {"for": fid}, label), el("input", {"id": fid, "name": name, **attrs})]


def _render_decide_and_dor_column(
    projection: Mapping[str, Any], inbox_items: list[dict[str, str]]
) -> Node:
    run_id = str(projection.get("run_id") or "")
    has_pending = any(i["kind"] == "gate" for i in inbox_items)
    open_dor = int(projection.get("open_decisions_count", projection.get("open_decisions", 0)) or 0)
    decide_a: dict[str, Any] = {"id": "gov-decide-disclosure", "class_": "gov-disclosure"}
    if has_pending:
        decide_a["open"] = True
    decide_box = el(
        "details", decide_a,
        el("summary", None, el("span", None, "Record Gate Decision"),
           el("span", {"class_": "pill pill-tier t-xs"}, "Modal Auth")),
        el("form", {"id": "gov-decide-form", "action": "/api/approvals/decide", "method": "post"},
           *_field("gov-gate-id", "gate_id", "Gate ID", {"value": "G2", "required": True}),
           *_field("gov-role", "role", "Approver Role", {"value": "reviewer", "required": True}),
           *_field("gov-digest", "artifact_digest", "Bound Artifact Digest (SHA-256)",
                   {"placeholder": "sha256 digest", "required": True}),
           *_field("gov-distinct", "distinct_from_gates", "SoD distinct_from_gates",
                   {"placeholder": "e.g. G2 for G3"}),
           *_field("gov-secret", "secret", "Approver Passphrase (re-auth)",
                   {"type": "password", "autocomplete": "off", "required": True}),
           *_field("gov-reason", "reason", "Decision Rationale",
                   {"placeholder": "Verified tests & evidence"}),
           el("div", {"class_": "action-row"},
              el("button", {"type": "submit", "name": "decision", "value": "approved",
                            "class_": "btn btn-ok"}, "Approve Gate"),
              el("button", {"type": "submit", "name": "decision", "value": "rejected",
                            "class_": "btn btn-danger"}, "Reject Gate")),
           el("p", {"id": "gov-decide-msg", "class_": "muted t-xs", "aria-live": "polite"})),
    )
    dor_a: dict[str, Any] = {"id": "gov-dor-disclosure", "class_": "gov-disclosure"}
    if open_dor > 0:
        dor_a["open"] = True
    dor_badge = el("span", {"id": "gov-dor-count", "class_": "pill pill-warn t-xs"},
                   f"{open_dor} open")
    dor_box = el(
        "details", dor_a,
        el("summary", None, el("span", None, "Decision Queue (DoR)"), dor_badge),
        el("form", {"id": "gov-dor-form", "action": "/api/decisions/answer", "method": "post"},
           el("ul", {"id": "gov-dor-list"},
              el("li", {"class_": "muted"}, "Loading /api/decisions...")),
           *_field("gov-dor-qid", "question_id", "Question ID", {"required": True}),
           *_field("gov-dor-answer", "answer", "Decision Answer",
                   {"placeholder": "Record binding answer", "required": True}),
           el("button", {"type": "submit", "class_": "btn btn-ok"}, "Submit DoR Answer"),
           el("p", {"id": "gov-dor-msg", "class_": "muted t-xs", "aria-live": "polite"})),
    )
    history = el(
        "section", {"class_": "panel", "aria-label": "Approval History & Principals"},
        el("div", {"class_": "panel-head"}, el("h3", None, "Recorded Approvals & Principals"),
           el("span", {"class_": "muted mono t-xs"}, f"run: {run_id or 'latest'}")),
        el("ul", {"id": "gov-approvals-history"},
           el("li", {"class_": "muted"}, "Hydrating from /api/approvals...")),
    )
    return el("div", {"class_": "ops-stack"}, history, decide_box, dor_box)


def render_governance_html(
    projection: Mapping[str, Any],
    *,
    runs: Sequence[Mapping[str, Any]] = (),
    data: Mapping[str, Any] | None = None,
    csrf_hint: str = "",
) -> str:
    """Render the Approvals & Alerts (/inbox, /decisions) view in unified chrome."""
    opts = data if isinstance(data, Mapping) else {}
    inbox_items = _collect_action_inbox(projection, opts)
    gate_rows = _resolve_gate_rows(projection, opts)
    config = chrome_config_from_projection(
        "/inbox", "Approvals & Alerts", projection,
        extra={
            "runs": runs, "has_studio3d": bool(opts.get("has_studio3d", False)),
            "csrf_hint": csrf_hint, "extra_css": _GOV_CSS,
            "extra_scripts": ("/static/governance-panel.js",),
        },
    )
    body_grid = el(
        "div", {"class_": "gov-grid"},
        el("div", {"class_": "ops-stack"}, _render_inbox_panel(inbox_items),
           _render_gate_board(projection, gate_rows)),
        _render_decide_and_dor_column(projection, inbox_items),
    )
    return render_chrome_page(
        config, _render_kpi_strip(inbox_items, opts, projection),
        _render_milestone_stepper(gate_rows), body_grid,
    )


__all__ = ["render_governance_html"]
