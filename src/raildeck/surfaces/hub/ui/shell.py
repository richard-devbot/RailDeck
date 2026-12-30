"""Calm OS Manager Dashboard shell on _chrome.py, 4 pure-SVG plots & SEP-1865 MCP cards."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Required, TypedDict, Unpack

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui._overview_detail import render_overview_detail_section
from raildeck.surfaces.hub.ui.charts import render_all_dashboard_plots
from raildeck.surfaces.hub.ui.radar import (
    format_honest_cost,
    peak_blast_radius,
    render_blast_radius_radar,
)
from raildeck.surfaces.hub.ui.semantic_mirror import render_semantic_mirror
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, MISSION_META_8, STAGE_META_15
from raildeck.surfaces.hub.ui.studio2d import (
    normalize_stage_id,
    render_gate_lock_glyph,
    render_studio2d,
)
from raildeck.surfaces.hub.ui.tokens import (
    DARK_THEME_TOKENS,
    LIGHT_THEME_TOKENS,
    WCAG_CONTRAST_PAIRS,
    build_deck_css,
    build_deck_js,
)
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render, safe_url

MCP_APP_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "connect-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)
SANDBOX_IFRAME_CSP = (
    "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
    "img-src data: blob:; media-src data: blob:; font-src data:; "
    "connect-src 'none'; form-action 'none'; base-uri 'none'"
)
DECK_CSS = build_deck_css()
DECK_JS = build_deck_js()
_DECK_V11_CSS = "".join((
    ".sf{order:99;border:1px dashed var(--b);border-radius:var(--r-md);background:var(--c2);",
    "padding:6px 10px;opacity:.88}.sf[open]{opacity:1;border-style:solid;background:var(--c)}",
    ".sf summary{cursor:pointer;font:500 11.5px var(--font-mono);color:var(--m);list-style:none;",
    "display:flex;justify-content:space-between;align-items:center}.sf[open] summary{",
    "margin-bottom:8px;color:var(--f)}.dt-d{margin-top:8px;padding:10px;",
    "border:1px solid var(--accent-bd);border-radius:var(--r-md);background:var(--c2);",
    "display:grid;gap:8px}.dt-b,.rdk-ledger-head{display:grid;gap:4px}",
    ".rdk-kpi-lbl{text-transform:uppercase;letter-spacing:.05em;font-weight:600}",
    "strong.rdk-kpi-val{font:600 clamp(18px,1.5vw,22px)/1.15 var(--font-mono);",
    "letter-spacing:-.025em}strong.kpi-ok{color:var(--ok)}strong.kpi-warn{color:var(--wn)}",
    "strong.kpi-crit{color:var(--cr)}.rdk-plot-card{display:flex;flex-direction:column;gap:8px}",
    ".rdk-plot-card>[data-svg-wrap]{flex:1;display:flex;align-items:center}",
    ".rdk-plot-legend{gap:12px;padding:0 2px 2px;font-weight:500}.rdk-lg-sw{width:7px;height:7px;",
    "border-radius:999px}.rdk-sparse-strip{flex:1;display:flex;flex-direction:column;",
    "justify-content:center;gap:6px;padding:16px 18px;border:1px dashed var(--line-default);",
    "border-radius:var(--r-md);background:var(--c2);min-height:110px}.rdk-sparse-head{",
    "display:flex;flex-wrap:wrap;justify-content:space-between;align-items:baseline;gap:8px}",
    ".pl-ef{fill:var(--c2);stroke:var(--line-default);stroke-dasharray:4 4;",
    "vector-effect:non-scaling-stroke}.pl-et{fill:var(--f2);font:500 11.5px var(--font-sans);",
    "text-anchor:middle}.pl-es{fill:var(--m);font-size:10px;text-anchor:middle}",
    ".rs-r,.gm-d{fill:var(--c);stroke-width:1.4;transition:stroke var(--t-ui),fill var(--t-ui)}",
    ".rail-stage-node:hover .rs-r,.gate-milestone:hover .gm-d{fill:var(--c2)}",
    ".rs-n{fill:var(--f);font:600 9.5px var(--font-mono);text-anchor:middle}",
    ".rs-l{fill:var(--m);font:500 8.8px var(--font-sans);text-anchor:middle}",
    ".gm-t{stroke-width:1.1;stroke-dasharray:2 2;opacity:.65;vector-effect:non-scaling-stroke}",
    ".gm-l{font:600 9.5px var(--font-mono)}.d-ok{background:var(--ok)}.d-cy{background:var(--cy)}",
    ".d-wn{background:var(--wn)}.d-cr{background:var(--cr)}.d-m{background:var(--m)}",
    "#overview-stage-ledger td.num{white-space:nowrap;font-size:11px;color:var(--f2)}",
    "#overview-stage-ledger .pill{min-height:20px;padding:2px 7px;",
    "font:600 10.5px var(--font-mono);letter-spacing:.03em}",
))


class DeckRenderParams(TypedDict, total=False):
    """Typed keyword parameters matching the pinned `render_deck_html` export contract."""

    projection: Required[dict[str, Any]]
    runs: Required[list[dict[str, Any]]]
    approvals: Required[list[dict[str, Any]]]
    attestations: Required[list[dict[str, Any]]]
    has_studio3d: bool
    csrf_hint: str


type _DeckArgs = tuple[
    dict[str, Any], list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]], bool, str
]
_DECK_REQUIRED = ("projection", "runs", "approvals", "attestations")
_DECK_ALLOWED = frozenset((*_DECK_REQUIRED, "has_studio3d", "csrf_hint"))


def _kpi_tile(label: str, metric: tuple[str, str, str], sub: Node) -> Node:
    val_id, val, tone = metric
    val_cls = f"rdk-kpi-val mono {tone}".strip()
    return el("article", {"class_": "rdk-kpi-card"},
              el("span", {"class_": "rdk-kpi-lbl muted t-xs"}, label),
              el("strong", {"id": val_id, "class_": val_cls}, val), sub)


def _exec_kpi_strip(projection: Mapping[str, Any], attestations: list[dict[str, Any]]) -> Node:
    raw_d = projection.get("desks")
    desks = [d for d in raw_d if isinstance(d, Mapping)] if isinstance(raw_d, (list, tuple)) else []
    done_n = sum(1 for d in desks if str(d.get("state", "")).lower() == "succeeded")
    pct = round((done_n / len(desks)) * 100.0, 1) if desks else 0.0
    raw_b = projection.get("budget")
    budget = raw_b if isinstance(raw_b, Mapping) else {}
    tokens = int(budget.get("total_tokens", 0) or 0)
    unpriced_n = int(budget.get("unpriced_entries", 0) or 0)
    pend = projection.get("pending_approvals")
    pend_n = len(pend) if isinstance(pend, (list, tuple)) else 0
    input_req_n = sum(1 for d in desks if str(d.get("state", "")).lower() == "input_required")
    gate_n = max(pend_n, input_req_n)
    open_dor = int(projection.get("open_decisions_count", projection.get("open_decisions", 0)) or 0)
    drift_n = int(projection.get("drift_count", 0) or 0)
    ver_n = sum(1 for a in attestations if a.get("verified") or a.get("ok"))
    spend_sub = f"{tokens:,} tokens · {unpriced_n} unpriced" if unpriced_n else f"{tokens:,} tokens"
    s1 = el("span", {"id": "kpi-pipeline-sub", "class_": "muted t-xs"}, f"{done_n}/{len(desks)} ok")
    s2 = el("span", {"id": "kpi-spend-sub", "class_": "muted t-xs"}, spend_sub)
    s3 = el("a", {"id": "kpi-gov-sub", "href": "/inbox", "class_": "t-xs"}, "Approvals & Alerts →")
    s4 = el("a", {"id": "kpi-trust-sub", "href": "/audit", "class_": "t-xs"}, "Evidence & Audit →")
    t_pipe = "kpi-ok" if desks and done_n == len(desks) else ""
    t_gov = "kpi-warn" if (gate_n > 0 or open_dor > 0) else ""
    t_trust = "kpi-crit" if drift_n > 0 else ("kpi-ok" if ver_n > 0 else "")
    gov_v, trust_v = f"{gate_n} gates · {open_dor} DoR", f"{ver_n} DSSE · {drift_n} drift"
    sec_a = {"id": "exec-kpi-strip", "class_": "rdk-kpi-grid", "aria-label": "Executive KPIs"}
    return el(
        "section", sec_a,
        _kpi_tile("Pipeline Completion", ("kpi-pipeline-val", f"{pct:.0f}%", t_pipe), s1),
        _kpi_tile("Tokens & Honest Spend", ("kpi-spend-val", format_honest_cost(budget), ""), s2),
        _kpi_tile("Pending Gates & DoR", ("kpi-gov-val", gov_v, t_gov), s3),
        _kpi_tile("Trust & Attestations", ("kpi-trust-val", trust_v, t_trust), s4),
    )


def _fallback_os_summary(
    projection: Mapping[str, Any], approvals: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    raw_existing = projection.get("os_summary")
    if isinstance(raw_existing, Mapping):
        return dict(raw_existing)
    raw_d = projection.get("desks")
    desks = [d for d in raw_d if isinstance(d, Mapping)] if isinstance(raw_d, Sequence) else []
    by_stage: dict[str, Mapping[str, Any]] = {}
    for desk in desks:
        by_stage.setdefault(normalize_stage_id(desk.get("stage"), desk.get("role")), desk)
    pend_raw = projection.get("pending_approvals")
    pend_items = list(pend_raw) if isinstance(pend_raw, Sequence) else []
    pend_ids = [str(p.get("gate_id") if isinstance(p, Mapping) else p) for p in pend_items]
    dec_map = {str(a.get("gate_id") or ""): a for a in approvals if a.get("gate_id")}
    gates: list[dict[str, Any]] = []
    for sp in CANONICAL_GATE_SPECS:
        is_p = any(p == sp.gate_id or p.startswith(f"{sp.gate_id}_") for p in pend_ids)
        app = dec_map.get(sp.gate_id) or next(
            (v for k, v in dec_map.items() if k.startswith(f"{sp.gate_id}_")), None
        )
        if is_p:
            status, who = "pending", None
        elif app is not None and str(app.get("decision", "")).lower() in {"approved", "rejected"}:
            status, who = str(app["decision"]).lower(), str(app.get("principal_id") or "") or None
        else:
            status, who = "locked", None
        gates.append({"gate_id": sp.gate_id, "title": sp.title, "stage_id": sp.stage_id,
                      "status": status, "decided_by": who})
    stages = [
        {"stage_id": s.stage_id, "short_label": s.short_label, "title": s.title, "gate": s.gate,
         "state": str(by_stage[s.stage_id].get("state", "idle")) if s.stage_id in by_stage else "idle",  # noqa: E501
         "task_id": str(by_stage[s.stage_id].get("task_id", "")) or None if s.stage_id in by_stage else None}  # noqa: E501
        for s in STAGE_META_15
    ]
    open_dor = int(projection.get("open_decisions_count", projection.get("open_decisions", 0)) or 0)
    drift_n = int(projection.get("drift_count", 0) or 0)
    breaker = any(
        bool(d.get("breaker_tripped")) or str(d.get("state", "")).lower() == "failed" for d in desks
    )
    pend_gates = [
        dict(p) if isinstance(p, Mapping) else {"gate_id": str(p), "reason": "Pending human review"}
        for p in pend_items
    ]
    run_id = str(projection.get("run_id") or "")
    has_run = bool(run_id and run_id != "none")
    return {
        "run_id": run_id if has_run else None,
        "needs_decision": {
            "pending_gates": pend_gates, "blocking_dor": [], "escalations": [],
            "proposed_skills": [], "total_count": len(pend_gates) + open_dor,
        },
        "guardrails": {
            "cedar_rules_count": 0, "breaker_tripped": breaker, "sod_clean": True,
            "drift_findings_count": drift_n, "blast_radius": peak_blast_radius(projection),
            "governance_packs": [], "armed_count": 4 if has_run else 0,
        },
        "alerts": [],
        "charts": {"gate_rail": {"stages": stages, "gates": gates}},
    }


def _quick_studio_section(
    projection: Mapping[str, Any], approvals: Sequence[Mapping[str, Any]], has_studio3d: bool
) -> Node:
    pend_raw = projection.get("pending_approvals")
    pend_n = len(pend_raw) if isinstance(pend_raw, Sequence) else 0
    has_rej = any(str(a.get("decision", "")).lower() == "rejected" for a in approvals)
    master_state = "locked" if pend_n > 0 else ("rejected" if has_rej else "unlocked")
    launch: Node = (
        el("a", {"href": "/studio3d", "class_": "btn btn-ok"}, "Launch Living 3D Company Studio →")
        if has_studio3d
        else el("span", {"class_": "muted t-xs"}, "Install raildeck[studio3d] for Living 3D Floor")
    )
    actions = el(
        "div", {"class_": "action-row"},
        el("button", {"type": "button", "class_": "btn btn-sm",
                      "data-open-os-drawer": "decisions"}, "Action Center"),
        el("button", {"type": "button", "class_": "btn btn-sm",
                      "data-open-os-drawer": "guardrails"}, "Guardrails"),
        launch,
    )
    left = el(
        "div", {"class_": "pill-row"},
        render_gate_lock_glyph(master_state, "master", pend_n),
        el("strong", {"class_": "t-sm"}, "Spatial Studio & Run Control"),
        el("span", {"class_": "muted mono t-xs"},
           f"Outbox seq #{int(projection.get('last_outbox_seq', 0) or 0)}"),
    )
    bar = el("section", {"id": "quick-studio-card", "class_": "panel rdk-quick-studio"},
             left, actions)
    if has_studio3d:
        return bar
    m_chips = [el("span", {"class_": "pill pill-tier t-xs", "data-mission": m.mission_id}, m.title)
               for m in MISSION_META_8]
    preview = el(
        "details", {"id": "studio-2d-toggle", "class_": "sf"},
        el("summary", None, "8 Delivery Missions · Spatial Overview",
           el("span", {"class_": "muted mono t-xs"}, "15 stages")),
        el("div", {"class_": "pill-row"}, *m_chips),
    )
    return el("div", {"class_": "ops-stack"}, bar, preview)


def _compact_trace_drawer() -> Node:
    head = el(
        "div", {"class_": "panel-head"}, el("strong", {"id": "desk-trace-title"}, "Stage Trace"),
        el("span", {"id": "desk-trace-badge", "class_": "pill mono"}, "Select stage"),
        el("a", {"href": "/agents", "class_": "btn btn-ghost"}, "Fleet →"),
        el("button", {"type": "button", "id": "desk-trace-close", "class_": "btn btn-ghost"}, "×"),
    )
    body = el("div", {"id": "desk-trace-body", "class_": "dt-b"},
              el("p", {"class_": "muted"}, "Click any stage on the rail to inspect attempts."))
    return el("aside", {"id": "desk-trace-drawer", "class_": "dt-d", "hidden": True}, head, body)


def _unpack_deck_params(kwargs: Mapping[str, Any]) -> _DeckArgs:
    if unknown := set(kwargs) - _DECK_ALLOWED:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    if missing := [k for k in _DECK_REQUIRED if k not in kwargs]:
        raise TypeError(f"Missing required keyword argument(s): {', '.join(missing)}")
    return (kwargs["projection"], kwargs["runs"], kwargs["approvals"], kwargs["attestations"],
            bool(kwargs.get("has_studio3d", False)), str(kwargs.get("csrf_hint", "")))


def render_deck_html(**kwargs: Unpack[DeckRenderParams]) -> str:
    """Render the calm Zero-Node Raildeck OS Manager Command Deck HTML document."""
    projection, runs, approvals, attestations, has_studio3d, csrf_hint = _unpack_deck_params(kwargs)
    connected = bool(projection.get("connected", True))
    run_id = str(projection.get("run_id", ""))
    os_summary = _fallback_os_summary(projection, approvals)
    # Semantic DOM Mirror stays BEFORE the first <svg> in DOM for accessibility, folded visually.
    sum_node = el("summary", None, "Accessible Office Table (Semantic Mirror)",
                  el("span", {"class_": "muted mono t-xs"}, run_id or "none"))
    semantic_fold = el(
        "details", {"id": "semantic-mirror-fold", "class_": "sf"},
        sum_node, render_semantic_mirror(projection, approvals, include_controls=False),
    )
    cfg = chrome_config_from_projection(
        "/", "Overview", projection,
        extra={
            "runs": runs, "has_studio3d": has_studio3d, "csrf_hint": csrf_hint,
            "os_summary": os_summary, "approvals": approvals, "attestations": attestations,
            "extra_scripts": (
                "/static/deck-boot.js", "/static/live-studio.js", "/static/charts-live.js",
            ),
            "extra_css": _DECK_V11_CSS, "include_deck_js": False,
            "inline_boot_json": {
                "run_id": run_id, "connected": connected,
                "last_outbox_seq": int(projection.get("last_outbox_seq", 0) or 0),
            },
        },
    )
    return render_chrome_page(
        cfg, semantic_fold, _exec_kpi_strip(projection, attestations),
        RawSvg(render_all_dashboard_plots(os_summary, projection)),
        render_overview_detail_section(projection, attestations, os_summary=os_summary),
        _quick_studio_section(projection, approvals, has_studio3d), _compact_trace_drawer(),
    )


def _sandbox_preview_frame(title: str, preview_text: str) -> Node:
    srcdoc = (
        '<!doctype html><html><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{SANDBOX_IFRAME_CSP}">'
        "</head><body><pre>" + render(preview_text) + "</pre></body></html>"
    )
    attrs = {
        "class_": "rdk-sandbox-frame", "title": title, "sandbox": "allow-scripts",
        "referrerpolicy": "no-referrer", "allow": "", "srcdoc": srcdoc,
    }
    return el("iframe", attrs)


def _office_mini_body(projection: Mapping[str, Any], safe_hub: str) -> list[Node]:
    nodes: list[Node] = [
        render_semantic_mirror(projection, include_controls=False),
        render_studio2d(projection, compact=True),
        render_blast_radius_radar(projection, compact=True),
    ]
    if safe_hub:
        nodes.append(el("p", {"class_": "action-row"}, el("a", {
            "href": safe_hub, "class_": "btn", "rel": "noopener noreferrer",
        }, "Open Full Raildeck Deck")))
    return nodes


def _gate_review_body(
    projection: Mapping[str, Any], gate: Mapping[str, Any] | None, safe_hub: str
) -> list[Node]:
    g = gate if isinstance(gate, Mapping) else {}
    gate_id = str(g.get("gate_id") or "G2")
    review_link = el("a", {
        "href": safe_hub, "class_": "btn btn-ok", "rel": "noopener noreferrer",
    }, "Review & Decide in Hub") if safe_hub else None
    preview = str(g.get("artifact_preview") or "")
    p_node = _sandbox_preview_frame(f"Artifact Preview {gate_id}", preview) if preview else None
    card_a = {"id": "gate-review-card", "class_": "panel",
              "aria-label": "Gate Review", "data-gate-id": gate_id}
    head = el("div", {"class_": "panel-head"}, el("h2", None, f"Gate Review: {gate_id}"),
              el("span", {"class_": "pill pill-warn"}, "Human Approval Required"))
    meta = el(
        "dl", {"class_": "receipt-meta"},
        el("dt", None, "Run ID"), el("dd", {"class_": "mono"}, str(projection.get("run_id", ""))),
        el("dt", None, "Artifact Digest"),
        el("dd", {"class_": "mono truncate"}, str(g.get("artifact_digest") or "unverified")),
        el("dt", None, "Requested By"),
        el("dd", {"class_": "mono"}, str(g.get("actor") or g.get("principal_id") or "agent")),
        el("dt", None, "Summary"),
        el("dd", None, str(g.get("reason") or "Awaiting digest-bound human review")),
    )
    note = el("p", {"class_": "muted"}, "Human credentials required on authenticated Hub.")
    gate_card = el("section", card_a, head, meta, p_node, note, review_link)
    sev = str(g.get("blast_radius") or "") or None
    return [
        render_semantic_mirror(projection, include_controls=False),
        gate_card,
        render_blast_radius_radar(projection, severity_override=sev, compact=True),
    ]


def render_mcp_app_card(
    kind: str,
    *,
    projection: dict[str, Any],
    gate: dict[str, Any] | None = None,
    hub_url: str = "",
) -> str:
    """Render a strict-CSP SEP-1865 MCP App card hardened with sandbox.js opaque-origin policy."""
    if kind not in {"office-mini", "gate-review"}:
        raise ValueError(f"Unsupported MCP App card kind: {kind!r}")
    connected = bool(projection.get("connected", True))
    safe_hub = safe_url(hub_url)
    body_nodes = (_office_mini_body(projection, safe_hub) if kind == "office-mini"
                  else _gate_review_body(projection, gate, safe_hub))
    head = el(
        "head", None,
        el("meta", {"charset": "utf-8"}),
        el("meta", {"http-equiv": "Content-Security-Policy", "content": MCP_APP_CSP}),
        el("meta", {"name": "rdk-sandbox-controller", "content": "/static/sandbox.js"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("title", None, f"Raildeck MCP Card — {kind}"),
        el("style", None, RawSvg(DECK_CSS)),
    )
    body_a = {
        "class_": "mcp-app-card", "data-card-kind": kind, "data-sandbox-policy": "allow-scripts",
        "data-sandbox-controller": "/static/sandbox.js", "data-opaque-origin": "true",
        "data-click-gate-ms": "1000", "data-frozen": "false" if connected else "true",
        "data-connection": "connected" if connected else "disconnected",
    }
    body = el("body", body_a, el("main", {"class_": "deck-main"}, *body_nodes))
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, body)
    return "<!doctype html>\n" + render(doc)


__all__ = [
    "DARK_THEME_TOKENS", "DECK_CSS", "DECK_JS", "LIGHT_THEME_TOKENS",
    "MCP_APP_CSP", "SANDBOX_IFRAME_CSP", "WCAG_CONTRAST_PAIRS",
    "DeckRenderParams", "render_deck_html", "render_mcp_app_card",
]
