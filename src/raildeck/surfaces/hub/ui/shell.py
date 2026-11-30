"""Deck HTML shell on unified _chrome.py, KPI strip, 15-stop proof subway & SEP-1865 MCP cards."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Required, TypedDict, Unpack

from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.radar import format_honest_cost, render_blast_radius_radar
from raildeck.surfaces.hub.ui.receipts import render_receipts_inspector
from raildeck.surfaces.hub.ui.semantic_mirror import (
    render_ops_drawer,
    render_semantic_mirror,
    render_steering_controls,
)
from raildeck.surfaces.hub.ui.stage_meta import STAGE_META_15
from raildeck.surfaces.hub.ui.studio2d import (
    beacon_for_desk,
    normalize_stage_id,
    render_event_density_strip,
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
_DECK_V11_CSS = "".join(
    (
        ".sf{order:99;border:1px dashed var(--b);border-radius:8px;background:var(--c2);",
        "padding:6px 10px;opacity:.88}.sf[open]{opacity:1;border-style:solid;background:var(--c)}",
        ".sf summary{cursor:pointer;font:500 11.5px var(--font-mono);color:var(--m);",
        "list-style:none;display:flex;justify-content:space-between;align-items:center}",
        ".sf[open] summary{margin-bottom:8px;color:var(--f)}.kbd-bar{order:100}",
        ".sw-t{display:flex;flex-wrap:wrap;gap:4px;padding-top:4px}",
        ".sw-s{display:inline-flex;align-items:center;gap:4px;padding:3px 7px;border:1px solid ",
        "var(--b);border-left:3px solid var(--m);border-radius:6px;background:var(--c2);",
        "color:var(--f);font:600 11px var(--font-mono);cursor:pointer;min-height:24px}",
        ".sw-s:hover{background:var(--hover)}.hd{display:grid;gap:8px;",
        "grid-template-columns:1fr 1fr}.dc{display:flex;align-items:center;gap:10px;",
        "background:var(--c);border:1px solid var(--b);",
        "border-radius:8px;padding:8px 10px}.dr{width:40px;height:40px;border-radius:50%;",
        "display:grid;place-items:center;font:700 11px var(--font-mono);border:2px solid ",
        "var(--accent-bd);background:var(--c2);flex-shrink:0}.dt-d{margin-top:8px;padding:10px;",
        "border:1px solid var(--accent-bd);border-radius:8px;background:var(--c2);display:grid;",
        "gap:8px}.dt-b{display:grid;gap:6px}",
    )
)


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


def _runs_panel(runs: list[dict[str, Any]], active_run_id: str) -> Node:
    items = [
        el(
            "li",
            {
                "class_": "run-item", "data-run-id": str(r.get("run_id", "")),
                "data-active": "true" if str(r.get("run_id", "")) == active_run_id else "false",
            },
            el("strong", {"class_": "mono"}, str(r.get("run_id", "unknown"))),
            el("span", {"class_": "pill"}, str(r.get("state") or r.get("run_state") or "queued")),
            el("span", {"class_": "muted"}, str(r.get("stage", "plan"))),
            el("span", {"class_": "pill pill-tier"}, str(r.get("autonomy_level", "supervised"))),
        )
        for r in runs
    ]
    body = el("ul", {"class_": "run-list"}, *items) if items else el("p", {"class_": "muted"}, "No")
    head = el("div", {"class_": "panel-head"}, el("h2", None, "Runs"),
              el("span", {"class_": "pill"}, str(len(runs))))
    return el("section", {"id": "runs-panel", "class_": "panel"}, head, body)


def _outbox_panel(projection: Mapping[str, Any]) -> Node:
    raw = projection.get("recent_events")
    evs = [e for e in raw if isinstance(e, Mapping)] if isinstance(raw, (list, tuple)) else []
    head = el("div", {"class_": "panel-head"}, el("h2", None, "Persisted Outbox Feed"),
              el("span", {"id": "live-feed-count", "class_": "muted mono"}, f"{len(evs)} events"))
    feed = el("ul", {"id": "live-outbox-feed", "class_": "event-feed"})
    return el("section", {"class_": "panel", "aria-label": "Live Outbox Stream"},
              head, render_event_density_strip(evs), feed)


def _kpi_tile(label: str, val_id: str, val: str, sub: Node) -> Node:
    return el("article", {"class_": "rdk-kpi-card"}, el("span", {"class_": "muted t-xs"}, label),
              el("strong", {"id": val_id, "class_": "t-lg mono"}, val), sub)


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
    sec_a = {"id": "exec-kpi-strip", "class_": "rdk-kpi-grid", "aria-label": "Executive KPIs"}
    return el(
        "section", sec_a,
        _kpi_tile("Pipeline Completion", "kpi-pipeline-val", f"{pct:.0f}%", s1),
        _kpi_tile("Tokens & Honest Spend", "kpi-spend-val", format_honest_cost(budget), s2),
        _kpi_tile("Pending Gates & DoR", "kpi-gov-val", f"{gate_n} gates · {open_dor} DoR", s3),
        _kpi_tile("Trust & Attestations", "kpi-trust-val", f"{ver_n} DSSE · {drift_n} drift", s4),
    )


def _proof_subway_and_dials(
    projection: Mapping[str, Any], attestations: list[dict[str, Any]]
) -> tuple[Node, Node]:
    raw_d = projection.get("desks")
    by_stage: dict[str, Mapping[str, Any]] = {}
    if isinstance(raw_d, (list, tuple)):
        for d in raw_d:
            if isinstance(d, Mapping):
                by_stage.setdefault(normalize_stage_id(d.get("stage"), d.get("role")), d)
    stops: list[Node] = []
    for s in STAGE_META_15:
        desk = by_stage.get(s.stage_id)
        _, color = beacon_for_desk(desk) if desk else ("Idle", "var(--m)")
        btn_a: dict[str, Any] = {
            "type": "button", "class_": "sw-s", "data-subway-stage": s.stage_id,
            "style": f"border-left-color:{color}",
        }
        lbl = f"{s.short_label}·{s.gate}" if s.gate else s.short_label
        stops.append(el("button", btn_a, lbl))
    subway = el(
        "section", {"id": "proof-subway", "class_": "panel", "aria-label": "15-Stop Proof Subway"},
        el("div", {"class_": "panel-head"}, el("h2", None, "15-Stop Proof Subway"),
           el("a", {"href": "/agents", "class_": "t-xs"}, "All agents →")),
        el("div", {"class_": "sw-t"}, *stops),
    )
    desks = list(by_stage.values())
    done_n = sum(1 for d in desks if str(d.get("state", "")).lower() == "succeeded")
    pct = round((done_n / max(1, len(desks))) * 100) if desks else 0
    drift_n = int(projection.get("drift_count", 0) or 0)
    auto = projection.get("autonomy_level", "supervised_writes")
    rstate = projection.get("run_state", "queued")
    d1_sub = el("div", {"id": "dial-delivery-sub", "class_": "muted t-xs"}, f"{auto} · {rstate}")
    d2_val = "OK" if drift_n == 0 else f"!{drift_n}"
    d2_sub = el("div", {"id": "dial-trust-sub", "class_": "muted t-xs"},
                f"{len(attestations)} receipts · {drift_n} drift")
    dials = el(
        "section", {"id": "health-dials", "class_": "hd", "aria-label": "Dual Health Dials"},
        el("div", {"class_": "dc"}, el("div", {"id": "dial-delivery", "class_": "dr"}, f"{pct}%"),
           el("div", None, el("strong", {"class_": "t-sm"}, "Delivery & Autonomy"), d1_sub)),
        el("div", {"class_": "dc"}, el("div", {"id": "dial-trust", "class_": "dr"}, d2_val),
           el("div", None, el("strong", {"class_": "t-sm"}, "Trust & Traceability"), d2_sub)),
    )
    return subway, dials


def _tab_btn(tid: str, label: str, active: bool) -> Node:
    attrs = {
        "type": "button", "id": f"tab-{tid}", "role": "tab", "data-tab": tid,
        "aria-selected": "true" if active else "false", "aria-controls": f"pane-{tid}",
    }
    return el("button", attrs, label)


def _tab_pane(tid: str, active: bool, child: Node) -> Node:
    attrs: dict[str, Any] = {"id": f"pane-{tid}", "role": "tabpanel", "data-pane": tid}
    if not active:
        attrs["hidden"] = True
    return el("div", attrs, child)


def _inspector_panel(projection: Mapping[str, Any], attestations: list[dict[str, Any]]) -> Node:
    rcpt_lbl = f"Receipts ({len(attestations)})"
    tabs = el(
        "div", {"role": "tablist"},
        _tab_btn("steering", "Steering", True), _tab_btn("ops", "DoR & Drift", False),
        _tab_btn("radar", "Radar", False), _tab_btn("receipts", rcpt_lbl, False),
    )
    return el(
        "aside", {"id": "command-inspector", "class_": "panel inspector-panel"}, tabs,
        _tab_pane("steering", True, render_steering_controls(projection)),
        _tab_pane("ops", False, render_ops_drawer(projection)),
        _tab_pane("radar", False, render_blast_radius_radar(projection)),
        _tab_pane("receipts", False, render_receipts_inspector(attestations)),
    )


def _unpack_deck_params(kwargs: Mapping[str, Any]) -> _DeckArgs:
    unknown = set(kwargs) - _DECK_ALLOWED
    if unknown:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    missing = [k for k in _DECK_REQUIRED if k not in kwargs]
    if missing:
        raise TypeError(f"Missing required keyword argument(s): {', '.join(missing)}")
    return (
        kwargs["projection"], kwargs["runs"], kwargs["approvals"], kwargs["attestations"],
        bool(kwargs.get("has_studio3d", False)), str(kwargs.get("csrf_hint", "")),
    )


def render_deck_html(**kwargs: Unpack[DeckRenderParams]) -> str:
    """Render the full Zero-Node Raildeck AI Manager Command Deck HTML document."""
    projection, runs, approvals, attestations, has_studio3d, csrf_hint = _unpack_deck_params(kwargs)
    connected = bool(projection.get("connected", True))
    run_id = str(projection.get("run_id", ""))
    sub = el("div", {"class_": "sub-grid"}, _runs_panel(runs, run_id), _outbox_panel(projection))
    studio = render_studio2d(projection, approvals=approvals)
    main_col = el("div", {"class_": "workspace-main"}, studio, sub)
    insp = _inspector_panel(projection, attestations)
    workspace = el("div", {"class_": "workspace-grid"}, main_col, insp)
    kbd_bar = el(
        "div", {"class_": "kbd-bar", "aria-label": "Keyboard Shortcuts"},
        el("span", None, el("kbd", None, "⌘K"), " palette"),
        el("span", None, el("kbd", None, "/"), " whisper"),
        el("span", None, el("kbd", None, "p"), " pause"),
        el("span", None, el("kbd", None, "t"), " theme"),
        el("span", None, el("kbd", None, "1–6"), " views"),
    )
    # Semantic DOM Mirror stays before <svg> in DOM for accessibility, visually folded to footer.
    sum_node = el("summary", None, "Accessible Office Table (Semantic Mirror)",
                  el("span", {"class_": "muted mono t-xs"}, run_id or "none"))
    semantic_fold = el(
        "details", {"id": "semantic-mirror-fold", "class_": "sf"},
        sum_node, render_semantic_mirror(projection, approvals, include_controls=False),
    )
    subway, dials = _proof_subway_and_dials(projection, attestations)
    kpis = _exec_kpi_strip(projection, attestations)
    cfg = chrome_config_from_projection(
        "/", f"Overview — {run_id}" if run_id else "Overview", projection,
        extra={
            "runs": runs, "has_studio3d": has_studio3d, "csrf_hint": csrf_hint,
            "extra_scripts": ("/static/live-studio.js",), "extra_css": _DECK_V11_CSS,
            "include_deck_js": True,
            "inline_boot_json": {
                "run_id": run_id,
                "last_outbox_seq": int(projection.get("last_outbox_seq", 0) or 0),
                "connected": connected,
            },
        },
    )
    return render_chrome_page(cfg, semantic_fold, kpis, subway, dials, workspace, kbd_bar)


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
        attrs = {"href": safe_hub, "class_": "btn", "rel": "noopener noreferrer"}
        nodes.append(el("p", {"class_": "action-row"}, el("a", attrs, "Open Full Raildeck Deck")))
    return nodes


def _gate_review_body(
    projection: Mapping[str, Any], gate: Mapping[str, Any] | None, safe_hub: str
) -> list[Node]:
    g = gate if isinstance(gate, Mapping) else {}
    gate_id = str(g.get("gate_id") or "G2")
    link_a = {"href": safe_hub, "class_": "btn btn-ok", "rel": "noopener noreferrer"}
    review_link = el("a", link_a, "Review & Decide in Hub") if safe_hub else None
    preview = str(g.get("artifact_preview") or "")
    p_node = _sandbox_preview_frame(f"Artifact Preview {gate_id}", preview) if preview else None
    card_a = {
        "id": "gate-review-card", "class_": "panel",
        "aria-label": "Gate Review", "data-gate-id": gate_id,
    }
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
    body_nodes = (
        _office_mini_body(projection, safe_hub)
        if kind == "office-mini"
        else _gate_review_body(projection, gate, safe_hub)
    )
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
