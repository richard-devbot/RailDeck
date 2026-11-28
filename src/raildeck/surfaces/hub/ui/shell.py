"""Deck HTML shell, calm WCAG-AA dual-theme CSS, ESM islands, and hardened SEP-1865 MCP cards."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Required, TypedDict, Unpack

from raildeck.surfaces.hub.ui.radar import render_blast_radius_radar
from raildeck.surfaces.hub.ui.receipts import render_receipts_inspector
from raildeck.surfaces.hub.ui.semantic_mirror import (
    render_ops_drawer,
    render_semantic_mirror,
    render_steering_controls,
)
from raildeck.surfaces.hub.ui.studio2d import render_event_density_strip, render_studio2d
from raildeck.surfaces.hub.ui.tokens import (
    DARK_THEME_TOKENS,
    LIGHT_THEME_TOKENS,
    WCAG_CONTRAST_PAIRS,
    build_deck_css,
    build_deck_js,
)
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render, safe_json_for_script, safe_url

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
                "class_": "run-item",
                "data-run-id": str(r.get("run_id", "")),
                "data-active": "true" if str(r.get("run_id", "")) == active_run_id else "false",
            },
            el("strong", {"class_": "mono"}, str(r.get("run_id", "unknown"))),
            el("span", {"class_": "pill"}, str(r.get("state") or r.get("run_state") or "queued")),
            el("span", {"class_": "muted"}, str(r.get("stage", "plan"))),
            el("span", {"class_": "pill pill-tier"}, str(r.get("autonomy_level", "supervised"))),
        )
        for r in runs
    ]
    body: Node = (
        el("ul", {"class_": "run-list"}, *items)
        if items
        else el("p", {"class_": "muted"}, "No runs.")
    )
    head = el("div", {"class_": "panel-head"}, el("h2", None, "Runs"),
              el("span", {"class_": "pill"}, str(len(runs))))
    return el("section", {"id": "runs-panel", "class_": "panel"}, head, body)


def _outbox_panel(projection: Mapping[str, Any]) -> Node:
    raw_events = projection.get("recent_events")
    events = (
        [e for e in raw_events if isinstance(e, Mapping)]
        if isinstance(raw_events, (list, tuple))
        else []
    )
    head = el(
        "div",
        {"class_": "panel-head"},
        el("h2", None, "Persisted Outbox Feed"),
        el("span", {"id": "live-feed-count", "class_": "muted mono"}, f"{len(events)} events"),
    )
    return el(
        "section",
        {"class_": "panel", "aria-label": "Live Outbox Stream"},
        head,
        render_event_density_strip(events),
        el("ul", {"id": "live-outbox-feed", "class_": "event-feed"}),
    )


def _approver_modal() -> Node:
    id_in = {"id": "approver-principal-id", "name": "principal_id", "type": "text",
             "required": True}
    pw_in = {"id": "approver-secret", "name": "secret", "type": "password", "required": True}
    cls_a = {"type": "button", "id": "close-approver-btn", "class_": "btn btn-ghost"}
    btns = el(
        "div",
        {"class_": "action-row"},
        el("button", {"type": "submit", "class_": "btn btn-ok"}, "Unlock 30m"),
        el("button", cls_a, "Cancel"),
    )
    form = el(
        "form",
        {"id": "approver-unlock-form"},
        el("label", {"for": "approver-principal-id"}, "Principal ID"),
        el("input", id_in),
        el("label", {"for": "approver-secret"}, "Passphrase"),
        el("input", pw_in),
        btns,
    )
    return el(
        "dialog",
        {"id": "approver-modal"},
        el("h3", None, "Unlock Approver (30m)"),
        el("p", {"class_": "muted"}, "Stored in sessionStorage only."),
        form,
        el("p", {"id": "approver-status", "class_": "muted", "aria-live": "polite"}),
    )


def _run_selector(runs: list[dict[str, Any]], active_run_id: str) -> Node:
    seen: list[str] = []
    options: list[Node] = []
    for r in runs:
        rid = str(r.get("run_id", ""))
        if rid and rid not in seen:
            seen.append(rid)
            options.append(el("option", {"value": rid, "selected": rid == active_run_id}, rid))
    if active_run_id and active_run_id not in seen:
        options.insert(0, el("option", {"value": active_run_id, "selected": True}, active_run_id))
    if not options:
        options.append(el("option", {"value": ""}, "No run"))
    return el("select", {"id": "run-selector", "aria-label": "Run"}, *options)


def _deck_header(
    projection: Mapping[str, Any], runs: list[dict[str, Any]], has_studio3d: bool
) -> Node:
    connected = bool(projection.get("connected", True))
    run_id = str(projection.get("run_id", ""))
    autonomy = str(projection.get("autonomy_level", "supervised_writes"))
    status_cls = "pill pill-ok" if connected else "pill pill-critical"
    status_text = "Connected" if connected else "Disconnected — Frozen"
    a_attrs = {
        "href": "/studio3d",
        "id": "studio3d-toggle",
        "class_": "ws-tab",
        "data-studio3d": "available",
    }
    s_attrs = {"id": "studio3d-status", "class_": "ws-tab muted", "data-studio3d": "unavailable"}
    s3d = el("a", a_attrs, "3D Glass Office") if has_studio3d else el("span", s_attrs, "2D Core")
    ws_nav = el(
        "nav",
        {"aria-label": "Views"},
        el("a", {"href": "/", "class_": "ws-tab active", "aria-current": "page"}, "Deck"),
        el("a", {"href": "/workspace", "class_": "ws-tab"}, "Workspace"),
        s3d,
        el("a", {"href": "/timeline", "class_": "ws-tab"}, "Time-Travel"),
        el("a", {"href": "/arena", "class_": "ws-tab"}, "Arena"),
        el("a", {"href": "/pip", "class_": "ws-tab"}, "PiP"),
    )
    t_attrs = {
        "type": "button",
        "id": "theme-toggle",
        "class_": "btn btn-ghost",
        "data-theme-toggle": "true",
        "aria-pressed": "false",
    }
    u_attrs = {"type": "button", "id": "unlock-approver-btn", "class_": "btn"}
    tools = el(
        "div",
        {"class_": "pill-row"},
        _run_selector(runs, run_id),
        el("span", {"id": "connection-status", "class_": status_cls}, status_text),
        el("span", {"id": "header-autonomy", "class_": "pill pill-tier"}, autonomy),
        el("button", t_attrs, "Light"),
        el("button", u_attrs, "Unlock Approver"),
    )
    brand = el("div", {"class_": "brand"}, el("h1", None, "Raildeck Command Deck"), ws_nav)
    return el("header", {"class_": "deck-header"}, brand, tools)


def _tab_btn(tid: str, label: str, active: bool) -> Node:
    return el(
        "button",
        {
            "type": "button",
            "id": f"tab-{tid}",
            "role": "tab",
            "data-tab": tid,
            "aria-selected": "true" if active else "false",
            "aria-controls": f"pane-{tid}",
        },
        label,
    )


def _tab_pane(tid: str, active: bool, child: Node) -> Node:
    attrs: dict[str, Any] = {"id": f"pane-{tid}", "role": "tabpanel", "data-pane": tid}
    if not active:
        attrs["hidden"] = True
    return el("div", attrs, child)


def _inspector_panel(projection: Mapping[str, Any], attestations: list[dict[str, Any]]) -> Node:
    tabs = el(
        "div",
        {"role": "tablist"},
        _tab_btn("steering", "Steering", True),
        _tab_btn("ops", "DoR & Drift", False),
        _tab_btn("radar", "Radar", False),
        _tab_btn("receipts", f"Receipts ({len(attestations)})", False),
    )
    return el(
        "aside",
        {"id": "command-inspector", "class_": "panel inspector-panel"},
        tabs,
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
        kwargs["projection"],
        kwargs["runs"],
        kwargs["approvals"],
        kwargs["attestations"],
        bool(kwargs.get("has_studio3d", False)),
        str(kwargs.get("csrf_hint", "")),
    )


def render_deck_html(**kwargs: Unpack[DeckRenderParams]) -> str:
    """Render the full Zero-Node Raildeck AI Manager Command Deck HTML document."""
    projection, runs, approvals, attestations, has_studio3d, csrf_hint = _unpack_deck_params(kwargs)
    connected = bool(projection.get("connected", True))
    run_id = str(projection.get("run_id", ""))
    boot_payload = safe_json_for_script(
        {
            "run_id": run_id,
            "last_outbox_seq": int(projection.get("last_outbox_seq", 0) or 0),
            "connected": connected,
        }
    )
    sub = el("div", {"class_": "sub-grid"}, _runs_panel(runs, run_id), _outbox_panel(projection))
    main_col = el(
        "div", {"class_": "workspace-main"}, render_studio2d(projection, approvals=approvals), sub
    )
    workspace = el(
        "div", {"class_": "workspace-grid"}, main_col, _inspector_panel(projection, attestations)
    )
    kbd_bar = el(
        "div",
        {"class_": "kbd-bar", "aria-label": "Keyboard Shortcuts"},
        el("span", None, el("kbd", None, "/"), " whisper"),
        el("span", None, el("kbd", None, "p"), " pause"),
        el("span", None, el("kbd", None, "t"), " theme"),
        el("span", None, el("kbd", None, "1–6"), " views"),
    )
    # Semantic DOM Mirror MUST render before the 2D SVG floorplan for accessibility & E2E.
    main = el(
        "main",
        {"class_": "deck-main"},
        el("div", {"class_": "freeze-banner", "role": "alert"}, "Connection lost — Studio frozen."),
        render_semantic_mirror(projection, approvals, include_controls=False),
        workspace,
        kbd_bar,
    )
    head = el(
        "head",
        None,
        el("meta", {"charset": "utf-8"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("meta", {"name": "rdk-csrf-hint", "content": csrf_hint}),
        el("title", None, f"Raildeck Deck — {run_id or 'Command'}"),
        el("style", None, RawSvg(DECK_CSS)),
    )
    body_attrs = {
        "id": "raildeck-app",
        "data-run-id": run_id,
        "data-revision": str(int(projection.get("revision", 0) or 0)),
        "data-csrf-hint": csrf_hint,
        "data-connection": "connected" if connected else "disconnected",
        "data-frozen": "false" if connected else "true",
    }
    body = el(
        "body",
        body_attrs,
        _deck_header(projection, runs, has_studio3d),
        main,
        _approver_modal(),
        el("script", {"id": "rdk-boot-state", "type": "application/json"}, RawSvg(boot_payload)),
        el("script", None, RawSvg(DECK_JS)),
        el("script", {"type": "module", "src": "/static/live-studio.js"}),
    )
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, body)
    return "<!doctype html>\n" + render(doc)


def _sandbox_preview_frame(title: str, preview_text: str) -> Node:
    # Opaque-origin iframe (`sandbox="allow-scripts"`, no `allow-same-origin`) + strict CSP.
    srcdoc = (
        '<!doctype html><html><head><meta charset="utf-8">'
        f'<meta http-equiv="Content-Security-Policy" content="{SANDBOX_IFRAME_CSP}">'
        "</head><body><pre>"
        + render(preview_text)
        + "</pre></body></html>"
    )
    return el(
        "iframe",
        {
            "class_": "rdk-sandbox-frame",
            "title": title,
            "sandbox": "allow-scripts",
            "referrerpolicy": "no-referrer",
            "allow": "",
            "srcdoc": srcdoc,
        },
    )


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
    link_attrs = {"href": safe_hub, "class_": "btn btn-ok", "rel": "noopener noreferrer"}
    review_link = el("a", link_attrs, "Review & Decide in Hub") if safe_hub else None
    preview = str(g.get("artifact_preview") or "")
    preview_node = (
        _sandbox_preview_frame(f"Artifact Preview {gate_id}", preview) if preview else None
    )
    head = el(
        "div",
        {"class_": "panel-head"},
        el("h2", None, f"Gate Review: {gate_id}"),
        el("span", {"class_": "pill pill-warn"}, "Human Approval Required"),
    )
    card_attrs = {
        "id": "gate-review-card",
        "class_": "panel",
        "aria-label": "Gate Review",
        "data-gate-id": gate_id,
    }
    gate_card = el(
        "section",
        card_attrs,
        head,
        el(
            "dl",
            {"class_": "receipt-meta"},
            el("dt", None, "Run ID"),
            el("dd", {"class_": "mono"}, str(projection.get("run_id", ""))),
            el("dt", None, "Artifact Digest"),
            el("dd", {"class_": "mono truncate"}, str(g.get("artifact_digest") or "unverified")),
            el("dt", None, "Requested By"),
            el("dd", {"class_": "mono"}, str(g.get("actor") or g.get("principal_id") or "agent")),
            el("dt", None, "Summary"),
            el("dd", None, str(g.get("reason") or "Awaiting digest-bound human review")),
        ),
        preview_node,
        el("p", {"class_": "muted"}, "Human credentials required on authenticated Hub."),
        review_link,
    )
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
        "head",
        None,
        el("meta", {"charset": "utf-8"}),
        el("meta", {"http-equiv": "Content-Security-Policy", "content": MCP_APP_CSP}),
        el("meta", {"name": "rdk-sandbox-controller", "content": "/static/sandbox.js"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("title", None, f"Raildeck MCP Card — {kind}"),
        el("style", None, RawSvg(DECK_CSS)),
    )
    body_attrs = {
        "class_": "mcp-app-card",
        "data-card-kind": kind,
        "data-sandbox-policy": "allow-scripts",
        "data-sandbox-controller": "/static/sandbox.js",
        "data-opaque-origin": "true",
        "data-click-gate-ms": "1000",
        "data-connection": "connected" if connected else "disconnected",
        "data-frozen": "false" if connected else "true",
    }
    body = el("body", body_attrs, el("main", {"class_": "deck-main"}, *body_nodes))
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, body)
    return "<!doctype html>\n" + render(doc)


__all__ = [
    "DARK_THEME_TOKENS",
    "DECK_CSS",
    "DECK_JS",
    "LIGHT_THEME_TOKENS",
    "MCP_APP_CSP",
    "SANDBOX_IFRAME_CSP",
    "WCAG_CONTRAST_PAIRS",
    "DeckRenderParams",
    "render_deck_html",
    "render_mcp_app_card",
]
