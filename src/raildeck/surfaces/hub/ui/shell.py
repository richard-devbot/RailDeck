"""Deck HTML shell, embedded WCAG-AA CSS, lightweight WS client, and SEP-1865 MCP App cards."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Required, TypedDict, Unpack

from raildeck.surfaces.hub.ui.radar import render_blast_radius_radar
from raildeck.surfaces.hub.ui.receipts import render_receipts_inspector
from raildeck.surfaces.hub.ui.semantic_mirror import render_semantic_mirror
from raildeck.surfaces.hub.ui.studio2d import render_studio2d
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render, safe_json_for_script, safe_url

MCP_APP_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

# High-contrast dark command-deck CSS (>=4.5:1 WCAG AA, >=24px touch targets, transitions only).
DECK_CSS = "".join(
    (
        ":root{--bg:#0b0f17;--card:#131a26;--bd:#253349;--fg:#e6edf7;--mut:#9fb0c7;",
        "--ok:#34d399;--cy:#38bdf8;--wn:#fbbf24;--hi:#fb923c;--cr:#f87171}",
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);",
        "font:14px/1.45 system-ui,sans-serif}a{color:var(--cy)}",
        ".mono{font-family:ui-monospace,Menlo,monospace}.muted{color:var(--mut)}",
        ".truncate{max-width:260px;overflow:hidden;text-overflow:ellipsis;",
        "white-space:nowrap;display:inline-block;vertical-align:bottom}",
        ".deck-header,.panel-head,.receipt-top{display:flex;flex-wrap:wrap;gap:8px;",
        "align-items:center;justify-content:space-between}",
        ".deck-header{padding:12px 18px;border-bottom:1px solid var(--bd);background:#0f1622}",
        ".brand,.pill-row,.action-row,.radar-body{display:flex;flex-wrap:wrap;gap:8px;",
        "align-items:center}.brand h1{margin:0;font-size:16px}.panel-head{margin-bottom:10px}",
        ".panel-head h2{margin:0;font-size:15px}.deck-main{max-width:1280px;margin:0 auto;",
        "padding:16px;display:grid;gap:16px}.visual-grid{display:grid;gap:16px;",
        "grid-template-columns:2fr 1fr}@media(max-width:900px){.visual-grid{",
        "grid-template-columns:1fr}}.panel{background:var(--card);border:1px solid var(--bd);",
        "border-radius:10px;padding:14px;transition:opacity .2s,filter .2s}",
        ".pill{display:inline-flex;align-items:center;min-height:24px;padding:2px 9px;",
        "border-radius:999px;border:1px solid var(--bd);background:#0d1420;font-size:12px}",
        ".pill-ok,.sev-none{border-color:var(--ok);color:var(--ok)}",
        ".pill-warn,.sev-medium{border-color:var(--wn);color:var(--wn)}",
        ".sev-high{border-color:var(--hi);color:var(--hi)}",
        ".pill-critical,.sev-critical{border-color:var(--cr);color:var(--cr)}",
        ".pill-tier,.sev-low{border-color:var(--cy);color:var(--cy)}",
        ".desk-table{width:100%;border-collapse:collapse;font-size:13px}",
        ".desk-table th,.desk-table td{padding:8px;border-bottom:1px solid var(--bd);",
        "text-align:left}.desk-table th{color:var(--mut);font-weight:600}",
        ".studio-svg,.radar-svg{display:block;max-width:100%;height:auto}",
        ".radar-legend,.gate-list,.run-list,.event-feed{list-style:none;margin:6px 0 0;",
        "padding:0;display:grid;gap:6px}.legend-item{display:flex;align-items:center;",
        "gap:8px;font-size:12px;color:var(--mut);text-transform:uppercase}",
        ".legend-item.active{color:var(--fg);font-weight:700}.dot{width:10px;height:10px;",
        "border-radius:50%;display:inline-block}.meter-grid,.receipt-meta{display:grid;",
        "grid-template-columns:auto 1fr;gap:4px 12px;margin:10px 0 0;font-size:12px}",
        ".meter-grid dt,.receipt-meta dt{color:var(--mut)}",
        ".meter-grid dd,.receipt-meta dd{margin:0}",
        ".steer-grid,.receipt-grid{display:grid;gap:10px;margin-top:10px;",
        "grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}",
        ".steer-card,.receipt-card{background:#0d1420;border:1px solid var(--bd);",
        "border-radius:8px;padding:10px;display:grid;gap:6px}.steer-card h4{margin:0;",
        "font-size:13px}.steer-card label{font-size:12px;color:var(--mut)}",
        "input,select{min-height:32px;padding:5px 8px;border-radius:6px;",
        "border:1px solid var(--bd);background:#0b111c;color:var(--fg);font-size:13px}",
        ".btn{min-height:32px;min-width:32px;padding:6px 12px;border-radius:6px;",
        "border:1px solid var(--cy);background:#12253a;color:var(--fg);font-weight:600;",
        "font-size:13px;cursor:pointer;text-decoration:none;display:inline-flex;",
        "align-items:center;justify-content:center;transition:background .15s}",
        ".btn:hover,.btn:focus-visible{background:#1a3654;outline:2px solid var(--cy)}",
        ".btn-sm{min-height:28px;padding:4px 10px;font-size:12px}",
        ".btn-ok{border-color:var(--ok);background:#0f2b22}.btn-warn{border-color:var(--wn);",
        "background:#2e240e}.btn-danger{border-color:var(--cr);background:#331518}",
        ".btn-ghost{border-color:var(--bd);background:transparent}",
        ".gate-item,.run-item{display:flex;flex-wrap:wrap;gap:8px;align-items:center;",
        "padding:6px 8px;border:1px solid var(--bd);border-radius:6px;background:#0d1420}",
        ".frozen,[data-connection='disconnected'] .studio-svg,[data-frozen='true'] .studio-svg{",
        "filter:grayscale(1);opacity:.55}.freeze-banner{display:none;padding:8px 14px;",
        "background:#2f1719;border:1px solid var(--cr);border-radius:8px;color:#fecaca;",
        "font-weight:600}[data-connection='disconnected'] .freeze-banner,",
        "[data-frozen='true'] .freeze-banner{display:block}dialog.approver-modal{",
        "background:var(--card);color:var(--fg);border:1px solid var(--cy);border-radius:10px;",
        "padding:16px;max-width:380px;width:92%}dialog.approver-modal::backdrop{",
        "background:rgba(4,8,14,.75)}",
    )
)

# Vanilla JS WebSocket client with immediate No-Fake-Activity freeze & sessionStorage-only token.
DECK_JS = "".join(
    (
        "(function(){const root=document.getElementById('raildeck-app');if(!root)return;",
        "const runId=root.dataset.runId||'',csrfHint=root.dataset.csrfHint||'';",
        "const statusEl=document.getElementById('connection-status');",
        "const studioStatus=document.getElementById('studio2d-status');",
        "const feedEl=document.getElementById('live-outbox-feed');",
        "const TOKEN_KEY='rdk_approve_token';let lastBeat=Date.now(),ws=null;",
        "function setFrozen(f,why){const c=f?'disconnected':'connected';",
        "root.dataset.connection=c;root.dataset.frozen=f?'true':'false';",
        "for(const id of ['semantic-studio','studio-2d','studio-2d-svg']){",
        "const n=document.getElementById(id);if(!n)continue;",
        "n.dataset.connection=c;n.dataset.frozen=f?'true':'false';",
        "n.classList.toggle('frozen',f);}",
        "if(statusEl)statusEl.textContent=f?('Disconnected — Frozen: '+why):'Connected';",
        "if(studioStatus&&f)studioStatus.textContent='Frozen — WebSocket disconnected';}",
        "function appendEvent(e){if(!feedEl)return;const li=document.createElement('li');",
        "li.className='gate-item mono';const seq=e&&e.seq!=null?'#'+e.seq:'#?';",
        "li.textContent=seq+' ['+(e&&e.event_type?e.event_type:'event')+'] '+(e&&e.actor||'');",
        "feedEl.prepend(li);while(feedEl.children.length>20)feedEl.lastChild.remove();}",
        "function connectWs(){if(typeof WebSocket==='undefined')return;",
        "const p=location.protocol==='https:'?'wss:':'ws:';",
        "const u=p+'//'+location.host+'/ws/events?run_id='+encodeURIComponent(runId);",
        "try{ws=new WebSocket(u);}catch(_e){setFrozen(true,'unavailable');return;}",
        "ws.onopen=function(){lastBeat=Date.now();setFrozen(false,'');};",
        "ws.onmessage=function(ev){lastBeat=Date.now();setFrozen(false,'');",
        "try{appendEvent(JSON.parse(ev.data));}catch(_e){}};",
        "ws.onerror=function(){setFrozen(true,'ws error');};",
        "ws.onclose=function(){setFrozen(true,'ws closed');setTimeout(connectWs,3000);};}",
        "setInterval(function(){if(ws&&ws.readyState===1&&Date.now()-lastBeat>30000)",
        "setFrozen(true,'stale heartbeat');},5000);",
        "function authHeaders(){const h={'Content-Type':'application/json'};",
        "const t=window.sessionStorage.getItem(TOKEN_KEY)||'';",
        "if(t)h['X-Raildeck-Approve-Token']=t;if(csrfHint)h['X-Raildeck-CSRF']=csrfHint;",
        "return h;}",
        "const modal=document.getElementById('approver-modal');",
        "const openBtn=document.getElementById('unlock-approver-btn');",
        "const closeBtn=document.getElementById('close-approver-btn');",
        "const uForm=document.getElementById('approver-unlock-form');",
        "const uMsg=document.getElementById('approver-status');",
        "if(openBtn&&modal)openBtn.addEventListener('click',function(){modal.showModal();});",
        "if(closeBtn&&modal)closeBtn.addEventListener('click',function(){modal.close();});",
        "if(uForm)uForm.addEventListener('submit',async function(ev){ev.preventDefault();",
        "const fd=new FormData(uForm);",
        "const b={principal_id:String(fd.get('principal_id')||''),",
        "secret:String(fd.get('secret')||'')};",
        "const r=await fetch('/api/approver-session',{method:'POST',headers:authHeaders(),",
        "body:JSON.stringify(b)});const d=await r.json().catch(function(){return {};});",
        "if(r.ok&&d.token){window.sessionStorage.setItem(TOKEN_KEY,String(d.token));",
        "if(uMsg)uMsg.textContent='Approver unlocked (30m, sessionStorage).';",
        "if(modal)modal.close();}",
        "else if(uMsg)uMsg.textContent='Rejected: '+String(d.error||r.status);});",
        "function wireSteer(id,ep){const f=document.getElementById(id);if(!f)return;",
        "f.addEventListener('submit',async function(ev){ev.preventDefault();",
        "const fd=new FormData(f);const p={run_id:runId,command_id:'cmd-'+Date.now(),",
        "expected_revision:Number(root.dataset.revision||'0')};",
        "fd.forEach(function(v,k){p[k]=String(v);});",
        "if(ev.submitter&&ev.submitter.name)p[ev.submitter.name]=ev.submitter.value;",
        "const r=await fetch(ep,{method:'POST',headers:authHeaders(),body:JSON.stringify(p)});",
        "if(r.status===401||(r.status===403&&!window.sessionStorage.getItem(TOKEN_KEY))){",
        "if(modal)modal.showModal();}",
        "const o=await r.json().catch(function(){return {};});",
        "if(!r.ok){appendEvent({seq:'ERR '+r.status,event_type:ep,",
        "actor:String(o.error||r.status)});return;}",
        "if(o.revision!=null)root.dataset.revision=String(o.revision);",
        "appendEvent({seq:o.seq!=null?o.seq:'ack',event_type:ep,",
        "actor:o.actor||'manager'});});}",
        "wireSteer('steer-pause-form','/api/steer/pause');",
        "wireSteer('steer-whisper-form','/api/steer/whisper');",
        "wireSteer('steer-autonomy-form','/api/steer/autonomy');",
        "wireSteer('steer-approve-form','/api/approvals/decide');",
        "document.querySelectorAll('[data-verify-run]').forEach(function(b){",
        "b.addEventListener('click',function(){appendEvent({seq:'verify',",
        "event_type:'rdk attest verify',actor:b.dataset.verifyRun||''});});});",
        "connectWs();})();",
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
        else el("p", {"class_": "muted"}, "No runs recorded.")
    )
    count = el("span", {"class_": "pill"}, str(len(runs)))
    head = el("div", {"class_": "panel-head"}, el("h2", None, "Runs"), count)
    return el("section", {"id": "runs-panel", "class_": "panel", "aria-label": "Runs"}, head, body)


def _approver_modal() -> Node:
    id_in: dict[str, Any] = {"id": "approver-principal-id", "name": "principal_id", "type": "text"}
    id_in["required"] = True
    pw_in = {"id": "approver-secret", "name": "secret", "type": "password", "required": True}
    cancel = {"type": "button", "id": "close-approver-btn", "class_": "btn btn-ghost"}
    btns = el(
        "div",
        {"class_": "action-row"},
        el("button", {"type": "submit", "class_": "btn btn-ok"}, "Unlock 30m Token"),
        el("button", cancel, "Cancel"),
    )
    form = el(
        "form",
        {"id": "approver-unlock-form", "class_": "steer-card"},
        el("label", {"for": "approver-principal-id"}, "Principal ID"),
        el("input", id_in),
        el("label", {"for": "approver-secret"}, "Passphrase"),
        el("input", pw_in),
        btns,
    )
    attrs = {"id": "approver-modal", "class_": "approver-modal", "aria-label": "Unlock Approver"}
    return el(
        "dialog",
        attrs,
        el("h3", None, "Unlock Approver Session (30m)"),
        el("p", {"class_": "muted"}, "Token is stored in sessionStorage only."),
        form,
        el("p", {"id": "approver-status", "class_": "muted", "aria-live": "polite"}),
    )


def _deck_header(projection: Mapping[str, Any], has_studio3d: bool) -> Node:
    connected = bool(projection.get("connected", True))
    status_cls = "pill pill-ok" if connected else "pill pill-critical"
    status_text = "Connected (Live Outbox)" if connected else "Disconnected — Frozen"
    a_attrs = {"href": "/studio3d", "id": "studio3d-toggle", "class_": "btn btn-sm"}
    a_attrs["data-studio3d"] = "available"
    s_attrs = {"id": "studio3d-status", "class_": "pill muted", "data-studio3d": "unavailable"}
    s3d = el("a", a_attrs, "3D Glass Office") if has_studio3d else el("span", s_attrs, "2D Core")
    brand = el(
        "div",
        {"class_": "brand"},
        el("h1", None, "Raildeck Command Deck"),
        el("span", {"id": "connection-status", "class_": status_cls}, status_text),
    )
    u_attrs = {"type": "button", "id": "unlock-approver-btn", "class_": "btn btn-sm"}
    nav = el(
        "nav",
        {"class_": "pill-row", "aria-label": "Deck Actions"},
        s3d,
        el("button", u_attrs, "Unlock Approver"),
    )
    return el("header", {"class_": "deck-header"}, brand, nav)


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
    visuals = el(
        "div",
        {"class_": "visual-grid"},
        render_studio2d(projection),
        render_blast_radius_radar(projection),
    )
    outbox = el(
        "section",
        {"class_": "panel", "aria-label": "Live Outbox Stream"},
        el("h2", None, "Persisted Outbox Feed"),
        el("ul", {"id": "live-outbox-feed", "class_": "event-feed"}),
    )
    # Semantic DOM Mirror MUST render before the 2D SVG floorplan for accessibility & E2E.
    main = el(
        "main",
        {"class_": "deck-main"},
        el("div", {"class_": "freeze-banner", "role": "alert"}, "Connection lost — Studio frozen."),
        render_semantic_mirror(projection, approvals, include_controls=True),
        visuals,
        render_receipts_inspector(attestations),
        _runs_panel(runs, run_id),
        outbox,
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
    body = el(
        "body",
        {
            "id": "raildeck-app",
            "data-run-id": run_id,
            "data-revision": str(int(projection.get("revision", 0) or 0)),
            "data-csrf-hint": csrf_hint,
            "data-connection": "connected" if connected else "disconnected",
            "data-frozen": "false" if connected else "true",
        },
        _deck_header(projection, has_studio3d),
        main,
        _approver_modal(),
        el("script", {"id": "rdk-boot-state", "type": "application/json"}, RawSvg(boot_payload)),
        el("script", None, RawSvg(DECK_JS)),
    )
    return "<!doctype html>\n" + render(el("html", {"lang": "en"}, head, body))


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
    card_attrs = {"id": "gate-review-card", "class_": "panel", "aria-label": "Gate Review"}
    card_attrs["data-gate-id"] = gate_id
    gate_card = el(
        "section",
        card_attrs,
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, f"Gate Review: {gate_id}"),
            el("span", {"class_": "pill pill-warn"}, "Human Approval Required"),
        ),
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
    """Render a strict-CSP SEP-1865 MCP App card (`office-mini` or `gate-review`)."""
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
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("title", None, f"Raildeck MCP Card — {kind}"),
        el("style", None, RawSvg(DECK_CSS)),
    )
    body = el(
        "body",
        {
            "class_": "mcp-app-card",
            "data-card-kind": kind,
            "data-connection": "connected" if connected else "disconnected",
            "data-frozen": "false" if connected else "true",
        },
        el("main", {"class_": "deck-main"}, *body_nodes),
    )
    return "<!doctype html>\n" + render(el("html", {"lang": "en"}, head, body))
