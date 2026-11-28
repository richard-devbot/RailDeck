"""Deck HTML shell, calm WCAG-AA dual-theme CSS, WS client, and SEP-1865 MCP App cards."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Required, TypedDict, Unpack

from raildeck.surfaces.hub.ui.radar import render_blast_radius_radar
from raildeck.surfaces.hub.ui.receipts import render_receipts_inspector
from raildeck.surfaces.hub.ui.semantic_mirror import (
    render_semantic_mirror,
    render_steering_controls,
)
from raildeck.surfaces.hub.ui.studio2d import render_studio2d
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render, safe_json_for_script, safe_url

MCP_APP_CSP = (
    "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)

# Calm dark-first + light WCAG-AA CSS (>=4.5:1 contrast, >=24px targets, transitions only).
DECK_CSS = "".join(
    (
        ":root{--bg:#090d14;--s:#0e141f;--c:#121926;--c2:#0b111c;--b:#1f2b3d;--bh:#2d3f59;",
        "--f:#e8eef7;--m:#94a6be;--ok:#34d399;--cy:#38bdf8;--wn:#fbbf24;--cr:#f87171}",
        "html[data-theme='light']{--bg:#f4f7fb;--s:#fff;--c:#fff;--c2:#f1f5f9;--b:#d5dfec;",
        "--bh:#a9bdd6;--f:#0f172a;--m:#475569;--ok:#047857;--cy:#0369a1;--wn:#b45309;",
        "--cr:#b91c1c}*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--f);",
        "font:14px/1.45 system-ui}a{color:var(--cy);text-decoration:none}.mono{font:12px ",
        "monospace}.muted,th,dt,label,.kbd-bar{color:var(--m);font-size:12px}.truncate{",
        "max-width:170px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}header,",
        ".panel-head,.receipt-top,.brand,nav,.pill-row,.action-row,.radar-body,.gate-item,",
        ".run-item,.kbd-bar,[role=tablist],.legend-item{display:flex;flex-wrap:wrap;gap:6px;",
        "align-items:center}header,.panel-head,.receipt-top{justify-content:space-between}",
        "header{position:sticky;top:0;z-index:9;padding:8px 14px;background:var(--s)}header,",
        "[role=tablist],th,td{border-bottom:1px solid var(--b)}h1,h2,h4{margin:0;font-size:14px}",
        ".ws-tab,[role=tab],.pill,.btn{display:inline-flex;align-items:center;min-height:26px;",
        "padding:3px 8px;font:600 12px system-ui;cursor:pointer}.ws-tab,[role=tab],.btn-ghost{",
        "background:none}.ws-tab,[role=tab]{color:var(--m);border:1px solid #0000}.ws-tab.active,",
        "[aria-selected=true]{color:var(--f);border-color:var(--bh)}:focus-visible{",
        "outline:2px solid var(--cy)}main,.workspace-grid,.sub-grid,.workspace-main,aside,",
        ".steer-grid,.receipt-grid,ul,form,article{display:grid;gap:8px}main{max-width:1360px;",
        "margin:0 auto;padding:14px}.workspace-grid{align-items:start;grid-template-columns:",
        "1.55fr 330px}.sub-grid{grid-template-columns:1fr 1fr}@media(max-width:960px){",
        ".workspace-grid,.sub-grid{grid-template-columns:1fr}}.panel,form,article,.gate-item,",
        ".run-item,.pill,input,select,.btn,kbd,dialog,.freeze-banner{border:1px solid var(--b);",
        "border-radius:8px}.panel,form,article,.gate-item,.run-item{padding:9px}form,article,",
        ".gate-item,.run-item,.pill,.ws-tab.active,[aria-selected=true],.btn{background:var(--c2)}",
        ".panel,dialog{background:var(--c)}[role=tablist]{padding-bottom:6px}[hidden]{",
        "display:none}[role=tabpanel] .panel{border:0;padding:0}.pill{border-radius:99px;",
        "cursor:default}.pill-ok,.sev-none,.btn-ok{border-color:var(--ok);color:var(--ok)}",
        ".pill-warn,.sev-medium,.btn-warn{border-color:var(--wn);color:var(--wn)}.sev-high{",
        "border-color:#fb923c;color:#fb923c}.pill-critical,.sev-critical,.btn-danger{",
        "border-color:var(--cr);color:var(--cr)}.pill-tier,.sev-low,.btn,dialog{",
        "border-color:var(--cy)}.pill-tier,.sev-low{color:var(--cy)}table{width:100%;",
        "border-collapse:collapse;font-size:12.5px}th,td{padding:6px;text-align:left}svg{",
        "display:block;max-width:100%;height:auto}.studio-room{cursor:pointer}.r-bg{",
        "fill:var(--c);stroke-width:1.6}.r-tr,.r-br{stroke-width:8;stroke-linecap:round}",
        ".r-tr{stroke:var(--b)}.studio-room text{fill:var(--f);font-size:11px}.studio-room ",
        "text:first-of-type{font-weight:700}.studio-room text:last-of-type{fill:var(--m);",
        "font-size:10px}ul{list-style:none;margin:4px 0 0;padding:0}.dot{width:9px;height:9px;",
        "border-radius:50%}dl{display:grid;grid-template-columns:auto 1fr;gap:4px 9px;margin:6px ",
        "0 0;font-size:12px}dd{margin:0}input,select{min-height:28px;padding:4px 7px;",
        "background:var(--s);color:var(--f)}.btn{color:var(--f)}kbd{font:11px monospace;",
        "padding:1px 4px}.frozen,[data-frozen=true] svg{filter:grayscale(1);opacity:.55}",
        ".freeze-banner{display:none;padding:8px 12px;border-color:var(--cr);color:var(--cr)}",
        "[data-frozen=true] .freeze-banner{display:block}dialog{color:var(--f);padding:14px}",
    )
)

# Vanilla JS: WS No-Fake-Activity freeze, sessionStorage theme/token, tabs, shortcuts.
DECK_JS = "".join(
    (
        "(()=>{const $=i=>document.getElementById(i),qa=s=>document.querySelectorAll(s),",
        "root=$('raildeck-app');if(!root)return;const d=document.documentElement,ds=root.dataset,",
        "rid=ds.runId||'',cs=ds.csrfHint||'',fd=$('live-outbox-feed'),tb=$('theme-toggle'),",
        "TK='rdk_approve_token',TH='rdk_theme',sg=sessionStorage,enc=encodeURIComponent,J=JSON,",
        "go=u=>location.href=u,sa=(n,k,v)=>n.setAttribute(k,v);let bt=Date.now(),ws=0;",
        "const setT=t=>{const l=t==='light';d.dataset.theme=l?'light':'dark';",
        "try{sg.setItem(TH,d.dataset.theme);}catch(_){}tb&&(tb.textContent=l?'Dark':'Light',",
        "sa(tb,'aria-pressed',l));};try{setT(sg.getItem(TH));}catch(_){setT('dark');}",
        "tb&&(tb.onclick=()=>setT(d.dataset.theme==='light'?'dark':'light'));",
        "const selT=n=>{qa('[data-tab]').forEach(b=>sa(b,'aria-selected',b.dataset.tab===n));",
        "qa('[data-pane]').forEach(p=>p.hidden=p.dataset.pane!==n);};",
        "qa('[data-tab]').forEach(b=>b.onclick=()=>selT(b.dataset.tab));",
        "$('run-selector')&&($('run-selector').onchange=e=>e.target.value&&",
        "go('/?run_id='+enc(e.target.value)));",
        "qa('.studio-room').forEach(g=>{const pk=()=>{selT('steering');const t=g.dataset.taskId;",
        "t&&($('pause-task-id').value=$('whisper-task-id').value=t);};g.onclick=pk;",
        "g.onkeydown=e=>(e.key==='Enter'||e.key===' ')&&(e.preventDefault(),pk());});",
        "const frz=(f,w)=>{const c=f?'disconnected':'connected';",
        "[root,$('semantic-studio'),$('studio-2d'),$('studio-2d-svg')].forEach(n=>n&&(",
        "n.dataset.connection=c,n.dataset.frozen=''+!!f,n.classList.toggle('frozen',!!f)));",
        "$('connection-status')&&($('connection-status').textContent=f?'Frozen:'+w:'Connected');",
        "f&&$('studio2d-status')&&($('studio2d-status').textContent='Frozen');};",
        "const appendEvent=e=>{if(!fd)return;const li=document.createElement('li');",
        "li.className='mono';li.textContent=(e?.seq!=null?'#'+e.seq:'#?')+' ['+",
        "(e?.event_type||'ev')+'] '+(e?.actor||'');fd.prepend(li);",
        "while(fd.children.length>20)fd.lastChild.remove();};",
        "const cWs=()=>{if(typeof WebSocket==='undefined')return;try{ws=new WebSocket(",
        "(location.protocol==='https:'?'wss:':'ws:')+'//'+location.host+'/ws/events?run_id='+",
        "enc(rid));}catch(_){frz(1,'off');return;}ws.onopen=()=>{bt=Date.now();frz(0,'');};",
        "ws.onmessage=ev=>{bt=Date.now();frz(0,'');try{appendEvent(J.parse(ev.data));}catch(_){}};",
        "ws.onerror=()=>frz(1,'err');ws.onclose=()=>{frz(1,'off');setTimeout(cWs,3000);};};",
        "setInterval(()=>ws?.readyState===1&&Date.now()-bt>30000&&frz(1,'stale'),5000);",
        "const post=(u,b)=>{const h={'Content-Type':'application/json'},t=sg.getItem(TK);",
        "t&&(h['X-Raildeck-Approve-Token']=t);cs&&(h['X-Raildeck-CSRF']=cs);",
        "return fetch(u,{method:'POST',headers:h,body:J.stringify(b)});},",
        "md=$('approver-modal'),uf=$('approver-unlock-form'),um=$('approver-status');",
        "$('unlock-approver-btn')&&($('unlock-approver-btn').onclick=()=>md?.showModal());",
        "$('close-approver-btn')&&($('close-approver-btn').onclick=()=>md?.close());",
        "uf&&(uf.onsubmit=async ev=>{ev.preventDefault();const f=new FormData(uf),",
        "r=await post('/api/approver-session',{principal_id:''+f.get('principal_id'),",
        "secret:''+f.get('secret')}),x=await r.json().catch(()=>({}));",
        "r.ok&&x.token?(sg.setItem(TK,''+x.token),um&&(um.textContent='Unlocked.'),md?.close()):",
        "um&&(um.textContent='Err:'+r.status);});",
        "[['pause','/api/steer/pause'],['whisper','/api/steer/whisper'],",
        "['autonomy','/api/steer/autonomy'],['approve','/api/approvals/decide']].forEach(",
        "([k,ep])=>{const f=$('steer-'+k+'-form');f&&(f.onsubmit=async ev=>{ev.preventDefault();",
        "const p={run_id:rid,command_id:'cmd-'+Date.now(),expected_revision:+ds.revision||0};",
        "new FormData(f).forEach((v,n)=>{p[n]=''+v;});",
        "ev.submitter?.name&&(p[ev.submitter.name]=ev.submitter.value);",
        "const r=await post(ep,p);(r.status===401||(r.status===403&&!sg.getItem(TK)))&&",
        "md?.showModal();const o=await r.json().catch(()=>({}));if(!r.ok){appendEvent({",
        "seq:'ERR '+r.status,event_type:ep,actor:''+(o.error||r.status)});return;}",
        "if(o.revision!=null)root.dataset.revision=String(o.revision);",
        "appendEvent({seq:o.seq??'ack',event_type:ep,actor:o.actor||'manager'});});});",
        "qa('[data-verify-run]').forEach(b=>b.onclick=()=>appendEvent({seq:'verify',",
        "event_type:'rdk attest verify',actor:b.dataset.verifyRun||''}));",
        "const nv={'1':'/','3':'/timeline','4':'/arena','5':'/pip'};",
        "document.addEventListener('keydown',e=>{const t=e.target;",
        "if(e.metaKey||e.ctrlKey||e.altKey)return;",
        "if(t&&(['INPUT','TEXTAREA','SELECT'].includes(t.tagName)||t.isContentEditable))return;",
        "if(e.key==='/'){e.preventDefault();selT('steering');$('whisper-body')?.focus();}",
        "else if(e.key==='p'){selT('steering');$('pause-task-id')?.focus();}",
        "else if(e.key==='t')setT(d.dataset.theme==='light'?'dark':'light');",
        "else if(e.key==='2')$('studio3d-toggle')?.href&&go($('studio3d-toggle').href);",
        "else if(nv[e.key])go(nv[e.key]);});cWs();})();",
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
        else el("p", {"class_": "muted"}, "No runs.")
    )
    cnt = el("span", {"class_": "pill"}, str(len(runs)))
    head = el("div", {"class_": "panel-head"}, el("h2", None, "Runs"), cnt)
    return el("section", {"id": "runs-panel", "class_": "panel"}, head, body)


def _approver_modal() -> Node:
    id_in = {
        "id": "approver-principal-id",
        "name": "principal_id",
        "type": "text",
        "required": True,
    }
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
        _tab_btn("radar", "Radar", False),
        _tab_btn("receipts", f"Receipts ({len(attestations)})", False),
    )
    return el(
        "aside",
        {"id": "command-inspector", "class_": "panel inspector-panel"},
        tabs,
        _tab_pane("steering", True, render_steering_controls(projection)),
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
    outbox = el(
        "section",
        {"class_": "panel", "aria-label": "Live Outbox Stream"},
        el("div", {"class_": "panel-head"}, el("h2", None, "Persisted Outbox Feed")),
        el("ul", {"id": "live-outbox-feed", "class_": "event-feed"}),
    )
    sub = el("div", {"class_": "sub-grid"}, _runs_panel(runs, run_id), outbox)
    main_col = el("div", {"class_": "workspace-main"}, render_studio2d(projection), sub)
    workspace = el(
        "div", {"class_": "workspace-grid"}, main_col, _inspector_panel(projection, attestations)
    )
    kbd_bar = el(
        "div",
        {"class_": "kbd-bar", "aria-label": "Keyboard Shortcuts"},
        el("span", None, el("kbd", None, "/"), " whisper"),
        el("span", None, el("kbd", None, "p"), " pause"),
        el("span", None, el("kbd", None, "t"), " theme"),
        el("span", None, el("kbd", None, "1–5"), " views"),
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
        _deck_header(projection, runs, has_studio3d),
        main,
        _approver_modal(),
        el("script", {"id": "rdk-boot-state", "type": "application/json"}, RawSvg(boot_payload)),
        el("script", None, RawSvg(DECK_JS)),
    )
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, body)
    return "<!doctype html>\n" + render(doc)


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
    card_attrs = {
        "id": "gate-review-card",
        "class_": "panel",
        "aria-label": "Gate Review",
        "data-gate-id": gate_id,
    }
    head = el(
        "div",
        {"class_": "panel-head"},
        el("h2", None, f"Gate Review: {gate_id}"),
        el("span", {"class_": "pill pill-warn"}, "Human Approval Required"),
    )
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
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, body)
    return "<!doctype html>\n" + render(doc)
