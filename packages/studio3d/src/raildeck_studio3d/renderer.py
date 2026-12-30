"""Full-bleed offline HTML5 shell for Raildeck Studio 3D (Real GLB WebGL2 + 2D fallback)."""

from __future__ import annotations

import base64
import hashlib
import html
import json
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import quote

from raildeck_studio3d.scene import build_scene_graph

_SAFE_NONCE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9+/_=-]+$")
_SAFE_WS_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"^/(?!/)[A-Za-z0-9._~/@:-]*(?:\?[A-Za-z0-9._~%=&+-]*)?$"
)
_NAV_LINKS: Final[tuple[tuple[str, str], ...]] = (
    ("/studio3d", "3D"), ("/", "Overview"), ("/inbox", "Inbox"), ("/agents", "Agents"),
    ("/workspace", "Workspace"), ("/audit", "Audit"), ("/evals", "Evals"), ("/spend", "Spend"),
)
_CMDK_EXTRA_LINKS: Final[tuple[tuple[str, str, str], ...]] = (
    ("/audit?tab=sec-redteam", "Red Team & MCP Audit", "Audit"),
    ("/audit?tab=sec-guard", "PR Guard & Client Matrix", "Audit"),
    ("/audit?tab=sec-broker", "Fail-Closed Sandbox Posture", "Audit"),
    ("/spend?tab=ops-notify", "OTel Signals & Privacy", "Telemetry"),
    ("/arena", "Arena", "Agents"), ("/timeline", "Timeline", "Workspace"), ("/pip", "PiP Monitor", "Agents"),  # noqa: E501
)
_LEGACY_ALT_HEAD: Final[str] = "".join(
    f'<link rel="alternate" href="{p}">'
    for p in ("/decisions", "/security", "/ops", "/timeline", "/arena", "/pip", "/evals")
)
_IMPORT_MAP_JSON: Final[str] = json.dumps(
    {"imports": {"three": "/api/studio3d/vendor/three.module.min.js", "three/addons/": "/api/studio3d/vendor/"}},  # noqa: E501
    separators=(",", ":"),
)
_IMPORT_MAP_SHA256: Final[str] = base64.b64encode(hashlib.sha256(_IMPORT_MAP_JSON.encode("utf-8")).digest()).decode("ascii")  # noqa: E501


def _clean_nonce(csp_nonce: str | None) -> str | None:
    if not csp_nonce:
        return None
    cleaned = csp_nonce.strip()
    if not cleaned or not _SAFE_NONCE_RE.match(cleaned):
        raise ValueError("Invalid CSP nonce token")
    return cleaned


def build_studio3d_csp(csp_nonce: str | None = None) -> str:
    """Build strict zero-`unsafe-inline` script CSP header/meta for Studio 3D."""
    nonce = _clean_nonce(csp_nonce)
    script_tokens = ["'self'"]
    if nonce:
        script_tokens.append(f"'nonce-{nonce}'")
    script_tokens.append(f"'sha256-{_IMPORT_MAP_SHA256}'")
    return (
        f"default-src 'self'; script-src {' '.join(script_tokens)}; "
        "style-src 'self' 'unsafe-inline'; connect-src 'self' ws: wss: blob:; "
        "img-src 'self' data: blob:; object-src 'none'; form-action 'self'; "
        "frame-ancestors 'none'; base-uri 'none'"
    )


def _sanitize_ws_path(hub_ws_path: str) -> str:
    candidate = hub_ws_path.strip()
    return candidate if _SAFE_WS_PATH_RE.match(candidate) else "/ws/events"


def _safe_json_for_script(payload: Any) -> str:
    """Serialize JSON safely for inline <script> tags without breaking out of script context."""
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return (
        encoded.replace("</", r"<\/").replace("<", r"\u003c").replace(">", r"\u003e")
        .replace("&", r"\u0026").replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    )


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


def _ico(name: str) -> str:
    return f'<span class="s3d-ico" data-ico="{name}" aria-hidden="true"></span>'


def _valid_run_id(scene: Mapping[str, Any]) -> str:
    rid = str(scene.get("run_id") or "").strip()
    return "" if not rid or rid in {"none", "unknown-run"} else rid


def _with_run_query(href: str, run_id: str) -> str:
    return f"{href}{'&' if '?' in href else '?'}run_id={quote(run_id, safe='')}" if run_id else href  # noqa: E501


def _render_desk_rows(desks: list[dict[str, Any]]) -> str:
    if not desks:
        return '<tr><td colspan="6">No active desks projected.</td></tr>'
    cols = ("task_id", "role", "room_id", "status_label", "blast_radius")
    return "\n".join(
        f'<tr data-task-id="{_esc(d["task_id"])}">'
        + "".join(f"<td>{_esc(d[k])}</td>" for k in cols)
        + f"<td>{int(d['last_event_seq'])}</td></tr>"
        for d in desks
    )


def _render_missions(missions: list[dict[str, Any]]) -> str:
    chips = "".join(
        f'<button type="button" class="m-chip" data-mission-id="{_esc(m["id"])}" '
        f'data-status="{_esc(m["status"])}">'
        f'{_esc(m["code"])} · {_esc(m["title"])}</button>'
        for m in missions
    )
    return (
        f'<div id="studio3d-missions" class="chips" role="group" '
        f'aria-label="8 Canonical Delivery Mission Boards">{chips}</div>'
    )


def _render_list(el_id: str, cls: str, aria: str, items: list[str]) -> str:
    hidden = "" if items else " hidden"
    body = "".join(f"<li>{item}</li>" for item in items)
    return f'<ul id="{el_id}" class="{cls}" aria-label="{aria}"{hidden}>{body}</ul>'


def _fmt_cost_display(metrics: Mapping[str, Any]) -> str:
    raw_usd = metrics.get("priced_cost_usd", metrics.get("cost_usd"))
    unpriced = int(metrics.get("unpriced_entries", 0) or 0)
    if raw_usd is None or str(raw_usd).strip() == "":
        return f"unpriced ({unpriced})" if unpriced > 0 else str(metrics.get("cost_display", "unpriced"))  # noqa: E501
    try:
        amt = float(str(raw_usd))
    except ValueError:
        return str(metrics.get("cost_display", "unpriced"))
    suffix = f" (+{unpriced} unpriced)" if unpriced > 0 else ""
    return f"${amt:.4f}{suffix}"


def _render_kpi_strip(scene: dict[str, Any]) -> str:
    raw_metrics = scene.get("metrics")
    m: Mapping[str, Any] = raw_metrics if isinstance(raw_metrics, Mapping) else {}
    tokens = int(m.get("total_tokens", 0))
    cost_display = _fmt_cost_display(m)
    open_gates = int(m.get("open_gates", len(scene.get("shackles", ()))))
    drift_count = int(m.get("drift_findings", scene["evidence_vault"].get("drift_findings", 0)))
    attest_count = int(m.get("attestation_count", 0))
    glb = scene.get("glb_manifest", {})
    loaded = int(glb.get("loaded_count", len(glb.get("assets", {}))))
    total = int(glb.get("total_slots", 6))
    glb_label = f"GLB {loaded}/{total}" if loaded > 0 else f"Proc 0/{total}"
    evals = scene.get("evals")
    eval_seg = ""
    if isinstance(evals, Mapping) and evals.get("available"):
        pr = evals.get("pass_rate")
        pr_txt = f"{float(pr) * 100:.0f}%" if isinstance(pr, (int, float)) else "n/a"
        eval_seg = f'<span class="s3d-sep" aria-hidden="true">·</span><span class="s3d-met" data-kpi="evals">Eval: {_esc(pr_txt)}</span>'  # noqa: E501
    g_cls = " is-warn" if open_gates > 0 else ""
    d_cls = " is-crit" if drift_count > 0 else ""
    return (
        '<div id="studio3d-kpi-bar" class="s3d-metrics-strip mono" role="status" '
        'aria-label="Live Metrics">'
        f'<span class="s3d-met{g_cls}" data-kpi="gates">Gates: {open_gates}</span>'
        '<span class="s3d-sep" aria-hidden="true">·</span>'
        f'<span class="s3d-met{d_cls}" data-kpi="drift">Drift: {drift_count}</span>'
        '<span class="s3d-sep s3d-hide-md" aria-hidden="true">·</span>'
        f'<span class="s3d-met s3d-hide-md" data-kpi="tokens">Tokens: {tokens}</span>'
        '<span class="s3d-sep" aria-hidden="true">·</span>'
        f'<span class="s3d-met" data-kpi="cost">Cost: {_esc(cost_display)}</span>'
        '<span class="s3d-sep s3d-hide-md" aria-hidden="true">·</span>'
        f'<span class="s3d-met s3d-hide-md" data-kpi="attestations">DSSE: {attest_count}</span>'
        f"{eval_seg}"
        '<span class="s3d-sep" aria-hidden="true">·</span>'
        f'<button type="button" id="glb-status-pill" class="s3d-glb-btn mono" '
        f'data-glb-loaded="{loaded}" data-glb-total="{total}">{_esc(glb_label)}</button>'
        "</div>"
    )


def _render_semantic_mirror(scene: dict[str, Any]) -> str:
    frozen = bool(scene["frozen"])
    conn_attr, frozen_attr = ("disconnected", "true") if frozen else ("connected", "false")
    banner_hidden = "" if frozen else " hidden"
    vault = scene["evidence_vault"]
    iso_tier = str(scene.get("isolation_tier", "tier_0_worktree"))
    humans = [f"{_esc(h['label'])} (Orchestrator HQ)" for h in scene["human_approvers"]]
    shackles = [f"Locked Gate: {_esc(s['gate_id'])} ({_esc(s['room_id'])})" for s in scene["shackles"]]  # noqa: E501
    return (
        f'<section id="semantic-studio" class="s3d-semantic-drawer" role="region" '
        f'aria-label="Raildeck 3D Semantic Office Mirror" aria-live="polite" '
        f'data-connection="{conn_attr}" data-frozen="{frozen_attr}">\n'
        '  <div class="bar"><div class="meta">'
        f'<span class="pill mono">Run: {_esc(scene["run_id"])}</span>'
        f'<span class="pill">State: {_esc(scene["run_state"])}</span>'
        f'<span class="pill">Autonomy: {_esc(scene["autonomy_level"])}</span>'
        f'<span class="pill">Enforcement: {_esc(scene["enforcement_tier"])}</span>'
        f'<span class="pill">Isolation: {_esc(iso_tier)}</span>'
        f'<span class="pill">Rooms: {len(scene["rooms"])} · Stages: {len(scene["stages"])}</span>'
        f'<span class="pill">Vault: {int(vault["blob_count"])} ({_esc(vault["drift_status"])})</span>'  # noqa: E501
        f'<span class="pill mono" id="studio3d-seq">Seq: {int(scene["last_outbox_seq"])}</span>'
        '<span class="pill" id="renderer-mode">Initializing</span></div>'
        '<div class="controls" role="group" aria-label="Camera Mode">'
        '<button type="button" data-camera-mode="overview" aria-pressed="true">Overview</button>'
        '<button type="button" data-camera-mode="follow" aria-pressed="false">Follow</button>'
        '<button type="button" data-camera-mode="cinema" aria-pressed="false">Cinema</button>'
        '<button type="button" data-camera-mode="top-down" aria-pressed="false">Top-Down</button>'
        '<button type="button" id="studio3d-reset-view">Reset View</button></div></div>\n'
        f'  <div id="freeze-banner" class="freeze" role="status" '
        f'data-no-fake-activity="true"{banner_hidden}>'
        "DISCONNECTED — STUDIO FROZEN (No-Fake-Activity)</div>\n"
        f'  {_render_missions(scene["missions"])}\n'
        '  <div class="table-wrap"><table aria-label="Office Workstations"><thead><tr>'
        "<th>Task</th><th>Role</th><th>Room</th><th>Status</th><th>Blast</th><th>Seq</th>"
        f'</tr></thead><tbody id="studio3d-desk-rows">{_render_desk_rows(scene["desks"])}'
        "</tbody></table></div>\n"
        f'  {_render_list("studio3d-humans", "humans", "Humans at the Gates", humans)}\n'
        f'  {_render_list("studio3d-shackles", "shackles", "Pending Gate Shackles", shackles)}\n'
        "</section>"
    )


def _render_run_selector(scene: Mapping[str, Any]) -> str:
    cur_rid = _valid_run_id(scene)
    runs = scene.get("runs")
    items: list[dict[str, Any]] = list(runs) if isinstance(runs, list) else []
    if cur_rid and not any(str(r.get("run_id", "")) == cur_rid for r in items):
        items.insert(0, {"run_id": cur_rid, "state": scene.get("run_state", "queued")})
    if not items:
        return '<select id="run-selector" class="s3d-run-sel mono" aria-label="Select Run"><option value="">No runs</option></select>'  # noqa: E501
    opts = []
    for r in items[:25]:
        rid, st = str(r.get("run_id", "")), str(r.get("state", ""))
        syn = bool(r.get("synthetic")) or str(r.get("stage", "")) == "redteam_shadow"
        sel = " selected" if rid == cur_rid else ""
        suffix = " [audit]" if syn else (f" ({st})" if st else "")
        opts.append(f'<option value="{_esc(rid)}"{sel}>{_esc(rid + suffix)}</option>')
    return '<select id="run-selector" class="s3d-run-sel mono" aria-label="Select Run">' + "".join(opts) + "</select>"  # noqa: E501


def _render_nav(scene: dict[str, Any]) -> str:
    rid = _valid_run_id(scene)
    links = "".join(
        f'<a class="ws-tab{" active" if href == "/studio3d" else ""}" '
        f'href="{_esc(_with_run_query(href, rid))}"'
        f'{" aria-current=\"page\"" if href == "/studio3d" else ""}>{label}</a>'
        for href, label in _NAV_LINKS
    )
    raw_metrics = scene.get("metrics")
    m: Mapping[str, Any] = raw_metrics if isinstance(raw_metrics, Mapping) else {}
    open_gates = int(m.get("open_gates", len(scene.get("shackles", ()))))
    drift_count = int(m.get("drift_findings", scene["evidence_vault"].get("drift_findings", 0)))
    guard_cls = "pill-warn" if drift_count > 0 else "pill-ok"
    action_cls = " pill-warn" if open_gates > 0 else " pill-tier"
    return (
        '<header class="top-nav s3d-topbar"><div class="s3d-top-left">'
        '<h1 class="s3d-brand">Raildeck 3D</h1>'
        '<button type="button" id="s3d-nav-toggle" class="s3d-nav-menu-btn" aria-expanded="false" '
        'aria-controls="s3d-ws-nav">Views</button>'
        f'<nav id="s3d-ws-nav" class="ws-nav" aria-label="Workspace Navigation">{links}</nav></div>'
        f'<div class="s3d-top-right">{_render_run_selector(scene)}{_render_kpi_strip(scene)}'
        '<span class="s3d-vdiv" aria-hidden="true"></span>'
        f'<button type="button" id="os-guardrails-btn" class="s3d-os-btn {guard_cls}" '
        'data-open-os-drawer="guardrails" aria-controls="rdk-os-drawer" '
        f'title="Active Guardrails">{_ico("shield")}<span>Guardrails</span></button>'
        f'<button type="button" id="os-action-center-btn" class="s3d-os-btn{action_cls}" '
        'data-open-os-drawer="decisions" aria-controls="rdk-os-drawer" '
        f'title="Action Center">{_ico("bell")}<span>{open_gates}</span></button>'
        '<span class="s3d-vdiv" aria-hidden="true"></span>'
        '<button type="button" id="cmdk-trigger" class="s3d-icon-btn" title="Command Palette (Cmd+K)" '  # noqa: E501
        'aria-label="Command Palette">⌘K</button>'
        '<button type="button" id="semantic-toggle-btn" class="s3d-icon-btn" aria-expanded="false" '
        'aria-controls="semantic-studio" title="Toggle Semantic Mirror (M)">Mirror</button>'
        '<button type="button" id="studio3d-theme-toggle" class="s3d-icon-btn" data-theme-toggle="true" '  # noqa: E501
        f'aria-pressed="false" aria-label="Toggle Light/Dark Theme" title="Toggle Theme (T)">'
        f'{_ico("sun")}<span class="s3d-theme-lbl">Light</span></button>'
        '<button type="button" id="unlock-approver-btn" class="s3d-icon-btn" '
        f'title="Unlock Tier-2 Approver">{_ico("key")}<span>Unlock</span></button></div></header>'
    )


def _render_cmdk_dialog(scene: Mapping[str, Any]) -> str:
    rid = _valid_run_id(scene)
    rows = [(href, label, href) for href, label in _NAV_LINKS] + list(_CMDK_EXTRA_LINKS)
    opts = [
        f'<a class="rdk-cmdk-opt" role="option" data-cmdk-item="true" '
        f'href="{_esc(t := _with_run_query(href, rid))}" data-cmdk-href="{_esc(t)}" '
        f'data-cmdk-search="{_esc(label)} {_esc(href)} {_esc(sub)}">'
        f'<span>{_esc(label)}</span><span class="t-xs">{_esc(sub)}</span></a>'
        for href, label, sub in rows
    ]
    opts.append(
        '<div class="rdk-cmdk-opt" role="option" data-cmdk-item="true" '
        'data-cmdk-action="theme" data-cmdk-search="toggle dark light theme">'
        "<span>Toggle Dark / Light Theme</span><kbd>t</kbd></div>"
        '<div class="rdk-cmdk-opt" role="option" data-cmdk-item="true" '
        'data-cmdk-action="unlock" data-cmdk-search="unlock approver session">'
        '<span>Unlock Approver Session</span><span class="t-xs">Tier 2</span></div>'
    )
    return (
        '<dialog id="rdk-cmdk-dialog" class="rdk-cmdk" aria-label="Command Palette" data-ui-state="closed">'  # noqa: E501
        '<input id="rdk-cmdk-input" class="rdk-cmdk-in" type="search" '
        'placeholder="Jump to view, run, or action..." autocomplete="off">'
        f'<div id="rdk-cmdk-list" class="rdk-cmdk-list" role="listbox">{"".join(opts)}</div></dialog>'  # noqa: E501
    )


def _render_os_chrome(scene: Mapping[str, Any]) -> str:
    return (
        '<aside id="rdk-os-drawer" class="os-drawer" role="complementary" '
        'aria-label="Raildeck OS Control and Action Center" hidden></aside>\n'
        f"{_render_cmdk_dialog(scene)}\n"
        '<dialog id="approver-modal" class="glb-modal" aria-label="Unlock Approver Session">'
        '<div class="drawer-head"><h3>Unlock Tier-2 Approver Session</h3>'
        '<button type="button" id="close-approver-btn" aria-label="Close">Close</button></div>'
        '<form id="approver-unlock-form" class="whisper-form">'
        '<label>Principal ID<input name="principal_id" required autocomplete="username"></label>'
        '<label>Passphrase<input name="secret" type="password" required autocomplete="current-password"></label>'  # noqa: E501
        '<button type="submit">Unlock (30m)</button>'
        '<div id="approver-status" class="mono" role="status"></div></form></dialog>'
    )


def render_studio3d_html(
    *,
    projection: dict[str, Any],
    hub_ws_path: str = "/ws/events",
    asset_dir: Path | None = None,
    csp_nonce: str | None = None,
) -> str:
    """Render full-bleed Studio 3D shell loading modular WebGL2 GLB client + offline fallback."""
    scene = build_scene_graph(projection, asset_dir=asset_dir)
    safe_ws = _sanitize_ws_path(hub_ws_path)
    nonce = _clean_nonce(csp_nonce)
    csp_header = build_studio3d_csp(nonce)
    importmap_tag = (
        f'<script type="importmap" nonce="{_esc(nonce)}">{_IMPORT_MAP_JSON}</script>'
        if nonce else f'<script type="importmap">{_IMPORT_MAP_JSON}</script>'
    )
    frozen_attr = "true" if scene["frozen"] else "false"
    title_run = _esc(scene["run_id"])
    csrf_hint = str(scene.get("csrf_hint", ""))
    csrf_meta = (
        f'<meta name="rdk-csrf-hint" content="{_esc(csrf_hint)}">\n'
        f'<meta name="csrf-token" content="{_esc(csrf_hint)}">\n'
        if csrf_hint else ""
    )
    body_attrs = (
        f'class="s3d-shell" data-run-id="{title_run}" '
        f'data-revision="{int(scene.get("revision", 0) or 0)}"'
        + (f' data-csrf-hint="{_esc(csrf_hint)}"' if csrf_hint else "")
    )
    meta_csp = csp_header.replace(" frame-ancestors 'none';", "")
    scene_json, ws_json = _safe_json_for_script(scene), _safe_json_for_script(safe_ws)
    return (
        '<!DOCTYPE html>\n<html lang="en" data-theme="dark">\n<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        f'<meta http-equiv="Content-Security-Policy" content="{meta_csp}">\n'
        f"{csrf_meta}<title>Raildeck Studio 3D — {title_run}</title>\n"
        '<link rel="icon" type="image/svg+xml" href="/static/favicon-raildeck.svg">\n'
        '<script src="/static/theme-init.js"></script>\n'
        f"{importmap_tag}\n{_LEGACY_ALT_HEAD}\n"
        '<link rel="stylesheet" href="/api/studio3d/client/studio3d.css">\n</head>\n'
        f'<body {body_attrs}>'
        '<a class="skip-link" href="#main-content">Skip to Studio 3D</a>'
        f'{_render_nav(scene)}<main id="main-content" class="s3d-main" tabindex="-1">\n'
        f"{_render_semantic_mirror(scene)}\n"
        f'<div id="studio3d-stage" class="stage s3d-stage" data-frozen="{frozen_attr}">\n'
        '  <canvas id="studio3d-canvas" width="960" height="600" tabindex="0" '
        'aria-label="Raildeck 3D Cutaway Glass Office"></canvas>\n'
        '  <canvas id="studio3d-labels" width="960" height="600" aria-hidden="true"></canvas>\n'
        '  <div id="studio3d-html-labels" class="s3d-html-labels" aria-hidden="true"></div>\n'
        '  <div class="s3d-help-wrap">'
        '<button type="button" id="s3d-help-btn" class="s3d-help-btn" aria-expanded="false" '
        'aria-controls="s3d-help-popover" aria-label="Camera Controls & Shortcuts">?</button>'
        '<div id="s3d-help-popover" class="s3d-help-popover" role="tooltip" hidden>'
        "Drag: orbit · Shift-drag: pan · Scroll: zoom · 1–4: camera · L: labels · "
        "R: reset · M: mirror · T: theme · Click: inspect</div></div>\n"
        '  <aside id="desk-inspector" class="drawer" aria-label="Desk and Room Inspector" hidden>'
        '<div class="drawer-head"><h3 id="inspector-title">Inspector</h3>'
        '<button type="button" id="inspector-close" aria-label="Close Inspector">Close</button>'
        '</div><div id="inspector-body"></div>'
        '<div id="inspector-links" class="drawer-actions"></div></aside>\n'
        f"</div></main>\n{_render_os_chrome(scene)}\n"
        f'<script id="studio3d-scene" type="application/json">{scene_json}</script>\n'
        f'<script id="studio3d-ws-path" type="application/json">{ws_json}</script>\n'
        '<script defer src="/api/studio3d/client/fallback.js"></script>\n'
        '<script type="module" src="/static/ui-behaviors.js"></script>\n'
        '<script type="module" data-studio3d-modular="true" '
        'src="/api/studio3d/client/boot.js"></script>\n'
        "</body></html>\n"
    )
