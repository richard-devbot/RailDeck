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

from raildeck_studio3d.client_assets import STYLES
from raildeck_studio3d.scene import build_scene_graph

_SAFE_NONCE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9+/_=-]+$")

_SAFE_WS_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"^/(?!/)[A-Za-z0-9._~/@:-]*(?:\?[A-Za-z0-9._~%=&+-]*)?$"
)

_NAV_LINKS: Final[tuple[tuple[str, str], ...]] = (
    ("/", "Overview"),
    ("/studio3d", "Studio 3D"),
    ("/inbox", "Approvals & Alerts"),
    ("/agents", "Agents"),
    ("/workspace", "Workspace"),
    ("/audit", "Evidence & Audit"),
    ("/spend", "Spend & Telemetry"),
)

_LEGACY_ALT_HEAD: Final[str] = "".join(
    f'<link rel="alternate" href="{p}">'
    for p in ("/decisions", "/security", "/ops", "/timeline", "/arena", "/pip")
)

_IMPORT_MAP_JSON: Final[str] = json.dumps(
    {
        "imports": {
            "three": "/api/studio3d/vendor/three.module.min.js",
            "three/addons/": "/api/studio3d/vendor/",
        }
    },
    separators=(",", ":"),
)
_IMPORT_MAP_SHA256: Final[str] = base64.b64encode(
    hashlib.sha256(_IMPORT_MAP_JSON.encode("utf-8")).digest()
).decode("ascii")


def _clean_nonce(csp_nonce: str | None) -> str | None:
    if not csp_nonce:
        return None
    cleaned = csp_nonce.strip()
    if not cleaned or not _SAFE_NONCE_RE.match(cleaned):
        raise ValueError("Invalid CSP nonce token")
    return cleaned


def build_studio3d_csp(csp_nonce: str | None = None) -> str:
    """Build strict zero-`unsafe-inline` CSP header/meta for Studio 3D."""
    nonce = _clean_nonce(csp_nonce)
    script_tokens = ["'self'"]
    if nonce:
        script_tokens.append(f"'nonce-{nonce}'")
    script_tokens.append(f"'sha256-{_IMPORT_MAP_SHA256}'")
    return (
        "default-src 'self'; "
        f"script-src {' '.join(script_tokens)}; "
        "style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; "
        "img-src 'self' data: blob:; "
        "object-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
    )


def _sanitize_ws_path(hub_ws_path: str) -> str:
    candidate = hub_ws_path.strip()
    return candidate if _SAFE_WS_PATH_RE.match(candidate) else "/ws/events"


def _safe_json_for_script(payload: Any) -> str:
    """Serialize JSON safely for inline <script> tags without breaking out of script context."""
    encoded = json.dumps(payload, separators=(",", ":"), sort_keys=True)
    return (
        encoded.replace("</", r"<\/")
        .replace("<", r"\u003c")
        .replace(">", r"\u003e")
        .replace("&", r"\u0026")
        .replace("\u2028", r"\u2028")
        .replace("\u2029", r"\u2029")
    )


def _esc(val: Any) -> str:
    return html.escape(str(val), quote=True)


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


def _render_humans(approvers: list[dict[str, Any]]) -> str:
    hidden = "" if approvers else " hidden"
    items = "".join(f"<li>{_esc(h['label'])} (Orchestrator HQ)</li>" for h in approvers)
    return (
        f'<ul id="studio3d-humans" class="humans" aria-label="Humans at the Gates"'
        f"{hidden}>{items}</ul>"
    )


def _render_shackles(shackles: list[dict[str, Any]]) -> str:
    hidden = "" if shackles else " hidden"
    items = "".join(
        f"<li>Locked Gate: {_esc(s['gate_id'])} ({_esc(s['room_id'])})</li>" for s in shackles
    )
    return (
        f'<ul id="studio3d-shackles" class="shackles" aria-label="Pending Gate Shackles"'
        f"{hidden}>{items}</ul>"
    )


def _fmt_cost_display(metrics: Mapping[str, Any]) -> str:
    raw_usd = metrics.get("priced_cost_usd", metrics.get("cost_usd"))
    unpriced = int(metrics.get("unpriced_entries", 0) or 0)
    if raw_usd is None or str(raw_usd).strip() == "":
        if unpriced > 0:
            return f"unpriced ({unpriced})"
        return str(metrics.get("cost_display", "unpriced"))
    try:
        amt = float(str(raw_usd))
    except ValueError:
        return str(metrics.get("cost_display", "unpriced"))
    suffix = f" (+{unpriced} unpriced)" if unpriced > 0 else ""
    return f"${amt:.4f}{suffix}"


def _render_kpi_bar(scene: dict[str, Any]) -> str:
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
    glb_label = f"GLB {loaded}/{total}" if loaded > 0 else f"Procedural 0/{total}"
    return (
        '<div id="studio3d-kpi-bar" class="s3d-kpi-bar" role="status" aria-label="Live Metrics">'
        f'<span class="pill" data-kpi="gates">Gates: {open_gates}</span>'
        f'<span class="pill" data-kpi="drift">Drift: {drift_count}</span>'
        f'<span class="pill mono" data-kpi="tokens">Tokens: {tokens}</span>'
        f'<span class="pill mono" data-kpi="cost">Cost: {_esc(cost_display)}</span>'
        f'<span class="pill" data-kpi="attestations">DSSE: {attest_count}</span>'
        f'<button type="button" id="glb-status-pill" class="pill pill-btn" '
        f'data-glb-loaded="{loaded}" data-glb-total="{total}">{_esc(glb_label)}</button>'
        "</div>"
    )


def _render_semantic_mirror(scene: dict[str, Any]) -> str:
    frozen = bool(scene["frozen"])
    conn_attr, frozen_attr = ("disconnected", "true") if frozen else ("connected", "false")
    banner_hidden = "" if frozen else " hidden"
    vault = scene["evidence_vault"]
    return (
        f'<section id="semantic-studio" class="s3d-semantic-drawer" role="region" '
        f'aria-label="Raildeck 3D Semantic Office Mirror" aria-live="polite" '
        f'data-connection="{conn_attr}" data-frozen="{frozen_attr}">\n'
        '  <div class="bar"><div class="meta">'
        f'<span class="pill mono">Run: {_esc(scene["run_id"])}</span>'
        f'<span class="pill">State: {_esc(scene["run_state"])}</span>'
        f'<span class="pill">Autonomy: {_esc(scene["autonomy_level"])}</span>'
        f'<span class="pill">Enforcement: {_esc(scene["enforcement_tier"])}</span>'
        f'<span class="pill">Rooms: {len(scene["rooms"])} · Stages: {len(scene["stages"])}</span>'
        f'<span class="pill">Vault: {int(vault["blob_count"])} ({_esc(vault["drift_status"])})'
        "</span>"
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
        f'  {_render_humans(scene["human_approvers"])}\n'
        f'  {_render_shackles(scene["shackles"])}\n</section>'
    )


def _render_nav(scene: dict[str, Any]) -> str:
    links = "".join(
        f'<a class="ws-tab{" active" if href == "/studio3d" else ""}" href="{href}"'
        f'{" aria-current=\"page\"" if href == "/studio3d" else ""}>{label}</a>'
        for href, label in _NAV_LINKS
    )
    raw_metrics = scene.get("metrics")
    m: Mapping[str, Any] = raw_metrics if isinstance(raw_metrics, Mapping) else {}
    open_gates = int(m.get("open_gates", len(scene.get("shackles", ()))))
    drift_count = int(m.get("drift_findings", scene["evidence_vault"].get("drift_findings", 0)))
    guard_cls = "pill-warn" if drift_count > 0 else "pill-ok"
    action_cls = " pill-warn" if open_gates > 0 else ""
    return (
        '<header class="top-nav s3d-topbar"><div class="brand"><h1>Raildeck Studio 3D</h1>'
        f'<nav class="ws-nav" aria-label="Workspace Navigation">{links}</nav></div>'
        f'{_render_kpi_bar(scene)}'
        '<div class="controls">'
        f'<button type="button" id="os-guardrails-pill" class="pill pill-btn {guard_cls}" '
        'data-open-os-drawer="guardrails" aria-controls="rdk-os-drawer">Guardrails</button>'
        f'<button type="button" id="os-action-pill" class="pill pill-btn{action_cls}" '
        f'data-open-os-drawer="decisions" aria-controls="rdk-os-drawer">'
        f'Action Center ({open_gates})</button>'
        '<button type="button" id="unlock-approver-btn" title="Unlock Tier-2 Approver">'
        'Unlock</button>'
        '<button type="button" id="semantic-toggle-btn" aria-expanded="false" '
        'aria-controls="semantic-studio">Mirror</button>'
        '<button type="button" id="studio3d-theme-toggle" data-theme-toggle="true" '
        'aria-pressed="false" aria-label="Toggle Light/Dark Theme">Light</button></div></header>'
    )


def _render_os_chrome() -> str:
    return (
        '<aside id="rdk-os-drawer" class="os-drawer" role="complementary" '
        'aria-label="Raildeck OS Control and Action Center" hidden></aside>\n'
        '<dialog id="approver-modal" class="glb-modal" aria-label="Unlock Approver Session">'
        '<div class="drawer-head"><h3>Unlock Tier-2 Approver Session</h3>'
        '<button type="button" id="close-approver-btn" aria-label="Close">Close</button></div>'
        '<form id="approver-unlock-form" class="whisper-form">'
        '<label>Principal ID<input name="principal_id" required autocomplete="username"></label>'
        '<label>Passphrase<input name="secret" type="password" required '
        'autocomplete="current-password"></label>'
        '<button type="submit">Unlock (30m)</button>'
        '<div id="approver-status" class="mono" role="status"></div>'
        "</form></dialog>"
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
        if nonce
        else f'<script type="importmap">{_IMPORT_MAP_JSON}</script>'
    )
    frozen_attr = "true" if scene["frozen"] else "false"
    title_run = _esc(scene["run_id"])
    csrf_hint = str(scene.get("csrf_hint", ""))
    csrf_meta = (
        f'<meta name="rdk-csrf-hint" content="{_esc(csrf_hint)}">\n'
        f'<meta name="csrf-token" content="{_esc(csrf_hint)}">\n'
        if csrf_hint
        else ""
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
        f"{csrf_meta}"
        f"<title>Raildeck Studio 3D — {title_run}</title>\n"
        f"{importmap_tag}\n"
        f"<style>{STYLES}</style>\n"
        f"{_LEGACY_ALT_HEAD}\n"
        '<link rel="stylesheet" href="/api/studio3d/client/studio3d.css">\n</head>\n'
        f"<body {body_attrs}>{_render_nav(scene)}<main class=\"s3d-main\">\n"
        f"{_render_semantic_mirror(scene)}\n"
        f'<div id="studio3d-stage" class="stage s3d-stage" data-frozen="{frozen_attr}">\n'
        '  <canvas id="studio3d-canvas" width="960" height="600" '
        'aria-label="Raildeck 3D Cutaway Glass Office"></canvas>\n'
        '  <canvas id="studio3d-labels" width="960" height="600" aria-hidden="true"></canvas>\n'
        '  <div class="stage-hint" aria-hidden="true">Drag: orbit · Shift-drag: pan · '
        "Scroll: zoom · Click: inspect</div>\n"
        '  <aside id="desk-inspector" class="drawer" aria-label="Desk and Room Inspector" hidden>'
        '<div class="drawer-head"><h3 id="inspector-title">Inspector</h3>'
        '<button type="button" id="inspector-close" aria-label="Close Inspector">Close</button>'
        '</div><div id="inspector-body"></div>'
        '<div id="inspector-links" class="drawer-actions"></div></aside>\n'
        f"</div></main>\n{_render_os_chrome()}\n"
        f'<script id="studio3d-scene" type="application/json">{scene_json}</script>\n'
        f'<script id="studio3d-ws-path" type="application/json">{ws_json}</script>\n'
        '<script defer src="/api/studio3d/client/fallback.js"></script>\n'
        '<script type="module" src="/static/ui-behaviors.js"></script>\n'
        '<script type="module" data-studio3d-modular="true" '
        'src="/api/studio3d/client/boot.js"></script>\n'
        "</body></html>\n"
    )
