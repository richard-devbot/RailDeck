"""Self-contained offline HTML5 renderer for Raildeck Studio 3D (WebGL2 + 2D fallback)."""

from __future__ import annotations

import html
import json
import re
from typing import Any, Final

from raildeck_studio3d.client_assets import RENDER_SCRIPT_HEAD, STYLES
from raildeck_studio3d.client_events import RENDER_SCRIPT_TAIL
from raildeck_studio3d.scene import build_scene_graph

_SAFE_WS_PATH_RE: Final[re.Pattern[str]] = re.compile(
    r"^/(?!/)[A-Za-z0-9._~/@:-]*(?:\?[A-Za-z0-9._~%=&+-]*)?$"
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


def _render_semantic_mirror(scene: dict[str, Any]) -> str:
    frozen = bool(scene["frozen"])
    conn_attr, frozen_attr = ("disconnected", "true") if frozen else ("connected", "false")
    banner_hidden = "" if frozen else " hidden"
    vault = scene["evidence_vault"]
    return (
        f'<section id="semantic-studio" role="region" '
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
        f"</tbody></table></div>\n"
        f'  {_render_humans(scene["human_approvers"])}\n'
        f'  {_render_shackles(scene["shackles"])}\n</section>'
    )


def render_studio3d_html(
    *, projection: dict[str, Any], hub_ws_path: str = "/ws/events"
) -> str:
    """Render self-contained offline HTML5 cutaway office with Semantic Mirror + WebGL2/2D."""
    scene = build_scene_graph(projection)
    safe_ws = _sanitize_ws_path(hub_ws_path)
    frozen_attr = "true" if scene["frozen"] else "false"
    title_run = html.escape(str(scene["run_id"]), quote=True)
    scene_json, ws_json = _safe_json_for_script(scene), _safe_json_for_script(safe_ws)
    nav = (
        '<header class="top-nav"><div class="brand"><h1>Raildeck Studio 3D</h1>'
        '<nav class="ws-nav" aria-label="Workspace Navigation">'
        '<a class="ws-tab" href="/">Command Deck</a>'
        '<a class="ws-tab active" href="/studio3d" aria-current="page">3D Glass Office</a>'
        '<a class="ws-tab" href="/workspace">Workspace</a>'
        '<a class="ws-tab" href="/timeline">Time-Travel</a>'
        '<a class="ws-tab" href="/arena">Speculative Arena</a>'
        '<a class="ws-tab" href="/pip">Live PiP</a></nav></div><div class="controls">'
        '<button type="button" id="studio3d-theme-toggle" data-theme-toggle="true" '
        'aria-pressed="false" aria-label="Toggle Light/Dark Theme">Light</button></div></header>'
    )
    return (
        '<!DOCTYPE html>\n<html lang="en" data-theme="dark">\n<head><meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width,initial-scale=1">\n'
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
        "style-src 'unsafe-inline'; script-src 'unsafe-inline'; "
        'connect-src \'self\' ws: wss:;">\n'
        f"<title>Raildeck Studio 3D — {title_run}</title>\n<style>{STYLES}</style></head>\n"
        f"<body>{nav}<main>\n{_render_semantic_mirror(scene)}\n"
        f'<div id="studio3d-stage" class="stage" data-frozen="{frozen_attr}">\n'
        '  <canvas id="studio3d-canvas" width="960" height="600" '
        'aria-label="Raildeck 3D Cutaway Glass Office"></canvas>\n'
        '  <canvas id="studio3d-labels" width="960" height="600" aria-hidden="true"></canvas>\n'
        '  <div class="stage-hint">Drag: orbit · Shift/Right-drag: pan · Scroll: zoom · '
        "Click desk/room: inspect</div>\n"
        '  <aside id="desk-inspector" class="drawer" aria-label="Desk and Room Inspector" hidden>'
        '<div class="drawer-head"><h3 id="inspector-title">Inspector</h3>'
        '<button type="button" id="inspector-close" aria-label="Close Inspector">Close</button>'
        '</div><div id="inspector-body"></div>'
        '<div id="inspector-links" class="drawer-actions"></div></aside>\n'
        "</div></main>\n"
        f'<script id="studio3d-scene" type="application/json">{scene_json}</script>\n'
        f'<script id="studio3d-ws-path" type="application/json">{ws_json}</script>\n'
        f"<script>{RENDER_SCRIPT_HEAD}\n{RENDER_SCRIPT_TAIL}</script>\n</body></html>\n"
    )
