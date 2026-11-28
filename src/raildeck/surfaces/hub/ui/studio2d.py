"""2D Jarvis Studio SVG floorplan driven purely from persisted projection state."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from raildeck.surfaces.hub.ui.vdom import Node, el

CANONICAL_ROOMS: tuple[tuple[str, str, str, int, int], ...] = (
    ("plan", "Plan Desk", "orchestrator", 20, 24),
    ("build", "Build Bullpen", "builder", 210, 24),
    ("validate", "Glass Validator Lab", "validator", 400, 24),
    ("govern", "Governance Room", "adjudicator", 115, 168),
    ("release", "Release Bay", "orchestrator", 325, 168),
)

STATE_BEACON: dict[str, tuple[str, str]] = {
    "running": ("Working", "#38bdf8"),
    "leased": ("Working", "#38bdf8"),
    "validating": ("Verifying", "#fbbf24"),
    "input_required": ("Needs Manager", "#fb923c"),
    "failed": ("Breaker Tripped", "#f87171"),
    "succeeded": ("Complete", "#34d399"),
    "queued": ("Queued", "#94a3b8"),
    "cancelled": ("Cancelled", "#94a3b8"),
}

_TRACK_LINES: tuple[tuple[str, str, str, str], ...] = (
    ("192", "80", "210", "80"),
    ("382", "80", "400", "80"),
    ("486", "136", "287", "168"),
    ("287", "224", "325", "224"),
)


def beacon_for_desk(desk: Mapping[str, Any]) -> tuple[str, str]:
    """Return canonical status beacon label and WCAG-safe accent hex for a desk."""
    if bool(desk.get("breaker_tripped")):
        return ("Breaker Tripped", "#f87171")
    state = str(desk.get("state", "queued")).strip().lower()
    return STATE_BEACON.get(state, ("Queued", "#94a3b8"))


def map_stage_to_room(stage: Any, role: Any = "") -> str:
    """Deterministically map a task stage/role onto one of the 5 canonical Raildeck rooms."""
    s = str(stage or "").strip().lower()
    if s.startswith(("plan", "spec", "design", "intake")):
        return "plan"
    if s.startswith(("build", "code", "impl", "edit", "fix")):
        return "build"
    if s.startswith(("val", "test", "verif", "lint", "qa")):
        return "validate"
    if s.startswith(("gov", "gate", "approv", "review", "adjud", "audit")):
        return "govern"
    if s.startswith(("rel", "ship", "deploy", "attest", "merge")):
        return "release"
    r = str(role or "").strip().lower()
    role_map = {
        "orchestrator": "plan",
        "builder": "build",
        "validator": "validate",
        "adjudicator": "govern",
        "redteam": "release",
    }
    return role_map.get(r, "build")


def _group_desks_by_room(projection: Mapping[str, Any]) -> dict[str, list[Mapping[str, Any]]]:
    grouped: dict[str, list[Mapping[str, Any]]] = {room[0]: [] for room in CANONICAL_ROOMS}
    raw_desks = projection.get("desks")
    if isinstance(raw_desks, (list, tuple)):
        for desk in raw_desks:
            if isinstance(desk, Mapping):
                room_id = map_stage_to_room(desk.get("stage"), desk.get("role"))
                grouped[room_id].append(desk)
    return grouped


def _gate_lock_glyph(locked: bool, count: int) -> Node:
    color = "#fb923c" if locked else "#34d399"
    shackle_d = (
        "M 8 10 V 6 A 4 4 0 0 1 16 6 V 10"
        if locked
        else "M 8 10 V 6 A 4 4 0 0 1 16 4"
    )
    status_label = f"locked ({count} pending)" if locked else "unlocked"
    return el(
        "g",
        {
            "transform": "translate(258, 176)",
            "class_": "gate-lock-glyph",
            "data-gate-lock": "locked" if locked else "unlocked",
            "aria-label": f"Governance Gate Lock: {status_label}",
        },
        el("title", None, f"Governance Gate Lock: {status_label}"),
        el(
            "path",
            {
                "d": shackle_d,
                "fill": "none",
                "stroke": color,
                "stroke-width": "2.2",
                "stroke-linecap": "round",
            },
        ),
        el(
            "rect",
            {
                "x": "5",
                "y": "10",
                "width": "14",
                "height": "11",
                "rx": "2.5",
                "fill": "var(--c,#131c2b)",
                "stroke": color,
                "stroke-width": "2",
            },
        ),
        el("circle", {"cx": "12", "cy": "15.5", "r": "1.6", "fill": color}),
    )


def _room_group(
    room: tuple[str, str, str, int, int],
    desks: list[Mapping[str, Any]],
    connected: bool,
) -> Node:
    room_id, title, default_role, x, y = room
    primary = desks[0] if desks else None
    beacon_label, accent = beacon_for_desk(primary) if primary else ("Idle", "#64748b")
    if not connected:
        accent = "#64748b"
    task_id = str(primary.get("task_id", "")) if primary else ""
    subtitle = f"{task_id} · {beacon_label}" if primary else f"{default_role} · Idle"
    extra = f"+{len(desks) - 1} more" if len(desks) > 1 else f"desks: {len(desks)}"
    bar_end = "158" if beacon_label == "Complete" else ("110" if primary else "32")
    tip = (
        f"{title} — {task_id} · {beacon_label} · blast: {primary.get('blast_radius', 'none')}"
        if primary
        else f"{title} — {default_role} · Idle"
    )
    g_attrs = {
        "transform": f"translate({x},{y})",
        "class_": "studio-room",
        "tabindex": "0",
        "data-room": room_id,
        "data-task-id": task_id,
        "data-beacon": beacon_label,
        "data-desk-count": str(len(desks)),
    }
    card_a = {"width": "172", "height": "112", "rx": "10", "class_": "r-bg", "stroke": accent}
    tr_a = {"x1": "14", "y1": "94", "x2": "158", "y2": "94", "class_": "r-tr"}
    bar_a = {"x1": "14", "y1": "94", "x2": bar_end, "y2": "94", "class_": "r-br", "stroke": accent}
    return el(
        "g",
        g_attrs,
        el("title", None, tip),
        el("rect", card_a),
        el("circle", {"cx": "16", "cy": "19", "r": "4.8", "fill": accent}),
        el("text", {"x": "28", "y": "23"}, title),
        el("text", {"x": "14", "y": "54"}, subtitle[:28]),
        el("text", {"x": "14", "y": "75"}, extra),
        el("line", tr_a),
        el("line", bar_a),
    )


def _floor_grid_path() -> Node:
    segs = [f"M{gx} 4V296" for gx in range(96, 580, 96)]
    segs.extend(f"M4 {gy}H588" for gy in range(74, 290, 74))
    return el(
        "path",
        {
            "d": "".join(segs),
            "fill": "none",
            "stroke": "var(--b,#223045)",
            "stroke-opacity": "0.35",
        },
    )


def render_studio2d(projection: Mapping[str, Any], *, compact: bool = False) -> Node:
    """Render the 2D Jarvis Studio SVG floorplan strictly from persisted projection state."""
    connected = bool(projection.get("connected", True))
    grouped = _group_desks_by_room(projection)
    pending_raw = projection.get("pending_approvals")
    pending_count = len(pending_raw) if isinstance(pending_raw, (list, tuple)) else 0
    track_d = "".join(f"M{x1} {y1}L{x2} {y2}" for x1, y1, x2, y2 in _TRACK_LINES)
    tracks = el(
        "path",
        {
            "d": track_d,
            "fill": "none",
            "stroke": "var(--bh,#334155)",
            "stroke-width": "2",
            "stroke-dasharray": "4 3",
        },
    )
    rooms = [_room_group(room, grouped[room[0]], connected) for room in CANONICAL_ROOMS]
    frame = el(
        "rect",
        {
            "x": "2",
            "y": "2",
            "width": "588",
            "height": "296",
            "rx": "12",
            "fill": "var(--c2,#0a101a)",
            "stroke": "var(--b,#223045)",
        },
    )
    svg_node = el(
        "svg",
        {
            "id": "studio-2d-svg",
            "viewBox": "0 0 592 300",
            "class_": "studio-svg frozen" if not connected else "studio-svg",
            "role": "img",
            "aria-label": "2D Jarvis Studio Floorplan",
            "data-connection": "connected" if connected else "disconnected",
            "data-frozen": "false" if connected else "true",
        },
        frame,
        _floor_grid_path(),
        tracks,
        *rooms,
        _gate_lock_glyph(pending_count > 0, pending_count),
    )
    status_note = (
        f"Outbox seq #{int(projection.get('last_outbox_seq', 0) or 0)}"
        if connected
        else "Frozen — WebSocket disconnected (No-Fake-Activity)"
    )
    return el(
        "section",
        {
            "id": "studio-2d",
            "class_": "panel studio-panel compact" if compact else "panel studio-panel",
            "aria-label": "2D Jarvis Studio Floorplan",
            "data-connection": "connected" if connected else "disconnected",
            "data-frozen": "false" if connected else "true",
        },
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "2D Jarvis Studio"),
            el("span", {"class_": "muted mono", "id": "studio2d-status"}, status_note),
        ),
        svg_node,
    )
