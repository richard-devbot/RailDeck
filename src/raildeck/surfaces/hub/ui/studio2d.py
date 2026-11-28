"""15-desk 2D Jarvis Studio SVG, 8 Missions, 4-state locks (#544), density strip (#546)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from datetime import datetime
from typing import Any

from raildeck.surfaces.hub.ui.vdom import Node, el

CANONICAL_ROOMS: tuple[tuple[str, str, str, int, int], ...] = (
    ("plan", "Plan Desk", "orchestrator", 20, 24),
    ("build", "Build Bullpen", "builder", 210, 24),
    ("validate", "Glass Validator Lab", "validator", 400, 24),
    ("govern", "Governance Room", "adjudicator", 115, 168),
    ("release", "Release Bay", "orchestrator", 325, 168),
)

# 15 canonical stages matching profiles/sdlc15_dag.json 1:1.
# (stage_id, short_label, persona, default_role, mission_id, room_id, anchor_room_title)
type StageMeta = tuple[str, str, str, str, str, str, str]
CANONICAL_STAGES_15: tuple[StageMeta, ...] = (
    ("00-environment", "00 Env", "DevOps Engineer", "orchestrator",
     "001-product-clarification", "plan", ""),
    ("01-transcript", "01 Transcript", "Business Analyst", "builder",
     "001-product-clarification", "plan", ""),
    ("02-requirements", "02 Reqs", "Product Manager", "builder",
     "002-requirements", "plan", ""),
    ("03-documentation", "03 Docs", "Technical Writer", "builder",
     "007-documentation", "plan", ""),
    ("04-planning", "04 Planning", "Delivery Manager", "builder",
     "002-requirements", "plan", "Plan Desk"),
    ("05-jira", "05 Jira", "Scrum Master", "builder",
     "002-requirements", "plan", ""),
    ("06-architecture", "06 Arch", "Solution Architect", "builder",
     "003-architecture", "plan", ""),
    ("07-code", "07 Code", "Senior Developer", "builder",
     "004-implementation", "build", "Build Bullpen"),
    ("08-testing", "08 Testing", "QA Engineer", "validator",
     "005-testing", "validate", "Glass Validator Lab"),
    ("09-deployment", "09 Deploy", "Release Engineer", "adjudicator",
     "008-release-readiness", "release", "Release Bay"),
    ("10-summary", "10 Summary", "Program Manager", "builder",
     "008-release-readiness", "release", ""),
    ("11-feedback-loop", "11 Feedback", "Quality Coach", "builder",
     "008-release-readiness", "release", ""),
    ("12-security-threat-model", "12 Security", "Security Engineer", "validator",
     "006-security-review", "govern", ""),
    ("13-compliance-checker", "13 Compliance", "Compliance Officer", "validator",
     "006-security-review", "govern", "Governance Room"),
    ("14-cost-estimation", "14 FinOps", "FinOps Analyst", "builder",
     "003-architecture", "plan", ""),
)

# 8 canonical Delivery Missions matching profiles/sdlc15_dag.json 1:1.
type MissionMeta = tuple[str, str, int, int, int, int, tuple[str, ...]]
CANONICAL_MISSIONS_8: tuple[MissionMeta, ...] = (
    ("001-product-clarification", "001 Product clarification", 10, 10, 148, 178,
     ("00-environment", "01-transcript")),
    ("002-requirements", "002 Requirements", 166, 10, 152, 178,
     ("02-requirements", "04-planning", "05-jira")),
    ("003-architecture", "003 Architecture", 326, 10, 148, 178,
     ("06-architecture", "14-cost-estimation")),
    ("007-documentation", "007 Documentation", 482, 10, 148, 178,
     ("03-documentation",)),
    ("004-implementation", "004 Implementation", 10, 198, 148, 178,
     ("07-code",)),
    ("005-testing", "005 Testing & QA", 166, 198, 148, 178,
     ("08-testing",)),
    ("006-security-review", "006 Security review", 322, 198, 152, 178,
     ("12-security-threat-model", "13-compliance-checker")),
    ("008-release-readiness", "008 Release readiness", 482, 198, 148, 178,
     ("09-deployment", "10-summary", "11-feedback-loop")),
)

CANONICAL_GATES: tuple[str, ...] = ("G0", "G1", "G2", "G-action", "G3", "G4")
GATE_LOCK_STATES: frozenset[str] = frozenset({"locked", "pending", "unlocked", "rejected"})

STATE_BEACON: dict[str, tuple[str, str]] = {
    "running": ("Working", "#38bdf8"),
    "leased": ("Working", "#38bdf8"),
    "validating": ("Verifying", "#fbbf24"),
    "input_required": ("Needs Manager", "#fb923c"),
    "failed": ("Breaker Tripped", "#f87171"),
    "succeeded": ("Complete", "#34d399"),
    "queued": ("Queued", "#94a6be"),
    "cancelled": ("Cancelled", "#94a6be"),
}

_STAGE_BY_ID = {s[0]: s for s in CANONICAL_STAGES_15}
_LEGACY_TO_CANONICAL: dict[str, str] = {
    "plan": "04-planning",
    "spec": "02-requirements",
    "design": "06-architecture",
    "intake": "01-transcript",
    "build": "07-code",
    "code": "07-code",
    "validate": "08-testing",
    "test": "08-testing",
    "govern": "13-compliance-checker",
    "review": "13-compliance-checker",
    "release": "09-deployment",
    "deploy": "09-deployment",
}
_PLAN_PREFIXES = ("plan", "spec", "design", "intake", "00-", "01-", "02-", "03-", "04-", "05-")
_PLAN_EXTRA = ("06-", "14-")
_GOV_PREFIXES = ("gov", "gate", "approv", "review", "adjud", "audit", "12-", "13-")
_REL_PREFIXES = ("rel", "ship", "deploy", "attest", "merge", "09-", "10-", "11-")


def beacon_for_desk(desk: Mapping[str, Any]) -> tuple[str, str]:
    """Return canonical status beacon label and WCAG-safe accent hex for a desk."""
    if bool(desk.get("breaker_tripped")):
        return ("Breaker Tripped", "#f87171")
    state = str(desk.get("state", "queued")).strip().lower()
    return STATE_BEACON.get(state, ("Queued", "#94a6be"))


def map_stage_to_room(stage: Any, role: Any = "") -> str:
    """Deterministically map a canonical or legacy stage/role onto one of the 5 rooms."""
    s = str(stage or "").strip().lower()
    if s in _STAGE_BY_ID:
        return _STAGE_BY_ID[s][5]
    if s.startswith(_PLAN_PREFIXES) or s.startswith(_PLAN_EXTRA):
        return "plan"
    if s.startswith(("build", "code", "impl", "edit", "fix", "07-")):
        return "build"
    if s.startswith(("val", "test", "verif", "lint", "qa", "08-")):
        return "validate"
    if s.startswith(_GOV_PREFIXES):
        return "govern"
    if s.startswith(_REL_PREFIXES):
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


def normalize_stage_id(stage: Any, role: Any = "") -> str:
    """Map any canonical or legacy stage name onto one of the 15 canonical stage IDs."""
    raw = str(stage or "").strip().lower()
    if raw in _STAGE_BY_ID:
        return raw
    base = raw.split(".", maxsplit=1)[0]
    if base in _STAGE_BY_ID:
        return base
    if raw in _LEGACY_TO_CANONICAL:
        return _LEGACY_TO_CANONICAL[raw]
    return _LEGACY_TO_CANONICAL.get(map_stage_to_room(raw, role), "07-code")


def _group_desks_by_stage(projection: Mapping[str, Any]) -> dict[str, list[Mapping[str, Any]]]:
    grouped: dict[str, list[Mapping[str, Any]]] = {s[0]: [] for s in CANONICAL_STAGES_15}
    raw_desks = projection.get("desks")
    if isinstance(raw_desks, (list, tuple)):
        for desk in raw_desks:
            if isinstance(desk, Mapping):
                sid = normalize_stage_id(desk.get("stage"), desk.get("role"))
                grouped[sid].append(desk)
    return grouped


def _lock_paths() -> tuple[Node, ...]:
    return (
        el("path", {"class_": "gate-shackle", "d": "M10 14v-3a6 6 0 0 1 12 0v3"}),
        el("rect", {"class_": "gate-body", "x": "7", "y": "14", "width": "18", "height": "14",
                    "rx": "3"}),
        el("path", {"class_": "gate-check", "pathLength": "1", "d": "M11.5 21.2l3 3 6-6"}),
        el("path", {"class_": "gate-cross", "pathLength": "1", "d": "M12 17.5l8 8M20 17.5l-8 8"}),
        el("path", {"class_": "gate-bar", "d": "M11.5 21h9"}),
    )


def render_gate_lock_glyph(state: str, gate_id: str = "master", count: int = 0) -> Node:
    """Render a #544 4-state SVG lock-shackle glyph (`locked|pending|unlocked|rejected`)."""
    safe_state = state if state in GATE_LOCK_STATES else "locked"
    suffix = f" ({count} pending)" if count > 0 and safe_state in {"locked", "pending"} else ""
    label = f"Governance Gate {gate_id}: {safe_state}{suffix}"
    svg = el("svg", {"viewBox": "0 0 32 32", "aria-hidden": "true"}, *_lock_paths())
    attrs = {
        "class_": f"gate-lock-glyph gate-{safe_state}",
        "data-gate-lock": safe_state,
        "data-gate-id": gate_id,
        "aria-label": label,
        "title": label,
    }
    return el("span", attrs, svg)


def _svg_master_lock(state: str, count: int) -> Node:
    safe_state = state if state in GATE_LOCK_STATES else "locked"
    detail = f"locked ({count} pending)" if safe_state == "locked" else safe_state
    attrs = {
        "transform": "translate(604,174)",
        "class_": f"gate-lock-glyph gate-{safe_state}",
        "data-gate-lock": safe_state,
        "data-gate-id": "master",
        "aria-label": f"Governance Gate Lock: {detail}",
    }
    return el("g", attrs, el("title", None, f"Governance Gate Lock: {detail}"), *_lock_paths())


def _stage_desk_node(
    stage_meta: StageMeta,
    desks: list[Mapping[str, Any]],
    pos: tuple[int, int, int, int],
    connected: bool,
) -> Node:
    sid, short_lbl, persona, _role, mid, room_id, anchor_room = stage_meta
    x, y, w, h = pos
    primary = desks[0] if desks else None
    beacon_label, accent = beacon_for_desk(primary) if primary else ("Idle", "#64748b")
    if not connected:
        accent = "#64748b"
    task_id = str(primary.get("task_id", "")) if primary else ""
    attempt = int(primary.get("active_attempt", 0) or 0) if primary else 0
    prefix = anchor_room or short_lbl
    tip = (
        f"{prefix} — {task_id} · {beacon_label} · {persona}"
        if primary
        else f"{prefix} — {persona} · Idle"
    )
    sub = f"{task_id} · {beacon_label}" if primary else "Idle"
    g_attrs = {
        "transform": f"translate({x},{y})",
        "class_": "studio-room",
        "tabindex": "0",
        "data-stage": sid,
        "data-mission": mid,
        "data-room": room_id,
        "data-task-id": task_id,
        "data-beacon": beacon_label,
        "data-attempt": str(attempt),
    }
    box_a = {"width": str(w), "height": str(h), "rx": "7", "class_": "r-bg", "stroke": accent}
    att_a = {"x": str(w - 6), "y": "16", "text-anchor": "end", "class_": "desk-att"}
    return el(
        "g",
        g_attrs,
        el("title", None, tip),
        el("rect", box_a),
        el("circle", {"cx": "10", "cy": "13", "r": "3.4", "class_": "desk-dot", "fill": accent}),
        el("text", {"x": "18", "y": "16", "class_": "desk-t"}, short_lbl),
        el("text", att_a, f"a{attempt}" if attempt > 0 else ""),
        el("text", {"x": "8", "y": "30", "class_": "desk-p"}, persona[:20]),
        el("text", {"x": "8", "y": "42", "class_": "desk-sub"}, sub[:22]),
    )


def _mission_zone_node(
    mission: MissionMeta, grouped: Mapping[str, list[Mapping[str, Any]]], connected: bool
) -> Node:
    mid, title, mx, my, mw, mh, stage_ids = mission
    inner_h = 48 if len(stage_ids) <= 2 else 46
    gap = 6 if len(stage_ids) <= 2 else 4
    desk_nodes = [
        _stage_desk_node(
            _STAGE_BY_ID[sid],
            grouped.get(sid, []),
            (6, 22 + idx * (inner_h + gap), mw - 12, inner_h),
            connected,
        )
        for idx, sid in enumerate(stage_ids)
    ]
    z_attrs = {
        "transform": f"translate({mx},{my})",
        "class_": "mission-zone",
        "data-mission": mid,
        "data-stages": ",".join(stage_ids),
    }
    return el(
        "g",
        z_attrs,
        el("rect", {"width": str(mw), "height": str(mh), "rx": "9", "class_": "mz-bg"}),
        el("text", {"x": "8", "y": "14", "class_": "mz-t"}, title),
        *desk_nodes,
    )


def _gate_state_map(
    projection: Mapping[str, Any], approvals: Sequence[Mapping[str, Any]]
) -> dict[str, str]:
    pending_raw = projection.get("pending_approvals")
    pending = [
        str(p.get("gate_id", "")) if isinstance(p, Mapping) else str(p)
        for p in (pending_raw if isinstance(pending_raw, (list, tuple)) else ())
    ]
    decided = {
        str(app.get("gate_id", "")): str(app.get("decision", "")).lower()
        for app in approvals
        if app.get("gate_id")
    }
    out: dict[str, str] = {}
    for gate in CANONICAL_GATES:
        if any(p == gate or p.startswith(f"{gate}_") for p in pending):
            out[gate] = "pending"
            continue
        dec = next((v for k, v in decided.items() if k == gate or k.startswith(f"{gate}_")), "")
        if dec == "approved":
            out[gate] = "unlocked"
        elif dec == "rejected":
            out[gate] = "rejected"
        else:
            out[gate] = "locked"
    return out


def _humans_at_gates_rail(
    projection: Mapping[str, Any], approvals: Sequence[Mapping[str, Any]]
) -> Node:
    states = _gate_state_map(projection, approvals)
    chips = [
        el(
            "div",
            {"class_": "human-gate-chip", "data-gate-id": gate, "data-gate-state": states[gate]},
            render_gate_lock_glyph(states[gate], gate),
            el("strong", {"class_": "mono"}, gate),
            el("span", {"class_": "muted"}, states[gate]),
        )
        for gate in CANONICAL_GATES
    ]
    attrs = {
        "id": "humans-at-gates",
        "class_": "gates-human-rail",
        "aria-label": "Humans at the Gates",
    }
    return el("div", attrs, el("span", {"class_": "muted mono"}, "Humans at the Gates:"), *chips)


def render_event_density_strip(
    events: Sequence[Mapping[str, Any]] = (), *, bucket_count: int = 10
) -> Node:
    """Render #546 Live Feed event-density strip with >=24px WCAG 2.5.8 touch targets."""
    stamps: list[float] = []
    for ev in events:
        raw_ts = ev.get("occurred_at") or ev.get("ts")
        if isinstance(raw_ts, str) and raw_ts:
            try:
                stamps.append(datetime.fromisoformat(raw_ts.replace("Z", "+00:00")).timestamp())
            except ValueError:
                continue
    children: list[Node] = []
    if len(stamps) >= 2 and max(stamps) > min(stamps):
        lo, hi = min(stamps), max(stamps)
        n = max(4, min(16, bucket_count))
        span = (hi - lo) / n
        counts = [0] * n
        for ts in stamps:
            counts[min(n - 1, int((ts - lo) / span))] += 1
        peak = max(counts) or 1
        for idx, cnt in enumerate(counts):
            if cnt == 0:
                children.append(el("span", {"class_": "density-gap", "aria-hidden": "true"}))
                continue
            pct = max(12, round((cnt / peak) * 100))
            lbl = f"Window {idx + 1}: {cnt} event{'s' if cnt != 1 else ''}"
            b_attrs = {
                "type": "button",
                "class_": "density-bucket",
                "data-bucket": str(idx),
                "aria-pressed": "false",
                "aria-label": lbl,
                "title": lbl,
            }
            children.append(el("button", b_attrs, el("span", {"class_": "density-fill",
                                                              "style": f"height:{pct}%"})))
    strip_attrs = {
        "id": "live-feed-density",
        "class_": "density-strip",
        "role": "group",
        "aria-label": "Live Feed event density strip",
    }
    return el("div", strip_attrs, *children)


def render_studio2d(
    projection: Mapping[str, Any],
    *,
    compact: bool = False,
    approvals: Sequence[Mapping[str, Any]] = (),
) -> Node:
    """Render the 15-desk 8-mission 2D Jarvis Studio SVG floorplan from persisted projection."""
    connected = bool(projection.get("connected", True))
    grouped = _group_desks_by_stage(projection)
    pending_raw = projection.get("pending_approvals")
    pending_count = len(pending_raw) if isinstance(pending_raw, (list, tuple)) else 0
    has_rejected = any(str(a.get("decision", "")).lower() == "rejected" for a in approvals)
    master_state = "locked" if pending_count > 0 else ("rejected" if has_rejected else "unlocked")
    zones = [_mission_zone_node(m, grouped, connected) for m in CANONICAL_MISSIONS_8]
    frame = el(
        "rect",
        {"x": "2", "y": "2", "width": "636", "height": "384", "rx": "12",
         "fill": "var(--c2)", "stroke": "var(--b)"},
    )
    svg_attrs = {
        "id": "studio-2d-svg",
        "viewBox": "0 0 640 388",
        "class_": "studio-svg frozen" if not connected else "studio-svg",
        "role": "img",
        "aria-label": "2D Jarvis Studio 15-Desk Floorplan",
        "data-connection": "connected" if connected else "disconnected",
        "data-frozen": "false" if connected else "true",
    }
    svg_node = el("svg", svg_attrs, frame, *zones, _svg_master_lock(master_state, pending_count))
    status_note = (
        f"Outbox seq #{int(projection.get('last_outbox_seq', 0) or 0)}"
        if connected
        else "Frozen — WebSocket disconnected (No-Fake-Activity)"
    )
    children: list[Node] = [
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "2D Jarvis Studio · 15 Desks / 8 Missions"),
            el("span", {"class_": "muted mono", "id": "studio2d-status"}, status_note),
        ),
        svg_node,
    ]
    if not compact:
        children.append(_humans_at_gates_rail(projection, approvals))
    sec_attrs = {
        "id": "studio-2d",
        "class_": "panel studio-panel compact" if compact else "panel studio-panel",
        "aria-label": "2D Jarvis Studio Floorplan",
        "data-connection": "connected" if connected else "disconnected",
        "data-frozen": "false" if connected else "true",
    }
    return el("section", sec_attrs, *children)
