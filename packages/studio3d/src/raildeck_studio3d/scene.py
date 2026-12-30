"""Deterministic 36x26 8-room cutaway glass-office scene graph from kernel truth."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from raildeck_studio3d.catalog import (
    CANONICAL_MISSIONS,
    CANONICAL_STAGES,
    FLOOR_DEPTH,
    FLOOR_WIDTH,
    GLB_MANIFEST,
    GOVERNANCE_GATES,
    ROOM_SPECS,
    WALL_HEIGHT,
    build_corridor_graph,
    find_corridor_route,
)
from raildeck_studio3d.glb_assets import build_scene_glb_manifest

STUDIO3D_SCHEMA_VERSION: Final[int] = 2
CAMERA_MODES: Final[tuple[str, ...]] = ("overview", "follow", "cinema", "top-down")

_ACTIVE_STATES: Final[frozenset[str]] = frozenset({"running", "validating", "leased"})
_MUTED_HEX: Final[str] = "#94a6be"

_STATE_STYLE: Final[dict[str, tuple[str, str]]] = {
    "queued": ("Queued", _MUTED_HEX),
    "leased": ("Working", "#38bdf8"),
    "running": ("Working", "#38bdf8"),
    "validating": ("Verifying", "#2dd4bf"),
    "input_required": ("Needs Manager", "#fbbf24"),
    "succeeded": ("Complete", "#34d399"),
    "failed": ("Breaker Tripped", "#f87171"),
    "cancelled": ("Cancelled", _MUTED_HEX),
}

_BLAST_HALOS: Final[dict[str, tuple[float, str]]] = {
    "none": (0.0, "#34d399"), "low": (1.1, "#38bdf8"), "medium": (1.6, "#fbbf24"),
    "high": (2.2, "#fb7185"), "critical": (2.8, "#f87171"),
}

_LEGACY_ROOM_TOKENS: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    ("skills_library", ("environment", "skills", "library", "documentation", "docs")),
    ("reception_inbox", ("transcript", "feedback", "inbox", "reception", "dispatch")),
    ("orchestrator_hq", ("plan", "planning", "requirements", "jira", "spec", "triage",
                         "orchestrate")),
    ("pipeline_spine", ("architecture", "design", "pipeline", "spine")),
    ("builder_bullpen", ("build", "code", "implement", "dev", "fix")),
    ("validator_lab", ("validate", "verify", "test", "testing", "qa", "redteam", "audit")),
    ("governance", ("govern", "governance", "approve", "gate", "review", "policy",
                    "adjudicate", "security", "compliance", "cost")),
    ("evidence_vault", ("evidence", "attest", "archive", "forensics", "release", "deploy",
                        "deployment", "summary", "ship", "publish")),
)

_STAGE_TO_ROOM: Final[dict[str, str]] = {
    **{sid: room for sid, _, _, room in CANONICAL_STAGES},
    **{tok: room for room, tokens in _LEGACY_ROOM_TOKENS for tok in tokens},
}

_ROLE_TO_ROOM: Final[dict[str, str]] = {
    "orchestrator": "orchestrator_hq", "builder": "builder_bullpen",
    "validator": "validator_lab", "redteam": "validator_lab",
    "adjudicator": "governance", "librarian": "skills_library",
}
_TRACE_KEYS: Final[tuple[str, ...]] = ("attempts", "tokens", "cost_usd", "exec_ms")
_PR23_KEYS: Final[tuple[str, ...]] = ("evals", "redteam", "otel", "guard", "sandbox")


def _resolve_room_id(stage: str, role: str) -> str:
    stage_key = stage.strip().lower()
    if stage_key in _STAGE_TO_ROOM:
        return _STAGE_TO_ROOM[stage_key]
    for token, room_id in _STAGE_TO_ROOM.items():
        if token in stage_key:
            return room_id
    return _ROLE_TO_ROOM.get(role.strip().lower(), "builder_bullpen")


def _label_priority(state: str, blast_radius: str) -> int:
    if state in {"input_required", "failed"} or blast_radius == "critical":
        return 100
    if state == "validating" or blast_radius == "high":
        return 80
    if state in {"running", "leased"} or blast_radius == "medium":
        return 65
    return 40


def _desk_slot_position(
    room: Mapping[str, Any], slot_index: int, total_in_room: int
) -> tuple[float, float]:
    z_offset = 2.6 if room["id"] == "builder_bullpen" else 0.0
    usable_d = max(2.2, float(room["d"]) - z_offset)
    cols = 1 if total_in_room <= 1 else (3 if room["id"] == "builder_bullpen" else 2)
    rows = max(1, (total_in_room + cols - 1) // cols)
    col, row = slot_index % cols, slot_index // cols
    pos_x = round(float(room["x"]) + (float(room["w"]) / (cols + 1)) * (col + 1), 2)
    pos_z = round(float(room["z"]) + z_offset + (usable_d / (rows + 1)) * (row + 1), 2)
    return pos_x, pos_z


def _extract_trace(raw: Mapping[str, Any], fallback_attempts: int) -> dict[str, Any] | None:
    nested = raw.get("trace")
    src: Mapping[str, Any] = nested if isinstance(nested, Mapping) else raw
    if not any(k in src for k in _TRACE_KEYS):
        return None
    raw_cost = src.get("cost_usd")
    cost_usd: str | float | None = (
        raw_cost if raw_cost is None or isinstance(raw_cost, (int, float, str)) else str(raw_cost)
    )
    return {
        "attempts": int(src.get("attempts", fallback_attempts)),
        "tokens": int(src.get("tokens", 0)),
        "cost_usd": cost_usd,
        "exec_ms": int(src.get("exec_ms", 0)),
    }


def _normalize_desk(raw: Mapping[str, Any]) -> dict[str, Any]:
    task_id = str(raw.get("task_id", "unknown-task"))
    role = str(raw.get("role", "builder"))
    stage = str(raw.get("stage", "07-code"))
    state = str(raw.get("state", "queued")).lower()
    blast = str(raw.get("blast_radius", "none")).lower()
    if blast not in _BLAST_HALOS:
        blast = "none"
    room_id = _resolve_room_id(stage, role)
    prev_stage = raw.get("previous_stage")
    prev_room = _resolve_room_id(str(prev_stage), role) if prev_stage else room_id
    active_attempt = int(raw.get("active_attempt", 0))
    return {
        "task_id": task_id, "title": str(raw.get("title") or task_id),
        "role": role, "stage": stage, "room_id": room_id, "previous_room_id": prev_room,
        "state": state, "active_attempt": active_attempt, "blast_radius": blast,
        "last_event_seq": int(raw.get("last_event_seq", 0)),
        "trace": _extract_trace(raw, active_attempt),
    }


def _build_desk_node(
    item: Mapping[str, Any], position: tuple[float, float], connected: bool
) -> dict[str, Any]:
    pos_x, pos_z = position
    state, blast = str(item["state"]), str(item["blast_radius"])
    halo_radius, halo_color = _BLAST_HALOS[blast]
    animated = connected and state in _ACTIVE_STATES
    pose = state if connected else "frozen"
    status_label, raw_color = _STATE_STYLE.get(state, (state.title(), _MUTED_HEX))
    color = raw_color if connected else _MUTED_HEX
    prev_room, cur_room = str(item["previous_room_id"]), str(item["room_id"])
    route = find_corridor_route(prev_room, cur_room) if connected and prev_room != cur_room else []
    node: dict[str, Any] = {
        "task_id": item["task_id"], "title": item["title"], "role": item["role"],
        "stage": item["stage"], "room_id": cur_room, "state": state,
        "status_label": status_label, "active_attempt": item["active_attempt"],
        "blast_radius": blast, "last_event_seq": item["last_event_seq"],
        "position": {"x": pos_x, "y": 0.0, "z": pos_z}, "corridor_route": route,
        "avatar": {
            "id": f"avatar-{item['task_id']}",
            "position": {"x": pos_x, "y": 1.15, "z": round(pos_z + 0.55, 2)},
            "pose": pose, "color": color, "animated": animated,
            "glb_slot": "worker",
        },
        "blast_halo": {
            "severity": blast, "radius": halo_radius,
            "color": halo_color if connected else _MUTED_HEX, "visible": blast != "none",
        },
        "label": {
            "text": f"{item['task_id']} · {status_label}",
            "priority": _label_priority(state, blast), "room_id": cur_room,
        },
    }
    trace = item.get("trace")
    if isinstance(trace, Mapping):
        trace_dict = dict(trace)
        node["trace"] = trace_dict
        node["attempts"] = trace_dict["attempts"]
        node["tokens"] = trace_dict["tokens"]
        node["cost_usd"] = trace_dict["cost_usd"]
        node["exec_ms"] = trace_dict["exec_ms"]
    return node


def _build_stages(desks: Sequence[Mapping[str, Any]], connected: bool) -> list[dict[str, Any]]:
    by_stage: dict[str, list[Mapping[str, Any]]] = {}
    for desk in desks:
        by_stage.setdefault(str(desk["stage"]).strip().lower(), []).append(desk)
    count = len(CANONICAL_STAGES)
    stages: list[dict[str, Any]] = []
    for idx, (stage_id, persona, action, home_room) in enumerate(CANONICAL_STAGES):
        matches = by_stage.get(stage_id, [])
        states = {str(m["state"]) for m in matches}
        if states & {"failed"}:
            status = "failed"
        elif states & {"input_required"}:
            status = "input_required"
        elif states & _ACTIVE_STATES:
            status = "running"
        elif matches and states == {"succeeded"}:
            status = "succeeded"
        else:
            status = "queued"
        pos_x = round(2.2 + (31.6 * idx) / max(1, count - 1), 2)
        color = _STATE_STYLE.get(status, ("", _MUTED_HEX))[1] if connected else _MUTED_HEX
        stages.append({
            "id": stage_id, "index": idx, "persona": persona, "action": action,
            "home_room": home_room, "state": status, "color": color,
            "task_count": len(matches), "position": {"x": pos_x, "y": 0.45, "z": 11.25},
        })
    return stages


def _build_missions(stages: Sequence[Mapping[str, Any]], connected: bool) -> list[dict[str, Any]]:
    stage_by_id = {str(s["id"]): s for s in stages}
    count = len(CANONICAL_MISSIONS)
    missions: list[dict[str, Any]] = []
    for idx, (mission_id, code, title, stage_ids) in enumerate(CANONICAL_MISSIONS):
        st_states = [str(stage_by_id[sid]["state"]) for sid in stage_ids if sid in stage_by_id]
        if any(s in {"failed", "input_required"} for s in st_states):
            status, color = "blocked", "#fbbf24"
        elif any(s in _ACTIVE_STATES for s in st_states):
            status, color = "active", "#38bdf8"
        elif st_states and all(s == "succeeded" for s in st_states):
            status, color = "complete", "#34d399"
        else:
            status, color = "queued", _MUTED_HEX
        pos_x = round(8.6 + (14.3 * idx) / max(1, count - 1), 2)
        missions.append({
            "id": mission_id, "code": code, "title": title, "stages": list(stage_ids),
            "room_id": "builder_bullpen", "status": status,
            "color": color if connected else _MUTED_HEX,
            "position": {"x": pos_x, "y": 1.45, "z": 14.3},
        })
    return missions


def _build_shackles(
    pending: Sequence[Any], room_by_id: Mapping[str, Mapping[str, Any]]
) -> list[dict[str, Any]]:
    shackles: list[dict[str, Any]] = []
    gov_room = room_by_id["governance"]
    for idx, entry in enumerate(pending):
        if isinstance(entry, Mapping):
            gate_id = str(entry.get("gate_id", f"gate-{idx + 1}"))
            target_room = _resolve_room_id(str(entry.get("stage", "governance")), "adjudicator")
        else:
            gate_id, target_room = str(entry), "governance"
        room = room_by_id.get(target_room, gov_room)
        door_x, door_z = room["door"]
        offset = round((idx % 3 - 1) * 1.1, 2)
        shackles.append({
            "gate_id": gate_id, "room_id": str(room["id"]), "locked": True,
            "position": {"x": round(float(door_x) + offset, 2), "y": 1.8, "z": float(door_z)},
            "color": "#fbbf24", "label": {"text": f"Gate {gate_id}", "priority": 95},
        })
    return shackles


def _build_human_approvers(
    shackles: Sequence[Mapping[str, Any]],
    dor_queue: Sequence[Mapping[str, Any]],
    connected: bool,
) -> list[dict[str, Any]]:
    """Seat Human Approver avatars at Orchestrator HQ Strategy Table whenever gates block."""
    blockers = [(str(s["gate_id"]), "approval_gate") for s in shackles]
    for q in dor_queue:
        if q.get("blocking", True) and not q.get("answer"):
            blockers.append((str(q.get("question_id", "dor-question")), "dor_decision"))
    seats = ((13.5, 3.2), (15.5, 2.3), (17.5, 3.2), (15.5, 4.3))
    approvers: list[dict[str, Any]] = []
    for idx, (gate_id, kind) in enumerate(blockers[:8]):
        base_x, base_z = seats[idx % len(seats)]
        shift = (idx // len(seats)) * 0.7
        approvers.append({
            "id": f"human-approver-{idx + 1}", "gate_id": gate_id, "kind": kind,
            "room_id": "orchestrator_hq", "label": f"Human Approver · {gate_id}",
            "position": {"x": round(base_x + shift, 2), "y": 0.65, "z": base_z},
            "color": "#fbbf24" if connected else _MUTED_HEX,
            "animated": False, "frozen": not connected, "glb_slot": "human-approver",
        })
    return approvers


def _extract_sequence(value: Any) -> list[Any]:
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes)):
        return list(value)
    return []


def _build_governance_and_vault(
    projection: Mapping[str, Any], shackles: Sequence[Mapping[str, Any]]
) -> tuple[dict[str, Any], dict[str, Any]]:
    pending_ids = {str(s["gate_id"]) for s in shackles}
    dor_src = projection.get("decision_queue") or projection.get("questions") or ()
    dor_items = [dict(q) for q in _extract_sequence(dor_src) if isinstance(q, Mapping)]
    gates = [
        {
            "gate_id": g,
            "status": "pending" if any(p.startswith(g) for p in pending_ids) else "clear",
        }
        for g in GOVERNANCE_GATES
    ]
    governance = {
        "room_id": "governance", "gates": gates, "pending_gate_count": len(shackles),
        "dor_queue": dor_items,
        "blocking_dor_count": sum(
            1 for q in dor_items if q.get("blocking", True) and not q.get("answer")
        ),
    }
    raw_blobs = _extract_sequence(projection.get("evidence_blobs") or ())
    vault = {
        "room_id": "evidence_vault", "permissions": "0400", "hash_algorithm": "SHA-256",
        "blob_count": int(projection.get("evidence_count", len(raw_blobs))),
        "drift_status": str(projection.get("drift_status", "clean")),
        "drift_findings": int(projection.get("drift_findings", 0)),
    }
    return governance, vault


def build_scene_graph(
    projection: dict[str, Any], *, asset_dir: Path | None = None
) -> dict[str, Any]:
    """Build deterministic 36x26 8-room cutaway glass-office scene graph."""
    connected = bool(projection.get("connected", True))
    raw_desks = projection.get("desks") or ()
    normalized = [_normalize_desk(d) for d in raw_desks if isinstance(d, Mapping)]
    grouped: dict[str, list[dict[str, Any]]] = {str(spec["id"]): [] for spec in ROOM_SPECS}
    for item in sorted(normalized, key=lambda d: (d["room_id"], d["task_id"])):
        grouped[item["room_id"]].append(item)

    room_by_id = {str(spec["id"]): spec for spec in ROOM_SPECS}
    rooms: list[dict[str, Any]] = []
    desks: list[dict[str, Any]] = []
    for spec in ROOM_SPECS:
        rid = str(spec["id"])
        room_desks = grouped[rid]
        rooms.append({
            "id": rid, "name": spec["name"], "wing": spec["wing"],
            "bounds": {"x": spec["x"], "z": spec["z"], "w": spec["w"], "d": spec["d"]},
            "center": {
                "x": round(float(spec["x"]) + float(spec["w"]) / 2.0, 2),
                "y": 0.0,
                "z": round(float(spec["z"]) + float(spec["d"]) / 2.0, 2),
            },
            "door": {"x": float(spec["door"][0]), "z": float(spec["door"][1])},
            "color": spec["color"], "glass_partition": bool(spec["glass_partition"]),
            "read_only": bool(spec["read_only"]), "desk_count": len(room_desks),
            "label_priority": 50,
        })
        for idx, item in enumerate(room_desks):
            desks.append(_build_desk_node(item, _desk_slot_position(spec, idx, len(room_desks)),
                                          connected))

    pending_list = _extract_sequence(projection.get("pending_approvals") or ())
    corridors, corridor_paths = build_corridor_graph()
    stages = _build_stages(desks, connected)
    missions = _build_missions(stages, connected)
    shackles = _build_shackles(pending_list, room_by_id)
    governance, evidence_vault = _build_governance_and_vault(projection, shackles)
    human_approvers = _build_human_approvers(shackles, governance["dor_queue"], connected)
    scene: dict[str, Any] = {
        "schema_version": STUDIO3D_SCHEMA_VERSION,
        "run_id": str(projection.get("run_id", "unknown-run")),
        "run_state": str(projection.get("run_state", "queued")),
        "autonomy_level": str(projection.get("autonomy_level", "supervised_writes")),
        "enforcement_tier": str(projection.get("enforcement_tier", "tier_1_kernel")),
        "isolation_tier": str(projection.get("isolation_tier", "tier_0_worktree")),
        "last_outbox_seq": int(projection.get("last_outbox_seq", 0)),
        "revision": int(projection.get("revision", 0) or 0),
        "connected": connected, "frozen": not connected,
        "floor": {"width": FLOOR_WIDTH, "depth": FLOOR_DEPTH, "wall_height": WALL_HEIGHT},
        "rooms": rooms, "stages": stages, "missions": missions,
        "corridors": corridors, "corridor_paths": corridor_paths,
        "desks": desks, "shackles": shackles, "human_approvers": human_approvers,
        "governance": governance, "evidence_vault": evidence_vault,
        "glb_manifest": build_scene_glb_manifest(GLB_MANIFEST, asset_dir=asset_dir),
        "camera_modes": list(CAMERA_MODES),
    }
    if isinstance(projection.get("metrics"), Mapping):
        scene["metrics"] = dict(projection["metrics"])
    for key in _PR23_KEYS:
        val = projection.get(key)
        if isinstance(val, Mapping):
            scene[key] = dict(val)
    raw_runs = _extract_sequence(projection.get("runs") or ())
    if raw_runs:
        scene["runs"] = [dict(r) for r in raw_runs if isinstance(r, Mapping)]
    if projection.get("csrf_hint"):
        scene["csrf_hint"] = str(projection["csrf_hint"])
    return scene
