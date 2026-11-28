"""Deterministic 36x26 cutaway glass-office scene graph projected from kernel truth."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any, Final

STUDIO3D_SCHEMA_VERSION: Final[int] = 2
FLOOR_WIDTH: Final[float] = 36.0
FLOOR_DEPTH: Final[float] = 26.0
WALL_HEIGHT: Final[float] = 4.2
CAMERA_MODES: Final[tuple[str, ...]] = ("overview", "follow", "cinema", "top-down")

_ACTIVE_STATES: Final[frozenset[str]] = frozenset({"running", "validating", "leased"})

_STATUS_LABELS: Final[dict[str, str]] = {
    "queued": "Queued",
    "leased": "Working",
    "running": "Working",
    "validating": "Verifying",
    "input_required": "Needs Manager",
    "succeeded": "Complete",
    "failed": "Breaker Tripped",
    "cancelled": "Cancelled",
}

_STATE_COLORS: Final[dict[str, str]] = {
    "queued": "#64748b",
    "leased": "#38bdf8",
    "running": "#38bdf8",
    "validating": "#2dd4bf",
    "input_required": "#f59e0b",
    "succeeded": "#34d399",
    "failed": "#ef4444",
    "cancelled": "#6b7280",
}

_BLAST_HALOS: Final[dict[str, tuple[float, str]]] = {
    "none": (0.0, "#34d399"),
    "low": (1.1, "#38bdf8"),
    "medium": (1.6, "#f59e0b"),
    "high": (2.2, "#fb7185"),
    "critical": (2.8, "#ef4444"),
}

_ROOM_SPECS: Final[tuple[dict[str, Any], ...]] = (
    {
        "id": "plan",
        "name": "Plan Desk",
        "x": 1.0,
        "z": 1.0,
        "w": 10.0,
        "d": 10.0,
        "door": (6.0, 11.0),
        "color": "#38bdf8",
    },
    {
        "id": "build",
        "name": "Build Bullpen",
        "x": 12.0,
        "z": 1.0,
        "w": 12.0,
        "d": 10.0,
        "door": (18.0, 11.0),
        "color": "#60a5fa",
    },
    {
        "id": "validate",
        "name": "Glass Validator Lab",
        "x": 25.0,
        "z": 1.0,
        "w": 10.0,
        "d": 10.0,
        "door": (30.0, 11.0),
        "color": "#2dd4bf",
    },
    {
        "id": "govern",
        "name": "Governance Room",
        "x": 1.0,
        "z": 15.0,
        "w": 10.0,
        "d": 10.0,
        "door": (6.0, 15.0),
        "color": "#f59e0b",
    },
    {
        "id": "evidence",
        "name": "Evidence Vault",
        "x": 12.0,
        "z": 15.0,
        "w": 12.0,
        "d": 10.0,
        "door": (18.0, 15.0),
        "color": "#a78bfa",
    },
    {
        "id": "release",
        "name": "Release Bay",
        "x": 25.0,
        "z": 15.0,
        "w": 10.0,
        "d": 10.0,
        "door": (30.0, 15.0),
        "color": "#34d399",
    },
)

_STAGE_TO_ROOM: Final[dict[str, str]] = {
    "plan": "plan",
    "spec": "plan",
    "design": "plan",
    "triage": "plan",
    "orchestrate": "plan",
    "build": "build",
    "code": "build",
    "implement": "build",
    "dev": "build",
    "fix": "build",
    "validate": "validate",
    "verify": "validate",
    "test": "validate",
    "qa": "validate",
    "redteam": "validate",
    "audit": "validate",
    "govern": "govern",
    "governance": "govern",
    "approve": "govern",
    "gate": "govern",
    "review": "govern",
    "policy": "govern",
    "adjudicate": "govern",
    "evidence": "evidence",
    "attest": "evidence",
    "archive": "evidence",
    "forensics": "evidence",
    "release": "release",
    "deploy": "release",
    "ship": "release",
    "publish": "release",
}

_ROLE_TO_ROOM: Final[dict[str, str]] = {
    "orchestrator": "plan",
    "builder": "build",
    "validator": "validate",
    "redteam": "validate",
    "adjudicator": "govern",
}


def _resolve_room_id(stage: str, role: str) -> str:
    stage_key = stage.strip().lower()
    if stage_key in _STAGE_TO_ROOM:
        return _STAGE_TO_ROOM[stage_key]
    for token, room_id in _STAGE_TO_ROOM.items():
        if token in stage_key:
            return room_id
    return _ROLE_TO_ROOM.get(role.strip().lower(), "build")


def _label_priority(state: str, blast_radius: str) -> int:
    if state in {"input_required", "failed"} or blast_radius == "critical":
        return 100
    if state == "validating" or blast_radius == "high":
        return 80
    if state in {"running", "leased"} or blast_radius == "medium":
        return 65
    return 40


def _desk_slot_position(
    room: Mapping[str, Any],
    slot_index: int,
    total_in_room: int,
) -> tuple[float, float]:
    cols = 1 if total_in_room <= 1 else 2
    rows = max(1, (total_in_room + cols - 1) // cols)
    col = slot_index % cols
    row = slot_index // cols
    x_step = float(room["w"]) / (cols + 1)
    z_step = float(room["d"]) / (rows + 1)
    pos_x = round(float(room["x"]) + x_step * (col + 1), 2)
    pos_z = round(float(room["z"]) + z_step * (row + 1), 2)
    return pos_x, pos_z


def _build_corridors() -> list[dict[str, Any]]:
    spine = [
        {"x": 6.0, "y": 0.05, "z": 13.0},
        {"x": 18.0, "y": 0.05, "z": 13.0},
        {"x": 30.0, "y": 0.05, "z": 13.0},
    ]
    corridors: list[dict[str, Any]] = [
        {"id": "corridor-spine", "waypoints": spine},
    ]
    for spec in _ROOM_SPECS:
        door_x, door_z = spec["door"]
        corridors.append(
            {
                "id": f"door-{spec['id']}",
                "waypoints": [
                    {"x": door_x, "y": 0.05, "z": 13.0},
                    {"x": door_x, "y": 0.05, "z": door_z},
                ],
            }
        )
    return corridors


def _normalize_desk(raw: Mapping[str, Any]) -> dict[str, Any]:
    task_id = str(raw.get("task_id", "unknown-task"))
    title = str(raw.get("title") or task_id)
    role = str(raw.get("role", "builder"))
    stage = str(raw.get("stage", "build"))
    state = str(raw.get("state", "queued")).lower()
    blast = str(raw.get("blast_radius", "none")).lower()
    if blast not in _BLAST_HALOS:
        blast = "none"
    return {
        "task_id": task_id,
        "title": title,
        "role": role,
        "stage": stage,
        "room_id": _resolve_room_id(stage, role),
        "state": state,
        "active_attempt": int(raw.get("active_attempt", 0)),
        "blast_radius": blast,
        "last_event_seq": int(raw.get("last_event_seq", 0)),
    }


def _build_desk_node(
    item: Mapping[str, Any],
    position: tuple[float, float],
    connected: bool,
) -> dict[str, Any]:
    pos_x, pos_z = position
    state = str(item["state"])
    blast = str(item["blast_radius"])
    halo_radius, halo_color = _BLAST_HALOS[blast]
    # No-Fake-Activity Law: disconnect immediately freezes avatar motion.
    animated = connected and state in _ACTIVE_STATES
    pose = state if connected else "frozen"
    color = _STATE_COLORS.get(state, "#64748b") if connected else "#64748b"
    status_label = _STATUS_LABELS.get(state, state.title())
    return {
        "task_id": item["task_id"],
        "title": item["title"],
        "role": item["role"],
        "stage": item["stage"],
        "room_id": item["room_id"],
        "state": state,
        "status_label": status_label,
        "active_attempt": item["active_attempt"],
        "blast_radius": blast,
        "last_event_seq": item["last_event_seq"],
        "position": {"x": pos_x, "y": 0.0, "z": pos_z},
        "avatar": {
            "id": f"avatar-{item['task_id']}",
            "position": {"x": pos_x, "y": 1.15, "z": round(pos_z + 0.55, 2)},
            "pose": pose,
            "color": color,
            "animated": animated,
        },
        "blast_halo": {
            "severity": blast,
            "radius": halo_radius,
            "color": halo_color if connected else "#64748b",
            "visible": blast != "none",
        },
        "label": {
            "text": f"{item['task_id']} · {status_label}",
            "priority": _label_priority(state, blast),
            "room_id": item["room_id"],
        },
    }


def _build_shackles(
    pending: Sequence[Any],
    room_by_id: Mapping[str, Mapping[str, Any]],
) -> list[dict[str, Any]]:
    shackles: list[dict[str, Any]] = []
    gov_room = room_by_id["govern"]
    for idx, entry in enumerate(pending):
        if isinstance(entry, Mapping):
            gate_id = str(entry.get("gate_id", f"gate-{idx + 1}"))
            target_room = _resolve_room_id(str(entry.get("stage", "govern")), "adjudicator")
        else:
            gate_id = str(entry)
            target_room = "govern"
        room = room_by_id.get(target_room, gov_room)
        door_x, door_z = room["door"]
        offset = round((idx % 3 - 1) * 1.1, 2)
        shackles.append(
            {
                "gate_id": gate_id,
                "room_id": str(room["id"]),
                "locked": True,
                "position": {"x": round(float(door_x) + offset, 2), "y": 1.8, "z": float(door_z)},
                "color": "#f59e0b",
                "label": {"text": f"Gate {gate_id}", "priority": 95},
            }
        )
    return shackles


def build_scene_graph(projection: dict[str, Any]) -> dict[str, Any]:
    """Build a deterministic 36x26 cutaway glass-office scene graph from a StudioProjection."""
    connected = bool(projection.get("connected", True))
    raw_desks = projection.get("desks") or ()
    normalized = [_normalize_desk(d) for d in raw_desks if isinstance(d, Mapping)]
    grouped: dict[str, list[dict[str, Any]]] = {spec["id"]: [] for spec in _ROOM_SPECS}
    for item in sorted(normalized, key=lambda d: (d["room_id"], d["task_id"])):
        grouped[item["room_id"]].append(item)

    room_by_id = {spec["id"]: spec for spec in _ROOM_SPECS}
    rooms: list[dict[str, Any]] = []
    desks: list[dict[str, Any]] = []
    for spec in _ROOM_SPECS:
        room_desks = grouped[spec["id"]]
        rooms.append(
            {
                "id": spec["id"],
                "name": spec["name"],
                "bounds": {"x": spec["x"], "z": spec["z"], "w": spec["w"], "d": spec["d"]},
                "center": {
                    "x": round(float(spec["x"]) + float(spec["w"]) / 2.0, 2),
                    "y": 0.0,
                    "z": round(float(spec["z"]) + float(spec["d"]) / 2.0, 2),
                },
                "color": spec["color"],
                "desk_count": len(room_desks),
                "label_priority": 50,
            }
        )
        for idx, item in enumerate(room_desks):
            pos = _desk_slot_position(spec, idx, len(room_desks))
            desks.append(_build_desk_node(item, pos, connected))

    raw_pending = projection.get("pending_approvals") or ()
    pending_list = (
        list(raw_pending)
        if isinstance(raw_pending, Sequence) and not isinstance(raw_pending, (str, bytes))
        else []
    )
    return {
        "schema_version": STUDIO3D_SCHEMA_VERSION,
        "run_id": str(projection.get("run_id", "unknown-run")),
        "run_state": str(projection.get("run_state", "queued")),
        "autonomy_level": str(projection.get("autonomy_level", "supervised_writes")),
        "enforcement_tier": str(projection.get("enforcement_tier", "tier_1_kernel")),
        "last_outbox_seq": int(projection.get("last_outbox_seq", 0)),
        "connected": connected,
        "frozen": not connected,
        "floor": {"width": FLOOR_WIDTH, "depth": FLOOR_DEPTH, "wall_height": WALL_HEIGHT},
        "rooms": rooms,
        "corridors": _build_corridors(),
        "desks": desks,
        "shackles": _build_shackles(pending_list, room_by_id),
        "camera_modes": list(CAMERA_MODES),
    }
