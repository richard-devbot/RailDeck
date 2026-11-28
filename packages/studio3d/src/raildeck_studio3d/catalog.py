"""Canonical 36x26 8-room cutaway floorplan, 15 stages, 8 missions, and GLB manifest."""

from __future__ import annotations

from collections import deque
from typing import Any, Final

FLOOR_WIDTH: Final[float] = 36.0
FLOOR_DEPTH: Final[float] = 26.0
WALL_HEIGHT: Final[float] = 4.2
CORRIDOR_Z: Final[float] = 8.0
SOUTH_HALL_Z: Final[float] = 13.25

# Eight rooms across north wing, central 15-stage pipeline spine, and south wing.
ROOM_SPECS: Final[tuple[dict[str, Any], ...]] = (
    {
        "id": "skills_library",
        "name": "Skills Library",
        "wing": "north",
        "x": 0.5,
        "z": 0.5,
        "w": 9.5,
        "d": 6.0,
        "door": (8.5, 6.5),
        "color": "#a3be8c",
        "glass_partition": True,
        "read_only": False,
    },
    {
        "id": "orchestrator_hq",
        "name": "Orchestrator HQ & Strategy Table",
        "wing": "north",
        "x": 10.5,
        "z": 0.5,
        "w": 9.5,
        "d": 6.0,
        "door": (15.5, 6.5),
        "color": "#d9a066",
        "glass_partition": True,
        "read_only": False,
    },
    {
        "id": "governance",
        "name": "Governance Room",
        "wing": "north",
        "x": 20.5,
        "z": 0.5,
        "w": 8.5,
        "d": 6.0,
        "door": (25.0, 6.5),
        "color": "#f59e0b",
        "glass_partition": True,
        "read_only": False,
    },
    {
        "id": "evidence_vault",
        "name": "Evidence Vault",
        "wing": "north",
        "x": 29.5,
        "z": 0.5,
        "w": 6.0,
        "d": 6.0,
        "door": (32.5, 6.5),
        "color": "#a78bfa",
        "glass_partition": True,
        "read_only": True,
    },
    {
        "id": "pipeline_spine",
        "name": "15-Stage Pipeline Spine",
        "wing": "spine",
        "x": 0.5,
        "z": 9.5,
        "w": 35.0,
        "d": 3.5,
        "door": (15.5, 9.5),
        "color": "#38bdf8",
        "glass_partition": False,
        "read_only": False,
    },
    {
        "id": "builder_bullpen",
        "name": "Builder Bullpen + 8 Mission Boards",
        "wing": "south",
        "x": 7.5,
        "z": 13.5,
        "w": 16.5,
        "d": 12.0,
        "door": (15.5, 13.5),
        "color": "#60a5fa",
        "glass_partition": True,
        "read_only": False,
    },
    {
        "id": "validator_lab",
        "name": "Glass Validator Lab",
        "wing": "south",
        "x": 24.5,
        "z": 13.5,
        "w": 11.0,
        "d": 12.0,
        "door": (29.5, 13.5),
        "color": "#2dd4bf",
        "glass_partition": True,
        "read_only": True,
    },
    {
        "id": "reception_inbox",
        "name": "Reception / Inbox Nook",
        "wing": "south",
        "x": 0.5,
        "z": 13.5,
        "w": 6.5,
        "d": 12.0,
        "door": (5.5, 13.5),
        "color": "#fbbf24",
        "glass_partition": True,
        "read_only": False,
    },
)

# Canonical 15 SDLC stages with Studio personas and default home room.
CANONICAL_STAGES: Final[tuple[tuple[str, str, str, str], ...]] = (
    ("00-environment", "DevOps Engineer", "Prepare the Workshop", "skills_library"),
    ("01-transcript", "Business Analyst", "Listen to the Customer", "reception_inbox"),
    ("02-requirements", "Product Manager", "Define What to Build", "orchestrator_hq"),
    ("03-documentation", "Technical Writer", "Write It Down", "skills_library"),
    ("04-planning", "Delivery Manager", "Plan the Work", "orchestrator_hq"),
    ("05-jira", "Scrum Master", "Create the Tickets", "orchestrator_hq"),
    ("06-architecture", "Solution Architect", "Design the System", "pipeline_spine"),
    ("07-code", "Senior Developer", "Build the Software", "builder_bullpen"),
    ("08-testing", "QA Engineer", "Prove It Works", "validator_lab"),
    ("09-deployment", "Release Engineer", "Ship It", "evidence_vault"),
    ("10-summary", "Program Manager", "Report the Outcome", "evidence_vault"),
    ("11-feedback-loop", "Quality Coach", "Close the Loop", "reception_inbox"),
    ("12-security-threat-model", "Security Engineer", "Find the Threats", "governance"),
    ("13-compliance-checker", "Compliance Officer", "Check the Rules", "governance"),
    ("14-cost-estimation", "FinOps Analyst", "Count the Cost", "governance"),
)

# Canonical 8 delivery missions mounted on Builder Bullpen's north corridor wall.
CANONICAL_MISSIONS: Final[tuple[tuple[str, str, str, tuple[str, ...]], ...]] = (
    (
        "001-product-clarification",
        "001",
        "Product clarification",
        ("00-environment", "01-transcript"),
    ),
    (
        "002-requirements",
        "002",
        "Requirements and acceptance criteria",
        ("02-requirements", "04-planning", "05-jira"),
    ),
    (
        "003-architecture",
        "003",
        "Architecture and technical design",
        ("06-architecture", "12-security-threat-model", "14-cost-estimation"),
    ),
    ("004-implementation", "004", "Implementation", ("07-code",)),
    ("005-testing", "005", "Testing and QA", ("08-testing",)),
    (
        "006-security-review",
        "006",
        "Security review",
        ("12-security-threat-model", "13-compliance-checker"),
    ),
    ("007-documentation", "007", "Documentation", ("03-documentation", "10-summary")),
    (
        "008-release-readiness",
        "008",
        "Release readiness",
        ("09-deployment", "10-summary", "11-feedback-loop"),
    ),
)

GOVERNANCE_GATES: Final[tuple[str, ...]] = ("G0", "G1", "G2", "G3", "G4", "G-action")

# Phase 8 optional GLB asset slots (zero binary weight in v3 wheel; offline-only metadata).
GLB_MANIFEST: Final[dict[str, Any]] = {
    "bundle_status": "deferred_phase_8",
    "fallback_renderer": "procedural_cutaway",
    "slots": [
        {
            "slot": "manager",
            "filename": "manager.glb",
            "role": "Orchestrator",
            "room_id": "orchestrator_hq",
            "license": "CC-BY-4.0",
            "author": "Jolie Morris (jolie-g)",
            "bundled": False,
        },
        {
            "slot": "worker",
            "filename": "worker.glb",
            "role": "Builder / Validator session pod",
            "room_id": "builder_bullpen",
            "license": "CC-BY-4.0",
            "author": "Agor_2012 (Agor_)",
            "bundled": False,
        },
        {
            "slot": "librarian",
            "filename": "librarian.glb",
            "role": "Skills Library attendant",
            "room_id": "skills_library",
            "license": "CC-BY-4.0",
            "author": "yanix (yanix)",
            "bundled": False,
        },
        {
            "slot": "manager-desk",
            "filename": "manager-desk.glb",
            "role": "Orchestrator HQ battlestation",
            "room_id": "orchestrator_hq",
            "license": "CC-BY-4.0",
            "author": "sugaa (sugaa)",
            "bundled": False,
        },
        {
            "slot": "manager-chair",
            "filename": "manager-chair.glb",
            "role": "Orchestrator HQ chair",
            "room_id": "orchestrator_hq",
            "license": "Apache-2.0",
            "author": "Richardson Gunde (FurniMesh)",
            "bundled": False,
        },
        {
            "slot": "human-approver",
            "filename": "human-approver.glb",
            "role": "Human approver at Orchestrator HQ strategy table",
            "room_id": "orchestrator_hq",
            "license": "CC-BY-4.0",
            "author": "crimsongcat (crimsongcat)",
            "bundled": False,
        },
    ],
}

_CORRIDOR_NODES: Final[dict[str, tuple[float, float]]] = {
    "hall_rec": (5.5, CORRIDOR_Z),
    "hall_lib": (8.5, CORRIDOR_Z),
    "hall_hq": (15.5, CORRIDOR_Z),
    "hall_gov": (25.0, CORRIDOR_Z),
    "hall_lab": (29.5, CORRIDOR_Z),
    "hall_vault": (32.5, CORRIDOR_Z),
    "south_rec": (5.5, SOUTH_HALL_Z),
    "south_bullpen": (15.5, SOUTH_HALL_Z),
    "south_lab": (29.5, SOUTH_HALL_Z),
    "door_skills_library": (8.5, 6.5),
    "door_orchestrator_hq": (15.5, 6.5),
    "door_governance": (25.0, 6.5),
    "door_evidence_vault": (32.5, 6.5),
    "door_pipeline_spine": (15.5, 9.5),
    "door_reception_inbox": (5.5, 13.5),
    "door_builder_bullpen": (15.5, 13.5),
    "door_validator_lab": (29.5, 13.5),
}

_CORRIDOR_EDGES: Final[tuple[tuple[str, str], ...]] = (
    ("hall_rec", "hall_lib"),
    ("hall_lib", "hall_hq"),
    ("hall_hq", "hall_gov"),
    ("hall_gov", "hall_lab"),
    ("hall_lab", "hall_vault"),
    ("hall_lib", "door_skills_library"),
    ("hall_hq", "door_orchestrator_hq"),
    ("hall_gov", "door_governance"),
    ("hall_vault", "door_evidence_vault"),
    ("hall_hq", "door_pipeline_spine"),
    ("hall_rec", "south_rec"),
    ("door_pipeline_spine", "south_bullpen"),
    ("hall_lab", "south_lab"),
    ("south_rec", "south_bullpen"),
    ("south_bullpen", "south_lab"),
    ("south_rec", "door_reception_inbox"),
    ("south_bullpen", "door_builder_bullpen"),
    ("south_lab", "door_validator_lab"),
)

_CANONICAL_ROUTES: Final[tuple[tuple[str, str], ...]] = (
    ("reception_inbox", "skills_library"),
    ("skills_library", "orchestrator_hq"),
    ("orchestrator_hq", "pipeline_spine"),
    ("pipeline_spine", "builder_bullpen"),
    ("builder_bullpen", "validator_lab"),
    ("validator_lab", "governance"),
    ("governance", "evidence_vault"),
    ("orchestrator_hq", "governance"),
)


def _adjacency() -> dict[str, list[str]]:
    adj: dict[str, list[str]] = {nid: [] for nid in _CORRIDOR_NODES}
    for src, dst in _CORRIDOR_EDGES:
        adj[src].append(dst)
        adj[dst].append(src)
    for neighbors in adj.values():
        neighbors.sort()
    return adj


def find_corridor_route(from_room: str, to_room: str) -> list[dict[str, float]]:
    """Return deterministic hallway waypoint coordinates connecting two rooms."""
    start = f"door_{from_room}"
    goal = f"door_{to_room}"
    if start not in _CORRIDOR_NODES or goal not in _CORRIDOR_NODES:
        return []
    if start == goal:
        px, pz = _CORRIDOR_NODES[start]
        return [{"x": px, "y": 0.05, "z": pz}]
    adj = _adjacency()
    queue: deque[list[str]] = deque([[start]])
    visited: set[str] = {start}
    while queue:
        path = queue.popleft()
        cur = path[-1]
        for nxt in adj[cur]:
            if nxt in visited:
                continue
            cand = [*path, nxt]
            if nxt == goal:
                return [
                    {"x": _CORRIDOR_NODES[n][0], "y": 0.05, "z": _CORRIDOR_NODES[n][1]}
                    for n in cand
                ]
            visited.add(nxt)
            queue.append(cand)
    return []


def build_corridor_graph() -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Build both legacy corridor polylines and the deterministic waypoint graph."""
    corridors: list[dict[str, Any]] = [
        {
            "id": "corridor-spine",
            "waypoints": [
                {"x": 5.5, "y": 0.05, "z": CORRIDOR_Z},
                {"x": 15.5, "y": 0.05, "z": CORRIDOR_Z},
                {"x": 32.5, "y": 0.05, "z": CORRIDOR_Z},
            ],
        },
        {
            "id": "corridor-south",
            "waypoints": [
                {"x": 5.5, "y": 0.05, "z": SOUTH_HALL_Z},
                {"x": 15.5, "y": 0.05, "z": SOUTH_HALL_Z},
                {"x": 29.5, "y": 0.05, "z": SOUTH_HALL_Z},
            ],
        },
    ]
    for spec in ROOM_SPECS:
        door_x, door_z = spec["door"]
        hall_z = CORRIDOR_Z if spec["wing"] in {"north", "spine"} else SOUTH_HALL_Z
        corridors.append(
            {
                "id": f"door-{spec['id']}",
                "waypoints": [
                    {"x": float(door_x), "y": 0.05, "z": hall_z},
                    {"x": float(door_x), "y": 0.05, "z": float(door_z)},
                ],
            }
        )
    nodes = {
        nid: {"x": pos[0], "y": 0.05, "z": pos[1]}
        for nid, pos in sorted(_CORRIDOR_NODES.items())
    }
    routes = {
        f"{src}->{dst}": find_corridor_route(src, dst)
        for src, dst in _CANONICAL_ROUTES
    }
    corridor_paths: dict[str, Any] = {
        "corridor_z": CORRIDOR_Z,
        "south_hall_z": SOUTH_HALL_Z,
        "nodes": nodes,
        "edges": [[a, b] for a, b in _CORRIDOR_EDGES],
        "room_doors": {str(spec["id"]): f"door_{spec['id']}" for spec in ROOM_SPECS},
        "routes": routes,
    }
    return corridors, corridor_paths
