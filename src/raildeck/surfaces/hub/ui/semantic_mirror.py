"""Always-live accessible Semantic DOM Mirror (#semantic-studio) rendered before 2D canvas."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.surfaces.hub.ui.radar import normalize_severity
from raildeck.surfaces.hub.ui.studio2d import CANONICAL_ROOMS, beacon_for_desk, map_stage_to_room
from raildeck.surfaces.hub.ui.vdom import Node, el

AUTONOMY_OPTIONS: tuple[tuple[str, str], ...] = (
    ("auto_pilot", "Auto-Pilot"),
    ("supervised_writes", "Supervised Writes"),
    ("read_only_recon", "Read-Only Recon"),
)


def _room_name_for(stage: Any, role: Any) -> str:
    room_id = map_stage_to_room(stage, role)
    for rid, label, _, _, _ in CANONICAL_ROOMS:
        if rid == room_id:
            return label
    return "Build Bullpen"


def _desk_row(desk: Mapping[str, Any]) -> Node:
    beacon_label, accent = beacon_for_desk(desk)
    task_id = str(desk.get("task_id", ""))
    title = str(desk.get("title") or task_id)
    role = str(desk.get("role", "builder"))
    stage = str(desk.get("stage", "build"))
    state = str(desk.get("state", "queued"))
    actor = str(desk.get("actor", ""))
    whisper = str(desk.get("whisper", ""))
    blast = normalize_severity(desk.get("blast_radius"))
    seq = int(desk.get("last_event_seq", 0) or 0)
    task_cell: list[Node | str | None] = [el("span", {"class_": "mono"}, task_id)]
    if title and title != task_id:
        task_cell.extend([" ", el("span", {"class_": "muted"}, title)])
    if actor:
        task_cell.extend([" ", el("span", {"class_": "muted mono"}, f"({actor})")])
    if whisper:
        task_cell.append(el("div", {"class_": "muted"}, f"Whisper: {whisper}"))
    beacon_pill = el(
        "span",
        {"class_": "pill", "style": f"border-color:{accent};color:{accent}"},
        beacon_label,
    )
    return el(
        "tr",
        {"data-task-id": task_id, "data-state": state, "data-blast-radius": blast},
        el("td", None, _room_name_for(stage, role)),
        el("td", None, *task_cell),
        el("td", None, role),
        el("td", None, beacon_pill),
        el("td", None, el("span", {"class_": f"pill sev-{blast}"}, blast)),
        el("td", {"class_": "mono"}, str(seq)),
    )


def _desk_rows(projection: Mapping[str, Any]) -> list[Node]:
    raw_desks = projection.get("desks")
    desks = (
        [d for d in raw_desks if isinstance(d, Mapping)]
        if isinstance(raw_desks, (list, tuple))
        else []
    )
    if not desks:
        return [
            el(
                "tr",
                {"data-room": rid, "data-state": "idle"},
                el("td", None, label),
                el("td", {"class_": "mono"}, "—"),
                el("td", None, default_role),
                el("td", None, el("span", {"class_": "pill"}, "Idle")),
                el("td", None, "none"),
                el("td", {"class_": "mono"}, "0"),
            )
            for rid, label, default_role, _, _ in CANONICAL_ROOMS
        ]
    return [_desk_row(desk) for desk in desks]


def _pending_gate_item(item: Any) -> Node:
    if isinstance(item, Mapping):
        gate_id = str(item.get("gate_id", "gate"))
        digest = str(item.get("artifact_digest", ""))
        reason = str(item.get("reason", ""))
    else:
        gate_id = str(item)
        digest = ""
        reason = ""
    return el(
        "li",
        {"class_": "gate-item", "data-gate-id": gate_id},
        el("strong", {"class_": "mono"}, gate_id),
        el("span", {"class_": "pill pill-warn"}, "Needs Manager"),
        el("span", {"class_": "mono muted truncate"}, digest) if digest else None,
        el("span", {"class_": "muted"}, reason) if reason else None,
    )


def _approval_item(app: Mapping[str, Any]) -> Node:
    gate_id = str(app.get("gate_id", "gate"))
    decision = str(app.get("decision", "pending"))
    actor = str(app.get("principal_id", ""))
    reason = str(app.get("reason", ""))
    cls = (
        "pill pill-ok"
        if decision == "approved"
        else ("pill pill-critical" if decision == "rejected" else "pill pill-warn")
    )
    return el(
        "li",
        {"class_": "gate-item", "data-gate-id": gate_id, "data-decision": decision},
        el("strong", {"class_": "mono"}, gate_id),
        el("span", {"class_": cls}, decision),
        el("span", {"class_": "mono muted"}, actor) if actor else None,
        el("span", {"class_": "muted"}, reason) if reason else None,
    )


def _pending_gates_rail(
    projection: Mapping[str, Any],
    approvals: Sequence[Mapping[str, Any]],
) -> Node:
    pending_raw = projection.get("pending_approvals")
    pending = list(pending_raw) if isinstance(pending_raw, (list, tuple)) else []
    items = [_pending_gate_item(item) for item in pending]
    items.extend(_approval_item(app) for app in approvals)
    content: Node = (
        el("ul", {"class_": "gate-list"}, *items)
        if items
        else el("p", {"class_": "muted"}, "No pending governance gates.")
    )
    return el(
        "div",
        {"class_": "gates-rail", "aria-label": "Pending Governance Gates"},
        el("h3", None, "Pending Gates & Approvals"),
        content,
    )


def _whispers_rail(projection: Mapping[str, Any]) -> Node | None:
    raw = projection.get("whispers")
    if not isinstance(raw, (list, tuple)) or not raw:
        return None
    items: list[Node] = []
    for entry in raw:
        if isinstance(entry, Mapping):
            sender = str(entry.get("sender") or entry.get("actor") or "manager")
            body = str(entry.get("body") or entry.get("message") or "")
        else:
            sender = "manager"
            body = str(entry)
        items.append(
            el(
                "li",
                {"class_": "gate-item"},
                el("strong", {"class_": "mono"}, sender),
                el("span", None, body),
            )
        )
    return el(
        "div",
        {"class_": "gates-rail", "aria-label": "Recent Manager Whispers"},
        el("h3", None, "Recent Whispers"),
        el("ul", {"class_": "gate-list"}, *items),
    )


def _text_input(input_id: str, name: str, label: str, attrs: Mapping[str, Any]) -> list[Node]:
    merged = {"id": input_id, "name": name, "type": "text", **attrs}
    return [el("label", {"for": input_id}, label), el("input", merged)]


def _pause_form(first_task: str) -> Node:
    return el(
        "form",
        {
            "id": "steer-pause-form",
            "class_": "steer-card",
            "data-steer": "pause",
            "action": "/api/steer/pause",
            "method": "post",
        },
        el("h4", None, "Pause Desk"),
        *_text_input(
            "pause-task-id", "task_id", "Task ID", {"value": first_task, "required": True}
        ),
        *_text_input("pause-reason", "reason", "Reason", {"placeholder": "Boundary pause"}),
        el("button", {"type": "submit", "class_": "btn btn-warn"}, "Pause Task"),
    )


def _whisper_form(first_task: str) -> Node:
    return el(
        "form",
        {
            "id": "steer-whisper-form",
            "class_": "steer-card",
            "data-steer": "whisper",
            "action": "/api/steer/whisper",
            "method": "post",
        },
        el("h4", None, "Whisper Course Correction"),
        *_text_input(
            "whisper-task-id", "task_id", "Task ID", {"value": first_task, "required": True}
        ),
        *_text_input(
            "whisper-body",
            "message",
            "Message",
            {"placeholder": "Inject into next turn inbox", "required": True},
        ),
        el("button", {"type": "submit", "class_": "btn"}, "Send Whisper"),
    )


def _autonomy_form(run_id: str, autonomy: str) -> Node:
    options = [
        el("option", {"value": val, "selected": val == autonomy}, label)
        for val, label in AUTONOMY_OPTIONS
    ]
    return el(
        "form",
        {
            "id": "steer-autonomy-form",
            "class_": "steer-card",
            "data-steer": "autonomy",
            "action": "/api/steer/autonomy",
            "method": "post",
        },
        el("h4", None, "Autonomy Dial"),
        el("label", {"for": "autonomy-select"}, "Autonomy Level"),
        el("select", {"id": "autonomy-select", "name": "autonomy_level"}, *options),
        el("input", {"type": "hidden", "name": "run_id", "value": run_id}),
        el("button", {"type": "submit", "class_": "btn"}, "Apply Autonomy"),
    )


def _approve_form(first_gate: str) -> Node:
    approve_btn = el(
        "button",
        {"type": "submit", "name": "decision", "value": "approved", "class_": "btn btn-ok"},
        "Approve",
    )
    reject_btn = el(
        "button",
        {"type": "submit", "name": "decision", "value": "rejected", "class_": "btn btn-danger"},
        "Reject",
    )
    secret_attrs: dict[str, Any] = {
        "id": "approve-secret",
        "name": "secret",
        "type": "password",
        "autocomplete": "off",
        "required": True,
    }
    return el(
        "form",
        {
            "id": "steer-approve-form",
            "class_": "steer-card",
            "data-steer": "approve",
            "action": "/api/approvals/decide",
            "method": "post",
        },
        el("h4", None, "Gate Decision"),
        *_text_input(
            "approve-gate-id", "gate_id", "Gate ID", {"value": first_gate or "G2", "required": True}
        ),
        *_text_input("approve-role", "role", "Role", {"value": "reviewer", "required": True}),
        *_text_input(
            "approve-digest",
            "artifact_digest",
            "Artifact Digest",
            {"placeholder": "sha256 digest", "required": True},
        ),
        el("label", {"for": "approve-secret"}, "Approver Passphrase"),
        el("input", secret_attrs),
        *_text_input("approve-reason", "reason", "Decision Note", {"placeholder": "Verified diff"}),
        el("div", {"class_": "action-row"}, approve_btn, reject_btn),
    )


def _steering_forms(projection: Mapping[str, Any]) -> Node:
    run_id = str(projection.get("run_id", ""))
    autonomy = str(projection.get("autonomy_level", "supervised_writes"))
    desks = projection.get("desks")
    first_task = (
        str(desks[0].get("task_id", ""))
        if isinstance(desks, (list, tuple)) and desks and isinstance(desks[0], Mapping)
        else ""
    )
    pending = projection.get("pending_approvals")
    first_gate = ""
    if isinstance(pending, (list, tuple)) and pending:
        first = pending[0]
        first_gate = str(first.get("gate_id", "")) if isinstance(first, Mapping) else str(first)
    return el(
        "div",
        {"class_": "steer-grid", "role": "group", "aria-label": "Manager Steering Controls"},
        _pause_form(first_task),
        _whisper_form(first_task),
        _autonomy_form(run_id, autonomy),
        _approve_form(first_gate),
    )


def render_semantic_mirror(
    projection: Mapping[str, Any],
    approvals: Sequence[Mapping[str, Any]] = (),
    *,
    include_controls: bool = True,
) -> Node:
    """Render the always-live Semantic DOM Mirror BEFORE any 2D/3D visual floorplan."""
    connected = bool(projection.get("connected", True))
    run_id = str(projection.get("run_id", "none"))
    run_state = str(projection.get("run_state", "queued"))
    autonomy = str(projection.get("autonomy_level", "supervised_writes"))
    enforcement = str(projection.get("enforcement_tier", "tier_1_kernel"))
    table = el(
        "table",
        {"class_": "desk-table", "aria-label": "Raildeck 5-Stage Workstation Table"},
        el(
            "thead",
            None,
            el(
                "tr",
                None,
                el("th", {"scope": "col"}, "Station"),
                el("th", {"scope": "col"}, "Task"),
                el("th", {"scope": "col"}, "Role"),
                el("th", {"scope": "col"}, "Status Beacon"),
                el("th", {"scope": "col"}, "Blast Radius"),
                el("th", {"scope": "col"}, "Seq"),
            ),
        ),
        el("tbody", {"id": "semantic-desk-rows"}, *_desk_rows(projection)),
    )
    children: list[Node | None] = [
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Semantic Office Mirror"),
            el(
                "div",
                {"class_": "pill-row"},
                el("span", {"class_": "pill mono"}, f"run: {run_id}"),
                el("span", {"class_": "pill"}, f"state: {run_state}"),
                el("span", {"class_": "pill"}, f"dial: {autonomy}"),
                el("span", {"class_": "pill pill-tier"}, enforcement),
            ),
        ),
        table,
        _pending_gates_rail(projection, approvals),
        _whispers_rail(projection),
    ]
    if include_controls:
        children.append(_steering_forms(projection))
    return el(
        "section",
        {
            "id": "semantic-studio",
            "role": "region",
            "aria-label": "Raildeck Semantic Office Mirror",
            "aria-live": "polite",
            "class_": "panel semantic-panel frozen" if not connected else "panel semantic-panel",
            "data-connection": "connected" if connected else "disconnected",
            "data-frozen": "false" if connected else "true",
        },
        *children,
    )
