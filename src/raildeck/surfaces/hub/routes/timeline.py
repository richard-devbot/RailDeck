"""Auto-discovered Hub routes for Time-Travel Timeline inspection and isolated forking."""

from __future__ import annotations

import re
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from raildeck.runtime.checkpoints import (
    CheckpointGraph,
    CheckpointInspection,
    CheckpointIntegrityError,
    CheckpointNotFoundError,
    SymlinkEscapeError,
)
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    json_response,
)
from raildeck.surfaces.hub.ui.timeline import render_timeline_html

_SAFE_SEGMENT_RE = re.compile(r"[^a-zA-Z0-9._-]+")
_TIMELINE_HTML_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; img-src 'self' data: blob:; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _state_dir_for_server(server: Any) -> Path:
    db = getattr(server, "db", None)
    db_path = getattr(db, "path", None)
    if isinstance(db_path, Path):
        return db_path.parent
    return Path(server.workspace_root).resolve() / ".raildeck"


def _resolve_active_run_id(graph: CheckpointGraph, server: Any, requested: str | None) -> str:
    if requested and requested.strip():
        return requested.strip()
    runs = graph.list_runs()
    if runs:
        return runs[0]
    row = server.db.query_one("SELECT run_id FROM runs ORDER BY updated_at DESC LIMIT 1")
    return str(row["run_id"]) if row is not None else ""


def _resolve_selected(
    graph: CheckpointGraph,
    checkpoints: list[Any],
    checkpoint_id: str | None,
) -> CheckpointInspection | None:
    if checkpoint_id and checkpoint_id.strip():
        return graph.inspect_checkpoint(checkpoint_id.strip())
    if checkpoints:
        return graph.inspect_checkpoint(str(checkpoints[-1].checkpoint_id))
    return None


def _route_timeline_page(server: Any, req: HttpRequest) -> HttpResponse:
    session = server.auth.verify_request_session(req.headers)
    csrf_hint = "" if session is None else str(session.csrf_token)
    with CheckpointGraph(_state_dir_for_server(server)) as graph:
        run_id = _resolve_active_run_id(graph, server, req.query_one("run_id"))
        checkpoints = graph.list_timeline(run_id) if run_id else []
        try:
            selected = _resolve_selected(graph, checkpoints, req.query_one("checkpoint_id"))
        except CheckpointNotFoundError as exc:
            return json_response({"error": str(exc)}, status=404)
    html = render_timeline_html(run_id, checkpoints, selected=selected, csrf_hint=csrf_hint)
    return html_response(html, headers=_TIMELINE_HTML_HEADERS)


def _route_timeline_api(server: Any, req: HttpRequest) -> HttpResponse:
    req_cp = req.query_one("checkpoint_id")
    with CheckpointGraph(_state_dir_for_server(server)) as graph:
        try:
            if req_cp and req_cp.strip():
                inspected = graph.inspect_checkpoint(req_cp.strip())
                selected: CheckpointInspection | None = inspected
                run_id = inspected.node.run_id
                checkpoints = graph.list_timeline(run_id)
            else:
                run_id = _resolve_active_run_id(graph, server, req.query_one("run_id"))
                checkpoints = graph.list_timeline(run_id) if run_id else []
                selected = _resolve_selected(graph, checkpoints, None)
        except CheckpointNotFoundError as exc:
            return json_response({"error": str(exc)}, status=404)
        forks = graph.list_forks(run_id) if run_id else []
        runs = graph.list_runs()

    return json_response(
        {
            "run_id": run_id,
            "runs": runs,
            "checkpoints": [cp.to_dict() for cp in checkpoints],
            "selected": None if selected is None else selected.to_dict(),
            "forks": [f.to_dict() for f in forks],
        },
        headers={"Cache-Control": "no-store"},
    )


def _default_fork_dir(state_dir: Path, new_run_id: str) -> Path:
    safe_name = _SAFE_SEGMENT_RE.sub("-", new_run_id).strip(".-") or f"fork-{secrets.token_hex(4)}"
    return (state_dir / "forks" / safe_name).resolve()


def _resolve_confined_fork_dir(state_dir: Path, raw_dir: str, new_run_id: str) -> Path:
    forks_root = (state_dir / "forks").resolve()
    if not raw_dir:
        return _default_fork_dir(state_dir, new_run_id)
    candidate = Path(raw_dir)
    resolved = (
        candidate.resolve() if candidate.is_absolute() else (forks_root / candidate).resolve()
    )
    if resolved == forks_root or not resolved.is_relative_to(forks_root):
        raise ValueError("fork_workspace_dir must reside inside the state forks directory")
    return resolved


def _route_timeline_fork(server: Any, req: HttpRequest) -> HttpResponse:
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)

    checkpoint_id = str(data.get("checkpoint_id") or "").strip()
    if not checkpoint_id:
        return json_response({"error": "checkpoint_id is required"}, status=400)

    approver = server.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    actor = str(approver.principal_id)
    state_dir = _state_dir_for_server(server)

    with CheckpointGraph(state_dir) as graph:
        try:
            src_node = graph.get_checkpoint(checkpoint_id)
        except CheckpointNotFoundError as exc:
            return json_response({"error": str(exc)}, status=404)

        new_run_id = str(data.get("new_run_id") or "").strip() or (
            f"{src_node.run_id}-fork-{secrets.token_hex(4)}"
        )
        raw_dir = str(data.get("fork_workspace_dir") or "").strip()
        try:
            fork_dir = _resolve_confined_fork_dir(state_dir, raw_dir, new_run_id)
        except ValueError as exc:
            return json_response({"error": str(exc)}, status=400)
        whisper = str(data.get("whisper") or "")
        model_hint = str(data.get("model_hint") or "")
        before_seq = server.stores.outbox.latest_seq(src_node.run_id)
        try:
            fork = graph.fork_timeline(
                checkpoint_id,
                new_run_id=new_run_id,
                fork_workspace_dir=fork_dir,
                whisper=whisper,
                model_hint=model_hint,
                db=server.db,
                inbox=server.stores.inbox,
                actor=actor,
            )
        except (FileExistsError, sqlite3.IntegrityError, CheckpointIntegrityError) as exc:
            return json_response({"error": str(exc)}, status=409)
        except (ValueError, SymlinkEscapeError) as exc:
            return json_response({"error": str(exc)}, status=400)

    for evt in server.stores.outbox.list_events(src_node.run_id, after_seq=before_seq, limit=10):
        server.event_hub.publish_event(evt)
    return json_response(
        {"ok": True, "actor": actor, "fork": fork.to_dict()},
        status=201,
        headers={"Cache-Control": "no-store"},
    )


def register_routes(router: RouteTable) -> None:
    """Register Raildeck Time-Travel Timeline UI and API routes on `router`."""
    router.add("GET", "/timeline", _route_timeline_page, auth_tier="read")
    router.add("GET", "/api/timeline", _route_timeline_api, auth_tier="read")
    router.add("POST", "/api/timeline/fork", _route_timeline_fork, auth_tier="approver")
