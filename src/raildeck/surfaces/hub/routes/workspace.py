"""Auto-discovered Hub routes for Workspace Files, Git Diff, and Inline Review (Layer 5)."""

from __future__ import annotations

import secrets
import sqlite3
from pathlib import Path
from typing import Any

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.tasks import RunNotFoundError
from raildeck.runtime.workspace import (
    CommentAction,
    DiffComment,
    DiffSide,
    DuplicateCommentError,
    WorkspacePathError,
    WorkspaceReviewStore,
    get_git_diff,
    get_git_status,
    list_recent_commits,
    list_tree,
    read_workspace_file,
    resolve_workspace_path,
)
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    json_response,
)
from raildeck.surfaces.hub.ui.workspace_view import render_workspace_html

_WORKSPACE_HTML_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; img-src 'self' data: blob:; "
        "frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
_NO_STORE = {"Cache-Control": "no-store"}


def _resolve_run_id(hub: Any, requested: str | None) -> str:
    if requested and requested.strip():
        return requested.strip()
    row = hub.db.query_one("SELECT run_id FROM runs ORDER BY updated_at DESC LIMIT 1")
    return str(row["run_id"]) if row is not None else ""


def _review_store(hub: Any) -> WorkspaceReviewStore:
    return WorkspaceReviewStore(hub.db, inbox=hub.stores.inbox, outbox=hub.stores.outbox)


def _parse_bool_flag(raw: str | None) -> bool:
    return (raw or "").strip().lower() in {"1", "true", "yes", "on"}


async def _route_workspace_page(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id = _resolve_run_id(hub, req.query_one("run_id"))
    root = Path(hub.workspace_root).resolve()
    tree = list_tree(root)
    diff = await get_git_diff(root, redactor=SecretRedactor())
    comments = _review_store(hub).list_comments(run_id) if run_id else []
    html = render_workspace_html(run_id, tree, diff.diff_text, comments)
    return html_response(html, headers=_WORKSPACE_HTML_HEADERS)


async def _route_workspace_tree(hub: Any, req: HttpRequest) -> HttpResponse:
    raw_max = req.query_one("max_entries")
    max_entries = 500
    if raw_max is not None and raw_max.strip():
        try:
            max_entries = int(raw_max)
        except ValueError:
            return json_response({"error": "max_entries must be an integer"}, status=400)
    root = Path(hub.workspace_root).resolve()
    tree = list_tree(root, max_entries=max_entries)
    status = await get_git_status(root)
    commits = await list_recent_commits(root, limit=20)
    payload: dict[str, Any] = {
        **tree.to_dict(),
        "root": root.name,
        "git": status.to_dict(),
        "commits": [c.to_dict() for c in commits],
    }
    return json_response(payload, headers=_NO_STORE)


def _route_workspace_file(hub: Any, req: HttpRequest) -> HttpResponse:
    rel_path = req.query_one("path") or ""
    if not rel_path.strip():
        return json_response({"error": "Query parameter 'path' is required"}, status=400)
    root = Path(hub.workspace_root).resolve()
    try:
        file_obj = read_workspace_file(root, rel_path, redactor=SecretRedactor())
    except WorkspacePathError as exc:
        return json_response({"error": str(exc)}, status=exc.status_code)
    except FileNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    except IsADirectoryError as exc:
        return json_response({"error": str(exc)}, status=400)
    return json_response(file_obj.to_dict(), headers=_NO_STORE)


async def _route_workspace_diff(hub: Any, req: HttpRequest) -> HttpResponse:
    staged = _parse_bool_flag(req.query_one("staged"))
    rel_path = req.query_one("path")
    root = Path(hub.workspace_root).resolve()
    try:
        diff = await get_git_diff(root, staged=staged, path=rel_path, redactor=SecretRedactor())
    except WorkspacePathError as exc:
        return json_response({"error": str(exc)}, status=exc.status_code)
    return json_response(diff.to_dict(), headers=_NO_STORE)


def _route_workspace_comments_get(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id = _resolve_run_id(hub, req.query_one("run_id"))
    file_path = req.query_one("file_path") or req.query_one("path")
    comments = _review_store(hub).list_comments(run_id, file_path=file_path) if run_id else []
    return json_response(
        {
            "run_id": run_id,
            "comments": [c.to_dict() for c in comments],
            "count": len(comments),
        },
        headers=_NO_STORE,
    )


def _build_comment_from_body(hub: Any, data: dict[str, Any], author: str) -> DiffComment:
    run_id = _resolve_run_id(hub, str(data.get("run_id") or ""))
    if not run_id:
        raise ValueError("run_id is required")
    raw_path = str(data.get("file_path") or data.get("path") or "").strip()
    if not raw_path:
        raise ValueError("file_path is required")
    root = Path(hub.workspace_root).resolve()
    resolved = resolve_workspace_path(root, raw_path)
    clean_path = resolved.relative_to(root).as_posix()
    raw_line = data.get("line_number", data.get("line"))
    if raw_line is None or isinstance(raw_line, bool):
        raise ValueError("line_number must be a positive integer")
    line_number = int(raw_line)
    raw_side = str(data.get("side") or "new").strip().lower()
    if raw_side not in {"new", "old"}:
        raise ValueError("side must be 'new' or 'old'")
    side: DiffSide = "old" if raw_side == "old" else "new"
    raw_action = str(data.get("action") or "comment").strip().lower()
    if raw_action not in {"comment", "whisper", "reject"}:
        raise ValueError("action must be 'comment', 'whisper', or 'reject'")
    action: CommentAction = (
        "whisper" if raw_action == "whisper" else "reject" if raw_action == "reject" else "comment"
    )
    body = str(data.get("body") or data.get("text") or "").strip()
    if not body:
        raise ValueError("body is required")
    raw_task = str(data.get("task_id") or "").strip() or None
    return DiffComment(
        comment_id=str(data.get("comment_id") or f"cmt_{secrets.token_hex(8)}"),
        run_id=run_id,
        file_path=clean_path,
        line_number=line_number,
        side=side,
        body=body,
        author=author,
        action=action,
        task_id=raw_task,
        quote=str(data.get("quote") or ""),
    )


def _route_workspace_comment_post(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    try:
        comment = _build_comment_from_body(hub, data, str(approver.principal_id))
    except WorkspacePathError as exc:
        return json_response({"error": str(exc)}, status=exc.status_code)
    except (TypeError, ValueError) as exc:
        return json_response({"error": str(exc)}, status=400)
    before_seq = hub.stores.outbox.latest_seq(comment.run_id)
    try:
        saved = _review_store(hub).add_comment(comment)
    except RunNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    except (DuplicateCommentError, sqlite3.IntegrityError) as exc:
        return json_response({"error": str(exc)}, status=409)
    for evt in hub.stores.outbox.list_events(comment.run_id, after_seq=before_seq, limit=10):
        hub.event_hub.publish_event(evt)
    return json_response(
        {"ok": True, "comment": saved.to_dict(), "inbox_message_id": saved.inbox_message_id},
        status=201,
        headers=_NO_STORE,
    )


def register_routes(router: RouteTable) -> None:
    """Register Raildeck Workspace UI and JSON API routes on `router`."""
    router.add("GET", "/workspace", _route_workspace_page, auth_tier="read")
    router.add("GET", "/api/workspace/tree", _route_workspace_tree, auth_tier="read")
    router.add("GET", "/api/workspace/file", _route_workspace_file, auth_tier="read")
    router.add("GET", "/api/workspace/diff", _route_workspace_diff, auth_tier="read")
    router.add("GET", "/api/workspace/comments", _route_workspace_comments_get, auth_tier="read")
    router.add(
        "POST", "/api/workspace/comment", _route_workspace_comment_post, auth_tier="approver"
    )


__all__ = ["register_routes"]
