"""Auto-discovered Hub routes for Speculative Parallel Arenas (`GET /arena`, `/api/arena`)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from raildeck.runtime.arena import (
    load_arena_race,
    load_arena_races,
    promote_arena_contender,
)
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    json_response,
)
from raildeck.surfaces.hub.ui.arena_view import render_arena_html

_HTML_SECURITY_HEADERS: dict[str, str] = {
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


def _state_dir(hub: Any) -> Path:
    return Path(hub.workspace_root) / ".raildeck"


def _route_arena_html(hub: Any, req: HttpRequest) -> HttpResponse:
    session = hub.auth.verify_request_session(req.headers)
    csrf_hint = "" if session is None else str(session.csrf_token)
    races = load_arena_races(_state_dir(hub))
    return html_response(
        render_arena_html(races, csrf_hint=csrf_hint),
        headers=_HTML_SECURITY_HEADERS,
    )


def _route_arena_api(hub: Any, req: HttpRequest) -> HttpResponse:
    arena_id = req.query_one("arena_id")
    if arena_id is not None:
        race = load_arena_race(_state_dir(hub), arena_id)
        if race is None:
            return json_response({"error": f"Arena race not found: {arena_id}"}, status=404)
        return json_response({"race": race})
    races = load_arena_races(_state_dir(hub))
    return json_response({"races": races, "count": len(races)})


def _route_arena_promote(hub: Any, req: HttpRequest) -> HttpResponse:
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    arena_id = str(data.get("arena_id") or "").strip()
    contender_id = str(data.get("contender_id") or "").strip()
    if not arena_id or not contender_id:
        return json_response({"error": "arena_id and contender_id are required"}, status=400)
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        updated = promote_arena_contender(
            _state_dir(hub), arena_id, contender_id, str(approver.principal_id)
        )
    except KeyError as exc:
        return json_response({"error": str(exc)}, status=404)
    except PermissionError as exc:
        return json_response({"error": str(exc)}, status=409)
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=400)
    return json_response({"ok": True, "race": updated, "promoted_by": str(approver.principal_id)})


def register_routes(router: RouteTable) -> None:
    """Register `/arena`, `/api/arena`, and `/api/arena/promote` on the Hub RouteTable."""
    router.add("GET", "/arena", _route_arena_html, auth_tier="read")
    router.add("GET", "/api/arena", _route_arena_api, auth_tier="read")
    router.add("POST", "/api/arena/promote", _route_arena_promote, auth_tier="approver")


__all__ = ["register_routes"]
