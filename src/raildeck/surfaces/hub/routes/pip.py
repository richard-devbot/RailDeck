"""Auto-discovered Hub routes for Live Virtual-Desktop PiP monitors and reconciliation."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from raildeck.contracts import EffectJournalEntry
from raildeck.runtime.computer_use.desktop import PipFrameStore, PipSessionSnapshot
from raildeck.runtime.computer_use.journal import EffectJournal
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    json_response,
)
from raildeck.surfaces.hub.ui.pip_monitor import render_pip_html

_PIP_SECURITY_HEADERS: dict[str, str] = {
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


def attach_pip_state(
    hub: Any,
    *,
    pip_store: PipFrameStore | None = None,
    journal: EffectJournal | None = None,
) -> None:
    """Attach explicit `PipFrameStore` and `EffectJournal` instances to a `HubServer`."""
    if pip_store is not None:
        hub.pip_store = pip_store
    if journal is not None:
        hub.effect_journal = journal


def _default_pip_path(hub: Any) -> Path:
    return Path(hub.workspace_root) / ".raildeck" / "pip_sessions.json"


def _default_journal_path(hub: Any) -> Path:
    return Path(hub.workspace_root) / ".raildeck" / "computer_use" / "effects.jsonl"


def _resolve_pip_store(hub: Any) -> PipFrameStore | None:
    attached = getattr(hub, "pip_store", None)
    if isinstance(attached, PipFrameStore):
        return attached
    path = _default_pip_path(hub)
    return PipFrameStore(path) if path.is_file() else None


def _resolve_journal(hub: Any) -> EffectJournal | None:
    attached = getattr(hub, "effect_journal", None)
    if isinstance(attached, EffectJournal):
        return attached
    path = _default_journal_path(hub)
    return EffectJournal(path) if path.is_file() else None


def _read_pip_state(
    hub: Any,
) -> tuple[tuple[PipSessionSnapshot, ...], tuple[EffectJournalEntry, ...]]:
    store = _resolve_pip_store(hub)
    journal = _resolve_journal(hub)
    sessions = () if store is None else store.list_sessions()
    pending = () if journal is None else journal.ambiguous_entries()
    return sessions, pending


def _route_pip_page(hub: Any, req: HttpRequest) -> HttpResponse:
    session = hub.auth.verify_request_session(req.headers)
    csrf_hint = "" if session is None else str(session.csrf_token)
    sessions, pending = _read_pip_state(hub)
    return html_response(
        render_pip_html(sessions, pending, csrf_hint=csrf_hint),
        headers=_PIP_SECURITY_HEADERS,
    )


def _route_pip_sessions(hub: Any, _req: HttpRequest) -> HttpResponse:
    sessions, pending = _read_pip_state(hub)
    return json_response(
        {
            "sessions": [s.to_dict() for s in sessions],
            "pending_reconciliations": [e.model_dump(mode="json") for e in pending],
            "blocked": bool(pending),
        },
        headers={"Cache-Control": "no-store"},
    )


def _route_pip_reconcile(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    entry_id = str(data.get("entry_id") or "").strip()
    resolution = str(data.get("resolution") or "").strip()
    if not entry_id or not resolution:
        return json_response({"error": "entry_id and resolution are required"}, status=400)

    journal = _resolve_journal(hub)
    if journal is None:
        return json_response({"error": f"Effect journal entry not found: {entry_id}"}, status=404)
    try:
        reconciled = journal.reconcile(entry_id, approver.principal_id, resolution)
    except KeyError as exc:
        return json_response({"error": str(exc)}, status=404)
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=400)

    store = _resolve_pip_store(hub)
    if store is not None:
        store.clear_ambiguous(entry_id)

    remaining = journal.ambiguous_entries()
    return json_response(
        {
            "ok": True,
            "entry": reconciled.model_dump(mode="json"),
            "approver_id": approver.principal_id,
            "remaining_ambiguous": len(remaining),
            "blocked": bool(remaining),
        },
        headers={"Cache-Control": "no-store"},
    )


def register_routes(router: RouteTable) -> None:
    """Register Live Virtual-Desktop PiP monitor and reconciliation routes on the Hub router."""
    router.add("GET", "/pip", _route_pip_page, auth_tier="read")
    router.add("GET", "/api/pip/sessions", _route_pip_sessions, auth_tier="read")
    router.add("POST", "/api/pip/reconcile", _route_pip_reconcile, auth_tier="approver")
