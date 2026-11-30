"""Auto-discovered Hub HTML sub-page routes for v1.1 (/agents, /decisions, /security, /ops)."""

from __future__ import annotations

import importlib
import importlib.util
from typing import Any

from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.tasks import RunNotFoundError
from raildeck.surfaces.hub.projection import (
    build_projection,
    list_approvals_summary,
    list_runs_summary,
    load_attestations,
)
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    html_response,
    text_response,
)
from raildeck.surfaces.hub.routes.live_metrics import (
    collect_pending_gates,
    summarize_budget_entries,
)
from raildeck.surfaces.hub.ui._chrome import chrome_config_from_projection, render_chrome_page
from raildeck.surfaces.hub.ui.agents_view import render_agents_html
from raildeck.surfaces.hub.ui.vdom import el

_PAGE_HTML_HEADERS: dict[str, str] = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "connect-src 'self' ws: wss: blob:; "
        "img-src 'self' data: blob:; frame-ancestors 'none'; base-uri 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def _load_page_context(
    hub: Any, req: HttpRequest
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any], str]:
    session = hub.auth.verify_request_session(req.headers)
    csrf_hint = "" if session is None else str(session.csrf_token)
    req_run_id = req.query_one("run_id")
    proj, _ = build_projection(hub.db, req_run_id, connected=True)
    active_run_id = str(proj.get("run_id") or "") or req_run_id
    runs = list_runs_summary(hub.db)
    approvals = list_approvals_summary(hub.db, None if active_run_id == "none" else active_run_id)
    attestations = load_attestations(hub.workspace_root)
    has_studio3d = importlib.util.find_spec("raildeck_studio3d") is not None
    pending_gates: list[dict[str, Any]] = []
    inbox_msgs: list[dict[str, Any]] = []
    decisions: list[dict[str, Any]] = []
    if active_run_id and active_run_id != "none":
        pending_gates = collect_pending_gates(hub.db, active_run_id)
        proj["pending_approvals"] = [g["gate_id"] for g in pending_gates]
        budget = proj.get("budget")
        if isinstance(budget, dict):
            budget["unpriced_entries"] = summarize_budget_entries(
                hub.db, active_run_id
            )["unpriced_entries"]
        inbox_msgs = [
            m.model_dump(mode="json") for m in InboxStore(hub.db).list_messages(active_run_id)
        ]
        decisions = [
            q.model_dump(mode="json")
            for q in DecisionQueueStore(hub.db).list_questions(active_run_id)
        ]
    data: dict[str, Any] = {
        "approvals": approvals,
        "attestations": attestations,
        "has_studio3d": has_studio3d,
        "pending_gates": pending_gates,
        "inbox": inbox_msgs,
        "decisions": decisions,
    }
    return proj, runs, data, csrf_hint


def _render_fallback(
    active_path: str, title: str, proj: dict[str, Any], extra: dict[str, Any]
) -> str:
    cfg = chrome_config_from_projection(active_path, title, proj, extra=extra)
    msg = el(
        "section",
        {"class_": "panel"},
        el("h2", None, title),
        el("p", {"class_": "muted"}, "Loading live view data..."),
    )
    return render_chrome_page(cfg, msg)


def _delegate_view(
    hub: Any,
    req: HttpRequest,
    spec: tuple[str, str, str, str],
) -> HttpResponse:
    active_path, title, module_name, fn_name = spec
    try:
        proj, runs, data, csrf_hint = _load_page_context(hub, req)
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    try:
        mod = importlib.import_module(module_name)
        renderer = getattr(mod, fn_name)
        html = str(renderer(proj, runs=runs, data=data, csrf_hint=csrf_hint))
    except (ModuleNotFoundError, AttributeError):
        html = _render_fallback(
            active_path,
            title,
            proj,
            {"runs": runs, "has_studio3d": data["has_studio3d"], "csrf_hint": csrf_hint},
        )
    return html_response(html, headers=_PAGE_HTML_HEADERS)


def _route_agents_page(hub: Any, req: HttpRequest) -> HttpResponse:
    try:
        proj, runs, data, csrf_hint = _load_page_context(hub, req)
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    html = render_agents_html(proj, runs=runs, data=data, csrf_hint=csrf_hint)
    return html_response(html, headers=_PAGE_HTML_HEADERS)


def _route_inbox_page(hub: Any, req: HttpRequest) -> HttpResponse:
    spec = (
        "/inbox",
        "Approvals & Alerts",
        "raildeck.surfaces.hub.ui.governance_view",
        "render_governance_html",
    )
    return _delegate_view(hub, req, spec)


def _route_audit_page(hub: Any, req: HttpRequest) -> HttpResponse:
    spec = (
        "/audit",
        "Evidence & Audit",
        "raildeck.surfaces.hub.ui.security_view",
        "render_security_html",
    )
    return _delegate_view(hub, req, spec)


def _route_spend_page(hub: Any, req: HttpRequest) -> HttpResponse:
    return _delegate_view(
        hub,
        req,
        ("/spend", "Spend & Telemetry", "raildeck.surfaces.hub.ui.ops_view", "render_ops_html"),
    )


def register_routes(router: RouteTable) -> None:
    """Register canonical 6-page HTML views plus exact legacy aliases (`auth_tier="read"`)."""
    router.add("GET", "/agents", _route_agents_page, auth_tier="read")
    router.add("GET", "/inbox", _route_inbox_page, auth_tier="read")
    router.add("GET", "/decisions", _route_inbox_page, auth_tier="read")
    router.add("GET", "/audit", _route_audit_page, auth_tier="read")
    router.add("GET", "/security", _route_audit_page, auth_tier="read")
    router.add("GET", "/spend", _route_spend_page, auth_tier="read")
    router.add("GET", "/ops", _route_spend_page, auth_tier="read")


__all__ = ["register_routes"]
