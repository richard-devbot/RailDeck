"""Auto-discovered Hub HTML sub-page routes for v1.1 (/agents, /inbox, /audit, /spend, /evals)."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
from collections.abc import Awaitable, Callable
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
    STRICT_HTML_SECURITY_HEADERS,
    HttpRequest,
    HttpResponse,
    RouteEntry,
    RouteTable,
    html_response,
    text_response,
)
from raildeck.surfaces.hub.routes.live_metrics import (
    collect_pending_gates,
    summarize_budget_entries,
)
from raildeck.surfaces.hub.routes.os_center import build_os_summary
from raildeck.surfaces.hub.ui._chrome import (
    chrome_config_from_projection,
    page_chrome_context,
    render_chrome_page,
)
from raildeck.surfaces.hub.ui.agents_view import render_agents_html
from raildeck.surfaces.hub.ui.vdom import el


def load_page_context(
    hub: Any, req: HttpRequest
) -> tuple[dict[str, Any], list[dict[str, Any]], dict[str, Any], str]:
    """Load shared projection, runs, OS summary, and governance counts for Hub HTML pages."""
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
    os_summary = build_os_summary(hub, active_run_id, headers=req.headers)
    proj["os_summary"] = os_summary
    data: dict[str, Any] = {
        "approvals": approvals,
        "attestations": attestations,
        "has_studio3d": has_studio3d,
        "pending_gates": pending_gates,
        "inbox": inbox_msgs,
        "decisions": decisions,
        "os_summary": os_summary,
    }
    return proj, runs, data, csrf_hint


_load_page_context = load_page_context


def _chrome_ctx_from_page_context(
    proj: dict[str, Any], runs: list[dict[str, Any]], data: dict[str, Any]
) -> dict[str, Any]:
    os_sum = data.get("os_summary")
    guardrails = os_sum.get("guardrails") if isinstance(os_sum, dict) else {}
    open_dor = sum(
        1 for d in data.get("decisions", ()) if isinstance(d, dict) and not d.get("answer")
    )
    return {
        "run_id": str(proj.get("run_id") or ""),
        "runs": runs,
        "os_summary": os_sum,
        "has_studio3d": bool(data.get("has_studio3d", False)),
        "pending_gates": len(data.get("pending_gates", ())),
        "open_decisions": open_dor,
        "drift_count": int(
            (guardrails.get("drift_findings_count", 0) if isinstance(guardrails, dict) else 0)
            or proj.get("drift_count", 0)
            or 0
        ),
    }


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
        proj, runs, data, csrf_hint = load_page_context(hub, req)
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
            {
                "runs": runs,
                "has_studio3d": data["has_studio3d"],
                "os_summary": data["os_summary"],
                "csrf_hint": csrf_hint,
            },
        )
    return html_response(html, headers=STRICT_HTML_SECURITY_HEADERS)


def _with_shared_chrome_context(
    handler: Callable[[Any, HttpRequest], Awaitable[HttpResponse] | HttpResponse],
) -> Callable[[Any, HttpRequest], Awaitable[HttpResponse]]:
    async def _wrapped(hub: Any, req: HttpRequest) -> HttpResponse:
        ctx: dict[str, Any] | None = None
        try:
            proj, runs, data, _ = load_page_context(hub, req)
            ctx = _chrome_ctx_from_page_context(proj, runs, data)
        except RunNotFoundError:
            ctx = None
        with page_chrome_context(ctx):
            result = handler(hub, req)
            return await result if inspect.isawaitable(result) else result

    return _wrapped


def _route_agents_page(hub: Any, req: HttpRequest) -> HttpResponse:
    try:
        proj, runs, data, csrf_hint = load_page_context(hub, req)
    except RunNotFoundError as exc:
        return text_response(str(exc), status=404)
    html = render_agents_html(proj, runs=runs, data=data, csrf_hint=csrf_hint)
    return html_response(html, headers=STRICT_HTML_SECURITY_HEADERS)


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


def _route_evals_page(hub: Any, req: HttpRequest) -> HttpResponse:
    spec = (
        "/evals",
        "Evals & Experiments",
        "raildeck.surfaces.hub.ui.evals_view",
        "render_evals_page",
    )
    return _delegate_view(hub, req, spec)


def _wrap_existing_route(router: RouteTable, method: str, pattern: str) -> bool:
    entries: list[RouteEntry] = getattr(router, "_entries", [])
    upper = method.upper()
    for idx, entry in enumerate(entries):
        if entry.method == upper and entry.pattern == pattern:
            entries[idx] = RouteEntry(
                method=entry.method,
                pattern=entry.pattern,
                handler=_with_shared_chrome_context(entry.handler),
                auth_tier=entry.auth_tier,
                regex=entry.regex,
            )
            return True
    return False


def _register_context_wrapped_pages(router: RouteTable) -> None:
    if not _wrap_existing_route(router, "GET", "/arena"):
        arena_mod = importlib.import_module("raildeck.surfaces.hub.routes.arena")
        arena_fn = arena_mod._route_arena_html
        router.add("GET", "/arena", _with_shared_chrome_context(arena_fn), auth_tier="read")
    for path, mod_name, fn_name in (
        ("/workspace", "raildeck.surfaces.hub.routes.workspace", "_route_workspace_page"),
        ("/timeline", "raildeck.surfaces.hub.routes.timeline", "_route_timeline_page"),
        ("/pip", "raildeck.surfaces.hub.routes.pip", "_route_pip_page"),
    ):
        fn = getattr(importlib.import_module(mod_name), fn_name)
        router.add("GET", path, _with_shared_chrome_context(fn), auth_tier="read")


def register_routes(router: RouteTable) -> None:
    """Register canonical HTML views, `/evals`, legacy aliases, and shared-context wrappers."""
    router.add("GET", "/agents", _route_agents_page, auth_tier="read")
    router.add("GET", "/inbox", _route_inbox_page, auth_tier="read")
    router.add("GET", "/decisions", _route_inbox_page, auth_tier="read")
    router.add("GET", "/audit", _route_audit_page, auth_tier="read")
    router.add("GET", "/security", _route_audit_page, auth_tier="read")
    router.add("GET", "/spend", _route_spend_page, auth_tier="read")
    router.add("GET", "/ops", _route_spend_page, auth_tier="read")
    router.add("GET", "/evals", _route_evals_page, auth_tier="read")
    _register_context_wrapped_pages(router)


__all__ = ["load_page_context", "register_routes"]
