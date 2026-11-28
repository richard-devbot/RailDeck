"""Auto-discovered Hub routes for OKF FTS5 recall and one-click Policy Crystallizer."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from pydantic import ValidationError

from raildeck.contracts import AgentRole, ToolAction
from raildeck.governance.crystallizer import (
    CrystallizedRule,
    compile_guardrail_from_rejection,
)
from raildeck.kernel.okf_fts5 import (
    VALID_OKF_SOURCE_KINDS,
    CrystallizedRuleStore,
    OkfEntry,
    OkfKnowledgeStore,
    OkfTamperError,
)
from raildeck.kernel.outbox import OutboxEventInput
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    json_response,
)


def _okf_db_path(hub: Any) -> Path:
    db = getattr(hub, "db", None)
    db_path = getattr(db, "path", None)
    if isinstance(db_path, Path):
        return db_path.parent / "okf.sqlite3"
    return Path(hub.workspace_root).resolve() / ".raildeck" / "okf.sqlite3"


def _parse_tags(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ValueError("tags must be a JSON array of strings")
    return tuple(str(item) for item in raw)


def _route_okf_search(hub: Any, req: HttpRequest) -> HttpResponse:
    query = req.query_one("q") or ""
    source_kind = req.query_one("source_kind")
    if source_kind is not None and source_kind not in VALID_OKF_SOURCE_KINDS:
        return json_response({"error": f"Invalid source_kind: {source_kind}"}, status=400)
    raw_limit = req.query_one("limit") or "10"
    try:
        limit = int(raw_limit)
    except ValueError:
        return json_response({"error": "limit must be an integer"}, status=400)
    if limit < 1:
        return json_response({"error": "limit must be >= 1"}, status=400)
    try:
        with OkfKnowledgeStore(_okf_db_path(hub)) as store:
            hits = store.search(query, limit=limit, source_kind=source_kind)
    except OkfTamperError as exc:
        return json_response({"error": str(exc)}, status=500)
    return json_response(
        {
            "query": query,
            "advisory_only": True,
            "count": len(hits),
            "hits": [hit.model_dump(mode="json") for hit in hits],
        },
        headers={"Cache-Control": "no-store"},
    )


def _route_okf_record(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
        tags = _parse_tags(data.get("tags"))
        entry = OkfEntry(
            run_id=str(data.get("run_id") or ""),
            evidence_id=str(data.get("evidence_id") or ""),
            actor=str(data.get("actor") or approver.principal_id),
            source_kind=data.get("source_kind") or "post_run_evidence",
            title=str(data.get("title") or ""),
            body=str(data.get("body") or ""),
            tags=tags,
        )
    except (UnicodeDecodeError, ValueError, ValidationError) as exc:
        return json_response({"error": f"Invalid OKF entry payload: {exc}"}, status=400)
    with OkfKnowledgeStore(_okf_db_path(hub)) as store:
        stored = store.record(entry)
    return json_response(
        {"ok": True, "entry": stored.model_dump(mode="json")},
        status=201,
        headers={"Cache-Control": "no-store"},
    )


def _route_crystallizer_rules(hub: Any, _req: HttpRequest) -> HttpResponse:
    try:
        with CrystallizedRuleStore(_okf_db_path(hub)) as store:
            rules = store.list_rules()
    except OkfTamperError as exc:
        return json_response({"error": str(exc)}, status=500)
    return json_response(
        {
            "count": len(rules),
            "rules": [rule.model_dump(mode="json") for rule in rules],
        },
        headers={"Cache-Control": "no-store"},
    )


def _compile_from_payload(data: dict[str, Any], approver_id: str) -> CrystallizedRule:
    raw_action = data.get("action")
    if not isinstance(raw_action, dict):
        raise ValueError("action must be a JSON object matching ToolAction")
    action = ToolAction.model_validate(raw_action)
    raw_role = data.get("role")
    role = None if raw_role is None else AgentRole(str(raw_role))
    run_id = str(data.get("source_run_id") or data.get("run_id") or "")
    evidence_id = str(data.get("source_evidence_id") or data.get("evidence_id") or "")
    return compile_guardrail_from_rejection(
        title=str(data.get("title") or ""),
        reason=str(data.get("reason") or ""),
        action=action,
        approved_by=approver_id,
        source_run_id=run_id,
        source_evidence_id=evidence_id,
        role=role,
    )


def _emit_compiled_outbox(
    hub: Any,
    rule: CrystallizedRule,
    approver_id: str,
) -> dict[str, Any] | None:
    run_row = hub.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (rule.source_run_id,))
    if run_row is None:
        return None
    evt = hub.stores.outbox.append(
        OutboxEventInput(
            run_id=rule.source_run_id,
            event_type="crystallized_rule.compiled",
            actor=approver_id,
            payload={
                "rule_id": rule.rule_id,
                "title": rule.title,
                "tool_name": rule.tool_name,
                "source_evidence_id": rule.source_evidence_id,
                "cedar_forbid_expr": rule.cedar_forbid_expr,
            },
        )
    )
    hub.event_hub.publish_event(evt)
    dumped = evt.model_dump(mode="json")
    return dict(dumped) if isinstance(dumped, dict) else None


def _route_crystallizer_compile(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    approver_id = str(approver.principal_id)
    try:
        data = req.json_body()
        extra_tags = _parse_tags(data.get("tags"))
        rule = _compile_from_payload(data, approver_id)
    except (UnicodeDecodeError, ValueError, ValidationError) as exc:
        return json_response({"error": f"Invalid crystallizer payload: {exc}"}, status=400)

    db_path = _okf_db_path(hub)
    with CrystallizedRuleStore(db_path) as rule_store:
        rule_store.save(rule)
    okf_entry = OkfEntry(
        run_id=rule.source_run_id,
        evidence_id=rule.source_evidence_id,
        actor=approver_id,
        source_kind="crystallized_rule",
        title=rule.title,
        body=f"{rule.reason}\n\n{rule.cedar_forbid_expr}",
        tags=("crystallized", rule.rule_id, rule.tool_name, *extra_tags),
    )
    with OkfKnowledgeStore(db_path) as okf_store:
        stored_entry = okf_store.record(okf_entry)
    event_dict = _emit_compiled_outbox(hub, rule, approver_id)
    return json_response(
        {
            "ok": True,
            "approved_by": approver_id,
            "rule": rule.model_dump(mode="json"),
            "okf_entry": stored_entry.model_dump(mode="json"),
            "event": event_dict,
        },
        status=201,
        headers={"Cache-Control": "no-store"},
    )


def register_routes(router: RouteTable) -> None:
    """Register OKF advisory recall and Policy Crystallizer Hub API routes."""
    router.add("GET", "/api/okf/search", _route_okf_search, auth_tier="read")
    router.add("POST", "/api/okf/record", _route_okf_record, auth_tier="approver")
    router.add("GET", "/api/crystallizer/rules", _route_crystallizer_rules, auth_tier="read")
    router.add(
        "POST",
        "/api/crystallizer/compile",
        _route_crystallizer_compile,
        auth_tier="approver",
    )


__all__ = ["register_routes"]
