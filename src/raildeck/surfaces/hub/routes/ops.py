"""Auto-discovered Hub ops routes for drift scans, DoR decisions, and notifications (Layer 5)."""

from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Any

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.decisions import DecisionQuestionNotFoundError, DecisionQueueStore
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.tasks import RunNotFoundError
from raildeck.runtime.notifications import (
    DiscordWebhookChannel,
    EmailWebhookChannel,
    NotificationAlert,
    NotificationChannel,
    OutboxNotificationPump,
    SlackWebhookChannel,
    TeamsWebhookChannel,
    TelegramBotChannel,
    WhatsAppWebhookChannel,
    normalize_severity,
)
from raildeck.surfaces.hub.projection import resolve_latest_run_id
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    RouteTable,
    json_response,
)

_TRUE_TOKENS = frozenset({"1", "true", "yes"})
_FALSE_TOKENS = frozenset({"0", "false", "no"})


def _state_dir(hub: Any) -> Path:
    db = getattr(hub, "db", None)
    db_path = getattr(db, "path", None)
    if isinstance(db_path, Path):
        return db_path.parent
    return Path(hub.workspace_root).resolve() / ".raildeck"


def _evidence_store_for(hub: Any) -> EvidenceStore:
    existing = getattr(hub, "evidence_store", None)
    if isinstance(existing, EvidenceStore):
        return existing
    return EvidenceStore(_state_dir(hub) / "evidence", db=hub.db)


def _parse_bool_query(raw: str | None, *, default: bool) -> bool:
    if raw is None or not raw.strip():
        return default
    cleaned = raw.strip().lower()
    if cleaned in _TRUE_TOKENS:
        return True
    if cleaned in _FALSE_TOKENS:
        return False
    raise ValueError(f"Expected boolean query value, got {raw!r}")


def _default_preview_channels() -> tuple[NotificationChannel, ...]:
    return (
        SlackWebhookChannel("https://hooks.slack.com/services/T000/B000/DRYRUN"),
        TeamsWebhookChannel("https://outlook.office.com/webhook/dryrun"),
        DiscordWebhookChannel("https://discord.com/api/webhooks/000/dryrun"),
        TelegramBotChannel("000000:DRYRUN_TOKEN", "dryrun-chat"),
        WhatsAppWebhookChannel("https://graph.facebook.com/v19.0/000/messages", "+10000000000"),
        EmailWebhookChannel("https://mail.example.com/webhooks/send", ("ops@example.com",)),
    )


def _route_drift(hub: Any, req: HttpRequest) -> HttpResponse:
    requested = req.query_one("run_id")
    run_id = requested.strip() if requested and requested.strip() else resolve_latest_run_id(hub.db)
    if not run_id:
        return json_response({"error": "No run available to scan"}, status=404)
    evidence = _evidence_store_for(hub)
    decisions = DecisionQueueStore(hub.db, outbox=hub.stores.outbox)
    scanner = TraceabilityDriftScanner(hub.db, evidence, decisions)
    try:
        report = scanner.scan(run_id)
    except RunNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    return json_response(report.to_dict(), headers={"Cache-Control": "no-store"})


def _route_decisions_list(hub: Any, req: HttpRequest) -> HttpResponse:
    try:
        only_open = _parse_bool_query(req.query_one("only_open"), default=False)
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=400)
    requested = req.query_one("run_id")
    run_id = requested.strip() if requested and requested.strip() else resolve_latest_run_id(hub.db)
    if not run_id:
        return json_response(
            {
                "run_id": None,
                "only_open": only_open,
                "count": 0,
                "open_count": 0,
                "blocking_open_count": 0,
                "questions": [],
            },
            headers={"Cache-Control": "no-store"},
        )
    stage = req.query_one("stage")
    decisions = DecisionQueueStore(hub.db, outbox=hub.stores.outbox)
    questions = decisions.list_questions(run_id, only_open=only_open, stage=stage)
    open_count = sum(1 for q in questions if q.answer is None)
    blocking_open = sum(1 for q in questions if q.answer is None and q.blocking)
    return json_response(
        {
            "run_id": run_id,
            "only_open": only_open,
            "count": len(questions),
            "open_count": open_count,
            "blocking_open_count": blocking_open,
            "questions": [q.model_dump(mode="json") for q in questions],
        },
        headers={"Cache-Control": "no-store"},
    )


def _route_decisions_answer(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    actor = str(approver.principal_id)
    body_actor = data.get("answered_by")
    if body_actor is not None and str(body_actor).strip() != actor:
        return json_response({"error": "Approver token principal mismatch"}, status=403)
    question_id = str(data.get("question_id") or "").strip()
    answer = str(data.get("answer") or "").strip()
    if not question_id or not answer:
        return json_response({"error": "question_id and answer are required"}, status=400)

    decisions = DecisionQueueStore(hub.db, outbox=hub.stores.outbox)
    try:
        existing = decisions.get_question(question_id)
        before_seq = hub.stores.outbox.latest_seq(existing.run_id)
        updated = decisions.answer(question_id, answer=answer, answered_by=actor)
    except DecisionQuestionNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=400)

    for evt in hub.stores.outbox.list_events(updated.run_id, after_seq=before_seq, limit=10):
        hub.event_hub.publish_event(evt)
    return json_response(
        {"ok": True, "answered_by": actor, "question": updated.model_dump(mode="json")},
        headers={"Cache-Control": "no-store"},
    )


def _route_notifications_status(hub: Any, req: HttpRequest) -> HttpResponse:
    pump = getattr(hub, "notification_pump", None)
    if isinstance(pump, OutboxNotificationPump):
        payload = pump.status()
    else:
        pump_id = (req.query_one("pump_id") or "default").strip() or "default"
        payload = OutboxNotificationPump(hub.db, hub.stores.outbox, (), pump_id=pump_id).status()
    return json_response(payload, headers={"Cache-Control": "no-store"})


async def _route_notifications_test(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)

    dry_run = bool(data.get("dry_run", True))
    pump = getattr(hub, "notification_pump", None)
    configured: tuple[NotificationChannel, ...] = (
        pump.channels if isinstance(pump, OutboxNotificationPump) else ()
    )
    if not dry_run and not configured:
        return json_response(
            {"error": "Cannot send live test notification without configured channels"},
            status=400,
        )
    channels = configured if configured else _default_preview_channels()
    run_id = str(data.get("run_id") or resolve_latest_run_id(hub.db) or "dryrun")
    alert = NotificationAlert(
        event_type="ops.test",
        category=str(data.get("category") or "ops.test"),
        severity=normalize_severity(str(data.get("severity") or "info")),
        run_id=run_id,
        title=str(data.get("title") or "Raildeck notification preview"),
        body=str(data.get("body") or "Dry-run notification test triggered from Command Deck."),
        signature="ops.test",
        metadata={"triggered_by": str(approver.principal_id), "dry_run": dry_run},
    )
    redactor = SecretRedactor()
    results = await asyncio.gather(
        *(ch.send(alert, redactor=redactor, dry_run=dry_run) for ch in channels)
    )
    return json_response(
        {
            "ok": all(item.ok for item in results),
            "dry_run": dry_run,
            "actor": str(approver.principal_id),
            "channel_count": len(results),
            "previews": [item.to_dict() for item in results],
        },
        headers={"Cache-Control": "no-store"},
    )


def register_routes(router: RouteTable) -> None:
    """Register drift, DoR decision queue, and notification ops routes on `router`."""
    router.add("GET", "/api/drift", _route_drift, auth_tier="read")
    router.add("GET", "/api/decisions", _route_decisions_list, auth_tier="read")
    router.add("POST", "/api/decisions/answer", _route_decisions_answer, auth_tier="approver")
    router.add("GET", "/api/notifications/status", _route_notifications_status, auth_tier="read")
    router.add("POST", "/api/notifications/test", _route_notifications_test, auth_tier="approver")


__all__ = ["register_routes"]
