"""Auto-discovered Hub OS Control Center & Workspace Skills routes (Layer 5)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from raildeck.contracts import OutboxEvent, SkillTrustTier
from raildeck.contracts.skills import validate_human_approver
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxEventInput
from raildeck.kernel.workspace_skills import (
    WorkspaceSkillApprovalError,
    WorkspaceSkillNotFoundError,
    WorkspaceSkillStore,
    WorkspaceSkillTamperError,
)
from raildeck.runtime.notifications import OutboxNotificationPump
from raildeck.runtime.skills.synthesizer import (
    SkillLintRejectedError,
    SkillSynthesizer,
    SynthesizerDeps,
)
from raildeck.surfaces.hub.projection import resolve_latest_run_id
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.routes._os_data import (
    assemble_run_os_data,
    list_workspace_skills,
    serialize_skill_record,
    state_dir_for,
)

_NO_STORE = {"Cache-Control": "no-store"}
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _resolve_run(hub: Any, requested: str | None) -> tuple[str | None, bool]:
    if requested and requested.strip():
        rid = requested.strip()
        missing = hub.db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (rid,)) is None
        return rid, missing
    return resolve_latest_run_id(hub.db), False


def _approver_session_dict(hub: Any, headers: Mapping[str, str] | None) -> dict[str, Any] | None:
    if not headers:
        return None
    approver = hub.auth.verify_request_approver(headers)
    if approver is None:
        return None
    return {
        "principal_id": str(approver.principal_id),
        "display_name": str(approver.display_name),
        "roles": list(approver.roles),
    }


def _notifications_status_dict(hub: Any) -> dict[str, Any]:
    pump = getattr(hub, "notification_pump", None)
    if isinstance(pump, OutboxNotificationPump):
        return pump.status()
    return OutboxNotificationPump(hub.db, hub.stores.outbox, (), pump_id="default").status()


def _publish_outbox_events(hub: Any, events: list[OutboxEvent]) -> None:
    seen = getattr(hub, "_published_seqs", None)
    for evt in events:
        if isinstance(seen, set):
            seen.add(evt.seq)
        hub.event_hub.publish_event(evt)


def _synthesizer_for(hub: Any) -> SkillSynthesizer:
    ev_store = getattr(hub, "evidence_store", None)
    if not isinstance(ev_store, EvidenceStore):
        ev_store = EvidenceStore(state_dir_for(hub) / "evidence", db=hub.db)
    deps = SynthesizerDeps(
        workspace_root=Path(hub.workspace_root).resolve(),
        store=WorkspaceSkillStore(hub.db),
        evidence_store=ev_store,
        decisions=DecisionQueueStore(hub.db, outbox=hub.stores.outbox),
        outbox=hub.stores.outbox,
    )
    return SkillSynthesizer(deps)


def _run_exists(hub: Any, run_id: str) -> bool:
    return bool(run_id) and hub.db.query_one("SELECT 1 FROM runs WHERE run_id=?", (run_id,)) is not None  # noqa: E501


def _publish_skill_event(
    hub: Any, source_run_id: str, before_seq: int, fallback: OutboxEventInput
) -> list[OutboxEvent]:
    if _run_exists(hub, source_run_id):
        events: list[OutboxEvent] = list(
            hub.stores.outbox.list_events(source_run_id, after_seq=before_seq, limit=10)
        )
        _publish_outbox_events(hub, events)
        return events
    latest = resolve_latest_run_id(hub.db)
    if latest is not None:
        evt = hub.stores.outbox.append(
            OutboxEventInput(
                run_id=latest,
                event_type=fallback.event_type,
                actor=fallback.actor,
                payload=fallback.payload,
            )
        )
        _publish_outbox_events(hub, [evt])
        return [evt]
    return []


def build_os_summary(
    hub: Any,
    run_id: str | None = None,
    *,
    headers: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Build the unified OS Control Center & 4-plot summary dict without HTTP loopback."""
    cleaned = run_id.strip() if run_id and run_id.strip() and run_id.strip() != "none" else None
    target_run = cleaned if cleaned else resolve_latest_run_id(hub.db)
    assembled = assemble_run_os_data(hub, target_run)
    return {
        "run_id": target_run,
        "revision": int(assembled.get("revision", 0) or 0),
        "approver_session": _approver_session_dict(hub, headers),
        "needs_decision": assembled["needs_decision"],
        "guardrails": assembled["guardrails"],
        "alerts": assembled["alerts"],
        "notifications_status": _notifications_status_dict(hub),
        "charts": assembled["charts"],
        "evals": assembled["evals"],
        "sandbox": assembled["sandbox"],
    }


def _route_os_summary(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    payload = build_os_summary(hub, run_id, headers=req.headers)
    return json_response(payload, headers=_NO_STORE)


def _route_approver_session_status(hub: Any, req: HttpRequest) -> HttpResponse:
    session = _approver_session_dict(hub, req.headers)
    if session is None:
        return json_response(
            {"unlocked": False, "principal_id": None, "display_name": None, "roles": []},
            headers=_NO_STORE,
        )
    return json_response({"unlocked": True, **session}, headers=_NO_STORE)


def _route_skills_list(hub: Any, req: HttpRequest) -> HttpResponse:
    status_f = (req.query_one("status") or "").strip() or None
    practice_f = (req.query_one("practice") or "").strip() or None
    skills = list_workspace_skills(hub, status=status_f, practice=practice_f)
    return json_response(
        {
            "count": len(skills),
            "proposed_count": sum(1 for s in skills if s["status"] == "proposed"),
            "approved_count": sum(1 for s in skills if s["status"] == "approved"),
            "skills": skills,
        },
        headers=_NO_STORE,
    )


def _route_skill_approve(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        approved_by = validate_human_approver(str(approver.principal_id))
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=403)
    skill_id = req.path_params.get("skill_id", "").strip()
    if not skill_id:
        return json_response({"error": "skill_id is required"}, status=400)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    raw_sha = data.get("expected_sha256")
    expected_sha = raw_sha.strip().lower() if isinstance(raw_sha, str) else ""
    if not _SHA256_HEX_RE.match(expected_sha):
        return json_response(
            {"error": "expected_sha256 must be a 64-character hex SHA-256 digest"},
            status=400,
        )
    raw_tier = str(data.get("trust_tier") or SkillTrustTier.T3_WORKSPACE_APPROVED.value).strip()
    try:
        trust_tier = SkillTrustTier(raw_tier)
    except ValueError as exc:
        return json_response({"error": f"Invalid trust_tier: {exc}"}, status=400)

    store = WorkspaceSkillStore(hub.db)
    existing = store.get(skill_id)
    source_run = existing.source_run_id if existing is not None else ""
    before_seq = hub.stores.outbox.latest_seq(source_run) if _run_exists(hub, source_run) else 0
    try:
        receipt = _synthesizer_for(hub).approve_workspace_skill(
            skill_id,
            approved_by=approved_by,
            expected_sha256=expected_sha,
            trust_tier=trust_tier,
        )
    except WorkspaceSkillNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    except WorkspaceSkillTamperError as exc:
        return json_response({"error": str(exc)}, status=409)
    except WorkspaceSkillApprovalError as exc:
        return json_response({"error": str(exc)}, status=403)
    except (SkillLintRejectedError, ValueError) as exc:
        return json_response({"error": str(exc)}, status=400)

    fallback = OutboxEventInput(
        run_id=source_run or "workspace",
        event_type="workspace_skill.approved",
        actor=str(approver.principal_id),
        payload={"skill_id": skill_id, "sha256": receipt.sha256, "tier": trust_tier.value},
    )
    published = _publish_skill_event(hub, source_run, before_seq, fallback)
    updated = store.get(skill_id)
    ws_root = Path(hub.workspace_root).resolve()
    skill_dict = (
        serialize_skill_record(updated, store.verify_file_integrity(skill_id, ws_root))
        if updated is not None
        else None
    )
    return json_response(
        {
            "ok": True,
            "approved_by": str(approver.principal_id),
            "receipt": receipt.model_dump(mode="json"),
            "skill": skill_dict,
            "published_seqs": [e.seq for e in published],
        },
        headers=_NO_STORE,
    )


def _route_skill_reject(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        rejected_by = validate_human_approver(str(approver.principal_id))
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=403)
    skill_id = req.path_params.get("skill_id", "").strip()
    if not skill_id:
        return json_response({"error": "skill_id is required"}, status=400)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    reason = str(data.get("reason") or "").strip()
    if not reason:
        return json_response({"error": "reason is required"}, status=400)

    store = WorkspaceSkillStore(hub.db)
    existing = store.get(skill_id)
    source_run = existing.source_run_id if existing is not None else ""
    before_seq = hub.stores.outbox.latest_seq(source_run) if _run_exists(hub, source_run) else 0
    try:
        receipt = _synthesizer_for(hub).reject_workspace_skill(
            skill_id, rejected_by=rejected_by, reason=reason
        )
    except WorkspaceSkillNotFoundError as exc:
        return json_response({"error": str(exc)}, status=404)
    except WorkspaceSkillApprovalError as exc:
        return json_response({"error": str(exc)}, status=403)
    except ValueError as exc:
        return json_response({"error": str(exc)}, status=400)

    fallback = OutboxEventInput(
        run_id=source_run or "workspace",
        event_type="workspace_skill.rejected",
        actor=str(approver.principal_id),
        payload={"skill_id": skill_id, "reason": reason},
    )
    published = _publish_skill_event(hub, source_run, before_seq, fallback)
    updated = store.get(skill_id)
    ws_root = Path(hub.workspace_root).resolve()
    skill_dict = (
        serialize_skill_record(updated, store.verify_file_integrity(skill_id, ws_root))
        if updated is not None
        else None
    )
    return json_response(
        {
            "ok": True,
            "rejected_by": str(approver.principal_id),
            "receipt": receipt.model_dump(mode="json"),
            "skill": skill_dict,
            "published_seqs": [e.seq for e in published],
        },
        headers=_NO_STORE,
    )


def register_routes(router: RouteTable) -> None:
    """Register OS Control Center summary, approver session status, and workspace skill routes."""
    router.add("GET", "/api/os/summary", _route_os_summary, auth_tier="read")
    router.add("GET", "/api/approver-session", _route_approver_session_status, auth_tier="read")
    router.add("GET", "/api/skills", _route_skills_list, auth_tier="read")
    router.add("POST", "/api/skills/{skill_id}/approve", _route_skill_approve, auth_tier="approver")
    router.add("POST", "/api/skills/{skill_id}/reject", _route_skill_reject, auth_tier="approver")


__all__ = ["build_os_summary", "register_routes"]
