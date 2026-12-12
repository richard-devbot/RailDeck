"""Extracted MCP governance, breaker, evidence, verification, & inbox tool handlers (L5)."""

from __future__ import annotations

import json
import secrets
from typing import Any

from raildeck.surfaces.mcp._authz import (
    assert_task_accessible,
    check_builder_provenance,
    check_inbox_send_allowed,
    evaluate_policy_dry_run,
    identity_matches_role,
)
from raildeck.surfaces.mcp.evidence_guard import (
    RUBRIC_ALLOWED_ROLES,
    allowed_visibilities_for_role,
    assert_evidence_accessible,
    filter_inbox_messages_for_role,
    filter_outbox_events_for_role,
    is_rubric_restricted_evidence,
)
from raildeck.surfaces.mcp.registry import HUMAN_ONLY_FORBIDDEN_TOOLS, TOOL_REGISTRY

_CANONICAL_POLICY_TOOLS: frozenset[str] = frozenset({"read", "write", "exec"}) | frozenset(
    TOOL_REGISTRY
)
_UNIFORM_VERIFY_ERROR = "Evidence unavailable or access denied"


_CHECKER_ROLES_SQL = "('validator', 'adjudicator', 'redteam')"


def _assert_task_id_accessible(runtime: Any, task_id: str | None) -> None:
    if task_id is None:
        return
    row = runtime._db.query_one("SELECT role FROM tasks WHERE task_id = ?", (task_id,))
    if row is not None:
        assert_task_accessible(runtime._session_role, str(row["role"]))


def _query_breaker_state(runtime: Any, run_id: str, task_id: str | None) -> dict[str, Any]:
    from raildeck.contracts import RDK_FAILURE_SIGNATURE_CUTOFF

    _assert_task_id_accessible(runtime, task_id)
    role_key = runtime._session_role.strip().lower()
    is_checker = role_key in RUBRIC_ALLOWED_ROLES
    params: tuple[Any, ...] = (run_id,) if task_id is None else (run_id, task_id)
    task_a = "" if task_id is None else " AND a.task_id = ?"
    role_a = (
        ""
        if is_checker
        else f" AND (t.role IS NULL OR LOWER(t.role) NOT IN {_CHECKER_ROLES_SQL})"
    )
    sig_rows = runtime._db.query_all(
        "SELECT a.failure_signature, COUNT(*) AS cnt FROM attempts a "
        "LEFT JOIN tasks t ON t.task_id = a.task_id "
        f"WHERE a.run_id = ?{task_a}{role_a} "
        "AND a.failure_signature IS NOT NULL AND a.failure_signature != '' "
        "GROUP BY a.failure_signature",
        params,
    )
    sig_counts = {str(r["failure_signature"]): int(r["cnt"]) for r in sig_rows}
    tripped_sigs = sorted(
        sig for sig, cnt in sig_counts.items() if cnt >= RDK_FAILURE_SIGNATURE_CUTOFF
    )
    vis = allowed_visibilities_for_role(role_key)
    vis_ph = ", ".join("?" for _ in vis)
    task_o = "" if task_id is None else " AND o.task_id = ?"
    role_o = (
        ""
        if is_checker
        else f" AND (t.role IS NULL OR LOWER(t.role) NOT IN {_CHECKER_ROLES_SQL})"
        f" AND LOWER(o.owner_role) NOT IN {_CHECKER_ROLES_SQL}"
    )
    evt_rows = runtime._db.query_all(
        "SELECT o.event_type, o.payload_json FROM outbox o "
        "LEFT JOIN tasks t ON t.task_id = o.task_id "
        f"WHERE o.run_id = ?{task_o}{role_o} "
        f"AND o.visibility IN ({vis_ph}) "
        "AND o.event_type IN ('breaker.tripped', 'task.validation_committed')",
        (*params, *vis),
    )
    breaker_events = 0
    for row in evt_rows:
        if str(row["event_type"]) == "breaker.tripped":
            breaker_events += 1
            continue
        try:
            payload = json.loads(str(row["payload_json"]))
        except ValueError:
            payload = {}
        if isinstance(payload, dict) and bool(payload.get("breaker_tripped")):
            breaker_events += 1
    task_t = "" if task_id is None else " AND task_id = ?"
    role_t = "" if is_checker else f" AND LOWER(role) NOT IN {_CHECKER_ROLES_SQL}"
    failed_rows = runtime._db.query_all(
        f"SELECT task_id FROM tasks WHERE run_id = ?{task_t}{role_t} AND state = 'failed'",
        params,
    )
    failed_tasks = [str(r["task_id"]) for r in failed_rows]
    return {
        "tripped": bool(breaker_events > 0 or tripped_sigs or failed_tasks),
        "failure_signature_cutoff": RDK_FAILURE_SIGNATURE_CUTOFF,
        "failure_signatures": sig_counts,
        "tripped_signatures": tripped_sigs,
        "breaker_events": breaker_events,
        "failed_tasks": failed_tasks,
    }


def execute_governance_tool(runtime: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute `propose_action`, `check_policy`, `breaker_status`, or `budget_summary`."""
    from raildeck.governance import normalize_failure_signature

    if name in {"propose_action", "check_policy"}:
        return evaluate_policy_dry_run(
            runtime, args, _CANONICAL_POLICY_TOOLS - HUMAN_ONLY_FORBIDDEN_TOOLS
        )
    run_id = str(args["run_id"])
    task_id = str(args["task_id"]) if args.get("task_id") else None
    _assert_task_id_accessible(runtime, task_id)
    s = runtime._budgets.summarize(run_id, task_id=task_id)
    out: dict[str, Any] = {
        "run_id": run_id, "task_id": task_id, "cost_display": s.cost_display,
        "has_unpriced": s.has_unpriced, "total_tokens": s.total_tokens,
        "agent_exec_ms": s.agent_exec_ms, "human_wait_ms": s.human_wait_ms,
        "infra_retry_count": s.infra_retry_count,
        "content_attempt_count": s.content_attempt_count,
    }
    if name == "breaker_status":
        sample = args.get("sample_error")
        out.update(_query_breaker_state(runtime, run_id, task_id))
        out["normalized_signature"] = (
            normalize_failure_signature(str(sample)) if isinstance(sample, str) else None
        )
    return out


def _check_raw_text_store_allowed(session_role: str, raw_text: str, raw: bytes) -> None:
    if session_role.strip().lower() in RUBRIC_ALLOWED_ROLES:
        return
    try:
        parsed = json.loads(raw_text)
    except ValueError:
        parsed = None
    if isinstance(parsed, dict):
        subj = parsed.get("subject")
        check_builder_provenance(
            session_role,
            provider=str(parsed.get("provider") or ""),
            predicate_type=str(parsed.get("predicate_type") or ""),
            subject=subj if isinstance(subj, dict) else None,
        )
    if is_rubric_restricted_evidence(raw):
        raise PermissionError(
            f"Role '{session_role}' cannot store rubric-restricted evidence payloads."
        )


def execute_evidence_tool(runtime: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute `store_evidence`, `verify_evidence`, or `list_outbox_events` with Wave B guards."""
    from raildeck.contracts import EvidenceAuthority, EvidenceRecord
    from raildeck.kernel.evidence import AccessScope, EvidenceNotFoundError

    if name == "store_evidence":
        run_id = str(args["run_id"]) if args.get("run_id") else None
        scope = AccessScope(visibility="public", owner_role=runtime._session_role)
        if isinstance(args.get("raw_text"), str):
            raw_text = args["raw_text"]
            raw = raw_text.encode("utf-8")
            _check_raw_text_store_allowed(runtime._session_role, raw_text, raw)
            ev_id = runtime._evidence.put_bytes(raw, run_id=run_id, scope=scope)
            return {
                "evidence_id": ev_id,
                "resource_link": f"raildeck://evidence/{ev_id}",
                "byte_length": len(raw),
            }
        subject = dict(args.get("subject") or {"kind": "artifact"})
        provider = str(args.get("provider") or "mcp")
        predicate = str(args.get("predicate_type") or "raildeck.observation.v1")
        check_builder_provenance(
            runtime._session_role, provider=provider, predicate_type=predicate, subject=subject
        )
        rec = EvidenceRecord(
            subject=subject,
            provider=provider,
            predicate_type=predicate,
            operation=str(args.get("operation") or "store_evidence"),
            normalized_result=dict(args.get("normalized_result") or {}),
            authority=EvidenceAuthority(
                str(args.get("authority") or EvidenceAuthority.CONTROLLED_REPLAY.value)
            ),
            caller_input_path=(
                str(args["caller_input_path"]) if args.get("caller_input_path") else None
            ),
        )
        saved = runtime._evidence.put_record(rec, run_id=run_id, scope=scope)
        return {
            "evidence_id": saved.evidence_id,
            "resource_link": f"raildeck://evidence/{saved.evidence_id}",
        }
    if name == "verify_evidence":
        results: list[dict[str, Any]] = []
        ok = True
        for ev_id in list(args["evidence_ids"]):
            ev_str = str(ev_id)
            try:
                raw = runtime._evidence.get_bytes(ev_str)
                assert_evidence_accessible(
                    runtime._session_role, raw, db=runtime._db, evidence_id=ev_str
                )
                results.append({"evidence_id": ev_str, "ok": True, "bytes": len(raw)})
            except (EvidenceNotFoundError, PermissionError, KeyError):
                ok = False
                results.append(
                    {"evidence_id": ev_str, "ok": False, "error": _UNIFORM_VERIFY_ERROR}
                )
            except Exception as exc:  # noqa: BLE001
                ok = False
                results.append({"evidence_id": ev_str, "ok": False, "error": str(exc)})
        return {"verified": ok, "results": results}
    run_id = str(args["run_id"])
    evts = runtime._outbox.list_events(
        run_id,
        after_seq=int(args.get("after_seq", 0)),
        limit=int(args.get("limit", 100)),
        allowed_visibilities=allowed_visibilities_for_role(runtime._session_role),
    )
    serialized = [e.model_dump(mode="json") for e in evts]
    return {
        "run_id": run_id,
        "latest_seq": runtime._outbox.latest_seq(run_id),
        "events": filter_outbox_events_for_role(runtime._session_role, serialized),
    }


def execute_verification_tool(runtime: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute `validate_profile`, `list_gates`, `list_approvals`, or `attestation_preview`."""
    from raildeck.profiles import DEFAULT_PROFILES_SHA256, load_default_profiles

    if name == "validate_profile":
        profs, stage = load_default_profiles(), args.get("stage")
        view = {stage: profs.get(stage)} if isinstance(stage, str) and stage else profs
        return {"digest_verified": True, "sha256": DEFAULT_PROFILES_SHA256, "profiles": view}
    if name == "list_gates":
        return {"gates": load_default_profiles().get("gates", []), "human_only_mutations_banned": True}  # noqa: E501
    run_id = str(args["run_id"])
    gate = str(args["gate_id"]) if args.get("gate_id") else None
    aprs = runtime._approvals.list_approvals(run_id, gate_id=gate)
    if name == "list_approvals":
        return {
            "run_id": run_id,
            "count": len(aprs),
            "approvals": [a.model_dump(mode="json") for a in aprs],
        }
    run = runtime._tasks.get_run(run_id)
    return {
        "run_id": run_id,
        "spec_digest": run.spec_digest,
        "latest_seq": runtime._outbox.latest_seq(run_id),
        "approvals": [a.model_dump(mode="json") for a in aprs],
    }


def execute_inbox_tool(runtime: Any, name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Execute `inbox_list` or `inbox_send` with Wave B visibility & sender-impersonation checks."""
    from raildeck.contracts import InboxMessage

    run_id = str(args["run_id"])
    if name == "inbox_list":
        role_key = runtime._session_role.strip().lower()
        is_privileged = role_key in RUBRIC_ALLOWED_ROLES
        rec = str(args["recipient"]) if args.get("recipient") else None
        lim = int(args.get("limit", 50))
        vis = allowed_visibilities_for_role(role_key)
        if args.get("unread_only") and rec is not None:
            if not is_privileged and not identity_matches_role(rec, role_key):
                return {"run_id": run_id, "count": 0, "messages": []}
            msgs = runtime._inbox.receive_unread(run_id, rec, limit=lim, allowed_visibilities=vis)
        else:
            direction = str(args["direction"]) if args.get("direction") else None
            msgs = runtime._inbox.list_messages(
                run_id, recipient=rec, direction=direction, allowed_visibilities=vis
            )
        filtered = filter_inbox_messages_for_role(
            role_key, [m.model_dump(mode="json") for m in msgs]
        )
        if not is_privileged:
            filtered = [
                m
                for m in filtered
                if identity_matches_role(str(m.get("sender") or ""), role_key)
                or identity_matches_role(str(m.get("recipient") or ""), role_key)
            ]
        return {"run_id": run_id, "count": len(filtered), "messages": filtered}
    direction, sender = str(args["direction"]).strip(), str(args["sender"]).strip()
    check_inbox_send_allowed(runtime._session_role, direction, sender)
    msg = InboxMessage(
        message_id=f"msg_{secrets.token_hex(8)}", run_id=run_id, sender=sender,
        recipient=str(args["recipient"]), direction=args["direction"], kind=args["kind"],
        body=str(args["body"]), payload=dict(args.get("payload") or {}),
        visibility="public", owner_role=runtime._session_role,
    )
    return dict(runtime._inbox.send(msg).model_dump(mode="json"))
