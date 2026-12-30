"""Auto-discovered Hub live metrics, inbox, resume steering & trace APIs (Layer 5)."""

from __future__ import annotations

import secrets
import sqlite3
from decimal import Decimal
from pathlib import Path
from typing import Any

from raildeck.contracts import Approval, CommandEnvelope, InboxMessage, OutboxEvent, TaskState
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel import (
    ApprovalStore,
    BudgetLedger,
    CommandConflictError,
    EvidenceStore,
    InboxStore,
    InvalidTransitionError,
    KernelDatabase,
    OutboxEventInput,
    OutboxStore,
    RunNotFoundError,
    StaleRevisionError,
    TaskNotFoundError,
    TaskStore,
)
from raildeck.kernel.db import db_to_decimal
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.surfaces.hub.projection import (
    derive_chronological_pending_gates,
    load_attestations,
    resolve_latest_run_id,
)
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.routes._agents_trace import (
    _route_agents_trace,
    honest_cost,
    resolve_target_run,
)
from raildeck.surfaces.hub.routes.evals import summarize_evals_for_hub
from raildeck.surfaces.hub.routes.sandbox import summarize_sandbox_for_hub
from raildeck.surfaces.hub.ui.stage_meta import GATE_BY_ID, resolve_stage_info, stage_to_dict

_NO_STORE = {"Cache-Control": "no-store"}
_STATES = ("succeeded", "running", "leased", "validating", "input_required", "failed", "queued", "cancelled")  # noqa: E501
_ACTIVE_GATE_STATES = frozenset({TaskState.LEASED, TaskState.RUNNING, TaskState.VALIDATING})
_SOD_G2, _SOD_G3 = frozenset({"G2", "G2_REVIEW"}), frozenset({"G3", "G3_RELEASE"})
_TRUE_TOKENS = frozenset({"1", "true", "yes"})
_EMPTY_METERING: dict[str, Any] = {
    "initialized": False, "total_events": 0, "priced_events": 0, "unpriced_events": 0,
    "priced_cost_usd": None, "cost_display": "unpriced", "total_input_tokens": 0,
    "total_output_tokens": 0, "high_water_utc": None, "trigger_immutable": True,
}
_EMPTY_BUDGET: dict[str, Any] = {
    "priced_cost_usd": None, "cost_display": "unpriced", "has_unpriced": False,
    "unpriced_entries": 0, "entry_count": 0, "input_tokens": 0, "output_tokens": 0,
    "total_tokens": 0, "agent_exec_ms": 0, "human_wait_ms": 0,
}


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _evidence_store(hub: Any) -> EvidenceStore:
    ex = getattr(hub, "evidence_store", None)
    return ex if isinstance(ex, EvidenceStore) else EvidenceStore(_state_dir(hub) / "evidence", db=hub.db)  # noqa: E501


def _safe_scalar(db: KernelDatabase, sql: str, params: tuple[Any, ...] = ()) -> int:
    try:
        row = db.query_one(sql, params)
    except sqlite3.OperationalError:
        return 0
    return 0 if row is None or row[0] is None else int(row[0])


def _has_sod_conflict(approvals: list[Approval]) -> bool:
    by_p: dict[str, set[str]] = {}
    for a in approvals:
        if a.decision == "approved":
            by_p.setdefault(a.principal_id, set()).add(a.gate_id)
    return any(bool(g & _SOD_G2) and bool(g & _SOD_G3) for g in by_p.values())


def _publish_outbox_events(hub: Any, events: list[OutboxEvent]) -> None:
    seen = getattr(hub, "_published_seqs", None)
    for evt in events:
        if isinstance(seen, set):
            seen.add(evt.seq)
        hub.event_hub.publish_event(evt)


def read_okf_counts(state_dir: Path) -> tuple[int, int]:
    """Return `(okf_entries_count, crystallized_rules_count)` from `okf.sqlite3`."""
    okf_path = state_dir / "okf.sqlite3"
    if not okf_path.is_file():
        return 0, 0
    try:
        conn = sqlite3.connect(f"file:{okf_path}?mode=ro", uri=True, timeout=2.0)
        try:
            e = conn.execute("SELECT COUNT(*) FROM okf_entries").fetchone()
            r = conn.execute("SELECT COUNT(*) FROM crystallized_rules").fetchone()
            return (int(e[0]) if e else 0, int(r[0]) if r else 0)
        finally:
            conn.close()
    except sqlite3.Error:
        return 0, 0


def read_metering_summary(db: KernelDatabase, run_id: str | None) -> dict[str, Any]:
    """Read honest `metering_events` summary separated from `budget_entries`."""
    try:
        sql = "SELECT input_tokens, output_tokens, cost_usd FROM metering_events"
        rows = db.query_all(f"{sql} WHERE run_id = ?", (run_id,)) if run_id else db.query_all(sql)
        hw = db.query_one("SELECT high_water_utc FROM metering_clock WHERE clock_id = 1")
    except sqlite3.OperationalError:
        return dict(_EMPTY_METERING)
    p_n = u_n = in_t = out_t = 0
    total_c: Decimal | None = None
    for r in rows:
        in_t, out_t = in_t + int(r["input_tokens"]), out_t + int(r["output_tokens"])
        c = db_to_decimal(r["cost_usd"])
        u_n, p_n, total_c = (
            (u_n + 1, p_n, total_c)
            if c is None
            else (u_n, p_n + 1, c if total_c is None else total_c + c)
        )
    return {
        "initialized": True, "total_events": p_n + u_n, "priced_events": p_n,
        "unpriced_events": u_n, "priced_cost_usd": None if total_c is None else str(total_c),
        "cost_display": honest_cost(total_c, u_n > 0), "total_input_tokens": in_t,
        "total_output_tokens": out_t, "trigger_immutable": True,
        "high_water_utc": None if hw is None else str(hw["high_water_utc"]),
    }


def summarize_budget_entries(db: KernelDatabase, run_id: str) -> dict[str, Any]:
    """Return single-source `budget_entries` totals with exact `unpriced_entries` count."""
    bsum = BudgetLedger(db).summarize(run_id)
    unp = _safe_scalar(db, "SELECT COUNT(*) FROM budget_entries WHERE run_id=? AND cost_usd IS NULL", (run_id,))  # noqa: E501
    cnt = _safe_scalar(db, "SELECT COUNT(*) FROM budget_entries WHERE run_id=?", (run_id,))
    return {
        "priced_cost_usd": None if bsum.total_cost_usd is None else str(bsum.total_cost_usd),
        "cost_display": bsum.cost_display, "has_unpriced": unp > 0, "unpriced_entries": unp,
        "entry_count": cnt, "input_tokens": bsum.total_input_tokens,
        "output_tokens": bsum.total_output_tokens, "total_tokens": bsum.total_tokens,
        "agent_exec_ms": bsum.agent_exec_ms, "human_wait_ms": bsum.human_wait_ms,
        "infra_retry_count": bsum.infra_retry_count,
        "content_attempt_count": bsum.content_attempt_count,
    }


def scan_drift_dict(hub: Any, run_id: str | None) -> dict[str, Any]:
    """Run `TraceabilityDriftScanner` and return a JSON-safe drift report dict."""
    empty: dict[str, Any] = {
        "run_id": run_id, "clean": True, "drift_score": 0.0, "finding_count": 0, "findings": [],
    }
    if run_id is None:
        return empty
    try:
        return TraceabilityDriftScanner(hub.db, _evidence_store(hub)).scan(run_id).to_dict()
    except (RunNotFoundError, sqlite3.OperationalError, OSError):
        return empty


def _is_gate_resolved(gate_id: str, resolved: set[str]) -> bool:
    base = gate_id.split("_", 1)[0]
    return gate_id in resolved or any(r == base or r.startswith(f"{base}_") for r in resolved)


def _gate_entry(gate_id: str, facts: dict[str, Any], meta: dict[str, Any]) -> dict[str, Any]:
    spec = GATE_BY_ID.get(gate_id) or GATE_BY_ID.get(gate_id.split("_", 1)[0])
    return {
        "gate_id": gate_id, "title": spec.title if spec else str(meta.get("title") or gate_id),
        "stage_id": str(meta.get("stage_id") or (spec.stage_id if spec else facts["stage"])),
        "reason": str(meta.get("reason") or ""), "task_id": meta.get("task_id"),
        "artifact_digest": str(meta.get("artifact_digest") or facts["spec_digest"]),
        "requested_by": str(meta.get("requested_by") or "kernel"),
        "requested_at": str(meta.get("requested_at") or ""),
        "sod_rule": spec.sod_rule if spec else "Digest-bound human approval required.",
        "source": str(meta.get("source") or "outbox_event"), "bound_facts": facts,
    }


def collect_pending_gates(db: KernelDatabase, run_id: str) -> list[dict[str, Any]]:
    """Collect pending human gates from outbox events, `input_required`, & active gate tasks."""
    store = TaskStore(db)
    run, tasks = store.get_run(run_id), store.list_tasks(run_id)
    approvals = ApprovalStore(db).list_approvals(run_id)
    events = OutboxStore(db).list_events(run_id, after_seq=0, limit=5_000)
    facts = {
        "run_id": run.run_id, "revision": run.revision, "stage": run.stage,
        "spec_digest": run.spec_digest, "isolation_tier": run.isolation_tier.value,
        "autonomy_level": run.autonomy_level.value,
    }
    pending: dict[str, dict[str, Any]] = {}
    for item in derive_chronological_pending_gates(events, approvals):
        gid = str(item["gate_id"])
        pending[gid] = _gate_entry(gid, facts, {
            "stage_id": item["stage"] or "", "reason": item["reason"], "task_id": item["task_id"],
            "artifact_digest": item["artifact_digest"] or run.spec_digest,
            "requested_by": item["actor"], "requested_at": item["occurred_at_iso"],
            "source": "outbox_event",
        })
    latest_dec = {a.gate_id: a.decision for a in approvals}
    resolved = {g for g, d in latest_dec.items() if d == "approved" and g not in pending}
    for t in tasks:
        si = resolve_stage_info(t.stage, t.role.value)
        if t.state is TaskState.INPUT_REQUIRED:
            gid = si.gate or f"GATE:{t.task_id}"
            if not _is_gate_resolved(gid, resolved) and gid not in pending:
                pending[gid] = _gate_entry(gid, facts, {
                    "title": t.title, "stage_id": t.stage, "task_id": t.task_id,
                    "reason": f"Task {t.task_id} suspended awaiting human input",
                    "requested_by": t.role.value, "requested_at": t.updated_at.isoformat(),
                    "source": "input_required_task",
                })
        elif t.state in _ACTIVE_GATE_STATES and si.gate and not _is_gate_resolved(si.gate, resolved) and si.gate not in pending:  # noqa: E501
            pending[si.gate] = _gate_entry(si.gate, facts, {
                "title": si.title, "stage_id": t.stage, "task_id": t.task_id,
                "reason": f"Active gated stage {si.stage_id} ({t.task_id}) awaits approval",
                "requested_by": t.role.value, "requested_at": t.updated_at.isoformat(),
                "source": "active_gate_task",
            })
    return list(pending.values())


def _route_runs(hub: Any, _req: HttpRequest) -> HttpResponse:
    rows = hub.db.query_all(
        "SELECT run_id, stage, state, autonomy_level, isolation_tier, revision, spec_digest, "
        "created_at, updated_at FROM runs ORDER BY updated_at DESC, rowid DESC LIMIT 100"
    )
    by_run: dict[str, dict[str, int]] = {}
    for cr in hub.db.query_all("SELECT run_id, state, COUNT(*) AS n FROM tasks GROUP BY run_id, state"):  # noqa: E501
        b = by_run.setdefault(str(cr["run_id"]), {s: 0 for s in _STATES})
        b[str(cr["state"])] = b.get(str(cr["state"]), 0) + int(cr["n"])
    items: list[dict[str, Any]] = []
    for r in rows:
        rid, cnt = str(r["run_id"]), by_run.get(str(r["run_id"]), {s: 0 for s in _STATES})
        tot, si = sum(cnt.values()), resolve_stage_info(str(r["stage"]))
        items.append({
            "run_id": rid, "stage": str(r["stage"]), "stage_title": si.title,
            "persona": si.persona, "state": str(r["state"]), "revision": int(r["revision"]),
            "autonomy_level": str(r["autonomy_level"]), "isolation_tier": str(r["isolation_tier"]),
            "spec_digest": str(r["spec_digest"]), "created_at": str(r["created_at"]),
            "updated_at": str(r["updated_at"]), "task_counts": {**cnt, "total": tot},
            "completion_pct": round((cnt["succeeded"] / tot) * 100.0, 1) if tot else 0.0,
            "synthetic": (
                str(r["stage"]) == "redteam_shadow"
                or rid == "redteam-shadow"
                or rid.startswith("redteam-")
            ),
        })
    latest = resolve_latest_run_id(hub.db)
    return json_response({"count": len(items), "latest_run_id": latest, "runs": items}, headers=_NO_STORE)  # noqa: E501


def _empty_overview(atts: int, verified: int, okf_c: tuple[int, int]) -> dict[str, Any]:
    return {
        "run_id": None,
        "pipeline": {**{s: 0 for s in _STATES}, "total": 0, "completion_pct": 0.0, "current_stage": "00-environment"},  # noqa: E501
        "tokens_and_cost": {**_EMPTY_BUDGET, "budget_entries": dict(_EMPTY_BUDGET), "metering_ledger": dict(_EMPTY_METERING)},  # noqa: E501
        "governance": {
            "total_approvals": 0, "approved_count": 0, "rejected_count": 0, "pending_gates": [],
            "pending_gates_count": 0, "open_decisions": 0, "open_blocking_decisions": 0,
            "unread_escalations": 0, "action_inbox_count": 0, "sod_clean": True,
        },
        "trust": {
            "evidence_count": 0, "attestation_count": atts, "verified_attestations": verified,
            "drift_findings_count": 0, "drift_clean": True,
            "okf_advisory_entries": okf_c[0], "crystallized_rules_count": okf_c[1],
        },
        "ops": {"workspace_comments_count": 0, "metering_events_count": 0, "outbox_seq_head": 0, "unread_whispers": 0, "unread_escalations": 0},  # noqa: E501
    }


def _route_metrics_overview(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = resolve_target_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    atts = load_attestations(hub.workspace_root)
    verified, (okf_n, cryst_n) = sum(1 for a in atts if a.get("verified") or a.get("ok")), read_okf_counts(_state_dir(hub))  # noqa: E501
    evals_sum = summarize_evals_for_hub(hub)
    sandbox_sum = summarize_sandbox_for_hub(hub, run_id)
    if run_id is None:
        empty = _empty_overview(len(atts), verified, (okf_n, cryst_n))
        empty["evals"], empty["sandbox"] = evals_sum, sandbox_sum
        return json_response(empty, headers=_NO_STORE)
    run, cnt = TaskStore(hub.db).get_run(run_id), {s: 0 for s in _STATES}
    for r in hub.db.query_all("SELECT state, COUNT(*) AS n FROM tasks WHERE run_id=? GROUP BY state", (run_id,)):  # noqa: E501
        cnt[str(r["state"])] = int(r["n"])
    tot, q, si = sum(cnt.values()), _safe_scalar, resolve_stage_info(run.stage)
    apps, pend_ids = ApprovalStore(hub.db).list_approvals(run_id), [g["gate_id"] for g in collect_pending_gates(hub.db, run_id)]  # noqa: E501
    drift, bud, met = scan_drift_dict(hub, run_id), summarize_budget_entries(hub.db, run_id), read_metering_summary(hub.db, run_id)  # noqa: E501
    bud_pub = {k: v for k, v in bud.items() if k not in {"infra_retry_count", "content_attempt_count"}}  # noqa: E501
    open_dor = q(hub.db, "SELECT COUNT(*) FROM decision_questions WHERE run_id=? AND answer IS NULL", (run_id,))  # noqa: E501
    block_dor = q(hub.db, "SELECT COUNT(*) FROM decision_questions WHERE run_id=? AND answer IS NULL AND blocking=1", (run_id,))  # noqa: E501
    unread_esc = q(hub.db, "SELECT COUNT(*) FROM inbox WHERE run_id=? AND direction='agent_to_manager' AND acked_at IS NULL", (run_id,))  # noqa: E501
    unread_wh = q(hub.db, "SELECT COUNT(*) FROM inbox WHERE run_id=? AND direction='manager_to_agent' AND acked_at IS NULL", (run_id,))  # noqa: E501
    return json_response({
        "run_id": run.run_id, "run_state": run.state.value, "revision": run.revision,
        "autonomy_level": run.autonomy_level.value, "isolation_tier": run.isolation_tier.value,
        "stage_meta": stage_to_dict(si),
        "pipeline": {
            **cnt, "total": tot, "current_stage": run.stage, "current_stage_title": si.title,
            "current_persona": si.persona,
            "completion_pct": round((cnt["succeeded"] / tot) * 100.0, 1) if tot else 0.0,
        },
        "tokens_and_cost": {**bud, "budget_entries": bud_pub, "metering_ledger": met},
        "governance": {
            "total_approvals": len(apps), "pending_gates": pend_ids,
            "pending_gates_count": len(pend_ids),
            "approved_count": sum(1 for a in apps if a.decision == "approved"),
            "rejected_count": sum(1 for a in apps if a.decision == "rejected"),
            "open_decisions": open_dor, "open_blocking_decisions": block_dor,
            "unread_escalations": unread_esc, "sod_clean": not _has_sod_conflict(apps),
            "action_inbox_count": len(pend_ids) + block_dor + cnt["failed"] + unread_esc,
        },
        "trust": {
            "evidence_count": q(hub.db, "SELECT COUNT(*) FROM evidence_index WHERE run_id=?", (run_id,)),  # noqa: E501
            "attestation_count": len(atts), "verified_attestations": verified,
            "drift_findings_count": int(drift["finding_count"]), "drift_clean": bool(drift["clean"]),  # noqa: E501
            "okf_advisory_entries": okf_n, "crystallized_rules_count": cryst_n,
        },
        "ops": {
            "workspace_comments_count": q(hub.db, "SELECT COUNT(*) FROM workspace_comments WHERE run_id=?", (run_id,)),  # noqa: E501
            "metering_events_count": int(met["total_events"]),
            "outbox_seq_head": OutboxStore(hub.db).latest_seq(run_id),
            "unread_whispers": unread_wh, "unread_escalations": unread_esc,
        },
        "evals": evals_sum,
        "sandbox": sandbox_sum,
    }, headers=_NO_STORE)


def _inbox_dict(m: InboxMessage, redactor: SecretRedactor) -> dict[str, Any]:
    clean_pl, _ = redactor.redact_data(m.payload)
    return {
        "message_id": m.message_id, "run_id": m.run_id, "sender": m.sender,
        "recipient": m.recipient, "direction": m.direction, "kind": m.kind,
        "body": redactor.redact(m.body), "payload": clean_pl, "created_at": m.created_at.isoformat(),  # noqa: E501
        "acked_at": None if m.acked_at is None else m.acked_at.isoformat(),
        "acked": m.acked_at is not None, "is_escalation": m.direction == "agent_to_manager",
    }


def _route_inbox_list(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = resolve_target_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    if run_id is None:
        return json_response({"run_id": None, "count": 0, "unread_count": 0, "unacked_escalations_count": 0, "unacked_whispers_count": 0, "escalations": [], "whispers": [], "messages": []}, headers=_NO_STORE)  # noqa: E501
    direction = (req.query_one("direction") or "").strip() or None
    only_unacked = (req.query_one("only_unacked") or "").strip().lower() in _TRUE_TOKENS
    redactor = SecretRedactor()
    msgs = InboxStore(hub.db).list_messages(run_id, direction=direction)
    items = [_inbox_dict(m, redactor) for m in msgs if not (only_unacked and m.acked_at is not None)]  # noqa: E501
    esc = [m for m in items if m["direction"] == "agent_to_manager" and not m["acked"]]
    wh = [m for m in items if m["direction"] == "manager_to_agent"]
    return json_response({
        "run_id": run_id, "count": len(items), "unread_count": sum(1 for m in items if not m["acked"]),  # noqa: E501
        "unacked_escalations_count": len(esc), "unacked_whispers_count": sum(1 for m in wh if not m["acked"]),  # noqa: E501
        "escalations": esc, "whispers": wh, "messages": items,
    }, headers=_NO_STORE)


def _route_inbox_ack(hub: Any, req: HttpRequest) -> HttpResponse:
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    message_id = str(data.get("message_id") or "").strip()
    if not message_id:
        return json_response({"error": "message_id is required"}, status=400)
    try:
        existing = hub.stores.inbox.get_message(message_id)
    except KeyError as exc:
        return json_response({"error": str(exc)}, status=404)
    before_seq = hub.stores.outbox.latest_seq(existing.run_id)
    acked = hub.stores.inbox.ack(message_id)
    _publish_outbox_events(hub, hub.stores.outbox.list_events(acked.run_id, after_seq=before_seq, limit=10))  # noqa: E501
    return json_response({
        "ok": True, "message_id": acked.message_id, "run_id": acked.run_id,
        "acked_at": None if acked.acked_at is None else acked.acked_at.isoformat(),
        "acked_by": str(approver.principal_id), "already_acked": existing.acked_at is not None,
        "message": _inbox_dict(acked, SecretRedactor()),
    }, headers=_NO_STORE)


def handle_steer_resume(hub: Any, req: HttpRequest) -> HttpResponse:
    """Resume a paused/suspended `input_required` task via OutboxStore + EventHub."""
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403)
    try:
        data = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response({"error": f"Invalid JSON body: {exc}"}, status=400)
    task_id = str(data.get("task_id") or "").strip()
    if not task_id:
        return json_response({"error": "task_id is required"}, status=400)
    actor, reason = str(approver.principal_id), str(data.get("reason") or "")
    try:
        run_id = str(data.get("run_id") or "").strip() or hub.stores.tasks.get_task(task_id).run_id
        run = hub.stores.tasks.get_run(run_id)
        exp_rev = run.revision if data.get("expected_revision") is None else int(data["expected_revision"])  # noqa: E501
        cmd_id = str(data.get("command_id") or "").strip() or f"cmd_resume_{secrets.token_hex(6)}"
        env = CommandEnvelope(command_id=cmd_id, expected_revision=exp_rev, actor=actor, command_type="manager.resume", payload={"task_id": task_id, "reason": reason})  # noqa: E501
        before_seq, emitted = hub.stores.outbox.latest_seq(run_id), []

        def _apply(_conn: sqlite3.Connection) -> dict[str, Any]:
            if hub.stores.tasks.get_task(task_id).run_id != run_id:
                raise TaskNotFoundError(f"Task {task_id} does not belong to run {run_id}")
            hub.stores.tasks.resume_from_input(task_id, actor, reason=reason)
            evt = hub.stores.outbox.append(OutboxEventInput(run_id=run_id, task_id=task_id, event_type="manager.resume", actor=actor, payload={"task_id": task_id, "reason": reason, "state": TaskState.QUEUED.value}))  # noqa: E501
            emitted.append(evt)
            return {"task_id": task_id, "state": TaskState.QUEUED.value, "seq": evt.seq}

        receipt = hub.stores.outbox.apply_command(run_id, env, _apply)
    except (StaleRevisionError, CommandConflictError) as exc:
        return json_response({"error": str(exc)}, status=409)
    except (RunNotFoundError, TaskNotFoundError) as exc:
        return json_response({"error": str(exc)}, status=404)
    except (InvalidTransitionError, KeyError, ValueError) as exc:
        return json_response({"error": str(exc)}, status=400)
    if not receipt.replayed:
        _publish_outbox_events(hub, hub.stores.outbox.list_events(run_id, after_seq=before_seq, limit=10))  # noqa: E501
    primary = emitted[0] if emitted else None
    return json_response({
        "ok": True, "command_id": receipt.command_id, "replayed": receipt.replayed,
        "revision": receipt.revision, "seq": None if primary is None else primary.seq,
        "actor": actor, "result": receipt.result,
        "event": None if primary is None else primary.model_dump(mode="json"),
    }, headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register live runs, agent trace, overview metrics, inbox, and resume steering routes."""
    router.add("GET", "/api/runs", _route_runs, auth_tier="read")
    router.add("GET", "/api/agents/trace", _route_agents_trace, auth_tier="read")
    router.add("GET", "/api/metrics/overview", _route_metrics_overview, auth_tier="read")
    router.add("GET", "/api/inbox", _route_inbox_list, auth_tier="read")
    router.add("POST", "/api/inbox/ack", _route_inbox_ack, auth_tier="approver")
    router.add("POST", "/api/steer/resume", handle_steer_resume, auth_tier="approver")


__all__ = [
    "collect_pending_gates", "handle_steer_resume", "read_metering_summary",
    "read_okf_counts", "register_routes", "scan_drift_dict", "summarize_budget_entries",
]
