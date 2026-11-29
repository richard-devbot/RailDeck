"""Auto-discovered Hub live metrics & agent execution trace APIs (Layer 5)."""

from __future__ import annotations

import json
import sqlite3
from decimal import Decimal
from pathlib import Path
from typing import Any

from raildeck.contracts import Approval
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import KernelDatabase, db_to_decimal
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import RunNotFoundError, TaskStore
from raildeck.surfaces.hub.projection import load_attestations, resolve_latest_run_id
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.ui.stage_meta import resolve_stage_info, stage_to_dict

_NO_STORE = {"Cache-Control": "no-store"}
_STATES = (
    "succeeded", "running", "leased", "validating",
    "input_required", "failed", "queued", "cancelled",
)
_SOD_G2, _SOD_G3 = frozenset({"G2", "G2_REVIEW"}), frozenset({"G3", "G3_RELEASE"})


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _safe_scalar(db: KernelDatabase, sql: str, params: tuple[Any, ...] = ()) -> int:
    try:
        row = db.query_one(sql, params)
    except sqlite3.OperationalError:
        return 0
    return 0 if row is None or row[0] is None else int(row[0])


def _honest_cost(priced: Decimal | None, has_unpriced: bool) -> str:
    return "unpriced" if priced is None else (f"${priced:.4f} (+unpriced)" if has_unpriced else f"${priced:.4f}")  # noqa: E501


def _resolve_target_run(db: KernelDatabase, requested: str | None) -> tuple[str | None, bool]:
    if requested and requested.strip():
        rid = requested.strip()
        return (rid, db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (rid,)) is None)
    return resolve_latest_run_id(db), False


def _has_sod_conflict(approvals: list[Approval]) -> bool:
    by_p: dict[str, set[str]] = {}
    for a in approvals:
        if a.decision == "approved":
            by_p.setdefault(a.principal_id, set()).add(a.gate_id)
    return any(bool(g & _SOD_G2) and bool(g & _SOD_G3) for g in by_p.values())


def _route_runs(hub: Any, _req: HttpRequest) -> HttpResponse:
    rows = hub.db.query_all(
        "SELECT run_id, stage, state, autonomy_level, isolation_tier, revision, "
        "spec_digest, created_at, updated_at FROM runs ORDER BY updated_at DESC, rowid DESC "
        "LIMIT 100"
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
            "persona": si.persona, "state": str(r["state"]),
            "autonomy_level": str(r["autonomy_level"]), "isolation_tier": str(r["isolation_tier"]),
            "revision": int(r["revision"]), "spec_digest": str(r["spec_digest"]),
            "created_at": str(r["created_at"]), "updated_at": str(r["updated_at"]),
            "task_counts": {**cnt, "total": tot},
            "completion_pct": round((cnt["succeeded"] / tot) * 100.0, 1) if tot else 0.0,
        })
    latest = items[0]["run_id"] if items else None
    return json_response({"count": len(items), "latest_run_id": latest, "runs": items}, headers=_NO_STORE)  # noqa: E501


def _attempt_dict(row: sqlite3.Row) -> dict[str, Any]:
    cost = db_to_decimal(row["cost_usd"])
    in_t, out_t = int(row["input_tokens"]), int(row["output_tokens"])
    return {
        "attempt_id": str(row["attempt_id"]), "fencing_epoch": int(row["fencing_epoch"]),
        "infra_retry_count": int(row["infra_retry_count"]),
        "content_attempt_count": int(row["content_attempt_count"]),
        "agent_exec_ms": int(row["agent_exec_ms"]), "human_wait_ms": int(row["human_wait_ms"]),
        "input_tokens": in_t, "output_tokens": out_t, "total_tokens": in_t + out_t,
        "cost_usd": None if cost is None else str(cost),
        "cost_display": "unpriced" if cost is None else f"${cost:.4f}",
        "verdict": None if row["verdict"] is None else str(row["verdict"]),
        "failure_signature": row["failure_signature"],
        "started_at": str(row["started_at"]), "finished_at": row["finished_at"],
    }


def _agg_budget(rows: list[sqlite3.Row]) -> dict[str, Any]:
    priced: Decimal | None = None
    unp = in_t = out_t = ex_ms = wt_ms = 0
    for row in rows:
        c = db_to_decimal(row["cost_usd"])
        if c is None:
            unp += 1
        else:
            priced = c if priced is None else priced + c
        in_t, out_t = in_t + int(row["input_tokens"]), out_t + int(row["output_tokens"])
        ex_ms, wt_ms = ex_ms + int(row["agent_exec_ms"]), wt_ms + int(row["human_wait_ms"])
    return {
        "priced_cost_usd": None if priced is None else str(priced),
        "cost_display": _honest_cost(priced, unp > 0), "has_unpriced": unp > 0,
        "unpriced_entries": unp, "input_tokens": in_t, "output_tokens": out_t,
        "total_tokens": in_t + out_t, "agent_exec_ms": ex_ms, "human_wait_ms": wt_ms,
        "entry_count": len(rows),
    }


def _load_task_evidence(
    db: KernelDatabase, run_id: str
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    rows = db.query_all(
        "SELECT evidence_id, sha256_hex, byte_length, kind, metadata_json, created_at "
        "FROM evidence_index WHERE run_id = ? ORDER BY created_at DESC LIMIT 200",
        (run_id,),
    )
    by_task: dict[str, list[dict[str, Any]]] = {}
    run_ev: list[dict[str, Any]] = []
    for row in rows:
        try:
            meta = json.loads(str(row["metadata_json"]))
        except ValueError:
            meta = {}
        entry = {
            "evidence_id": str(row["evidence_id"]), "sha256_hex": str(row["sha256_hex"]),
            "byte_length": int(row["byte_length"]), "kind": str(row["kind"]),
            "created_at": str(row["created_at"]),
        }
        tid = meta.get("task_id") if isinstance(meta, dict) else None
        (by_task.setdefault(tid, []) if isinstance(tid, str) and tid else run_ev).append(entry)
    return by_task, run_ev


def _task_events_and_whispers(
    db: KernelDatabase, rid: str, tid: str, redactor: SecretRedactor
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    evt_rows = db.query_all(
        "SELECT seq, event_id, event_type, actor, payload_json, occurred_at FROM outbox "
        "WHERE run_id = ? AND task_id = ? ORDER BY seq DESC LIMIT 15",
        (rid, tid),
    )
    events: list[dict[str, Any]] = []
    for ev in reversed(evt_rows):
        try:
            pl = json.loads(str(ev["payload_json"]))
        except ValueError:
            pl = {}
        clean_pl, _ = redactor.redact_data(pl)
        events.append({
            "seq": int(ev["seq"]), "event_id": str(ev["event_id"]),
            "event_type": str(ev["event_type"]), "actor": str(ev["actor"]),
            "payload": clean_pl, "occurred_at": str(ev["occurred_at"]),
        })
    msg_rows = db.query_all(
        "SELECT message_id, sender, recipient, direction, kind, body, created_at, acked_at "
        "FROM inbox WHERE run_id=? AND (recipient=? OR sender=?) ORDER BY created_at ASC LIMIT 20",
        (rid, tid, tid),
    )
    whispers = [{
        "message_id": str(m["message_id"]), "sender": str(m["sender"]),
        "recipient": str(m["recipient"]), "direction": str(m["direction"]),
        "kind": str(m["kind"]), "body": redactor.redact(str(m["body"])),
        "created_at": str(m["created_at"]), "acked_at": m["acked_at"],
    } for m in msg_rows]
    return events, whispers


def _build_trace_item(
    db: KernelDatabase, tr: sqlite3.Row,
    ev_by_task: dict[str, list[dict[str, Any]]], redactor: SecretRedactor,
) -> dict[str, Any]:
    tid, rid = str(tr["task_id"]), str(tr["run_id"])
    atts = [_attempt_dict(a) for a in db.query_all(
        "SELECT * FROM attempts WHERE task_id = ? ORDER BY started_at ASC, rowid ASC", (tid,)
    )]
    buds = db.query_all("SELECT * FROM budget_entries WHERE run_id=? AND task_id=?", (rid, tid))
    events, whispers = _task_events_and_whispers(db, rid, tid, redactor)
    si = resolve_stage_info(str(tr["stage"]), str(tr["role"]))
    return {
        "task_id": tid, "run_id": rid, "stage": str(tr["stage"]), "stage_title": si.title,
        "persona": si.persona, "mission_id": si.mission_id, "role": str(tr["role"]),
        "title": str(tr["title"]), "state": str(tr["state"]),
        "depends_on": json.loads(str(tr["depends_on_json"])), "lease_owner": tr["lease_owner"],
        "fencing_epoch": int(tr["fencing_epoch"]), "revision": int(tr["revision"]),
        "max_content_attempts": int(tr["max_content_attempts"]),
        "max_infra_retries": int(tr["max_infra_retries"]), "created_at": str(tr["created_at"]),
        "updated_at": str(tr["updated_at"]), "attempts": atts, "attempt_count": len(atts),
        "latest_verdict": atts[-1]["verdict"] if atts else None, "budget": _agg_budget(buds),
        "outbox_events": events, "whispers": whispers, "evidence": ev_by_task.get(tid, []),
    }


def _summarize_trace(items: list[dict[str, Any]]) -> dict[str, Any]:
    priced: Decimal | None = None
    unp = in_t = out_t = ex_ms = wt_ms = att_n = 0
    verdicts: dict[str, int] = {}
    for it in items:
        att_n += int(it["attempt_count"])
        for a in it["attempts"]:
            v = a.get("verdict")
            if isinstance(v, str) and v:
                verdicts[v] = verdicts.get(v, 0) + 1
        b = it["budget"]
        if b["priced_cost_usd"] is not None:
            val = Decimal(str(b["priced_cost_usd"]))
            priced = val if priced is None else priced + val
        unp, in_t, out_t = unp + int(b["unpriced_entries"]), in_t + int(b["input_tokens"]), out_t + int(b["output_tokens"])  # noqa: E501
        ex_ms, wt_ms = ex_ms + int(b["agent_exec_ms"]), wt_ms + int(b["human_wait_ms"])
    return {
        "task_count": len(items), "attempt_count": att_n, "total_input_tokens": in_t,
        "total_output_tokens": out_t, "total_tokens": in_t + out_t,
        "priced_cost_usd": None if priced is None else str(priced), "unpriced_entries": unp,
        "cost_display": _honest_cost(priced, unp > 0), "agent_exec_ms": ex_ms,
        "human_wait_ms": wt_ms, "verdict_counts": verdicts,
    }


def _route_agents_trace(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_target_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    st_f = (req.query_one("stage") or "").strip() or None
    rl_f = (req.query_one("role") or "").strip() or None
    if run_id is None:
        return json_response({
            "run_id": None, "filters": {"stage": st_f, "role": rl_f},
            "summary": _summarize_trace([]), "agents": [], "run_evidence": [],
        }, headers=_NO_STORE)
    clauses, params = ["run_id = ?"], [run_id]
    if st_f:
        clauses.append("stage = ?")
        params.append(st_f)
    if rl_f:
        clauses.append("role = ?")
        params.append(rl_f)
    sql = f"SELECT * FROM tasks WHERE {' AND '.join(clauses)} ORDER BY created_at ASC, task_id ASC"
    ev_by_task, run_ev = _load_task_evidence(hub.db, run_id)
    redactor = SecretRedactor()
    agents = [_build_trace_item(hub.db, r, ev_by_task, redactor) for r in hub.db.query_all(sql, tuple(params))]  # noqa: E501
    return json_response({
        "run_id": run_id, "filters": {"stage": st_f, "role": rl_f},
        "summary": _summarize_trace(agents), "agents": agents, "run_evidence": run_ev,
    }, headers=_NO_STORE)


def _okf_counts(hub: Any) -> tuple[int, int]:
    okf_path = _state_dir(hub) / "okf.sqlite3"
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


def _pending_gates(db: KernelDatabase, run_id: str) -> list[str]:
    events = OutboxStore(db).list_events(run_id, after_seq=0, limit=5_000)
    resolved = {a.gate_id for a in ApprovalStore(db).list_approvals(run_id)}
    pending: list[str] = []
    for ev in events:
        gate = ev.payload.get("gate_id")
        if not isinstance(gate, str) or not gate:
            continue
        if ev.event_type == "approval.input_required" and gate not in resolved and gate not in pending:  # noqa: E501
            pending.append(gate)
        elif ev.event_type == "approval.recorded" and gate in pending:
            pending.remove(gate)
    return pending


def _scan_drift(hub: Any, run_id: str) -> tuple[int, bool]:
    ev_dir = _state_dir(hub) / "evidence"
    if not ev_dir.is_dir():
        failed = _safe_scalar(hub.db, "SELECT COUNT(*) FROM tasks WHERE run_id=? AND state='failed'", (run_id,))  # noqa: E501
        return failed, failed == 0
    try:
        rep = TraceabilityDriftScanner(hub.db, EvidenceStore(ev_dir, db=hub.db)).scan(run_id)
        return len(rep.findings), rep.clean
    except (RunNotFoundError, sqlite3.OperationalError, OSError):
        return 0, True


def _empty_overview(atts: int, verified: int, okf_c: tuple[int, int]) -> dict[str, Any]:
    return {
        "run_id": None,
        "pipeline": {**{s: 0 for s in _STATES}, "total": 0, "completion_pct": 0.0, "current_stage": "00-environment"},  # noqa: E501
        "tokens_and_cost": {
            "input_tokens": 0, "output_tokens": 0, "total_tokens": 0, "priced_cost_usd": None,
            "cost_display": "unpriced", "has_unpriced": False, "unpriced_entries": 0,
            "agent_exec_ms": 0, "human_wait_ms": 0,
        },
        "governance": {
            "total_approvals": 0, "approved_count": 0, "rejected_count": 0, "pending_gates": [],
            "pending_gates_count": 0, "open_decisions": 0, "open_blocking_decisions": 0,
            "sod_clean": True,
        },
        "trust": {
            "evidence_count": 0, "attestation_count": atts, "verified_attestations": verified,
            "drift_findings_count": 0, "drift_clean": True,
            "okf_advisory_entries": okf_c[0], "crystallized_rules_count": okf_c[1],
        },
        "ops": {
            "workspace_comments_count": 0, "metering_events_count": 0,
            "outbox_seq_head": 0, "unread_whispers": 0,
        },
    }


def _route_metrics_overview(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_target_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    atts = load_attestations(hub.workspace_root)
    verified = sum(1 for a in atts if a.get("verified") or a.get("ok"))
    okf_n, cryst_n = _okf_counts(hub)
    if run_id is None:
        return json_response(_empty_overview(len(atts), verified, (okf_n, cryst_n)), headers=_NO_STORE)  # noqa: E501
    run, cnt = TaskStore(hub.db).get_run(run_id), {s: 0 for s in _STATES}
    for r in hub.db.query_all("SELECT state, COUNT(*) AS n FROM tasks WHERE run_id=? GROUP BY state", (run_id,)):  # noqa: E501
        cnt[str(r["state"])] = int(r["n"])
    tot, bsum, apps = sum(cnt.values()), BudgetLedger(hub.db).summarize(run_id), ApprovalStore(hub.db).list_approvals(run_id)  # noqa: E501
    pend, (drift_n, drift_ok), si = _pending_gates(hub.db, run_id), _scan_drift(hub, run_id), resolve_stage_info(run.stage)  # noqa: E501
    q = _safe_scalar
    return json_response({
        "run_id": run.run_id, "run_state": run.state.value,
        "autonomy_level": run.autonomy_level.value, "isolation_tier": run.isolation_tier.value,
        "revision": run.revision, "stage_meta": stage_to_dict(si),
        "pipeline": {
            **cnt, "total": tot, "current_stage": run.stage, "current_stage_title": si.title,
            "current_persona": si.persona,
            "completion_pct": round((cnt["succeeded"] / tot) * 100.0, 1) if tot else 0.0,
        },
        "tokens_and_cost": {
            "input_tokens": bsum.total_input_tokens, "output_tokens": bsum.total_output_tokens,
            "total_tokens": bsum.total_tokens, "cost_display": bsum.cost_display,
            "priced_cost_usd": None if bsum.total_cost_usd is None else str(bsum.total_cost_usd),
            "has_unpriced": bsum.has_unpriced,
            "unpriced_entries": q(hub.db, "SELECT COUNT(*) FROM budget_entries WHERE run_id=? AND cost_usd IS NULL", (run_id,)),  # noqa: E501
            "agent_exec_ms": bsum.agent_exec_ms, "human_wait_ms": bsum.human_wait_ms,
            "infra_retry_count": bsum.infra_retry_count,
            "content_attempt_count": bsum.content_attempt_count,
        },
        "governance": {
            "total_approvals": len(apps), "pending_gates": pend, "pending_gates_count": len(pend),
            "approved_count": sum(1 for a in apps if a.decision == "approved"),
            "rejected_count": sum(1 for a in apps if a.decision == "rejected"),
            "open_decisions": q(hub.db, "SELECT COUNT(*) FROM decision_questions WHERE run_id=? AND answer IS NULL", (run_id,)),  # noqa: E501
            "open_blocking_decisions": q(hub.db, "SELECT COUNT(*) FROM decision_questions WHERE run_id=? AND answer IS NULL AND blocking=1", (run_id,)),  # noqa: E501
            "sod_clean": not _has_sod_conflict(apps),
        },
        "trust": {
            "evidence_count": q(hub.db, "SELECT COUNT(*) FROM evidence_index WHERE run_id=?", (run_id,)),  # noqa: E501
            "attestation_count": len(atts), "verified_attestations": verified,
            "drift_findings_count": drift_n, "drift_clean": drift_ok,
            "okf_advisory_entries": okf_n, "crystallized_rules_count": cryst_n,
        },
        "ops": {
            "workspace_comments_count": q(hub.db, "SELECT COUNT(*) FROM workspace_comments WHERE run_id=?", (run_id,)),  # noqa: E501
            "metering_events_count": q(hub.db, "SELECT COUNT(*) FROM metering_events WHERE run_id=?", (run_id,)),  # noqa: E501
            "outbox_seq_head": OutboxStore(hub.db).latest_seq(run_id),
            "unread_whispers": q(hub.db, "SELECT COUNT(*) FROM inbox WHERE run_id=? AND direction='manager_to_agent' AND acked_at IS NULL", (run_id,)),  # noqa: E501
        },
    }, headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register live runs, agent execution trace, and executive overview metrics routes."""
    router.add("GET", "/api/runs", _route_runs, auth_tier="read")
    router.add("GET", "/api/agents/trace", _route_agents_trace, auth_tier="read")
    router.add("GET", "/api/metrics/overview", _route_metrics_overview, auth_tier="read")


__all__ = ["register_routes"]
