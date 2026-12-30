"""Agent execution trace builders and `/api/agents/trace` route handler (Layer 5)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from decimal import Decimal
from typing import Any

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import KernelDatabase, db_to_decimal
from raildeck.surfaces.hub.projection import resolve_latest_run_id
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, json_response
from raildeck.surfaces.hub.routes.sandbox import load_task_sandbox_executions
from raildeck.surfaces.hub.ui.stage_meta import resolve_stage_info

_NO_STORE = {"Cache-Control": "no-store"}


def honest_cost(priced: Decimal | None, has_unpriced: bool) -> str:
    """Format an honest cost display string distinguishing unpriced entries."""
    if priced is None:
        return "unpriced"
    return f"${priced:.4f} (+unpriced)" if has_unpriced else f"${priced:.4f}"


def resolve_target_run(db: KernelDatabase, requested: str | None) -> tuple[str | None, bool]:
    """Resolve requested or latest persisted run_id, returning `(run_id, is_missing)`."""
    if requested and requested.strip():
        rid = requested.strip()
        return (rid, db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (rid,)) is None)
    return resolve_latest_run_id(db), False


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
        unp, priced = (unp + 1, priced) if c is None else (unp, c if priced is None else priced + c)
        in_t, out_t = in_t + int(row["input_tokens"]), out_t + int(row["output_tokens"])
        ex_ms, wt_ms = ex_ms + int(row["agent_exec_ms"]), wt_ms + int(row["human_wait_ms"])
    return {
        "priced_cost_usd": None if priced is None else str(priced),
        "cost_display": honest_cost(priced, unp > 0), "has_unpriced": unp > 0,
        "unpriced_entries": unp, "input_tokens": in_t, "output_tokens": out_t,
        "total_tokens": in_t + out_t, "agent_exec_ms": ex_ms, "human_wait_ms": wt_ms,
        "entry_count": len(rows),
    }


def _load_task_evidence(
    db: KernelDatabase, run_id: str
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    rows = db.query_all(
        "SELECT evidence_id, sha256_hex, byte_length, kind, metadata_json, created_at "
        "FROM evidence_index WHERE run_id = ? ORDER BY created_at DESC LIMIT 200", (run_id,),
    )
    by_task: dict[str, list[dict[str, Any]]] = {}
    run_ev: list[dict[str, Any]] = []
    for row in rows:
        meta: Any = {}
        with contextlib.suppress(ValueError):
            meta = json.loads(str(row["metadata_json"]))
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
        "WHERE run_id = ? AND task_id = ? ORDER BY seq DESC LIMIT 15", (rid, tid),
    )
    events: list[dict[str, Any]] = []
    for ev in reversed(evt_rows):
        pl: Any = {}
        with contextlib.suppress(ValueError):
            pl = json.loads(str(ev["payload_json"]))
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
    whispers = [
        {
            "message_id": str(m["message_id"]), "sender": str(m["sender"]),
            "recipient": str(m["recipient"]), "direction": str(m["direction"]),
            "kind": str(m["kind"]), "body": redactor.redact(str(m["body"])),
            "created_at": str(m["created_at"]), "acked_at": m["acked_at"],
        }
        for m in msg_rows
    ]
    return events, whispers


def _build_trace_item(
    db: KernelDatabase, tr: sqlite3.Row,
    ev_by_task: dict[str, list[dict[str, Any]]],
    sb_by_task: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    tid, rid = str(tr["task_id"]), str(tr["run_id"])
    redactor = SecretRedactor()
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
        "sandbox_executions": sb_by_task.get(tid, []),
    }


def _summarize_trace(items: list[dict[str, Any]]) -> dict[str, Any]:
    priced: Decimal | None = None
    unp = in_t = out_t = ex_ms = wt_ms = att_n = 0
    verdicts: dict[str, int] = {}
    for it in items:
        att_n += int(it["attempt_count"])
        for a in it["attempts"]:
            if isinstance(a.get("verdict"), str) and a["verdict"]:
                verdicts[a["verdict"]] = verdicts.get(a["verdict"], 0) + 1
        b = it["budget"]
        if b["priced_cost_usd"] is not None:
            val = Decimal(str(b["priced_cost_usd"]))
            priced = val if priced is None else priced + val
        unp += int(b["unpriced_entries"])
        in_t, out_t = in_t + int(b["input_tokens"]), out_t + int(b["output_tokens"])
        ex_ms, wt_ms = ex_ms + int(b["agent_exec_ms"]), wt_ms + int(b["human_wait_ms"])
    return {
        "task_count": len(items), "attempt_count": att_n, "total_input_tokens": in_t,
        "total_output_tokens": out_t, "total_tokens": in_t + out_t,
        "priced_cost_usd": None if priced is None else str(priced), "unpriced_entries": unp,
        "cost_display": honest_cost(priced, unp > 0), "agent_exec_ms": ex_ms,
        "human_wait_ms": wt_ms, "verdict_counts": verdicts,
    }


def _route_agents_trace(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = resolve_target_run(hub.db, req.query_one("run_id"))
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
    sb_by_task = load_task_sandbox_executions(hub, run_id)
    agents = [
        _build_trace_item(hub.db, r, ev_by_task, sb_by_task)
        for r in hub.db.query_all(sql, tuple(params))
    ]
    return json_response({
        "run_id": run_id, "filters": {"stage": st_f, "role": rl_f},
        "summary": _summarize_trace(agents), "agents": agents, "run_evidence": run_ev,
    }, headers=_NO_STORE)
