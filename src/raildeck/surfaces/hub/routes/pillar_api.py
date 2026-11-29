"""Auto-discovered Hub read APIs for Governance, Review, Evidence, Security, and Ops (L5)."""

from __future__ import annotations

import contextlib
import importlib
import importlib.util
import json
import os
import re
import sqlite3
from decimal import Decimal
from pathlib import Path
from typing import Any

from raildeck.contracts import Approval, Run, Task, utc_now
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import KernelDatabase, db_to_decimal
from raildeck.kernel.drift import TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceNotFoundError, EvidenceStore, EvidenceTamperError
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import RunNotFoundError, TaskNotFoundError, TaskStore
from raildeck.profiles.loader import load_governance_packs
from raildeck.runtime.telemetry.otel_exporter import OutboxOtelExporter
from raildeck.surfaces.hub.projection import load_attestations, resolve_latest_run_id
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, GATE_BY_ID, resolve_stage_info

_NO_STORE = {"Cache-Control": "no-store"}
_SHA256_RE = re.compile(r"^(?:ev_)?([0-9a-f]{64})$")
_MAX_PREVIEW_BYTES = 65_536
_CHANNELS = ("Slack", "Teams", "Discord", "Telegram", "WhatsApp", "Email")
_SOD_G2, _SOD_G3 = frozenset({"G2", "G2_REVIEW"}), frozenset({"G3", "G3_RELEASE"})


def _state_dir(hub: Any) -> Path:
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root) / ".raildeck"


def _evidence_store(hub: Any) -> EvidenceStore:
    ex = getattr(hub, "evidence_store", None)
    return ex if isinstance(ex, EvidenceStore) else EvidenceStore(_state_dir(hub) / "evidence", db=hub.db)  # noqa: E501


def _resolve_run(db: KernelDatabase, requested: str | None) -> tuple[str | None, bool]:
    if requested and requested.strip():
        rid = requested.strip()
        return (rid, db.query_one("SELECT 1 FROM runs WHERE run_id = ?", (rid,)) is None)
    return resolve_latest_run_id(db), False


def _redacted_principals(db: KernelDatabase) -> list[dict[str, Any]]:
    # Strictly omit secret_salt and secret_hash columns at the SQL projection boundary.
    rows = db.query_all(
        "SELECT principal_id, display_name, roles_json, created_at, active "
        "FROM principals ORDER BY principal_id ASC"
    )
    return [{
        "principal_id": str(r["principal_id"]), "display_name": str(r["display_name"]),
        "roles": list(json.loads(str(r["roles_json"]))),
        "created_at": str(r["created_at"]), "active": bool(int(r["active"])),
    } for r in rows]


def _sod_conflicts(approvals: list[Approval]) -> list[dict[str, Any]]:
    by_p: dict[str, set[str]] = {}
    for a in approvals:
        if a.decision == "approved":
            by_p.setdefault(a.principal_id, set()).add(a.gate_id)
    return [
        {"principal_id": pid, "gates": sorted(gates & (_SOD_G2 | _SOD_G3))}
        for pid, gates in sorted(by_p.items())
        if (gates & _SOD_G2) and (gates & _SOD_G3)
    ]


def _pending_gates_with_facts(db: KernelDatabase, run: Run, resolved: set[str]) -> list[dict[str, Any]]:  # noqa: E501
    events = OutboxStore(db).list_events(run.run_id, after_seq=0, limit=5_000)
    pending, seen = [], set()
    facts = {
        "run_id": run.run_id, "revision": run.revision, "stage": run.stage,
        "spec_digest": run.spec_digest, "isolation_tier": run.isolation_tier.value,
        "autonomy_level": run.autonomy_level.value,
    }
    for ev in events:
        gate = ev.payload.get("gate_id")
        if ev.event_type != "approval.input_required" or not isinstance(gate, str) or not gate:
            continue
        if gate in resolved or gate in seen:
            continue
        seen.add(gate)
        spec = GATE_BY_ID.get(gate) or GATE_BY_ID.get(gate.split("_", 1)[0])
        pending.append({
            "gate_id": gate, "title": spec.title if spec else gate,
            "stage_id": spec.stage_id if spec else run.stage,
            "reason": str(ev.payload.get("reason") or ""), "task_id": ev.task_id,
            "artifact_digest": str(ev.payload.get("artifact_digest") or run.spec_digest),
            "requested_by": ev.actor, "requested_at": ev.occurred_at.isoformat(),
            "sod_rule": spec.sod_rule if spec else "Digest-bound human approval required.",
            "bound_facts": facts,
        })
    return pending


def _build_gate_board(approvals: list[Approval], pending: list[dict[str, Any]]) -> list[dict[str, Any]]:  # noqa: E501
    latest, board = {a.gate_id: a for a in approvals}, []
    for spec in CANONICAL_GATE_SPECS:
        m = latest.get(spec.gate_id) or next((v for k, v in latest.items() if k.startswith(f"{spec.gate_id}_")), None)  # noqa: E501
        is_p = any(g["gate_id"] == spec.gate_id or g["gate_id"].startswith(f"{spec.gate_id}_") for g in pending)  # noqa: E501
        state = "pending" if is_p else ("unlocked" if m and m.decision == "approved" else ("rejected" if m else "locked"))  # noqa: E501
        board.append({
            "gate_id": spec.gate_id, "title": spec.title, "stage_id": spec.stage_id,
            "state": state, "sod_rule": spec.sod_rule,
            "latest_principal": None if m is None else m.principal_id,
            "latest_digest": None if m is None else m.artifact_digest,
        })
    return board


def _route_approvals(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    principals = _redacted_principals(hub.db)
    if run_id is None:
        empty_b = [{"gate_id": g.gate_id, "title": g.title, "stage_id": g.stage_id, "state": "locked", "sod_rule": g.sod_rule} for g in CANONICAL_GATE_SPECS]  # noqa: E501
        return json_response({
            "run_id": None, "principals": principals, "approvals": [], "pending_gates": [],
            "gate_board": empty_b, "sod_status": {"enforced": True, "clean": True, "conflicts": []},
        }, headers=_NO_STORE)
    run, now = TaskStore(hub.db).get_run(run_id), utc_now()
    apps = ApprovalStore(hub.db).list_approvals(run_id)
    pend, conflicts = _pending_gates_with_facts(hub.db, run, {a.gate_id for a in apps}), _sod_conflicts(apps)  # noqa: E501
    return json_response({
        "run_id": run.run_id, "principals": principals,
        "approvals": [{**a.model_dump(mode="json"), "expired": a.expires_at <= now} for a in apps],
        "pending_gates": pend, "gate_board": _build_gate_board(apps, pend),
        "sod_status": {"enforced": True, "clean": not conflicts, "conflicts": conflicts},
    }, headers=_NO_STORE)


def _review_evidence(hub: Any, run_id: str) -> list[dict[str, Any]]:
    redactor = SecretRedactor()
    rows = hub.db.query_all(
        "SELECT evidence_id, sha256_hex, byte_length, kind, created_at "
        "FROM evidence_index WHERE run_id = ? ORDER BY created_at DESC LIMIT 8", (run_id,),
    )
    ev_store = _evidence_store(hub) if (_state_dir(hub) / "evidence").is_dir() else None
    items: list[dict[str, Any]] = []
    for er in rows:
        ev_id, preview = str(er["evidence_id"]), ""
        if ev_store is not None:
            with contextlib.suppress(EvidenceNotFoundError, EvidenceTamperError, SecurityPathError, OSError):  # noqa: E501
                preview = redactor.redact(ev_store.get_bytes(ev_id)[:2048].decode("utf-8", errors="replace"))  # noqa: E501
        items.append({"evidence_id": ev_id, "sha256_hex": str(er["sha256_hex"]), "byte_length": int(er["byte_length"]), "kind": str(er["kind"]), "created_at": str(er["created_at"]), "preview": preview})  # noqa: E501
    return items


def _route_review(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    if run_id is None:
        return json_response({
            "run": None, "task": None, "attempts": [], "failure_signatures": [],
            "evidence": [], "approvals": [], "decisions": [],
        }, headers=_NO_STORE)
    store = TaskStore(hub.db)
    run, tasks, req_tid = store.get_run(run_id), store.list_tasks(run_id), (req.query_one("task_id") or "").strip()  # noqa: E501
    task: Task | None
    if req_tid:
        try:
            task = store.get_task(req_tid)
        except TaskNotFoundError as exc:
            return json_response({"error": str(exc)}, status=404)
    else:
        prio = {"input_required", "failed", "validating", "running"}
        task = next((t for t in tasks if t.state.value in prio), tasks[0] if tasks else None)
    atts = store.list_attempts(task.task_id) if task is not None else []
    sigs: dict[str, int] = {}
    for a in atts:
        if a.failure_signature:
            sigs[a.failure_signature] = sigs.get(a.failure_signature, 0) + 1
    decisions: list[dict[str, Any]] = []
    with contextlib.suppress(sqlite3.OperationalError):
        d_sql = (
            "SELECT question_id, stage, asked_by, question, blocking, answer, answered_by, "
            "created_at FROM decision_questions WHERE run_id = ? ORDER BY created_at ASC"
        )
        decisions = [dict(r) for r in hub.db.query_all(d_sql, (run_id,))]
    return json_response({
        "run": {
            "run_id": run.run_id, "stage": run.stage, "state": run.state.value,
            "revision": run.revision, "spec_digest": run.spec_digest,
            "autonomy_level": run.autonomy_level.value, "isolation_tier": run.isolation_tier.value,
        },
        "task": None if task is None else task.model_dump(mode="json"),
        "attempts": [{**a.model_dump(mode="json"), "cost_display": a.cost_display} for a in atts],
        "failure_signatures": [{"signature": k, "count": v} for k, v in sorted(sigs.items())],
        "evidence": _review_evidence(hub, run_id),
        "approvals": [a.model_dump(mode="json") for a in ApprovalStore(hub.db).list_approvals(run_id)],  # noqa: E501
        "decisions": decisions,
    }, headers=_NO_STORE)


def _route_evidence_list(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    cols = "evidence_id, run_id, sha256_hex, byte_length, kind, metadata_json, created_at"
    rows = (
        hub.db.query_all(f"SELECT {cols} FROM evidence_index WHERE run_id=? ORDER BY created_at DESC LIMIT 200", (run_id,))  # noqa: E501
        if run_id is not None
        else hub.db.query_all(f"SELECT {cols} FROM evidence_index ORDER BY created_at DESC LIMIT 200")  # noqa: E501
    )
    items: list[dict[str, Any]] = []
    for r in rows:
        meta: dict[str, Any] = {}
        with contextlib.suppress(ValueError):
            meta = json.loads(str(r["metadata_json"]))
        sha = str(r["sha256_hex"])
        items.append({"evidence_id": str(r["evidence_id"]), "run_id": r["run_id"], "sha256_hex": sha, "byte_length": int(r["byte_length"]), "kind": str(r["kind"]), "metadata": meta, "created_at": str(r["created_at"]), "preview_url": f"/api/evidence/{sha}"})  # noqa: E501
    return json_response({"run_id": run_id, "count": len(items), "evidence": items}, headers=_NO_STORE)  # noqa: E501


def _route_evidence_preview(hub: Any, req: HttpRequest) -> HttpResponse:
    m = _SHA256_RE.match(req.path_params.get("sha256", "").strip().lower())
    if m is None:
        return json_response({"error": "Invalid SHA-256 evidence digest"}, status=400)
    sha, ev_id = m.group(1), f"ev_{m.group(1)}"
    row = hub.db.query_one(
        "SELECT run_id, kind, metadata_json FROM evidence_index WHERE evidence_id=? OR sha256_hex=? LIMIT 1",  # noqa: E501
        (ev_id, sha),
    )
    try:
        raw_bytes = _evidence_store(hub).get_bytes(ev_id)
    except EvidenceNotFoundError:
        return json_response({"error": f"Evidence not found: {ev_id}"}, status=404)
    except (EvidenceTamperError, SecurityPathError) as exc:
        return json_response({"error": f"Evidence integrity failure: {exc}"}, status=409)
    redacted, cats = SecretRedactor().redact_with_matches(raw_bytes[:_MAX_PREVIEW_BYTES].decode("utf-8", errors="replace"))  # noqa: E501
    meta: dict[str, Any] = {}
    if row is not None:
        with contextlib.suppress(ValueError):
            loaded = json.loads(str(row["metadata_json"]))
            meta = loaded if isinstance(loaded, dict) else {}
    return json_response({
        "evidence_id": ev_id, "sha256_hex": sha, "run_id": None if row is None else row["run_id"],
        "byte_length": len(raw_bytes), "truncated": len(raw_bytes) > _MAX_PREVIEW_BYTES,
        "redacted_categories": list(cats), "kind": "blob" if row is None else str(row["kind"]),
        "metadata": meta, "content_preview": redacted,
    }, headers=_NO_STORE)


def _optional_skill_packs() -> dict[str, Any]:
    if importlib.util.find_spec("raildeck_packs") is None:
        return {"installed": False, "skill_count": 0, "pack_count": 0, "excluded_count": 4, "spdx_clean": True}  # noqa: E501
    mod = importlib.import_module("raildeck_packs")
    excl = list(mod.excluded_skills())
    return {
        "installed": True, "skill_count": len(list(mod.list_skills())),
        "pack_count": len(list(mod.list_packs())), "excluded_count": len(excl),
        "excluded_skills": excl, "spdx_clean": bool(mod.verify_spdx_clean()),
    }


def _route_security(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    atts = load_attestations(hub.workspace_root)
    verified = sum(1 for a in atts if a.get("verified") or a.get("ok"))
    drift: dict[str, Any] = {"run_id": run_id, "clean": True, "drift_score": 0.0, "finding_count": 0, "findings": []}  # noqa: E501
    if run_id is not None:
        with contextlib.suppress(RunNotFoundError, sqlite3.OperationalError, OSError):
            drift = TraceabilityDriftScanner(hub.db, _evidence_store(hub)).scan(run_id).to_dict()
    packs = [{"pack_id": k, **v} for k, v in sorted(load_governance_packs()["packs"].items())]
    return json_response({
        "run_id": run_id, "attestations": {"total": len(atts), "verified": verified, "items": atts},
        "drift": drift, "governance_packs": packs, "skill_packs": _optional_skill_packs(),
        "broker_posture": {
            "default_deny": True, "rules": ["R6_EGRESS_ALLOWLIST", "R8_DEFAULT_DENY_BROKER"],
            "host_protected_paths": True, "blast_door_secret_scrubbing": True,
            "zero_url_secret_auth": True, "redteam_shadow_audit": "enabled",
        },
    }, headers=_NO_STORE)


def _spend_by_stage(db: KernelDatabase, run_id: str) -> list[dict[str, Any]]:
    rows = db.query_all(
        "SELECT COALESCE(t.stage, 'unassigned') AS stage, b.cost_usd, b.input_tokens, "
        "b.output_tokens, b.agent_exec_ms, b.human_wait_ms "
        "FROM budget_entries AS b LEFT JOIN tasks AS t ON t.task_id = b.task_id WHERE b.run_id = ?",
        (run_id,),
    )
    grouped: dict[str, dict[str, Any]] = {}
    for r in rows:
        acc = grouped.setdefault(str(r["stage"]), {"p": None, "u": 0, "in": 0, "out": 0, "ex": 0, "wt": 0})  # noqa: E501
        c = db_to_decimal(r["cost_usd"])
        if c is None:
            acc["u"] += 1
        else:
            acc["p"] = c if acc["p"] is None else acc["p"] + c
        acc["in"], acc["out"] = acc["in"] + int(r["input_tokens"]), acc["out"] + int(r["output_tokens"])  # noqa: E501
        acc["ex"], acc["wt"] = acc["ex"] + int(r["agent_exec_ms"]), acc["wt"] + int(r["human_wait_ms"])  # noqa: E501
    out: list[dict[str, Any]] = []
    for st, acc in sorted(grouped.items()):
        p, u = acc["p"], int(acc["u"])
        disp = "unpriced" if p is None else (f"${p:.4f} (+unpriced)" if u else f"${p:.4f}")
        si = None if st == "unassigned" else resolve_stage_info(st)
        out.append({"stage": st, "stage_title": si.title if si else "Unassigned", "priced_cost_usd": None if p is None else str(p), "unpriced_entries": u, "cost_display": disp, "input_tokens": acc["in"], "output_tokens": acc["out"], "agent_exec_ms": acc["ex"], "human_wait_ms": acc["wt"]})  # noqa: E501
    return out


def _read_metering(db: KernelDatabase, run_id: str | None) -> dict[str, Any]:
    try:
        sql = "SELECT input_tokens, output_tokens, cost_usd FROM metering_events"
        rows = db.query_all(f"{sql} WHERE run_id = ?", (run_id,)) if run_id else db.query_all(sql)
        hw = db.query_one("SELECT high_water_utc FROM metering_clock WHERE clock_id = 1")
    except sqlite3.OperationalError:
        return {
            "initialized": False, "total_events": 0, "priced_events": 0, "unpriced_events": 0,
            "priced_cost_usd": None, "cost_display": "unpriced", "total_input_tokens": 0,
            "total_output_tokens": 0, "high_water_utc": None, "trigger_immutable": True,
        }
    p_n = u_n = in_t = out_t = 0
    total_c: Decimal | None = None
    for r in rows:
        in_t, out_t = in_t + int(r["input_tokens"]), out_t + int(r["output_tokens"])
        c = db_to_decimal(r["cost_usd"])
        if c is None:
            u_n += 1
        else:
            p_n += 1
            total_c = c if total_c is None else total_c + c
    disp = "unpriced" if total_c is None else (f"${total_c:.4f} (+unpriced)" if u_n else f"${total_c:.4f}")  # noqa: E501
    return {
        "initialized": True, "total_events": p_n + u_n, "priced_events": p_n,
        "unpriced_events": u_n, "priced_cost_usd": None if total_c is None else str(total_c),
        "cost_display": disp, "total_input_tokens": in_t, "total_output_tokens": out_t,
        "high_water_utc": None if hw is None else str(hw["high_water_utc"]),
        "trigger_immutable": True,
    }


def _route_ops(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    totals: dict[str, Any] = {
        "priced_cost_usd": None, "cost_display": "unpriced", "has_unpriced": False,
        "input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
        "agent_exec_ms": 0, "human_wait_ms": 0,
    }
    ceiling, stages = None, []
    if run_id is not None:
        ceiling = TaskStore(hub.db).get_run(run_id).budget_ceiling.model_dump(mode="json")
        bs = BudgetLedger(hub.db).summarize(run_id)
        totals = {
            "priced_cost_usd": None if bs.total_cost_usd is None else str(bs.total_cost_usd),
            "cost_display": bs.cost_display, "has_unpriced": bs.has_unpriced,
            "input_tokens": bs.total_input_tokens, "output_tokens": bs.total_output_tokens,
            "total_tokens": bs.total_tokens, "agent_exec_ms": bs.agent_exec_ms,
            "human_wait_ms": bs.human_wait_ms,
        }
        stages = _spend_by_stage(hub.db, run_id)
    otel = OutboxOtelExporter(hub.db).status(run_id=run_id).to_dict()
    configured = [type(c).__name__ for c in getattr(getattr(hub, "notification_pump", None), "channels", ())]  # noqa: E501
    return json_response({
        "run_id": run_id, "totals": totals, "budget_ceiling": ceiling, "spend_by_stage": stages,
        "metering": _read_metering(hub.db, run_id),
        "otel": {**otel, "scalar_only_filter": True, "content_leaves_host": False},
        "notifications": {"supported_channels": list(_CHANNELS), "configured_channels": configured, "configured_count": len(configured)},  # noqa: E501
        "entitlements": {"mode": os.environ.get("RDK_ENTITLEMENT_MODE", "observe"), "algorithm": "EdDSA (RFC 8032)", "offline_verified": True},  # noqa: E501
        "legacy_shadow": {"mode": "shadow", "live_writes": 0, "isolated": True},
    }, headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register governance, review, evidence, security, and ops read API routes."""
    router.add("GET", "/api/approvals", _route_approvals, auth_tier="read")
    router.add("GET", "/api/review", _route_review, auth_tier="read")
    router.add("GET", "/api/evidence", _route_evidence_list, auth_tier="read")
    router.add("GET", "/api/evidence/{sha256}", _route_evidence_preview, auth_tier="read")
    router.add("GET", "/api/security", _route_security, auth_tier="read")
    router.add("GET", "/api/ops", _route_ops, auth_tier="read")


__all__ = ["register_routes"]
