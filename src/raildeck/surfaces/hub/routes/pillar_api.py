"""Auto-discovered Hub read APIs for Governance, Review, Evidence, Security, and Ops (L5)."""

from __future__ import annotations

import contextlib
import importlib
import importlib.util
import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Any

from raildeck.contracts import Approval, Task, utc_now
from raildeck.governance import BROKER_ENFORCED_RULES, SecretRedactor
from raildeck.kernel import (
    ApprovalStore,
    EvidenceNotFoundError,
    EvidenceStore,
    EvidenceTamperError,
    KernelDatabase,
    OutboxStore,
    SecurityPathError,
    TaskNotFoundError,
    TaskStore,
)
from raildeck.kernel.db import db_to_decimal
from raildeck.kernel.entitlements import load_public_key_bytes, verify_entitlement_token
from raildeck.profiles.loader import load_governance_packs
from raildeck.surfaces.hub.projection import load_attestations, resolve_latest_run_id
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response
from raildeck.surfaces.hub.routes.live_metrics import (
    collect_pending_gates,
    read_metering_summary,
    read_okf_counts,
    scan_drift_dict,
    summarize_budget_entries,
)
from raildeck.surfaces.hub.routes.redteam import summarize_redteam_for_hub
from raildeck.surfaces.hub.routes.sandbox import (
    build_otel_preview,
    inspect_otel_status,
    load_task_sandbox_executions,
    summarize_sandbox_for_hub,
)
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, resolve_stage_info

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


def _safe_scalar(db: KernelDatabase, sql: str, params: tuple[Any, ...] = ()) -> int:
    try:
        row = db.query_one(sql, params)
    except sqlite3.OperationalError:
        return 0
    return 0 if row is None or row[0] is None else int(row[0])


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
    now = utc_now()
    apps = ApprovalStore(hub.db).list_approvals(run_id)
    pend, conflicts = collect_pending_gates(hub.db, run_id), _sod_conflicts(apps)
    return json_response({
        "run_id": run_id, "principals": principals,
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
            with contextlib.suppress(
                ValueError, EvidenceNotFoundError, EvidenceTamperError, SecurityPathError, OSError
            ):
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
            "evidence": [], "sandbox_executions": [], "approvals": [], "decisions": [],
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
    sb_by_task = load_task_sandbox_executions(hub, run_id)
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
        "sandbox_executions": [] if task is None else sb_by_task.get(task.task_id, []),
        "approvals": [a.model_dump(mode="json") for a in ApprovalStore(hub.db).list_approvals(run_id)],  # noqa: E501
        "decisions": decisions,
    }, headers=_NO_STORE)


def _query_evidence_rows(db: KernelDatabase, run_id: str | None) -> list[sqlite3.Row]:
    base = "evidence_id, run_id, sha256_hex, byte_length, kind, metadata_json, created_at"
    where = " WHERE run_id=?" if run_id is not None else ""
    params: tuple[Any, ...] = (run_id,) if run_id is not None else ()
    try:
        return db.query_all(
            f"SELECT {base}, visibility, owner_role FROM evidence_index{where} "
            "ORDER BY created_at DESC LIMIT 200",
            params,
        )
    except sqlite3.OperationalError:
        return db.query_all(
            f"SELECT {base} FROM evidence_index{where} ORDER BY created_at DESC LIMIT 200",
            params,
        )


def _route_evidence_list(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    rows = _query_evidence_rows(hub.db, run_id)
    items: list[dict[str, Any]] = []
    for r in rows:
        meta: dict[str, Any] = {}
        with contextlib.suppress(ValueError):
            meta = json.loads(str(r["metadata_json"]))
        keys = r.keys()
        vis = str(r["visibility"]) if "visibility" in keys and r["visibility"] else "public"
        owner = str(r["owner_role"]) if "owner_role" in keys and r["owner_role"] else "builder"
        sha = str(r["sha256_hex"])
        items.append({
            "evidence_id": str(r["evidence_id"]), "run_id": r["run_id"], "sha256_hex": sha,
            "byte_length": int(r["byte_length"]), "kind": str(r["kind"]),
            "visibility": vis, "owner_role": owner, "metadata": meta,
            "created_at": str(r["created_at"]), "preview_url": f"/api/evidence/{sha}",
        })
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


def _read_hook_dedup_count(state_dir: Path) -> tuple[bool, int]:
    path = state_dir / "hook_dedup.sqlite3"
    if not path.is_file() or path.is_symlink():
        return False, 0
    try:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=2.0)
        try:
            row = conn.execute("SELECT COUNT(*) FROM hook_dedup").fetchone()
            return True, int(row[0]) if row else 0
        finally:
            conn.close()
    except sqlite3.Error:
        return True, 0


def _verify_outbox_chain_summary(db: KernelDatabase, run_id: str | None) -> dict[str, Any]:
    if run_id is None:
        return {
            "run_id": None, "ok": True, "verified": True, "event_count": 0,
            "high_water_seq": 0, "head_hash": None, "errors": [],
        }
    try:
        ver = OutboxStore(db).verify_chain(run_id)
    except sqlite3.OperationalError as exc:
        return {
            "run_id": run_id, "ok": False, "verified": False, "event_count": 0,
            "high_water_seq": 0, "head_hash": None, "errors": [str(exc)],
        }
    return {
        "run_id": run_id, "ok": bool(ver.ok), "verified": bool(ver.ok),
        "event_count": int(ver.event_count), "high_water_seq": int(ver.high_water_seq),
        "head_hash": str(ver.head_hash), "errors": list(ver.errors),
    }


def _route_security(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    state_dir = _state_dir(hub)
    atts = load_attestations(hub.workspace_root)
    verified = sum(1 for a in atts if a.get("verified") or a.get("ok"))
    drift = scan_drift_dict(hub, run_id)
    packs = [{"pack_id": k, **v} for k, v in sorted(load_governance_packs()["packs"].items())]
    okf_n, cryst_n = read_okf_counts(state_dir)
    hook_present, hook_n = _read_hook_dedup_count(state_dir)
    ev_n = _safe_scalar(hub.db, "SELECT COUNT(*) FROM evidence_index WHERE run_id=?", (run_id,)) if run_id else _safe_scalar(hub.db, "SELECT COUNT(*) FROM evidence_index")  # noqa: E501
    cmd_n = _safe_scalar(hub.db, "SELECT COUNT(*) FROM commands WHERE run_id=?", (run_id,)) if run_id else _safe_scalar(hub.db, "SELECT COUNT(*) FROM commands")  # noqa: E501
    rt_sum = summarize_redteam_for_hub(hub, run_id)
    sb_sum = summarize_sandbox_for_hub(hub, run_id)
    outbox_chain = _verify_outbox_chain_summary(hub.db, run_id)
    drift_n = int(drift.get("finding_count", 0))
    return json_response({
        "run_id": run_id, "attestations": {"total": len(atts), "verified": verified, "items": atts},
        "drift": drift, "governance_packs": packs, "skill_packs": _optional_skill_packs(),
        "sandbox": sb_sum, "outbox_chain": outbox_chain,
        "counts": {
            "evidence_count": ev_n, "attestations_total": len(atts),
            "attestations_verified": verified, "drift_findings_count": drift_n,
            "okf_entries_count": okf_n, "crystallized_rules_count": cryst_n,
            "commands_count": cmd_n, "hook_dedup_count": hook_n,
            "redteam_audit_records": rt_sum["records_count"],
            "redteam_probe_records": rt_sum["probe_records_count"],
            "redteam_gold_seals": rt_sum["gold_seals_count"],
            "redteam_blocking_findings": rt_sum["blocking_findings_count"],
        },
        "subsystems": {
            "evidence_vault": {"configured": (state_dir / "evidence").is_dir(), "records_count": ev_n},  # noqa: E501
            "dsse_attestations": {"configured": len(atts) > 0, "records_count": len(atts), "verified_count": verified},  # noqa: E501
            "drift_scanner": {"configured": True, "records_count": drift_n, "clean": bool(drift.get("clean", True))},  # noqa: E501
            "okf_memory": {"configured": (state_dir / "okf.sqlite3").is_file(), "records_count": okf_n},  # noqa: E501
            "crystallized_guardrails": {"configured": cryst_n > 0, "records_count": cryst_n},
            "steering_commands": {"configured": True, "records_count": cmd_n},
            "hook_broker_dedup": {"configured": hook_present, "records_count": hook_n},
            "redteam_shadow_audit": rt_sum,
        },
        "broker_posture": {
            "default_deny": True, "rules": list(BROKER_ENFORCED_RULES),
            "host_protected_paths": True, "blast_door_secret_scrubbing": True,
            "zero_url_secret_auth": True, "hook_dedup_records": hook_n,
            "commands_recorded": cmd_n, "redteam_shadow_audit": rt_sum,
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


def _inspect_entitlements(hub: Any) -> dict[str, Any]:
    mode = os.environ.get("RDK_ENTITLEMENT_MODE", "observe").strip().lower() or "observe"
    state_dir = _state_dir(hub)
    token = os.environ.get("RDK_ENTITLEMENT_TOKEN", "").strip()
    if not token:
        tp_raw = os.environ.get("RDK_ENTITLEMENT_TOKEN_PATH", "").strip()
        tp = Path(tp_raw) if tp_raw else state_dir / "entitlement.token"
        if tp.is_file() and not tp.is_symlink():
            with contextlib.suppress(OSError):
                token = tp.read_text(encoding="utf-8").strip()
    if not token:
        return {
            "configured": False, "mode": mode, "algorithm": "EdDSA (RFC 8032)",
            "offline_verified": False, "reason": "no_token_configured",
        }
    pub_raw = os.environ.get("RDK_ENTITLEMENT_PUBLIC_KEY", "").strip()
    pub_val: bytes | str | None = pub_raw or None
    if pub_val is None:
        kp_raw = os.environ.get("RDK_ENTITLEMENT_PUBLIC_KEY_PATH", "").strip()
        kp = Path(kp_raw) if kp_raw else state_dir / "entitlement.pub"
        if kp.is_file() and not kp.is_symlink():
            with contextlib.suppress(OSError, ValueError):
                pub_val = load_public_key_bytes(kp)
    if pub_val is None:
        return {
            "configured": True, "mode": mode, "algorithm": "EdDSA (RFC 8032)",
            "offline_verified": False, "reason": "missing_public_key",
        }
    res = verify_entitlement_token(token, pub_val)
    return {
        "configured": True, "mode": mode, "algorithm": "EdDSA (RFC 8032)",
        "offline_verified": bool(res.valid), "reason": res.reason, "in_grace": bool(res.in_grace),
    }


def _inspect_legacy_shadow(hub: Any) -> dict[str, Any]:
    candidates = (_state_dir(hub) / "legacy" / "rstack.db", Path(hub.workspace_root) / "legacy" / "rstack.db")  # noqa: E501
    db_path = next((p for p in candidates if p.is_file() and not p.is_symlink()), None)
    if db_path is None:
        return {
            "imported": False, "mode": "shadow", "runs_imported": 0, "stages_imported": 0,
            "approvals_imported": 0, "quarantined": 0, "live_rows": 0,
            "live_invariant_enforced": True, "isolated": True, "db_path": None,
        }
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=2.0)
        try:
            def _cnt(sql: str) -> int:
                row = conn.execute(sql).fetchone()
                return int(row[0]) if row and row[0] is not None else 0
            runs_n = _cnt("SELECT COUNT(*) FROM legacy_runs")
            stages_n = _cnt("SELECT COUNT(*) FROM legacy_stages")
            apps_n = _cnt("SELECT COUNT(*) FROM legacy_approvals")
            quar_n = _cnt("SELECT COUNT(*) FROM legacy_quarantine")
            live_n = _cnt("SELECT COUNT(*) FROM legacy_runs WHERE live != 0")
        finally:
            conn.close()
    except sqlite3.Error:
        return {
            "imported": False, "mode": "shadow", "runs_imported": 0, "stages_imported": 0,
            "approvals_imported": 0, "quarantined": 0, "live_rows": 0,
            "live_invariant_enforced": True, "isolated": True, "db_path": str(db_path),
        }
    return {
        "imported": (runs_n + quar_n) > 0, "mode": "shadow", "runs_imported": runs_n,
        "stages_imported": stages_n, "approvals_imported": apps_n, "quarantined": quar_n,
        "live_rows": live_n, "live_invariant_enforced": live_n == 0,
        "isolated": True, "db_path": str(db_path),
    }


def _inspect_otel(hub: Any, run_id: str | None) -> dict[str, Any]:
    return inspect_otel_status(hub, run_id)


def _route_ops_otel_preview(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404, headers=_NO_STORE)
    limit = 50
    raw_lim = req.query_one("limit")
    if raw_lim is not None and raw_lim.strip():
        try:
            limit = max(1, min(int(raw_lim.strip()), 100))
        except ValueError:
            return json_response(
                {"error": "limit must be an integer"}, status=400, headers=_NO_STORE
            )
    return json_response(build_otel_preview(hub, run_id, limit), headers=_NO_STORE)


def _route_ops(hub: Any, req: HttpRequest) -> HttpResponse:
    run_id, missing = _resolve_run(hub.db, req.query_one("run_id"))
    if missing:
        return json_response({"error": f"Run not found: {run_id}"}, status=404)
    totals: dict[str, Any] = {
        "priced_cost_usd": None, "cost_display": "unpriced", "has_unpriced": False,
        "unpriced_entries": 0, "entry_count": 0, "input_tokens": 0, "output_tokens": 0,
        "total_tokens": 0, "agent_exec_ms": 0, "human_wait_ms": 0,
    }
    ceiling, stages = None, []
    if run_id is not None:
        ceiling = TaskStore(hub.db).get_run(run_id).budget_ceiling.model_dump(mode="json")
        stages = _spend_by_stage(hub.db, run_id)
        bud = summarize_budget_entries(hub.db, run_id)
        unpriced_n = sum(int(s["unpriced_entries"]) for s in stages)
        totals = {
            "priced_cost_usd": bud["priced_cost_usd"], "cost_display": bud["cost_display"],
            "has_unpriced": unpriced_n > 0, "unpriced_entries": unpriced_n,
            "entry_count": bud["entry_count"], "input_tokens": bud["input_tokens"],
            "output_tokens": bud["output_tokens"], "total_tokens": bud["total_tokens"],
            "agent_exec_ms": bud["agent_exec_ms"], "human_wait_ms": bud["human_wait_ms"],
        }
    metering = read_metering_summary(hub.db, run_id)
    configured = [type(c).__name__ for c in getattr(getattr(hub, "notification_pump", None), "channels", ())]  # noqa: E501
    return json_response({
        "run_id": run_id, "totals": totals, "budget_entries": totals,
        "budget_ceiling": ceiling, "spend_by_stage": stages,
        "metering": metering, "metering_ledger": metering,
        "otel": _inspect_otel(hub, run_id),
        "notifications": {"supported_channels": list(_CHANNELS), "configured_channels": configured, "configured_count": len(configured)},  # noqa: E501
        "entitlements": _inspect_entitlements(hub),
        "legacy_shadow": _inspect_legacy_shadow(hub),
    }, headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register governance, review, evidence, security, and ops read API routes."""
    router.add("GET", "/api/approvals", _route_approvals, auth_tier="read")
    router.add("GET", "/api/review", _route_review, auth_tier="read")
    router.add("GET", "/api/evidence", _route_evidence_list, auth_tier="read")
    router.add("GET", "/api/evidence/{sha256}", _route_evidence_preview, auth_tier="read")
    router.add("GET", "/api/security", _route_security, auth_tier="read")
    router.add("GET", "/api/ops", _route_ops, auth_tier="read")
    router.add("GET", "/api/ops/otel/preview", _route_ops_otel_preview, auth_tier="read")


__all__ = ["register_routes"]
