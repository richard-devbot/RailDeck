"""Deterministic, truth-bound Visual Office projections from persisted SQLite stores."""

from __future__ import annotations

import base64
import importlib
import importlib.util
import json
import sqlite3
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    Approval,
    AutonomyLevel,
    BlastRadius,
    DeskProjection,
    EnforcementTier,
    OutboxEvent,
    StudioProjection,
    Task,
    TaskState,
    canonical_sha256,
)
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.budgets import BudgetLedger, BudgetSummary
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import default_attestation_key_path, default_operator_key_path
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.os_compat import SecurityPathError, reject_symlink_or_foreign_owner
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.cli.guard_cmd import GUARD_PREDICATE_TYPE, verify_guard_receipt

_EPOCH_UTC = datetime(1970, 1, 1, tzinfo=UTC)
_VALID_BLAST_RADII = frozenset(b.value for b in BlastRadius)
_VALID_TIERS = frozenset(t.value for t in EnforcementTier)


def compute_projection_etag(projection: dict[str, Any]) -> str:
    """Compute a stable quoted SHA-256 ETag for a canonical Studio projection."""
    return f'"{canonical_sha256(projection)}"'


def _is_synthetic_run(run_id: str, stage: str) -> bool:
    rid, st = run_id.strip().lower(), stage.strip().lower()
    return st == "redteam_shadow" or rid == "redteam-shadow" or rid.startswith("redteam-")


def resolve_latest_run_id(db: KernelDatabase) -> str | None:
    """Return best default run_id, preferring active/recent real SDLC runs over synthetic."""
    row = db.query_one(
        "SELECT run_id FROM runs "
        "ORDER BY "
        "  CASE WHEN stage = 'redteam_shadow' OR run_id = 'redteam-shadow' "
        "       OR run_id LIKE 'redteam-%' THEN 2 "
        "       WHEN state IN ('running','leased','validating','input_required') THEN 0 "
        "       ELSE 1 END ASC, "
        "  updated_at DESC, rowid DESC LIMIT 1"
    )
    return None if row is None else str(row["run_id"])


def _budget_to_dict(summary: BudgetSummary) -> dict[str, Any]:
    return {
        "cost_usd": None if summary.total_cost_usd is None else str(summary.total_cost_usd),
        "cost_display": summary.cost_display,
        "has_unpriced": summary.has_unpriced,
        "input_tokens": summary.total_input_tokens,
        "output_tokens": summary.total_output_tokens,
        "total_tokens": summary.total_tokens,
        "agent_exec_ms": summary.agent_exec_ms,
        "human_wait_ms": summary.human_wait_ms,
        "infra_retry_count": summary.infra_retry_count,
        "content_attempt_count": summary.content_attempt_count,
    }


def _infer_blast_radius(task: Task, last_event: OutboxEvent | None) -> BlastRadius:
    if last_event is not None:
        raw_br = last_event.payload.get("blast_radius")
        if isinstance(raw_br, str) and raw_br in _VALID_BLAST_RADII:
            return BlastRadius(raw_br)
        if last_event.payload.get("breaker_tripped"):
            return BlastRadius.CRITICAL
    if task.state is TaskState.FAILED:
        return BlastRadius.HIGH
    if task.state is TaskState.INPUT_REQUIRED:
        return BlastRadius.MEDIUM
    if task.state in {TaskState.RUNNING, TaskState.VALIDATING, TaskState.LEASED}:
        return BlastRadius.LOW
    return BlastRadius.NONE


def _parse_utc(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
    if isinstance(value, str) and value.strip():
        try:
            dt = datetime.fromisoformat(value.strip())
            return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC)
        except ValueError:
            return _EPOCH_UTC
    return _EPOCH_UTC


def _field(obj: Any, name: str, default: Any = None) -> Any:
    return obj.get(name, default) if isinstance(obj, Mapping) else getattr(obj, name, default)


def derive_chronological_pending_gates(
    events: Sequence[OutboxEvent | Mapping[str, Any]],
    approvals: Sequence[Approval | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Derive currently pending gates chronologically from outbox events + approval fallback."""
    pending: dict[str, dict[str, Any]] = {}
    last_recorded_seq: dict[str, int] = {}
    for ev in sorted(events, key=lambda e: int(_field(e, "seq", 0) or 0)):
        payload = _field(ev, "payload", None)
        gate_id = payload.get("gate_id") if isinstance(payload, Mapping) else None
        if not isinstance(gate_id, str) or not gate_id:
            continue
        ev_type, seq = str(_field(ev, "event_type", "") or ""), int(_field(ev, "seq", 0) or 0)
        if ev_type == "approval.input_required":
            dt = _parse_utc(_field(ev, "occurred_at"))
            pending[gate_id] = {
                "gate_id": gate_id, "seq": seq, "occurred_at": dt,
                "occurred_at_iso": dt.isoformat(),
                "stage": str(payload.get("stage") or ""),
                "reason": str(payload.get("reason") or ""),
                "artifact_digest": str(payload.get("artifact_digest") or ""),
                "actor": str(_field(ev, "actor", "") or "kernel"),
                "task_id": _field(ev, "task_id"),
            }
        elif ev_type == "approval.recorded":
            pending.pop(gate_id, None)
            last_recorded_seq[gate_id] = seq
    latest_at: dict[str, datetime] = {}
    for apr in approvals:
        gid = _field(apr, "gate_id")
        if isinstance(gid, str) and gid:
            dt = _parse_utc(_field(apr, "created_at"))
            if gid not in latest_at or dt > latest_at[gid]:
                latest_at[gid] = dt
    return [
        entry for gid, entry in pending.items()
        if gid in last_recorded_seq or gid not in latest_at or latest_at[gid] < entry["occurred_at"]
    ]


def _collect_pending_approvals(
    events: list[OutboxEvent],
    approvals: ApprovalStore,
    run_id: str,
) -> tuple[str, ...]:
    pending = derive_chronological_pending_gates(events, approvals.list_approvals(run_id))
    return tuple(str(item["gate_id"]) for item in pending)


def _extract_enforcement_tier(events: list[OutboxEvent]) -> EnforcementTier:
    for event in reversed(events):
        raw = event.payload.get("enforcement_tier")
        if isinstance(raw, str) and raw in _VALID_TIERS:
            return EnforcementTier(raw)
    return EnforcementTier.TIER_1_KERNEL


def _build_desk_entry(
    task: Task,
    task_store: TaskStore,
    last_event: OutboxEvent | None,
) -> tuple[DeskProjection, dict[str, Any]]:
    attempts = task_store.list_attempts(task.task_id)
    blast = _infer_blast_radius(task, last_event)
    desk = DeskProjection(
        task_id=task.task_id,
        role=task.role,
        stage=task.stage,
        state=task.state,
        active_attempt=len(attempts),
        blast_radius=blast,
        last_event_seq=0 if last_event is None else last_event.seq,
    )
    enriched = desk.model_dump(mode="json")
    enriched["title"] = task.title
    enriched["revision"] = task.revision
    enriched["lease_owner"] = task.lease_owner
    enriched["depends_on"] = list(task.depends_on)
    enriched["suspension_kind"] = task.suspension_kind
    return desk, enriched


def _count_open_decisions(db: KernelDatabase, run_id: str) -> tuple[int, int]:
    try:
        row = db.query_one(
            "SELECT COUNT(*) AS o, COALESCE(SUM(CASE WHEN blocking=1 THEN 1 ELSE 0 END),0) AS b "
            "FROM decision_questions WHERE run_id = ? AND answer IS NULL",
            (run_id,),
        )
    except sqlite3.OperationalError:
        return 0, 0
    return (0, 0) if row is None else (int(row["o"] or 0), int(row["b"] or 0))


def _deterministic_drift_count(
    db: KernelDatabase, run_id: str, tasks: list[Task], open_blocking: int
) -> int:
    count = open_blocking + sum(1 for t in tasks if t.state is TaskState.FAILED)
    latest = {a.gate_id: a.decision for a in ApprovalStore(db).list_approvals(run_id)}
    count += sum(1 for dec in latest.values() if dec == "rejected")
    for task in tasks:
        if task.state is TaskState.INPUT_REQUIRED and db.query_one(
            "SELECT 1 FROM attempts WHERE task_id=? AND verdict IN ('fail','unavailable') LIMIT 1",
            (task.task_id,),
        ):
            count += 1
    return count


def _empty_projection(connected: bool) -> tuple[dict[str, Any], str]:
    model = StudioProjection(
        run_id="none", last_outbox_seq=0, run_state=TaskState.QUEUED,
        autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
        enforcement_tier=EnforcementTier.TIER_1_KERNEL,
        connected=connected, desks=(), pending_approvals=(), projected_at=_EPOCH_UTC,
    )
    payload = model.model_dump(mode="json")
    payload.update(
        revision=0, run_revision=0, stage="plan", empty=True, unread_whispers=0,
        open_decisions=0, open_decisions_count=0, drift_count=0, total_input_tokens=0,
        total_output_tokens=0, agent_exec_ms=0, human_wait_ms=0,
        budget=_budget_to_dict(BudgetSummary(None, False, 0, 0, 0, 0, 0, 0)),
    )
    return payload, compute_projection_etag(payload)


def build_projection(
    db: KernelDatabase,
    run_id: str | None = None,
    *,
    connected: bool = True,
) -> tuple[dict[str, Any], str]:
    """Build deterministic `StudioProjection` dict and stable SHA-256 ETag from SQLite."""
    target_run = run_id if run_id else resolve_latest_run_id(db)
    if target_run is None:
        return _empty_projection(connected)

    outbox = OutboxStore(db)
    tasks_store = TaskStore(db, outbox=outbox)
    approvals = ApprovalStore(db, outbox=outbox)
    budgets = BudgetLedger(db)
    inbox = InboxStore(db, outbox=outbox)

    run = tasks_store.get_run(target_run)
    tasks = tasks_store.list_tasks(target_run)
    all_events = outbox.list_events(target_run, after_seq=0, limit=10_000)
    latest_seq = outbox.latest_seq(target_run)

    last_by_task: dict[str, OutboxEvent] = {}
    for evt in all_events:
        if evt.task_id is not None:
            last_by_task[evt.task_id] = evt

    desk_models: list[DeskProjection] = []
    desk_dicts: list[dict[str, Any]] = []
    for task in tasks:
        model, enriched = _build_desk_entry(task, tasks_store, last_by_task.get(task.task_id))
        desk_models.append(model)
        desk_dicts.append(enriched)

    pending = _collect_pending_approvals(all_events, approvals, target_run)
    projected_at = all_events[-1].occurred_at if all_events else run.updated_at
    studio = StudioProjection(
        run_id=run.run_id,
        last_outbox_seq=latest_seq,
        run_state=run.state,
        autonomy_level=run.autonomy_level,
        enforcement_tier=_extract_enforcement_tier(all_events),
        connected=connected,
        desks=tuple(desk_models),
        pending_approvals=pending,
        projected_at=projected_at,
    )
    payload = studio.model_dump(mode="json")
    payload["desks"] = desk_dicts
    payload["revision"] = run.revision
    payload["run_revision"] = run.revision
    payload["stage"] = run.stage
    payload["isolation_tier"] = run.isolation_tier.value
    payload["empty"] = False
    budget_summary = budgets.summarize(target_run)
    open_decisions, open_blocking = _count_open_decisions(db, target_run)
    drift_count = _deterministic_drift_count(db, target_run, tasks, open_blocking)
    payload["budget"] = _budget_to_dict(budget_summary)
    payload["open_decisions"] = open_decisions
    payload["open_decisions_count"] = open_decisions
    payload["drift_count"] = drift_count
    payload["total_input_tokens"] = budget_summary.total_input_tokens
    payload["total_output_tokens"] = budget_summary.total_output_tokens
    payload["agent_exec_ms"] = budget_summary.agent_exec_ms
    payload["human_wait_ms"] = budget_summary.human_wait_ms
    unread_msgs = [
        m
        for m in inbox.list_messages(target_run, direction="manager_to_agent")
        if m.acked_at is None
    ]
    payload["unread_whispers"] = len(unread_msgs)
    return payload, compute_projection_etag(payload)


def list_events_slice(
    db: KernelDatabase,
    run_id: str | None = None,
    *,
    after_seq: int = 0,
    limit: int = 100,
) -> dict[str, Any]:
    """Return a resumable persisted outbox event slice strictly after `after_seq`."""
    target = run_id if run_id else resolve_latest_run_id(db)
    if target is None:
        return {"run_id": None, "after_seq": after_seq, "latest_seq": 0, "events": []}
    outbox = OutboxStore(db)
    safe_after = max(0, after_seq)
    safe_limit = max(1, min(limit, 500))
    events = outbox.list_events(target, after_seq=safe_after, limit=safe_limit)
    return {
        "run_id": target,
        "after_seq": safe_after,
        "latest_seq": outbox.latest_seq(target),
        "events": [e.model_dump(mode="json") for e in events],
    }


def list_runs_summary(db: KernelDatabase) -> list[dict[str, Any]]:
    """Return persisted runs ordered by latest update for Hub navigation."""
    rows = db.query_all(
        "SELECT run_id, stage, state, autonomy_level, isolation_tier, revision, updated_at "
        "FROM runs ORDER BY updated_at DESC, rowid DESC LIMIT 50"
    )
    return [
        {
            "run_id": str(r["run_id"]),
            "stage": str(r["stage"]),
            "state": str(r["state"]),
            "autonomy_level": str(r["autonomy_level"]),
            "isolation_tier": str(r["isolation_tier"]),
            "revision": int(r["revision"]),
            "updated_at": str(r["updated_at"]),
            "synthetic": _is_synthetic_run(str(r["run_id"]), str(r["stage"])),
        }
        for r in rows
    ]


def list_approvals_summary(
    db: KernelDatabase,
    run_id: str | None = None,
) -> list[dict[str, Any]]:
    """Return recorded approvals for `run_id` (or latest run) as JSON-safe dicts."""
    target = run_id if run_id else resolve_latest_run_id(db)
    if target is None:
        return []
    approvals = ApprovalStore(db)
    return [a.model_dump(mode="json") for a in approvals.list_approvals(target)]


def _decode_dsse_statement(bundle: Mapping[str, Any]) -> dict[str, Any]:
    raw_payload = bundle.get("payload")
    if not isinstance(raw_payload, str) or not raw_payload:
        return {}
    try:
        stmt = json.loads(base64.b64decode(raw_payload.encode("ascii")).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return {}
    return stmt if isinstance(stmt, dict) else {}


def _as_map(parent: Mapping[str, Any], key: str) -> Mapping[str, Any]:
    val = parent.get(key)
    return val if isinstance(val, Mapping) else {}


def _extract_bundle_tiers(stmt: Mapping[str, Any]) -> tuple[str | None, str | None]:
    pred = _as_map(stmt, "predicate")
    if not pred:
        return None, None
    gov = _as_map(pred, "governance")
    pol = _as_map(pred, "policy")
    iso = gov.get("isolation_tier") or pred.get("isolation_tier")
    enf = gov.get("enforcement_tier") or pred.get("enforcement_tier") or pol.get("enforcement_tier")
    return (str(iso) if iso else None, str(enf) if enf else None)


def _extract_pubkey_from_file(path: Path) -> str | None:
    if not path.is_file() or path.is_symlink():
        return None
    try:
        reject_symlink_or_foreign_owner(path)
        raw = path.read_bytes()
    except (OSError, SecurityPathError):
        return None
    if len(raw) == 32:
        return raw.hex().lower()
    text = raw.decode("utf-8", errors="ignore").strip()
    if text.startswith("{"):
        try:
            parsed = json.loads(text)
        except ValueError:
            return None
        pk = parsed.get("public_key_hex") if isinstance(parsed, dict) else None
        return pk.strip().lower() if isinstance(pk, str) and len(pk.strip()) == 64 else None
    return text.lower() if len(text) == 64 else None


def read_pinned_pubkeys() -> set[str]:
    """Load local pinned attestation/operator Ed25519 public key hex strings (read-only)."""
    pubs: set[str] = set()
    for kp in (default_attestation_key_path(), default_operator_key_path()):
        pk = _extract_pubkey_from_file(kp)
        if pk is not None:
            pubs.add(pk)
    return pubs


def _verify_pr_guard_entry(
    entry: dict[str, Any], bundle: dict[str, Any], pred: Mapping[str, Any], pinned: set[str]
) -> None:
    res = None
    pinned_ok = False
    for pub in pinned:
        cand = verify_guard_receipt(bundle, pubkey_hex=pub, allow_self_signed=False)
        if cand.ok:
            res, pinned_ok = cand, True
            break
    if res is None:
        res = verify_guard_receipt(bundle, allow_self_signed=True)
    red = SecretRedactor()
    git_o, pol_o = _as_map(pred, "git"), _as_map(pred, "policy")
    sec_o, tst_o = _as_map(pred, "secret_scan"), _as_map(pred, "tests")
    sha = str(res.commit_sha or git_o.get("commit_sha") or "")
    changed = [str(f) for f in git_o.get("changed_files", ()) if isinstance(f, str)][:200]
    entry.update(
        bundle_kind="pr_guard",
        ok=bool(res.ok),
        verified=bool(res.ok),
        pinned_verified=pinned_ok,
        self_signed=bool(res.ok and not pinned_ok),
        run_id=f"pr-guard:{sha[:12]}" if sha else entry["filename"],
        statement_digest=str(res.statement_digest),
        key_id=str(res.key_id),
        errors=[red.redact(e) for e in res.errors],
        verdict=str(res.verdict or pred.get("verdict") or ""),
        commit_sha=sha,
        base_ref=str(git_o.get("base_ref") or ""),
        changed_files=changed,
        changed_files_digest=str(git_o.get("changed_files_digest") or ""),
        policy={
            "allowed_paths": [str(p) for p in pol_o.get("allowed_paths", ()) if isinstance(p, str)],
            "enforcement_tier": str(pol_o.get("enforcement_tier") or "tier_1_kernel"),
            "all_allowed": bool(pol_o.get("all_allowed", False)),
        },
        secret_scan={
            "clean": bool(sec_o.get("clean", False)),
            "findings_count": int(sec_o.get("findings_count") or 0),
        },
        tests={
            "verdict": str(tst_o.get("verdict") or "skipped"),
            "command": red.redact(str(tst_o.get("command") or "")),
            "output_sha256": str(tst_o.get("output_sha256") or ""),
        },
    )


def _verify_gold_or_flight_entry(
    entry: dict[str, Any], bundle: dict[str, Any], pred: Mapping[str, Any], pinned: set[str]
) -> None:
    sigs = bundle.get("signatures")
    emb = (
        str(sigs[0].get("publicKeyHex", "")).strip().lower()
        if isinstance(sigs, list) and sigs and isinstance(sigs[0], Mapping)
        else ""
    )
    is_pinned = len(emb) == 64 and emb in pinned
    if pred.get("seal") == "gold":
        verify_gold = getattr(
            importlib.import_module("raildeck.runtime.redteam.shadow"),
            "verify_gold_attestation_seal",
            None,
        )
        entry["bundle_kind"] = "gold_seal"
        entry["seal"] = "gold"
        entry["probes_passed"] = [str(p) for p in pred.get("probes_passed", ()) if isinstance(p, str)]  # noqa: E501
        entry["workspace_digest"] = str(pred.get("workspace_digest") or "")
        entry["evidence_ids"] = [str(e) for e in pred.get("evidence_ids", ()) if isinstance(e, str)]
        if callable(verify_gold):
            res = verify_gold(bundle, public_key_hex=emb or None)
            is_ok = bool(res.ok)
            entry.update(
                ok=is_ok, verified=is_ok, pinned_verified=is_ok and is_pinned,
                self_signed=is_ok and not is_pinned, run_id=str(res.run_id),
                statement_digest=str(res.statement_digest), key_id=str(res.key_id),
                errors=list(res.errors),
            )
        return
    entry["bundle_kind"] = "flight_recorder"
    verify_fr = (
        getattr(
            importlib.import_module("raildeck.kernel.attestation"),
            "verify_flight_recorder_bundle",
            None,
        )
        if importlib.util.find_spec("raildeck.kernel.attestation") is not None
        else None
    )
    if callable(verify_fr):
        res = verify_fr(bundle, allow_untrusted_embedded_key=True)
        is_ok = bool(res.ok)
        entry.update(
            ok=is_ok, verified=is_ok, pinned_verified=is_ok and is_pinned,
            self_signed=not is_pinned, run_id=str(res.run_id),
            statement_digest=str(res.statement_digest), key_id=str(res.key_id),
            errors=list(res.errors),
        )


def load_attestations(workspace_root: Path) -> list[dict[str, Any]]:
    """Load and verify persisted DSSE attestation bundles across all 3 predicate kinds."""
    att_dir = workspace_root / ".raildeck" / "attestations"
    if not att_dir.is_dir() or att_dir.is_symlink():
        return []
    pinned = read_pinned_pubkeys()
    items: list[dict[str, Any]] = []
    for path in sorted(att_dir.glob("*.json"))[:20]:
        if path.is_symlink() or not path.is_file():
            continue
        try:
            reject_symlink_or_foreign_owner(path)
            bundle = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, SecurityPathError):
            continue
        if not isinstance(bundle, dict):
            continue
        if "payload" not in bundle and not path.name.endswith(".attest.json"):
            continue
        stmt = _decode_dsse_statement(bundle)
        pred = _as_map(stmt, "predicate")
        iso, enf = _extract_bundle_tiers(stmt)
        entry: dict[str, Any] = {
            "filename": path.name, "bundle": bundle, "verified": False,
            "ok": False, "self_signed": True, "pinned_verified": False,
        }
        if iso is not None:
            entry["isolation_tier"] = iso
        if enf is not None:
            entry["enforcement_tier"] = enf
        if stmt.get("predicateType") == GUARD_PREDICATE_TYPE:
            _verify_pr_guard_entry(entry, bundle, pred, pinned)
        else:
            _verify_gold_or_flight_entry(entry, bundle, pred, pinned)
        items.append(entry)
    return items
