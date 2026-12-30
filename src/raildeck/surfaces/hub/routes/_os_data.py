"""Data aggregators for Hub OS Control Center summary and 4 pure-SVG plots (Layer 5)."""

from __future__ import annotations

import contextlib
import sqlite3
from collections.abc import Mapping
from decimal import Decimal
from pathlib import Path
from typing import Any

from raildeck.contracts import Approval, OutboxEvent, Task, TaskState
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel import (
    ApprovalStore,
    InboxStore,
    KernelDatabase,
    OutboxStore,
    TaskStore,
    WorkspaceSkillStore,
)
from raildeck.kernel.db import db_to_decimal
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.profiles.loader import load_business_flex_profiles, load_governance_packs
from raildeck.surfaces.hub.routes.evals import summarize_evals_for_hub
from raildeck.surfaces.hub.routes.live_metrics import (
    collect_pending_gates,
    read_okf_counts,
    scan_drift_dict,
    summarize_budget_entries,
)
from raildeck.surfaces.hub.routes.sandbox import summarize_sandbox_for_hub
from raildeck.surfaces.hub.ui.stage_meta import CANONICAL_GATE_SPECS, STAGE_META_15
from raildeck.surfaces.hub.ui.studio2d import normalize_stage_id

_STAGE_ORDER = {s.stage_id: i for i, s in enumerate(STAGE_META_15)}
_STAGE_LABEL = {s.stage_id: s.short_label for s in STAGE_META_15}
_STAGE_STATE_RANK: dict[str, int] = {
    "running": 8, "validating": 7, "leased": 6, "input_required": 5,
    "queued": 4, "failed": 3, "succeeded": 2, "cancelled": 1,
}
_SOD_G2, _SOD_G3 = frozenset({"G2", "G2_REVIEW"}), frozenset({"G3", "G3_RELEASE"})
_ALWAYS_ALERT_TYPES = frozenset({
    "breaker.tripped", "hook.pre_tool_denied", "hook.pre_tool_approval", "approval.input_required",
    "task.suspended", "drift.detected", "daemon.exited", "workspace_skill.proposed",
})
_BLOCK_EVENT_TYPES = frozenset({"hook.pre_tool_denied", "hook.pre_tool_approval", "breaker.tripped", "task.suspended"})  # noqa: E501
_ALERT_SEVERITY: dict[str, str] = {
    "breaker.tripped": "critical", "daemon.exited": "critical",
    "task.validation_committed": "critical", "hook.pre_tool_denied": "high",
    "approval.recorded": "high", "hook.pre_tool_approval": "medium",
    "approval.input_required": "medium", "decision.asked": "medium",
    "task.suspended": "medium", "drift.detected": "medium", "workspace_skill.proposed": "low",
}


def state_dir_for(hub: Any) -> Path:
    """Resolve the `.raildeck` state directory backing `hub`."""
    db_path = getattr(getattr(hub, "db", None), "path", None)
    return db_path.parent if isinstance(db_path, Path) else Path(hub.workspace_root).resolve() / ".raildeck"  # noqa: E501


def honest_cost_label(priced: Decimal | None, unpriced_count: int) -> str:
    """Format honest spend display; never fabricates `$0.00` for unpriced calls."""
    if priced is None:
        return "unpriced"
    return f"${priced:.4f} (+{unpriced_count} unpriced)" if unpriced_count > 0 else f"${priced:.4f}"


def serialize_skill_record(record: Any, file_integrity: bool) -> dict[str, Any]:
    """Serialize a `WorkspaceSkillRecord` with live disk integrity status."""
    return {
        "skill_id": record.skill_id, "version": record.version, "practice": record.practice,
        "role_class": record.role_class, "status": record.status.value, "sha256": record.sha256,
        "trust_tier": record.trust_tier.value, "content_path": record.content_path,
        "bytes_len": record.bytes_len, "stage_ids": list(record.stage_ids),
        "stack_tags": list(record.stack_tags), "not_for": list(record.not_for),
        "tier1_summary": record.tier1_summary, "source_run_id": record.source_run_id,
        "source_evidence_id": record.source_evidence_id, "approved_by": record.approved_by,
        "approved_at": None if record.approved_at is None else record.approved_at.isoformat(),
        "created_at": record.created_at.isoformat(), "updated_at": record.updated_at.isoformat(),
        "file_integrity": bool(file_integrity),
    }


def list_workspace_skills(
    hub: Any, *, status: str | None = None, practice: str | None = None
) -> list[dict[str, Any]]:
    """List persisted workspace skills with live SHA-256 disk verification."""
    try:
        store = WorkspaceSkillStore(hub.db)
        records = store.list_skills(status=status, practice=practice)
    except sqlite3.OperationalError:
        return []
    ws_root = Path(hub.workspace_root).resolve()
    return [serialize_skill_record(r, store.verify_file_integrity(r.skill_id, ws_root)) for r in records]  # noqa: E501


def _sod_conflicts(approvals: list[Approval]) -> list[dict[str, Any]]:
    by_p: dict[str, set[str]] = {}
    for a in approvals:
        if a.decision == "approved":
            by_p.setdefault(a.principal_id, set()).add(a.gate_id)
    return [{"principal_id": p, "gates": sorted(g & (_SOD_G2 | _SOD_G3))}
            for p, g in sorted(by_p.items()) if (g & _SOD_G2) and (g & _SOD_G3)]


def _matches_event_set(event: OutboxEvent, base_types: frozenset[str]) -> bool:
    et, pl = event.event_type, event.payload
    return (
        et in base_types
        or (et == "task.validation_committed" and bool(pl.get("breaker_tripped")))
        or (et == "decision.asked" and bool(pl.get("blocking")))
        or (et == "approval.recorded" and str(pl.get("decision", "")).lower() == "rejected")
    )


def _alert_summary_text(event: OutboxEvent, payload: Mapping[str, Any]) -> str:
    et = event.event_type
    if et == "approval.input_required":
        return f"Gate {payload.get('gate_id', '?')} requires human approval"
    if et == "approval.recorded":
        return f"Gate {payload.get('gate_id', '?')} rejected by {event.actor}"
    if et == "workspace_skill.proposed":
        return f"Workspace skill '{payload.get('skill_id', '?')}' proposed for review"
    if et == "decision.asked":
        return str(payload.get("question") or "Blocking DoR decision requested")[:140]
    reason = payload.get("reason") or payload.get("rule") or payload.get("verdict")
    return f"{et}: {str(reason)[:120]}" if reason else et


def collect_high_signal_alerts(
    events: list[OutboxEvent], task_stage_map: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Filter persisted outbox events down to actionable, secret-redacted OS alerts."""
    redactor, alerts = SecretRedactor(), []
    for ev in reversed(events):
        if not _matches_event_set(ev, _ALWAYS_ALERT_TYPES):
            continue
        clean_pl, _ = redactor.redact_data(ev.payload)
        pl_map = clean_pl if isinstance(clean_pl, dict) else {}
        stage = task_stage_map.get(ev.task_id or "") or str(pl_map.get("stage") or "")
        alerts.append({
            "seq": ev.seq, "event_id": ev.event_id, "event_type": ev.event_type,
            "severity": _ALERT_SEVERITY.get(ev.event_type, "medium"), "actor": ev.actor,
            "task_id": ev.task_id, "stage_id": normalize_stage_id(stage) if stage else None,
            "summary": redactor.redact(_alert_summary_text(ev, pl_map)),
            "payload": pl_map, "occurred_at": ev.occurred_at.isoformat(),
        })
        if len(alerts) >= 40:
            break
    return alerts


def build_stage_velocity(db: KernelDatabase, run_id: str) -> list[dict[str, Any]]:
    """Aggregate normalized per-stage exec vs wait ms merging `attempts` + `budget_entries`."""
    buckets: dict[str, list[int]] = {}
    seen: set[str] = set()
    for r in db.query_all(
        "SELECT a.attempt_id, t.stage, t.role, a.agent_exec_ms, a.human_wait_ms "
        "FROM attempts AS a JOIN tasks AS t ON t.task_id = a.task_id WHERE a.run_id = ?", (run_id,)
    ):
        ex, wt = int(r["agent_exec_ms"]), int(r["human_wait_ms"])
        if ex > 0 or wt > 0:
            seen.add(str(r["attempt_id"]))
        acc = buckets.setdefault(normalize_stage_id(str(r["stage"]), str(r["role"])), [0, 0])
        acc[0], acc[1] = acc[0] + ex, acc[1] + wt
    for r in db.query_all(
        "SELECT b.attempt_id, COALESCE(t.stage, '') AS stage, COALESCE(t.role, '') AS role, "
        "b.agent_exec_ms, b.human_wait_ms FROM budget_entries AS b "
        "LEFT JOIN tasks AS t ON t.task_id = b.task_id WHERE b.run_id = ?", (run_id,)
    ):
        if isinstance(r["attempt_id"], str) and r["attempt_id"] in seen:
            continue
        acc = buckets.setdefault(normalize_stage_id(str(r["stage"]), str(r["role"])), [0, 0])
        acc[0], acc[1] = acc[0] + int(r["agent_exec_ms"]), acc[1] + int(r["human_wait_ms"])
    return [{"stage_id": sid, "label": _STAGE_LABEL.get(sid, sid), "agent_exec_ms": v[0],
             "human_wait_ms": v[1]}
            for sid, v in sorted(buckets.items(), key=lambda kv: _STAGE_ORDER.get(kv[0], 99))]


def _usage_rows_for_burn(db: KernelDatabase, run_id: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for r in db.query_all(
        "SELECT a.attempt_id, a.started_at, a.input_tokens, a.output_tokens, a.cost_usd, "
        "t.stage, t.role FROM attempts AS a JOIN tasks AS t ON t.task_id = a.task_id "
        "WHERE a.run_id = ? ORDER BY a.started_at ASC, a.rowid ASC", (run_id,)
    ):
        in_t, out_t, cost = int(r["input_tokens"]), int(r["output_tokens"]), db_to_decimal(r["cost_usd"])  # noqa: E501
        if in_t > 0 or out_t > 0 or cost is not None:
            seen.add(str(r["attempt_id"]))
            rows.append({"started_at": str(r["started_at"]), "input_tokens": in_t,
                         "output_tokens": out_t, "cost": cost,
                         "stage_id": normalize_stage_id(str(r["stage"]), str(r["role"]))})
    for r in db.query_all(
        "SELECT b.attempt_id, b.recorded_at, b.input_tokens, b.output_tokens, b.cost_usd, "
        "COALESCE(t.stage, '') AS stage, COALESCE(t.role, '') AS role FROM budget_entries AS b "
        "LEFT JOIN tasks AS t ON t.task_id = b.task_id WHERE b.run_id = ? "
        "ORDER BY b.recorded_at ASC, b.rowid ASC", (run_id,)
    ):
        if isinstance(r["attempt_id"], str) and r["attempt_id"] in seen:
            continue
        rows.append({"started_at": str(r["recorded_at"]), "input_tokens": int(r["input_tokens"]),
                     "output_tokens": int(r["output_tokens"]), "cost": db_to_decimal(r["cost_usd"]),
                     "stage_id": normalize_stage_id(str(r["stage"]), str(r["role"]))})
    rows.sort(key=lambda item: str(item["started_at"]))
    return rows


def build_token_burn(
    db: KernelDatabase, run_id: str, budget_ceiling: dict[str, Any] | None
) -> dict[str, Any]:
    """Build chronological cumulative token burn & honest unpriced cost series."""
    points: list[dict[str, Any]] = []
    cum_tok = cum_out = unpriced_n = 0
    priced: Decimal | None = None
    for idx, item in enumerate(_usage_rows_for_burn(db, run_id), start=1):
        in_t, out_t = int(item["input_tokens"]), int(item["output_tokens"])
        tot = in_t + out_t
        cum_tok, cum_out = cum_tok + tot, cum_out + out_t
        cost: Decimal | None = item["cost"]
        unpriced_n = unpriced_n + 1 if cost is None else unpriced_n
        priced = priced if cost is None else (cost if priced is None else priced + cost)
        points.append({
            "seq": idx, "started_at": item["started_at"], "stage_id": item["stage_id"],
            "input_tokens": in_t, "output_tokens": out_t, "total_tokens": tot,
            "cumulative_tokens": cum_tok, "cumulative_output_tokens": cum_out,
            "cost_usd": None if cost is None else str(cost), "unpriced": cost is None,
        })
    return {
        "points": points, "budget_ceiling": budget_ceiling,
        "priced_cost_usd": None if priced is None else str(priced),
        "cost_display": honest_cost_label(priced, unpriced_n),
        "unpriced_count": unpriced_n, "total_tokens": cum_tok, "total_output_tokens": cum_out,
    }


def build_validation_trend(
    db: KernelDatabase, run_id: str, events: list[OutboxEvent], task_stage_map: Mapping[str, str]
) -> dict[str, Any]:
    """Aggregate per-stage first-pass, content/infra retries, and real outbox guardrail blocks."""
    buckets: dict[str, dict[str, int]] = {}
    z = {"first_pass": 0, "content_retries": 0, "infra_retries": 0, "guardrail_blocks": 0}
    for r in db.query_all(
        "SELECT t.stage, t.role, a.verdict, a.content_attempt_count, a.infra_retry_count "
        "FROM attempts AS a JOIN tasks AS t ON t.task_id = a.task_id WHERE a.run_id = ?", (run_id,)
    ):
        b = buckets.setdefault(normalize_stage_id(str(r["stage"]), str(r["role"])), dict(z))
        v, c_cnt, i_cnt = str(r["verdict"] or "").lower(), int(r["content_attempt_count"]), int(r["infra_retry_count"])  # noqa: E501
        if v == "pass" and c_cnt <= 1 and i_cnt == 0:
            b["first_pass"] += 1
        else:
            b["infra_retries"] += int(i_cnt > 0 or v == "unavailable")
            b["content_retries"] += int(c_cnt > 1 or v == "fail")
    for ev in events:
        if _matches_event_set(ev, _BLOCK_EVENT_TYPES):
            raw_stage = task_stage_map.get(ev.task_id or "") or str(ev.payload.get("stage") or "")
            buckets.setdefault(normalize_stage_id(raw_stage), dict(z))["guardrail_blocks"] += 1
    stages: list[dict[str, Any]] = [
        {"stage_id": sid, "label": _STAGE_LABEL.get(sid, sid), **vals}
        for sid, vals in sorted(buckets.items(), key=lambda kv: _STAGE_ORDER.get(kv[0], 99))
    ]
    fp_n = sum(int(s["first_pass"]) for s in stages)
    retries = sum(int(s["content_retries"]) + int(s["infra_retries"]) for s in stages)
    blocks = sum(int(s["guardrail_blocks"]) for s in stages)
    denom = fp_n + retries
    return {
        "stages": stages, "first_pass_rate_pct": round((fp_n / denom) * 100.0, 1) if denom else 0.0,
        "total_retries": retries, "total_blocks": blocks,
    }


def build_gate_rail(
    tasks: list[Task], approvals: list[Approval], pending_gates: list[dict[str, Any]]
) -> dict[str, Any]:
    """Build 15-stage progress rail & 6 canonical G0..G4 gate milestone statuses."""
    by_stage: dict[str, Task] = {}
    for task in tasks:
        sid = normalize_stage_id(task.stage, task.role.value)
        prev = by_stage.get(sid)
        if prev is None or (
            _STAGE_STATE_RANK.get(task.state.value, 0) > _STAGE_STATE_RANK.get(prev.state.value, 0)
        ):
            by_stage[sid] = task
    stages = [
        {"stage_id": s.stage_id, "short_label": s.short_label, "title": s.title, "gate": s.gate,
         "state": by_stage[s.stage_id].state.value if s.stage_id in by_stage else "idle",
         "task_id": by_stage[s.stage_id].task_id if s.stage_id in by_stage else None}
        for s in STAGE_META_15
    ]
    latest_app = {a.gate_id: a for a in approvals}
    pend_map = {str(g["gate_id"]): g for g in pending_gates if g.get("gate_id")}
    gates: list[dict[str, Any]] = []
    for sp in CANONICAL_GATE_SPECS:
        pend = pend_map.get(sp.gate_id) or next((v for k, v in pend_map.items() if k.startswith(f"{sp.gate_id}_")), None)  # noqa: E501
        app = latest_app.get(sp.gate_id) or next((v for k, v in latest_app.items() if k.startswith(f"{sp.gate_id}_")), None)  # noqa: E501
        if pend is not None:
            status, digest, who = "pending", str(pend.get("artifact_digest") or "") or None, None
        elif app is not None and app.decision in {"approved", "rejected"}:
            status, digest, who = app.decision, app.artifact_digest, app.principal_id
        else:
            status, digest, who = "locked", None, None
        gates.append({"gate_id": sp.gate_id, "title": sp.title, "stage_id": sp.stage_id,
                      "status": status, "artifact_digest": digest, "decided_by": who})
    return {"stages": stages, "gates": gates}


def _compute_blast_radius(tasks: list[Task], events: list[OutboxEvent]) -> str:
    rank = {"none": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    state_br = {TaskState.FAILED: "high", TaskState.INPUT_REQUIRED: "medium",
                TaskState.RUNNING: "low", TaskState.VALIDATING: "low", TaskState.LEASED: "low"}
    best = max((state_br.get(t.state, "none") for t in tasks), key=lambda k: rank[k], default="none")  # noqa: E501
    for ev in events:
        if ev.event_type == "breaker.tripped" or ev.payload.get("breaker_tripped"):
            return "critical"
        raw = str(ev.payload.get("blast_radius") or "").lower()
        if raw in rank and rank[raw] > rank[best]:
            best = raw
    return best


def _strip_yaml_scalar(raw: str) -> str:
    val = raw.split("#", 1)[0].strip()
    if len(val) >= 2 and val[0] == val[-1] and val[0] in {"'", '"'}:
        return val[1:-1].strip()
    return val


def _parse_inline_yaml_list(raw: str) -> set[str]:
    inner = raw.split("#", 1)[0].strip()
    if not (inner.startswith("[") and inner.endswith("]")):
        return set()
    return {
        item
        for part in inner[1:-1].split(",")
        if (item := _strip_yaml_scalar(part))
    }


def _read_workspace_enforced_packs(workspace_root: Path) -> set[str]:
    """Read explicitly enforced governance packs from `<workspace>/.raildeck/config.yaml`."""
    cfg_path = workspace_root / ".raildeck" / "config.yaml"
    if cfg_path.is_symlink() or not cfg_path.is_file():
        return set()
    try:
        lines = cfg_path.read_text(encoding="utf-8").splitlines()
    except (OSError, UnicodeDecodeError):
        return set()
    profile_name = ""
    enforced: set[str] = set()
    in_pack_list = False
    for raw_line in lines:
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if in_pack_list and stripped.startswith("- "):
            item = _strip_yaml_scalar(stripped[2:])
            if item:
                enforced.add(item)
            continue
        in_pack_list = False
        if ":" not in stripped:
            continue
        key, val = (p.strip() for p in stripped.split(":", 1))
        if key == "profile":
            profile_name = _strip_yaml_scalar(val)
        elif key in {"governance_packs", "enabled_packs"}:
            inline = _parse_inline_yaml_list(val)
            enforced.update(inline)
            in_pack_list = not inline and not _strip_yaml_scalar(val)
    if profile_name:
        profiles = load_business_flex_profiles().get("profiles", {})
        prof = profiles.get(profile_name) if isinstance(profiles, Mapping) else None
        if isinstance(prof, Mapping):
            enforced.update(str(p) for p in prof.get("default_packs", ()) if str(p))
    return enforced


def _count_active_hook_controls(state_dir: Path, events: list[OutboxEvent]) -> int:
    """Return 1 iff workspace-scoped hook controls are present or observed in outbox events."""
    has_files = (state_dir / "hook_dedup.sqlite3").is_file() or (state_dir / "hooks.json").is_file()
    if has_files or any(ev.event_type.startswith("hook.") for ev in events):
        return 1
    return 0


def _build_armed_breakdown(
    kernel_controls: int, active_hooks: int, packs: list[dict[str, Any]], cedar: int
) -> tuple[int, dict[str, int]]:
    enforced_packs = sum(1 for p in packs if bool(p.get("enforced")))
    cedar_ctrl = int(cedar > 0)
    breakdown = {
        "kernel_run_controls": kernel_controls,
        "active_hooks": active_hooks,
        "enforced_packs": enforced_packs,
        "cedar_guardrails": cedar_ctrl,
    }
    return sum(breakdown.values()), breakdown


def _empty_os_data(
    packs: list[dict[str, Any]], cedar: int, skills: list[dict[str, Any]], state_dir: Path
) -> dict[str, Any]:
    active_hooks = _count_active_hook_controls(state_dir, [])
    armed_count, breakdown = _build_armed_breakdown(0, active_hooks, packs, cedar)
    return {
        "revision": 0,
        "needs_decision": {"pending_gates": [], "blocking_dor": [], "escalations": [],
                           "proposed_skills": skills, "total_count": len(skills)},
        "guardrails": {"cedar_rules_count": cedar, "breaker_tripped": False, "budget_ceiling": None,
                       "token_utilization_pct": None, "sod_clean": True, "sod_conflicts": [],
                       "drift_findings_count": 0, "blast_radius": "none", "governance_packs": packs,
                       "armed_count": armed_count, "armed_breakdown": breakdown},
        "alerts": [],
        "charts": {
            "stage_velocity": [], "gate_rail": build_gate_rail([], [], []),
            "token_burn": {"points": [], "budget_ceiling": None, "priced_cost_usd": None,
                           "cost_display": "unpriced", "unpriced_count": 0, "total_tokens": 0,
                           "total_output_tokens": 0},
            "validation_trend": {"stages": [], "first_pass_rate_pct": 0.0, "total_retries": 0,
                                 "total_blocks": 0},
        },
    }


def assemble_run_os_data(hub: Any, run_id: str | None) -> dict[str, Any]:
    """Assemble needs_decision, guardrails, alerts, and 4 chart datasets for `run_id`."""
    ws_root = Path(hub.workspace_root).resolve()
    state_dir = state_dir_for(hub)
    enforced_ids = _read_workspace_enforced_packs(ws_root)
    packs = [
        {
            "pack_id": k,
            "title": str(v.get("title", k)),
            "enforced": k in enforced_ids,
            "status": "enforced" if k in enforced_ids else "available",
        }
        for k, v in sorted(load_governance_packs()["packs"].items())
    ]
    _, cedar = read_okf_counts(state_dir)
    skills = list_workspace_skills(hub, status="proposed")
    evals_sum = summarize_evals_for_hub(hub)
    sandbox_sum = summarize_sandbox_for_hub(hub, run_id)
    if run_id is None:
        empty = _empty_os_data(packs, cedar, skills, state_dir)
        empty["guardrails"]["sandbox"] = sandbox_sum
        empty["evals"], empty["sandbox"] = evals_sum, sandbox_sum
        return empty
    run, tasks = TaskStore(hub.db).get_run(run_id), TaskStore(hub.db).list_tasks(run_id)
    events = OutboxStore(hub.db).list_events(run_id, after_seq=0, limit=5_000)
    approvals, pending = ApprovalStore(hub.db).list_approvals(run_id), collect_pending_gates(hub.db, run_id)  # noqa: E501
    dor: list[dict[str, Any]] = []
    with contextlib.suppress(sqlite3.OperationalError):
        dor = [q.model_dump(mode="json") for q in DecisionQueueStore(hub.db).list_questions(run_id, only_open=True) if q.blocking]  # noqa: E501
    red = SecretRedactor()
    escs = [
        {"message_id": m.message_id, "sender": m.sender, "recipient": m.recipient, "kind": m.kind,
         "body": red.redact(m.body), "created_at": m.created_at.isoformat()}
        for m in InboxStore(hub.db).list_messages(run_id, direction="agent_to_manager")
        if m.acked_at is None
    ]
    ceiling, bud = run.budget_ceiling.model_dump(mode="json"), summarize_budget_entries(hub.db, run_id)  # noqa: E501
    max_tok = ceiling.get("max_tokens")
    util = round((int(bud["total_tokens"]) / int(max_tok)) * 100.0, 1) if max_tok else None
    drift, sod_conf = scan_drift_dict(hub, run_id), _sod_conflicts(approvals)
    breaker = any(
        ev.event_type == "breaker.tripped" or bool(ev.payload.get("breaker_tripped")) for ev in events  # noqa: E501
    ) or any(t.state is TaskState.FAILED for t in tasks)
    has_ceiling = any(
        ceiling.get(k) is not None for k in ("max_tokens", "max_cost_usd", "max_agent_exec_ms")
    )
    armed_count, breakdown = _build_armed_breakdown(
        int(has_ceiling) + 3, _count_active_hook_controls(state_dir, events), packs, cedar
    )
    stage_map = {t.task_id: normalize_stage_id(t.stage, t.role.value) for t in tasks}
    return {
        "revision": int(run.revision),
        "needs_decision": {"pending_gates": pending, "blocking_dor": dor, "escalations": escs,
                           "proposed_skills": skills,
                           "total_count": len(pending) + len(dor) + len(escs) + len(skills)},
        "guardrails": {"cedar_rules_count": cedar, "breaker_tripped": breaker,
                       "budget_ceiling": ceiling, "token_utilization_pct": util,
                       "sod_clean": not sod_conf, "sod_conflicts": sod_conf,
                       "drift_findings_count": int(drift.get("finding_count", 0)),
                       "blast_radius": _compute_blast_radius(tasks, events),
                       "governance_packs": packs, "armed_count": armed_count,
                       "armed_breakdown": breakdown, "sandbox": sandbox_sum},
        "alerts": collect_high_signal_alerts(events, stage_map),
        "charts": {"stage_velocity": build_stage_velocity(hub.db, run_id),
                   "token_burn": build_token_burn(hub.db, run_id, ceiling),
                   "validation_trend": build_validation_trend(hub.db, run_id, events, stage_map),
                   "gate_rail": build_gate_rail(tasks, approvals, pending)},
        "evals": evals_sum,
        "sandbox": sandbox_sum,
    }


__all__ = [
    "assemble_run_os_data", "build_gate_rail", "build_stage_velocity", "build_token_burn",
    "build_validation_trend", "collect_high_signal_alerts", "honest_cost_label",
    "list_workspace_skills", "serialize_skill_record", "state_dir_for",
]
