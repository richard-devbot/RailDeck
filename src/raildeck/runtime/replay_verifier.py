"""Offline 6-pillar Pure-Replay verifier for Flight Recorder attestations (Layer 4)."""

from __future__ import annotations

import base64
import hmac
import json
import os
import sqlite3
import stat
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, TypedDict, Unpack

from pydantic import ValidationError

from raildeck.contracts import (
    AgentRole,
    Approval,
    Decision,
    EvidenceRecord,
    PolicyContext,
    Task,
    TaskState,
    ToolAction,
    canonical_json_bytes,
    sha256_hex,
    utc_now,
)
from raildeck.governance.broker import decide
from raildeck.governance.crystallizer import CrystallizedRule
from raildeck.governance.policy import action_digest, compute_policy_digest
from raildeck.kernel._approval_queries import canonical_principal_id
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.attestation import compute_run_verdict, verify_flight_recorder_bundle
from raildeck.kernel.budgets import BudgetLedger
from raildeck.kernel.db import KernelDatabase, ensure_utc, iso_to_dt, json_loads_dict
from raildeck.kernel.ed25519 import key_id_from_public_bytes
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OUTBOX_CHAIN_VERSION, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.checkpoints.cow import SymlinkEscapeError, compute_tree_digest
from raildeck.runtime.checkpoints.graph import CheckpointGraph, CheckpointNode

_SYSTEM_ACTORS = frozenset({"kernel", "validator", "orchestrator", "goal_verifier", "system"})
_OPTION_KEYS = frozenset({"state_dir", "public_key_hex", "allow_untrusted_embedded_key"})
_PILLARS = (
    "dsse_signature", "outbox_chain", "evidence_integrity",
    "checkpoints", "policy_replay", "dag_verdict_sod",
)


class ReplayVerifyOptions(TypedDict, total=False):
    """Optional keyword arguments for `replay_verify_bundle`."""

    state_dir: Path | str | None
    public_key_hex: str | None
    allow_untrusted_embedded_key: bool


@dataclass(frozen=True)
class ReplayVerifyResult:
    """Result of offline 6-pillar pure-replay verification for a Flight Recorder bundle."""

    ok: bool
    run_id: str
    statement_digest: str
    checks: dict[str, bool]
    tool_calls_replayed: int
    evidence_blobs_verified: int
    checkpoints_verified: int
    outbox_events_verified: int
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize verification result to a plain JSON-safe dictionary."""
        return {**asdict(self), "errors": list(self.errors)}


def _subj_map(stmt: dict[str, Any], prefix: str) -> dict[str, str]:
    return {
        str(s["name"]).removeprefix(prefix): str(s.get("digest", {}).get("sha256", ""))
        for s in stmt.get("subject", [])
        if str(s.get("name", "")).startswith(prefix)
    }


def _verify_outbox_pillar(
    db: KernelDatabase, run_id: str, pred_outbox: dict[str, Any]
) -> tuple[list[sqlite3.Row], list[str]]:
    res = OutboxStore(db).verify_chain(run_id)
    errors = list(res.errors)
    rows = db.query_all(
        "SELECT seq, task_id, event_type, actor, payload_json, occurred_at FROM outbox "
        "WHERE run_id = ? ORDER BY seq ASC",
        (run_id,),
    )
    expected = {
        "chain_version": OUTBOX_CHAIN_VERSION,
        "chain_sha256": res.head_hash,
        "high_water_seq": res.high_water_seq,
        "event_count": res.event_count,
    }
    for key, val in expected.items():
        if pred_outbox.get(key) != val:
            errors.append(f"predicate.outbox.{key} mismatch: {pred_outbox.get(key)!r} != {val!r}")
    return rows, errors


def _verify_evidence_pillar(
    db: KernelDatabase, evidence: EvidenceStore, run_id: str, stmt: dict[str, Any]
) -> tuple[list[tuple[str, bytes]], list[str]]:
    errors, pred_by_id = [], {}
    for item in stmt["predicate"].get("evidence", []):
        eid, dig = item.get("evidence_id"), item.get("sha256")
        if isinstance(eid, str) and isinstance(dig, str):
            pred_by_id[eid] = dig
        else:
            errors.append("predicate.evidence entry missing evidence_id or sha256")
    subj_by_id = _subj_map(stmt, "raildeck:evidence/")
    db_ids = {
        str(r["evidence_id"])
        for r in db.query_all("SELECT evidence_id FROM evidence_index WHERE run_id = ?", (run_id,))
    }
    if set(pred_by_id) != db_ids:
        errors.append("predicate.evidence set does not match evidence_index for run")
    if set(subj_by_id) != set(pred_by_id):
        errors.append("in-toto subject[] evidence set does not match predicate.evidence")
    blobs: list[tuple[str, bytes]] = []
    for eid in sorted(set(pred_by_id) | db_ids):
        try:
            raw = evidence.get_bytes(eid)
        except Exception as exc:  # noqa: BLE001
            errors.append(f"evidence blob {eid} failed integrity check: {exc}")
            continue
        actual = sha256_hex(raw)
        if eid in pred_by_id and not hmac.compare_digest(pred_by_id[eid], actual):
            errors.append(f"evidence {eid} sha256 mismatch against predicate.evidence")
        if eid in subj_by_id and not hmac.compare_digest(subj_by_id[eid], actual):
            errors.append(f"evidence {eid} sha256 mismatch against statement subject[]")
        blobs.append((eid, raw))
    return blobs, errors


def _check_snapshot_readonly(snap_path: Path) -> str | None:
    if os.name != "posix":
        return None
    if os.lstat(snap_path).st_mode & 0o222:
        return f"snapshot root {snap_path} is writable"
    for dirpath, dirnames, filenames in os.walk(snap_path, followlinks=False):
        cur = Path(dirpath)
        for name in (*dirnames, *filenames):
            child = cur / name
            mode = os.lstat(child).st_mode
            if (stat.S_ISREG(mode) or stat.S_ISDIR(mode)) and (mode & 0o222):
                return f"snapshot entry {child.relative_to(snap_path)} has write bits set"
    return None


def _collect_checkpoint_refs(
    stmt: dict[str, Any], outbox_rows: list[sqlite3.Row]
) -> tuple[dict[str, str], list[str]]:
    errors, pred_cps, outbox_cps = [], {}, {}
    for cp in stmt["predicate"].get("checkpoints", []):
        cid = cp.get("checkpoint_id") if isinstance(cp, dict) else None
        dig = cp.get("tree_digest") if isinstance(cp, dict) else None
        if isinstance(cid, str) and cid and isinstance(dig, str) and dig:
            pred_cps[cid] = dig
        else:
            errors.append("predicate.checkpoints entry missing checkpoint_id or tree_digest")
    for row in outbox_rows:
        if str(row["event_type"]) == "checkpoint.recorded":
            p = json_loads_dict(str(row["payload_json"]))
            cid, dig = p.get("checkpoint_id"), p.get("tree_digest")
            if isinstance(cid, str) and cid and isinstance(dig, str) and dig:
                outbox_cps[cid] = dig
    if pred_cps != outbox_cps:
        errors.append("predicate.checkpoints does not match checkpoint.recorded outbox events")
    expected_subj = {cid: dig.removeprefix("sha256:") for cid, dig in pred_cps.items()}
    if _subj_map(stmt, "raildeck:checkpoint/") != expected_subj:
        errors.append("in-toto subject[] checkpoints do not match predicate.checkpoints")
    return pred_cps, errors


def _verify_one_checkpoint(
    cid: str, node: CheckpointNode | None, expected: str | None
) -> str | None:
    if node is None:
        return f"checkpoint {cid} missing from CheckpointGraph"
    target = node.tree_digest if expected is None else expected
    if expected is not None and node.tree_digest != expected:
        return f"checkpoint {cid} graph digest differs from predicate"
    snap_path = Path(node.snapshot_path)
    try:
        computed = compute_tree_digest(snap_path)
    except (OSError, SymlinkEscapeError) as exc:
        return f"checkpoint {cid} tree digest error: {exc}"
    if computed != target:
        return f"checkpoint {cid} digest mismatch: expected {target}, got {computed}"
    if (ro_err := _check_snapshot_readonly(snap_path)) is not None:
        return f"checkpoint {cid} immutability violation: {ro_err}"
    return None


def _verify_checkpoints_pillar(
    state_dir: Path, run_id: str, stmt: dict[str, Any], outbox_rows: list[sqlite3.Row]
) -> tuple[int, list[str]]:
    pred_cps, errors = _collect_checkpoint_refs(stmt, outbox_rows)
    graph_nodes: dict[str, CheckpointNode] = {}
    if (state_dir / "checkpoints" / "index.sqlite3").exists():
        with CheckpointGraph(state_dir) as graph:
            graph_nodes = {n.checkpoint_id: n for n in graph.list_timeline(run_id)}
    verified = 0
    for cid in sorted(set(pred_cps) | set(graph_nodes)):
        err = _verify_one_checkpoint(cid, graph_nodes.get(cid), pred_cps.get(cid))
        if err is not None:
            errors.append(err)
        else:
            verified += 1
    return verified, errors


def _replay_one_tool_call(
    eid: str,
    rec: EvidenceRecord,
    *,
    run_autonomy: str | None = None,
    verified_digests: frozenset[str] = frozenset(),
) -> str | None:
    params, norm = rec.parameters, rec.normalized_result
    for req_key in ("tool_action", "policy_context", "policy_digest"):
        if req_key not in params:
            return f"tool_call {eid} missing required replay field parameters.{req_key}"
    if "decision" not in norm:
        return f"tool_call {eid} missing required replay field normalized_result.decision"
    try:
        action = ToolAction.model_validate(params["tool_action"])
        ctx = PolicyContext.model_validate(params["policy_context"])
        recorded = Decision.model_validate(norm["decision"])
        raw_rules = params.get("crystallized_rules", [])
        if not isinstance(raw_rules, list):
            return f"tool_call {eid} parameters.crystallized_rules must be a list"
        rules = [CrystallizedRule.model_validate(r) for r in raw_rules]
    except ValidationError as exc:
        return f"tool_call {eid} invalid replay schema: {exc.errors()[0]['msg']}"
    if not hmac.compare_digest(compute_policy_digest(ctx, rules), str(params["policy_digest"])):
        return f"tool_call {eid} policy_digest mismatch"
    replay_ctx = ctx
    if (
        params.get("arguments_redacted") is True
        and isinstance(params.get("raw_action_digest"), str)
        and params["raw_action_digest"] in ctx.approved_digests
    ):
        approved = ctx.approved_digests | frozenset({action_digest(action)})
        replay_ctx = ctx.model_copy(update={"approved_digests": approved})
    replayed = decide(action, replay_ctx, crystallized_rules=rules)
    if (replayed.outcome, replayed.rule_id, replayed.blast_radius) != (
        recorded.outcome, recorded.rule_id, recorded.blast_radius,
    ):
        return (
            f"tool_call {eid} replay divergence: "
            f"replayed=({replayed.outcome.value},{replayed.rule_id},{replayed.blast_radius.value}) "
            f"recorded=({recorded.outcome.value},{recorded.rule_id},{recorded.blast_radius.value})"
        )
    _rank = {"read_only_recon": 0, "supervised_writes": 1, "auto_pilot": 2}
    if run_autonomy in _rank and _rank.get(ctx.autonomy_level.value, 99) > _rank[run_autonomy]:
        return (
            f"tool_call {eid} policy_context autonomy '{ctx.autonomy_level.value}' "
            f"exceeds persisted run autonomy '{run_autonomy}'"
        )
    if (
        ctx.approved_digests
        and verified_digests
        and not ctx.approved_digests.issubset(verified_digests)
    ):
        return f"tool_call {eid} policy_context cites unverified approved_digests"
    return None


def _verify_policy_replay_pillar(
    blobs: list[tuple[str, bytes]],
    *,
    run_autonomy: str | None = None,
    verified_digests: frozenset[str] = frozenset(),
) -> tuple[int, list[str]]:
    replayed_count, errors = 0, []
    for eid, raw in blobs:
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            continue
        if not isinstance(parsed, dict) or parsed.get("predicate_type") != "raildeck.tool_call.v1":
            continue
        try:
            rec = EvidenceRecord.model_validate(parsed)
        except ValidationError as exc:
            errors.append(f"tool_call {eid} invalid EvidenceRecord: {exc.errors()[0]['msg']}")
            continue
        err = _replay_one_tool_call(
            eid, rec, run_autonomy=run_autonomy, verified_digests=verified_digests
        )
        if err is not None:
            errors.append(err)
        else:
            replayed_count += 1
    return replayed_count, errors


def _check_dag_acyclic_and_ordered(tasks: list[Task], outbox_rows: list[sqlite3.Row]) -> list[str]:
    errors, by_id, color = [], {t.task_id: t for t in tasks}, {}

    def _dfs(tid: str) -> None:
        color[tid] = 1
        for dep in by_id[tid].depends_on:
            if dep not in by_id:
                errors.append(f"task {tid} depends on unknown task {dep}")
            elif color.get(dep, 0) == 1:
                errors.append(f"DAG cycle detected involving {tid} -> {dep}")
            elif color.get(dep, 0) == 0:
                _dfs(dep)
        color[tid] = 2

    for tid in by_id:
        if color.get(tid, 0) == 0:
            _dfs(tid)
    succeeded: set[str] = set()
    for row in outbox_rows:
        etype, tid_val = str(row["event_type"]), row["task_id"]
        payload = json_loads_dict(str(row["payload_json"]))
        if etype == "task.leased" and isinstance(tid_val, str) and tid_val in by_id:
            if unmet := [d for d in by_id[tid_val].depends_on if d not in succeeded]:
                errors.append(f"task {tid_val} leased at seq {row['seq']} before deps: {unmet}")
        elif isinstance(tid_val, str) and (
            (etype == "task.validation_committed" and payload.get("next_state") == "succeeded")
            or (etype == "task.state_changed" and payload.get("to") == "succeeded")
        ):
            succeeded.add(tid_val)
    return errors


def _add_actor(target: set[str], value: object) -> None:
    if isinstance(value, str) and (cleaned := value.strip()) and cleaned not in _SYSTEM_ACTORS:
        target.add(cleaned)


def _collect_run_builders(
    db: KernelDatabase, run_id: str, tasks: list[Task], outbox_rows: list[sqlite3.Row]
) -> set[str]:
    builders: set[str] = set()
    builder_tids = {t.task_id for t in tasks if t.role is AgentRole.BUILDER}
    for t in tasks:
        if t.role is AgentRole.BUILDER:
            _add_actor(builders, t.lease_owner)
    for row in outbox_rows:
        payload = json_loads_dict(str(row["payload_json"]))
        if str(row["event_type"]) == "task.leased" and row["task_id"] in builder_tids:
            _add_actor(builders, row["actor"])
        _add_actor(builders, payload.get("builder_principal_id"))
    for row in db.query_all("SELECT sender, payload_json FROM inbox WHERE run_id = ?", (run_id,)):
        payload = json_loads_dict(str(row["payload_json"]))
        if payload.get("kind") == "harness_submission":
            for val in (
                row["sender"], payload.get("harness_id"),
                payload.get("actor"), payload.get("submitted_by"),
            ):
                _add_actor(builders, val)
    return builders


def _derive_deploy_at(
    tasks: list[Task], outbox_rows: list[sqlite3.Row], stmt: dict[str, Any]
) -> datetime:
    deploy_tids = {t.task_id for t in tasks if t.stage.strip().lower() == "09-deployment"}
    release_dt: datetime | None = None
    succeeded_commit_dt: datetime | None = None
    any_commit_dt: datetime | None = None
    for row in outbox_rows:
        etype = str(row["event_type"])
        if etype == "release.executed":
            release_dt = iso_to_dt(str(row["occurred_at"]))
        elif etype == "task.validation_committed" and row["task_id"] in deploy_tids:
            ev_dt = iso_to_dt(str(row["occurred_at"]))
            any_commit_dt = ev_dt
            if json_loads_dict(str(row["payload_json"])).get("next_state") == "succeeded":
                succeeded_commit_dt = ev_dt
    for candidate in (release_dt, succeeded_commit_dt, any_commit_dt):
        if candidate is not None:
            return candidate
    gen_at = stmt.get("predicate", {}).get("generated_at")
    if isinstance(gen_at, str) and gen_at.strip():
        try:
            return iso_to_dt(gen_at)
        except ValueError:
            pass
    return utc_now()


def _check_deployment_gates(
    latest_g2: Approval | None,
    latest_g3: Approval | None,
    deploy_at: datetime,
    errors: list[str],
) -> None:
    ref_time = ensure_utc(deploy_at)
    for label, apr in (("G2", latest_g2), ("G3", latest_g3)):
        if apr is None or apr.decision != "approved":
            errors.append(f"09-deployment succeeded without approved {label} gate")
        elif ensure_utc(apr.created_at) > ref_time:
            errors.append(f"09-deployment {label} approval was created after deployment")
        elif ensure_utc(apr.expires_at) <= ref_time:
            errors.append(f"09-deployment {label} approval is expired")
    if latest_g2 is not None and latest_g3 is not None:
        d2, d3 = latest_g2.artifact_digest, latest_g3.artifact_digest
        if not d2 or d2 != d3:
            errors.append("09-deployment G2/G3 artifact_digest mismatch or empty")


def _extra_pub_keys(public_key_hex: str | None) -> tuple[tuple[str, str], ...]:
    if not public_key_hex or not public_key_hex.strip():
        return ()
    cleaned = public_key_hex.strip().lower()
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return ()
    if len(raw) != 32:
        return ()
    return ((key_id_from_public_bytes(raw), cleaned),)


def _check_sod_invariants(
    db: KernelDatabase,
    run_id: str,
    tasks: list[Task],
    outbox_rows: list[sqlite3.Row],
) -> tuple[list[str], Approval | None, Approval | None]:
    errors, raw_builders = [], _collect_run_builders(db, run_id, tasks, outbox_rows)
    builders = {canonical_principal_id(b) for b in raw_builders if b.strip()}
    approval_store = ApprovalStore(db)
    g2_p, g3_p, latest_g2, latest_g3 = set[str](), set[str](), None, None
    for apr in approval_store.list_approvals(run_id):
        u = apr.gate_id.strip().upper()
        gate = "G2" if u in {"G2", "G2_REVIEW"} else ("G3" if u in {"G3", "G3_RELEASE"} else u)
        latest_g2 = apr if gate == "G2" else latest_g2
        latest_g3 = apr if gate == "G3" else latest_g3
        if apr.decision != "approved":
            continue
        canon_p = canonical_principal_id(apr.principal_id)
        if canon_p in builders:
            errors.append(f"SoD: builder {apr.principal_id!r} self-approved {apr.gate_id}")
        if gate == "G2":
            g2_p.add(canon_p)
        elif gate == "G3":
            g3_p.add(canon_p)
    if overlap := sorted(g2_p & g3_p):
        errors.append(f"SoD violation: G2/G3 principal overlap: {overlap}")
    return errors, latest_g2, latest_g3


def _check_predicate_db_parity(
    db: KernelDatabase,
    run_id: str,
    stmt: dict[str, Any],
    tasks: list[Task],
) -> list[str]:
    pred = stmt["predicate"]
    task_store = TaskStore(db)
    tasks_out = [t.model_dump(mode="json", exclude={"run_id", "budget_ceiling"}) for t in tasks]
    attempts_out = [
        {
            **a.model_dump(mode="json", exclude={"run_id", "cost_usd"}),
            "cost_display": a.cost_display,
        }
        for t in tasks
        for a in task_store.list_attempts(t.task_id)
    ]
    approvals_out = [
        apr.model_dump(mode="json", exclude={"run_id"})
        for apr in ApprovalStore(db).list_approvals(run_id)
    ]
    budget = BudgetLedger(db).summarize(run_id)
    telemetry_out = {
        **asdict(budget),
        "total_cost_usd": (
            None
            if budget.total_cost_usd is None
            else format(budget.total_cost_usd.normalize(), "f")
        ),
        "cost_display": budget.cost_display,
    }
    errors: list[str] = []
    for section, db_val in (
        ("tasks", tasks_out),
        ("attempts", attempts_out),
        ("approvals", approvals_out),
        ("telemetry", telemetry_out),
    ):
        if canonical_json_bytes(db_val) != canonical_json_bytes(pred.get(section)):
            errors.append(f"predicate.{section} diverges from persisted SQLite {section}")
    return errors


def _verify_dag_verdict_sod_pillar(
    db: KernelDatabase,
    run_id: str,
    stmt: dict[str, Any],
    outbox_rows: list[sqlite3.Row],
) -> list[str]:
    task_store = TaskStore(db)
    run, tasks = task_store.get_run(run_id), task_store.list_tasks(run_id)
    errors = _check_dag_acyclic_and_ordered(tasks, outbox_rows)
    attempts_by_task = {t.task_id: task_store.list_attempts(t.task_id) for t in tasks}
    expected_v, pred_v = (
        compute_run_verdict(run, tasks, attempts_by_task).value,
        stmt["predicate"].get("verdict"),
    )
    if pred_v != expected_v:
        errors.append(f"verdict mismatch: predicate={pred_v!r} recomputed={expected_v!r}")
    sod_errs, latest_g2, latest_g3 = _check_sod_invariants(db, run_id, tasks, outbox_rows)
    errors.extend(sod_errs)
    deployed = any(
        t.stage.strip().lower() == "09-deployment" and t.state is TaskState.SUCCEEDED for t in tasks
    )
    if deployed:
        deploy_at = _derive_deploy_at(tasks, outbox_rows, stmt)
        _check_deployment_gates(latest_g2, latest_g3, deploy_at, errors)
    errors.extend(_check_predicate_db_parity(db, run_id, stmt, tasks))
    return errors


def replay_verify_bundle(
    bundle: dict[str, Any], *, db_path: Path | str, evidence_dir: Path | str,
    **options: Unpack[ReplayVerifyOptions],
) -> ReplayVerifyResult:
    """Run complete 6-pillar offline pure-replay verification against persisted run state."""
    if unknown := set(options) - _OPTION_KEYS:
        raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
    dsse = verify_flight_recorder_bundle(
        bundle,
        public_key_hex=options.get("public_key_hex"),
        allow_untrusted_embedded_key=bool(options.get("allow_untrusted_embedded_key", False)),
    )
    if not dsse.ok:
        failed = dict.fromkeys(_PILLARS, False)
        return ReplayVerifyResult(
            False, dsse.run_id, dsse.statement_digest, failed, 0, 0, 0, 0, dsse.errors
        )
    stmt = json.loads(base64.b64decode(str(bundle["payload"]).encode("ascii"), validate=True))
    resolved_db = Path(db_path).resolve()
    raw_state = options.get("state_dir")
    state_dir = resolved_db.parent if raw_state is None else Path(raw_state).resolve()
    pred_outbox = stmt["predicate"].get("outbox", {})
    with KernelDatabase(resolved_db, read_only=True) as db:
        evidence = EvidenceStore(evidence_dir, db=db)
        outbox_rows, outbox_errs = _verify_outbox_pillar(db, dsse.run_id, pred_outbox)
        blobs, ev_errs = _verify_evidence_pillar(db, evidence, dsse.run_id, stmt)
        cp_count, cp_errs = _verify_checkpoints_pillar(state_dir, dsse.run_id, stmt, outbox_rows)
        run_row = db.query_one(
            "SELECT autonomy_level FROM runs WHERE run_id = ?", (dsse.run_id,)
        )
        run_autonomy = str(run_row["autonomy_level"]) if run_row is not None else None
        apr_store = ApprovalStore(db)
        extra_keys = _extra_pub_keys(options.get("public_key_hex"))
        bad_sigs = apr_store.find_invalid_signatures(dsse.run_id, extra_public_keys=extra_keys)
        bad_aids = {aid for aid, _ in bad_sigs}
        verified_digests = frozenset(
            a.artifact_digest
            for a in apr_store.list_approvals(dsse.run_id)
            if a.decision == "approved" and a.approval_id not in bad_aids
        )
        tool_count, policy_errs = _verify_policy_replay_pillar(
            blobs, run_autonomy=run_autonomy, verified_digests=verified_digests
        )
        try:
            dag_sod_errs = _verify_dag_verdict_sod_pillar(db, dsse.run_id, stmt, outbox_rows)
        except (KeyError, ValueError, sqlite3.Error) as exc:
            dag_sod_errs = [f"DAG/SoD state error: {exc}"]
        for aid, gid in bad_sigs:
            dag_sod_errs.append(
                f"Approval {aid!r} ({gid}) missing or invalid Ed25519 operator signature"
            )
    all_errors = (*outbox_errs, *ev_errs, *cp_errs, *policy_errs, *dag_sod_errs)
    checks = {
        "dsse_signature": True, "outbox_chain": not outbox_errs,
        "evidence_integrity": not ev_errs, "checkpoints": not cp_errs,
        "policy_replay": not policy_errs, "dag_verdict_sod": not dag_sod_errs,
    }
    return ReplayVerifyResult(
        not all_errors, dsse.run_id, dsse.statement_digest, checks,
        tool_count, len(blobs), cp_count, len(outbox_rows), all_errors,
    )


__all__ = ["ReplayVerifyOptions", "ReplayVerifyResult", "replay_verify_bundle"]
