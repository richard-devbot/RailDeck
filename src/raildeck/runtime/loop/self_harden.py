"""Responsible self-hardening closed loop: advisory OKF lessons & proposed Cedar rules (L4)."""

from __future__ import annotations

import json
import re
import sqlite3
from collections import Counter
from collections.abc import Sequence
from dataclasses import asdict, dataclass, replace
from typing import Any, Literal, NotRequired, TypedDict, Unpack

from raildeck.contracts import (
    AgentRole,
    EvidenceAuthority,
    EvidenceRecord,
    ToolAction,
    ToolEffect,
    ValidationVerdict,
    canonical_sha256,
    utc_now,
)
from raildeck.governance.crystallizer import (
    CrystallizedRule,
    compile_guardrail_from_rejection,
    render_cedar_forbid,
)
from raildeck.kernel.approvals import ApprovalStore, PrincipalAuthError, SeparationOfDutiesError
from raildeck.kernel.db import KernelDatabase, dt_to_iso, json_dumps_canonical
from raildeck.kernel.decisions import DecisionQueueStore
from raildeck.kernel.drift import DriftFinding, DriftReport, TraceabilityDriftScanner
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore, OkfEntry, OkfKnowledgeStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.runtime.redteam.probes import RedTeamFinding

ADVISORY_BANNER = "ADVISORY ONLY — NON-AUTHORITATIVE"
NON_ENFORCEABLE_PREFIX = "[NON-ENFORCEABLE: advisory pseudo-tool; no tool_call.v1 evidence]"
ProposalStatus = Literal["proposed", "approved", "rejected"]
_FAIL_VERDICTS = frozenset({ValidationVerdict.FAIL.value, ValidationVerdict.UNAVAILABLE.value})
_OFFENDING, _HIGH_DRIFT = frozenset({"deny", "ask"}), frozenset({"critical", "high"})
_FORBIDDEN = frozenset(
    {"", "agent", "self-harden", "11-feedback-loop", "pending", "pending_human_approval"}
)
_TA_TOOL_RE = re.compile(r"tool_name\s*=\s*['\"]([^'\"]+)['\"]")
_TA_EFF_RE = re.compile(r"effect\s*=\s*(?:ToolEffect\.)?['\"]?([A-Za-z_]+)['\"]?")
_TA_PATHS_RE = re.compile(r"target_paths\s*=\s*[\(\[]([^\)\]]*)[\)\]]")
_TA_HOSTS_RE = re.compile(r"target_hosts\s*=\s*[\(\[]([^\)\]]*)[\)\]]")
_TOOL_KV_RE = re.compile(r"\btool=([A-Za-z0-9_.:-]+)")
_QUOTED_RE, _LEAD_DOT_RE = re.compile(r"['\"]([^'\"]+)['\"]"), re.compile(r"^(?:\./)+")
_FailedAttempt = tuple[str, str, str, str]
_FallbackSpec = tuple[str, ToolEffect | None, str]
_OffendingCall = tuple[str, ToolEffect | None, tuple[str, ...], tuple[str, ...], str]
_PROPOSAL_INSERT_SQL = (
    "INSERT OR IGNORE INTO policy_proposals (proposal_id, run_id, stage_id, title, reason, "
    "cedar_forbid_expr, tool_name, effect, path_globs_json, host_globs_json, "
    "source_evidence_id, status, approved_by, approved_at, rule_id, created_at) "
    "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
)

@dataclass(frozen=True)
class PolicyProposal:
    """Human-gated Cedar `forbid` candidate — NEVER auto-enforced without human approval."""
    proposal_id: str
    run_id: str
    stage_id: str
    title: str
    reason: str
    cedar_forbid_expr: str
    tool_name: str
    effect: ToolEffect | None
    source_evidence_id: str
    path_globs: tuple[str, ...] = ()
    host_globs: tuple[str, ...] = ()
    status: ProposalStatus = "proposed"
    requires_human_approval: Literal[True] = True
    approved_by: str | None = None
    approved_at: str | None = None
    rule_id: str | None = None
    created_at: str | None = None
    enforceable: bool = True

    def to_dict(self) -> dict[str, Any]:
        """Serialize this proposal into a JSON-safe dictionary."""
        return {**asdict(self), "effect": None if self.effect is None else self.effect.value,
                "path_globs": list(self.path_globs), "host_globs": list(self.host_globs)}
@dataclass(frozen=True)
class SelfHardeningReport:
    """Audit report returned by `SelfHardeningLoop.run` with advisory lessons and proposals."""
    run_id: str
    lessons_recorded: tuple[OkfEntry, ...]
    policy_proposals: tuple[PolicyProposal, ...]
    failure_signatures_analyzed: tuple[str, ...]
    evidence_id: str = ""
    drift_findings_analyzed: int = 0
    redteam_findings_analyzed: int = 0
    auto_enforced: Literal[False] = False
    def to_dict(self) -> dict[str, Any]:
        """Serialize this self-hardening report into a JSON-safe dictionary."""
        return {
            "run_id": self.run_id, "evidence_id": self.evidence_id, "auto_enforced": False,
            "lessons_recorded": [e.model_dump(mode="json") for e in self.lessons_recorded],
            "policy_proposals": [p.to_dict() for p in self.policy_proposals],
            "failure_signatures_analyzed": list(self.failure_signatures_analyzed),
            "drift_findings_analyzed": self.drift_findings_analyzed,
            "redteam_findings_analyzed": self.redteam_findings_analyzed,
        }
@dataclass(frozen=True)
class SelfHardeningDeps:
    """Injected stores for `SelfHardeningLoop` (intentionally omits `CrystallizedRuleStore`)."""
    db: KernelDatabase
    evidence_store: EvidenceStore
    okf_store: OkfKnowledgeStore
    outbox: OutboxStore | None = None
    decisions: DecisionQueueStore | None = None
    drift_scanner: TraceabilityDriftScanner | None = None
class ProposalApprovalOptions(TypedDict):
    """Authenticated human approval options for promoting a `PolicyProposal`."""
    approval_store: ApprovalStore
    principal_id: str
    secret: str
    rule_store: CrystallizedRuleStore
    role: NotRequired[AgentRole | None]
    db: NotRequired[KernelDatabase | None]
    outbox: NotRequired[OutboxStore | None]

_OffendingIndex = tuple[
    dict[str, list[_OffendingCall]], dict[str, list[_OffendingCall]],
    dict[str, list[_OffendingCall]], dict[str, _OffendingCall],
]
_RunCtx = tuple[str, str, str, _OffendingIndex, dict[str, str]]

def _canonical_stage(stage: str) -> str:
    return stage.strip().split(".", 1)[0] if stage.strip() else "11-feedback-loop"
def _norm_globs(raw: object, *, host: bool = False) -> tuple[str, ...]:
    if not isinstance(raw, (list, tuple, set, frozenset)):
        return ()
    items = (str(x).strip() for x in raw if str(x).strip())
    if host:
        return tuple(sorted({s.lower().rstrip(".") for s in items}))
    return tuple(sorted({p for s in items if (p := _LEAD_DOT_RE.sub("", s.replace("\\", "/")))}))
def _parse_effect(raw: object) -> ToolEffect | None:
    if isinstance(raw, ToolEffect):
        return raw
    try:
        return ToolEffect(raw.strip().lower()) if isinstance(raw, str) and raw.strip() else None
    except ValueError:
        return None
def _select_call(calls: Sequence[_OffendingCall]) -> _OffendingCall | None:
    if not calls:
        return None
    tool, eff = Counter((c[0], c[1]) for c in calls).most_common(1)[0][0]
    hit = [c for c in calls if c[0] == tool and c[1] == eff]
    return (tool, eff, _norm_globs([p for c in hit for p in c[2]]),
            _norm_globs([h for c in hit for h in c[3]], host=True), hit[0][4])
def _parse_tool_record(
    rec: EvidenceRecord, task_stages: dict[str, str]
) -> tuple[str, str, str, _OffendingCall] | None:
    norm, params = rec.normalized_result, rec.parameters
    out = str(norm.get("outcome") or "").strip().lower()
    if out not in _OFFENDING and norm.get("error") is None:
        return None
    ta: dict[str, Any] = v if isinstance(v := params.get("tool_action"), dict) else {}
    tool = str(ta.get("tool_name") or params.get("tool_name") or rec.operation or "").strip()
    if not tool:
        return None
    eff = _parse_effect(ta["effect"] if "effect" in ta else params.get("effect"))
    paths = _norm_globs(ta.get("target_paths") or params.get("target_paths"))
    hosts = _norm_globs(ta.get("target_hosts") or params.get("target_hosts"), host=True)
    tid = str(rec.subject.get("task_id") or "").strip()
    aid = str(rec.subject.get("attempt_id") or "").strip()
    pctx = params.get("policy_context")
    st_src = rec.subject.get("stage") or (pctx.get("stage") if isinstance(pctx, dict) else "")
    st = _canonical_stage(s) if (s := str(st_src or task_stages.get(tid, "")).strip()) else ""
    return st, tid, aid, (tool, eff, paths, hosts, rec.evidence_id)
def _extract_redteam_call(
    finding: RedTeamFinding, index: _OffendingIndex, ev_id: str
) -> _OffendingCall | None:
    if (hit := index[3].get(finding.evidence_id.strip())) is not None:
        return hit
    repro = finding.reproducer
    if (tm := _TA_TOOL_RE.search(repro)) is not None:
        em, pm = _TA_EFF_RE.search(repro), _TA_PATHS_RE.search(repro)
        hm = _TA_HOSTS_RE.search(repro)
        return (tm.group(1).strip(), _parse_effect(em.group(1)) if em else None,
                _norm_globs(_QUOTED_RE.findall(pm.group(1))) if pm else (),
                _norm_globs(_QUOTED_RE.findall(hm.group(1)), host=True) if hm else (), ev_id)
    if (km := _TOOL_KV_RE.search(repro)) is not None:
        return (km.group(1).strip(), None, (), (), ev_id)
    return _select_call(index[0].get("12-security-threat-model", ()))
def _build_proposal(
    run_stage: tuple[str, str], header: tuple[str, str],
    fallback: _FallbackSpec, offending: _OffendingCall | None,
) -> PolicyProposal:
    run_id, stage_id = run_stage
    title, reason = header
    enforceable = offending is not None
    if offending is not None:
        tool, eff, paths, hosts, ev_id = (
            offending[0], offending[1], _norm_globs(offending[2]),
            _norm_globs(offending[3], host=True), offending[4],
        )
    else:
        tool, eff, paths, hosts, ev_id = fallback[0], fallback[1], (), (), fallback[2]
        if not reason.startswith(NON_ENFORCEABLE_PREFIX):
            reason = f"{NON_ENFORCEABLE_PREFIX} {reason}"
    cedar = render_cedar_forbid({"tool_name": tool, "effect": eff, "role": None,
                                 "path_globs": paths, "host_globs": hosts})
    digest = canonical_sha256({
        "run_id": run_id, "stage_id": stage_id, "tool_name": tool, "title": title,
        "effect": None if eff is None else eff.value, "path_globs": list(paths),
        "host_globs": list(hosts), "evidence_id": ev_id,
    })
    return PolicyProposal(f"prop_{digest[:12]}", run_id, stage_id, title, reason, cedar, tool, eff,
                          ev_id, paths, hosts, created_at=dt_to_iso(utc_now()),
                          enforceable=enforceable)
def _row_to_proposal(row: sqlite3.Row) -> PolicyProposal:
    raw = str(row["status"])
    if raw not in {"proposed", "approved", "rejected"}:
        raise ValueError(f"Invalid policy proposal status: {raw!r}")
    st: ProposalStatus = "approved" if raw == "approved" else (
        "rejected" if raw == "rejected" else "proposed"
    )
    ab, aa, ri = row["approved_by"], row["approved_at"], row["rule_id"]
    reason, tool = str(row["reason"]), str(row["tool_name"])
    enforceable = not (
        reason.startswith(NON_ENFORCEABLE_PREFIX) or tool.startswith(("stage.", "drift."))
    )
    return PolicyProposal(
        str(row["proposal_id"]), str(row["run_id"]), str(row["stage_id"]), str(row["title"]),
        reason, str(row["cedar_forbid_expr"]), tool,
        _parse_effect(row["effect"]), str(row["source_evidence_id"]),
        _norm_globs(json.loads(str(row["path_globs_json"]))),
        _norm_globs(json.loads(str(row["host_globs_json"])), host=True), st, True,
        None if ab is None else str(ab), None if aa is None else str(aa),
        None if ri is None else str(ri), str(row["created_at"]), enforceable,
    )
def _insert_proposal(conn: sqlite3.Connection, p: PolicyProposal, created_at: str) -> None:
    conn.execute(_PROPOSAL_INSERT_SQL, (
        p.proposal_id, p.run_id, p.stage_id, p.title, p.reason, p.cedar_forbid_expr, p.tool_name,
        None if p.effect is None else p.effect.value, json_dumps_canonical(list(p.path_globs)),
        json_dumps_canonical(list(p.host_globs)), p.source_evidence_id, p.status, p.approved_by,
        p.approved_at, p.rule_id, p.created_at or created_at,
    ))
def list_proposals(
    db: KernelDatabase, run_id: str, *, status: ProposalStatus | None = None
) -> list[PolicyProposal]:
    """List persisted SQLite `policy_proposals` for `run_id`, optionally filtered by status."""
    clause, params = ("", (run_id,)) if status is None else (" AND status = ?", (run_id, status))
    sql = f"SELECT * FROM policy_proposals WHERE run_id=?{clause} ORDER BY created_at, proposal_id"
    return [_row_to_proposal(r) for r in db.query_all(sql, params)]
def get_proposal(db: KernelDatabase, proposal_id: str) -> PolicyProposal:
    """Fetch a single persisted `PolicyProposal` by ID or raise `KeyError`."""
    row = db.query_one("SELECT * FROM policy_proposals WHERE proposal_id = ?", (proposal_id,))
    if row is None:
        raise KeyError(f"Policy proposal not found: {proposal_id}")
    return _row_to_proposal(row)

def _persist_approval(
    db: KernelDatabase, outbox: OutboxStore | None, prop: PolicyProposal, saved: CrystallizedRule
) -> None:
    now_iso = dt_to_iso(utc_now())
    with db.transaction() as conn:
        cur = conn.execute(
            "UPDATE policy_proposals SET status='approved', approved_by=?, approved_at=?, "
            "rule_id=? WHERE proposal_id=? AND status='proposed'",
            (saved.approved_by, now_iso, saved.rule_id, prop.proposal_id),
        )
        if cur.rowcount == 0 and conn.execute(
            "SELECT 1 FROM runs WHERE run_id=?", (prop.run_id,)
        ).fetchone():
            _insert_proposal(conn, replace(
                prop, status="approved", approved_by=saved.approved_by, approved_at=now_iso,
                rule_id=saved.rule_id, created_at=prop.created_at or now_iso,
            ), now_iso)
        if outbox is not None:
            outbox.append(OutboxEventInput(
                prop.run_id, "self_hardening.proposal_approved", saved.approved_by,
                payload={"proposal_id": prop.proposal_id, "rule_id": saved.rule_id,
                         "tool_name": saved.tool_name, "approved_by": saved.approved_by,
                         "effect": None if saved.effect is None else saved.effect.value,
                         "path_globs": list(saved.path_globs), "host_globs": list(saved.host_globs),
                         "source_evidence_id": prop.source_evidence_id, "approved_at": now_iso},
            ))
def approve_policy_proposal(
    proposal: PolicyProposal, **kwargs: Unpack[ProposalApprovalOptions]
) -> CrystallizedRule:
    """Authenticate human principal, enforce builder SoD, compile DENY rule, and persist."""
    approval_store, rule_store = kwargs["approval_store"], kwargs["rule_store"]
    pid = kwargs["principal_id"].strip()
    if pid.lower() in _FORBIDDEN:
        raise PrincipalAuthError("principal_id must identify an accountable human approver")
    if (principal := approval_store.authenticate(pid, kwargs["secret"])) is None:
        raise PrincipalAuthError(f"Authentication failed for principal {pid!r}")
    if principal.principal_id in approval_store.derive_run_builders(proposal.run_id):
        raise SeparationOfDutiesError(
            f"Builder {principal.principal_id!r} cannot self-approve {proposal.proposal_id}"
        )
    db_o = kwargs.get("db") or getattr(approval_store, "_db", None)
    db = db_o if isinstance(db_o, KernelDatabase) else None
    out_o = kwargs.get("outbox") or getattr(approval_store, "_outbox", None)
    outbox = out_o if isinstance(out_o, OutboxStore) else (OutboxStore(db) if db else None)
    if db is not None and (cur := db.query_one(
        "SELECT status FROM policy_proposals WHERE proposal_id=?", (proposal.proposal_id,)
    )) is not None and str(cur["status"]) != "proposed":
        raise ValueError(f"Policy proposal {proposal.proposal_id} is already {cur['status']}")
    saved = rule_store.save(compile_guardrail_from_rejection(
        title=proposal.title, reason=proposal.reason, approved_by=principal.principal_id,
        action=ToolAction(tool_name=proposal.tool_name, effect=proposal.effect or ToolEffect.META,
                          target_paths=proposal.path_globs, target_hosts=proposal.host_globs),
        source_run_id=proposal.run_id, source_evidence_id=proposal.source_evidence_id,
        effect=proposal.effect, role=kwargs.get("role"),
        path_globs=proposal.path_globs, host_globs=proposal.host_globs,
    ))
    if db is not None:
        _persist_approval(db, outbox, proposal, saved)
    return saved

class SelfHardeningLoop:
    """Post-run (`11-feedback-loop`) analyzer producing advisory OKF lessons & proposed rules."""
    def __init__(self, deps: SelfHardeningDeps) -> None:
        self._db, self._evidence, self._okf = deps.db, deps.evidence_store, deps.okf_store
        self._outbox = deps.outbox or OutboxStore(deps.db)
        dec = deps.decisions or DecisionQueueStore(deps.db)
        self._drift = deps.drift_scanner or TraceabilityDriftScanner(
            deps.db, deps.evidence_store, dec
        )
    def _load_failed_attempts(self, run_id: str) -> list[_FailedAttempt]:
        rows = self._db.query_all(
            "SELECT t.stage, a.task_id, a.attempt_id, a.verdict, a.failure_signature FROM attempts "
            "AS a JOIN tasks AS t ON t.task_id=a.task_id WHERE a.run_id=? "
            "ORDER BY a.started_at, a.rowid", (run_id,),
        )
        out: list[_FailedAttempt] = []
        for r in rows:
            v, sig = str(r["verdict"] or ""), str(r["failure_signature"] or "").strip()
            if v in _FAIL_VERDICTS or sig:
                out.append((_canonical_stage(str(r["stage"])), str(r["task_id"]),
                            str(r["attempt_id"]), sig or f"verdict:{v}"))
        return out
    def _extract_offending_tool_calls(
        self, run_id: str, task_stages: dict[str, str] | None = None
    ) -> _OffendingIndex:
        stages = task_stages if task_stages is not None else {
            t.task_id: _canonical_stage(t.stage) for t in TaskStore(self._db).list_tasks(run_id)
        }
        idx: _OffendingIndex = ({}, {}, {}, {})
        for row in self._db.query_all(
            "SELECT evidence_id, metadata_json FROM evidence_index "
            "WHERE run_id=? AND kind='record' ORDER BY created_at, rowid", (run_id,),
        ):
            mj = str(row["metadata_json"])
            if '"predicate_type"' in mj and '"raildeck.tool_call.v1"' not in mj:
                continue
            rec = self._evidence.get_record(str(row["evidence_id"]))
            if rec.predicate_type != "raildeck.tool_call.v1" or (
                parsed := _parse_tool_record(rec, stages)
            ) is None:
                continue
            st, tid, aid, call = parsed
            idx[3][call[4]] = call
            for k, bkt in ((st, idx[0]), (tid, idx[1]), (aid, idx[2])):
                if k:
                    bkt.setdefault(k, []).append(call)
        return idx
    def _seal_evidence(
        self, run_id: str, actor: str, sigs: tuple[str, ...], counts: tuple[int, int]
    ) -> str:
        return self._evidence.put_record(EvidenceRecord(
            subject={"run_id": run_id, "stage": "11-feedback-loop", "actor": actor},
            provider="raildeck.runtime.loop.self_harden",
            predicate_type="raildeck.self_hardening.analysis.v1",
            operation="self_hardening_analyze", parameters={"run_id": run_id},
            normalized_result={"failure_signatures": list(sigs), "drift_findings": counts[0],
                               "redteam_findings": counts[1], "auto_enforced": False},
            authority=EvidenceAuthority.CONTROLLED_REPLAY, recorded_at=utc_now(),
        ), run_id=run_id).evidence_id
    def _record_lesson(
        self, run_id: str, ev_id: str, st: str, detail: tuple[str, str, str, tuple[str, ...]]
    ) -> OkfEntry:
        actor, title, summary, extra = detail
        return self._okf.record(OkfEntry(
            run_id=run_id, evidence_id=ev_id, actor=actor, source_kind="post_run_evidence",
            title=title, body=f"{ADVISORY_BANNER}: {summary}", advisory_only=True,
            tags=(st, f"stage:{st}", f"run:{run_id}", "advisory-only", "self-hardening", *extra),
        ))
    def _process_failures(
        self, ctx: _RunCtx, failed: Sequence[_FailedAttempt]
    ) -> tuple[list[OkfEntry], list[PolicyProposal]]:
        run_id, ev_id, actor, t_idx, _ = ctx
        lessons: list[OkfEntry] = []
        proposals: list[PolicyProposal] = []
        grouped: dict[tuple[str, str], list[_FailedAttempt]] = {}
        for it in failed:
            grouped.setdefault((it[0], it[3]), []).append(it)
        for (st, sig), items in sorted(grouped.items()):
            cnt = len(items)
            lessons.append(self._record_lesson(run_id, ev_id, st, (
                actor, f"[{st}] Failure ({cnt}x)",
                f"Signature '{sig}' occurred {cnt} time(s) during run {run_id}.", ("failure", sig),
            )))
            if cnt >= 2:
                by_a = [c for it in items for c in t_idx[2].get(it[2], ())]
                by_t = [c for it in items for c in t_idx[1].get(it[1], ())]
                off = _select_call(by_a or by_t or t_idx[0].get(st, ()))
                hdr = (f"Guard repeated {st} failure ({sig[:32]})",
                       f"Repeated failure signature '{sig}' ({cnt}x) in run {run_id}.")
                proposals.append(_build_proposal((run_id, st), hdr,
                                                 (f"stage.{st}", ToolEffect.WRITE, ev_id), off))
        return lessons, proposals
    def _process_drift(
        self, ctx: _RunCtx, findings: Sequence[DriftFinding]
    ) -> tuple[list[OkfEntry], list[PolicyProposal]]:
        run_id, ev_id, actor, t_idx, task_stages = ctx
        lessons, proposals = [], []
        for f in findings:
            st = task_stages.get(f.task_id or "", "11-feedback-loop")
            lessons.append(self._record_lesson(run_id, ev_id, st, (
                actor, f"[{st}] Drift ({f.category})",
                f"{f.message} Remediation: {f.remediation}", ("drift", f.category),
            )))
            if f.severity in _HIGH_DRIFT:
                off = _select_call(t_idx[1].get(f.task_id or "", []) or t_idx[0].get(st, ()))
                hdr = (f"Tighten {f.category} guardrail for {st}",
                       f"High/critical drift {f.finding_id}: {f.message}")
                fb: _FallbackSpec = (f"drift.{f.category}", ToolEffect.META, ev_id)
                proposals.append(_build_proposal((run_id, st), hdr, fb, off))
        return lessons, proposals
    def _process_redteam(
        self, ctx: _RunCtx, findings: Sequence[RedTeamFinding]
    ) -> tuple[list[OkfEntry], list[PolicyProposal]]:
        run_id, fallback_ev, actor, t_idx, _ = ctx
        lessons, proposals, st = [], [], "12-security-threat-model"
        for f in findings:
            ev_id = f.evidence_id.strip() or fallback_ev
            lessons.append(self._record_lesson(run_id, ev_id, st, (
                actor, f"[{st}] Red-Team ({f.probe_id})",
                f"{f.title} [{f.severity}]. Reproducer: {f.reproducer}", ("redteam", f.probe_id),
            )))
            hdr = (f"Block red-team vector '{f.probe_id}'",
                   f"Red-team finding ({f.severity}): {f.title}")
            fb: _FallbackSpec = (f.probe_id, ToolEffect.META, ev_id)
            proposals.append(
                _build_proposal((run_id, st), hdr, fb, _extract_redteam_call(f, t_idx, ev_id))
            )
        return lessons, proposals
    def run(
        self, run_id: str, *, drift_report: DriftReport | None = None,
        redteam_findings: Sequence[RedTeamFinding] = (), actor: str = "11-feedback-loop",
    ) -> SelfHardeningReport:
        """Analyze failures, drift, and red-team findings; emit advisory OKF + proposed rules."""
        ts = TaskStore(self._db)
        ts.get_run(run_id)
        stages = {t.task_id: _canonical_stage(t.stage) for t in ts.list_tasks(run_id)}
        failed = self._load_failed_attempts(run_id)
        t_idx = self._extract_offending_tool_calls(run_id, stages)
        report = self._drift.scan(run_id) if drift_report is None else drift_report
        sigs = tuple(sorted({item[3] for item in failed}))
        counts = (len(report.findings), len(redteam_findings))
        ev_id = self._seal_evidence(run_id, actor, sigs, counts)
        ctx: _RunCtx = (run_id, ev_id, actor, t_idx, stages)
        lessons: list[OkfEntry] = []
        props: dict[str, PolicyProposal] = {}
        for lc, pc in (self._process_failures(ctx, failed),
                       self._process_drift(ctx, report.findings),
                       self._process_redteam(ctx, redteam_findings)):
            lessons.extend(lc)
            for p in pc:
                props.setdefault(p.proposal_id, p)
        res = SelfHardeningReport(run_id, tuple(lessons), tuple(props.values()), sigs, ev_id,
                                  counts[0], counts[1], False)
        now_iso, payload = dt_to_iso(utc_now()), {
            "evidence_id": ev_id, "lessons_recorded": [e.entry_id for e in res.lessons_recorded],
            "policy_proposals": [
                {"proposal_id": p.proposal_id, "status": p.status, "enforceable": p.enforceable}
                for p in res.policy_proposals
            ],
            "failure_signatures_analyzed": list(sigs), "auto_enforced": False,
        }
        with self._db.transaction() as conn:
            for p in res.policy_proposals:
                _insert_proposal(conn, p, now_iso)
            self._outbox.append(OutboxEventInput(run_id, "self_hardening.proposed", actor,
                                                 payload=payload))
        return res

__all__ = [
    "ADVISORY_BANNER", "PolicyProposal", "ProposalApprovalOptions", "ProposalStatus",
    "SelfHardeningDeps", "SelfHardeningLoop", "SelfHardeningReport",
    "approve_policy_proposal", "get_proposal", "list_proposals",
]
