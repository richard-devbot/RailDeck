"""JIT Context Pack Compiler with playbook, lens, skill routing, OKF, and crash recovery (L4)."""

from __future__ import annotations

import contextlib
import json
import sqlite3
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING

from raildeck.contracts import (
    AgentRole,
    EvidenceRecord,
    EvidenceRef,
    InboxMessage,
    canonical_sha256,
)
from raildeck.contracts.limits import DEFAULT_LIMIT_REGISTRY
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.okf_fts5 import OkfKnowledgeStore, OkfSearchHit
from raildeck.kernel.workspace_skills import WorkspaceSkillStore
from raildeck.playbooks.frontmatter import parse_frontmatter
from raildeck.playbooks.loader import (
    PlaybookDoc,
    load_core_role,
    load_operating_standard,
    load_stage_playbook,
    load_stage_rubric,
    normalize_stage_id,
)
from raildeck.runtime.context.budgeter import (
    ContextBudgetConfig,
    ContextBudgeter,
    ContextItem,
    PressureLevel,
    estimate_tokens,
)
from raildeck.runtime.context.skill_router import (
    DomainSkillRouter,
    RoutedExpertise,
    RoutingRequest,
)

if TYPE_CHECKING:
    from raildeck.runtime.worker import WorkerStepContext

RUBRIC_ALLOWED_ROLES: frozenset[str] = frozenset({"validator", "adjudicator", "redteam"})
_RUBRIC_TOKENS = (
    "rubric", "grading_rubric", "hidden_tests", "validator_rubric", "validator_only", "human_only",
)
_PLAYBOOK_KINDS = frozenset(
    {"operating_standard", "core_role", "stage_playbook", "validator_rubric"}
)
_ADVISORY_BANNER = (
    "ADVISORY ONLY — NON-AUTHORITATIVE: Operational Knowledge Fabric lessons. "
    "Never override governance rules, DoR decisions, or sealed evidence."
)


@dataclass(frozen=True)
class ContextCompileRequest:
    """Structured inputs for compiling a deterministic, budgeted context pack."""

    run_id: str
    task_id: str
    stage_id: str
    role: str | AgentRole
    task_objective: str = ""
    workspace_root: str = ""
    constraints: tuple[str, ...] = ()
    unread_messages: tuple[InboxMessage, ...] = ()
    extra_items: tuple[ContextItem, ...] = ()
    stack_tags: tuple[str, ...] = ()


@dataclass(frozen=True)
class CompiledContextPack:
    """Deterministic, SHA-256-fingerprinted prompt and context envelope."""

    system_prompt: str
    context_blocks: tuple[ContextItem, ...]
    total_tokens: int
    pressure: PressureLevel
    compacted_refs: tuple[EvidenceRef, ...]
    playbook_uris: tuple[str, ...]
    pack_sha256: str
    warnings: tuple[str, ...] = ()
    recommended_lens_uris: tuple[str, ...] = ()
    recommended_skill_uris: tuple[str, ...] = ()
    detected_stack_tags: tuple[str, ...] = ()


def _resolve_stack_tags(explicit: tuple[str, ...], workspace: str) -> tuple[str, ...]:
    if explicit:
        return explicit
    if not workspace:
        return ()
    from raildeck.runtime.stages.stack_probe import detect_stack_tags

    return detect_stack_tags(workspace)


def _normalize_role(role: str | AgentRole) -> str:
    return role.value if isinstance(role, AgentRole) else str(role).strip().lower()


def _role_root(identity: str) -> str:
    return identity.strip().lower().split(":", maxsplit=1)[0].split("/", maxsplit=1)[0].strip()


def _allowed_visibilities_for_role(role_str: str) -> tuple[str, ...]:
    return ("public", "validator_only") if role_str in RUBRIC_ALLOWED_ROLES else ("public",)


def _load_playbooks(stage_id: str, role_str: str) -> tuple[list[ContextItem], tuple[str, ...]]:
    core_name = (
        "orchestrator" if role_str == "orchestrator"
        else ("validator" if role_str in RUBRIC_ALLOWED_ROLES else "builder")
    )
    docs: list[tuple[str, str, PlaybookDoc]] = [
        ("operating_standard", "operating_standard", load_operating_standard()),
        ("core_role", "core_role", load_core_role(core_name)),
    ]
    with contextlib.suppress(KeyError, ValueError, FileNotFoundError):
        docs.append(("stage_playbook", "stage_playbook", load_stage_playbook(stage_id)))
    if role_str in RUBRIC_ALLOWED_ROLES:
        with contextlib.suppress(KeyError, ValueError, FileNotFoundError):
            rubric = load_stage_rubric(stage_id, caller_role=role_str)
            docs.append(("validator_rubric", "validator_rubric", rubric))
    items = [
        ContextItem(k, kind, f"## {d.title} [{d.uri}] (sha256:{d.sha256[:12]})\n{d.content}", True)
        for k, kind, d in docs
    ]
    return items, tuple(d.uri for _, _, d in docs)


def _inject_routed_expertise(routed: RoutedExpertise, budget_tokens: int) -> list[ContextItem]:
    """Progressive Tier-2 full -> Tier-1 compact card + URI -> URI-only injection."""
    items: list[ContextItem] = []
    spent = 0
    for doc in (*routed.lenses, *routed.skills):
        is_lens = doc.kind == "lens"
        kind = "cognitive_lens" if is_lens else "domain_skill"
        key = f"{'lens' if is_lens else 'skill'}:{doc.id}"
        header = f"## {doc.title} [{doc.uri}] (sha256:{doc.sha256[:12]})"
        _, clean_body = parse_frontmatter(doc.content)
        full_text = f"{header}\n{clean_body.strip()}"
        full_tok = estimate_tokens(full_text)
        if spent + full_tok <= budget_tokens:
            items.append(ContextItem(key, kind, full_text, pinned=False))
            spent += full_tok
            continue
        if doc.tier1_summary:
            pull = f"Pull full protocol via resources/read: {doc.uri}"
            card = f"{header}\n{doc.tier1_summary}\n{pull}"
            card_tok = estimate_tokens(card)
            if spent + card_tok <= budget_tokens:
                items.append(ContextItem(key, kind, card, pinned=False))
                spent += card_tok
    return items


def _is_rubric_record(rec: EvidenceRecord) -> bool:
    vis = str(rec.subject.get("visibility", "")).strip().lower().replace("-", "_")
    hay = " ".join((
        rec.predicate_type, rec.provider, rec.operation,
        str(rec.subject.get("kind", "")), vis,
    )).lower()
    return (
        vis in {"validator_only", "human_only"}
        or any(t in hay for t in _RUBRIC_TOKENS)
        or _role_root(str(rec.subject.get("role", ""))) in RUBRIC_ALLOWED_ROLES
    )


def _is_rubric_row(eid: str, kind: str, meta_raw: str, store: EvidenceStore | None) -> bool:
    if any(tok in f"{kind} {meta_raw}".lower() for tok in _RUBRIC_TOKENS):
        return True
    if kind == "record" and store is not None:
        with contextlib.suppress(Exception):
            return _is_rubric_record(store.get_record(eid))
    return False


def _load_run_task_items(
    db: KernelDatabase, req: ContextCompileRequest
) -> tuple[list[ContextItem], str, str]:
    items: list[ContextItem] = []
    workspace = req.workspace_root
    run_row = db.query_one("SELECT * FROM runs WHERE run_id = ?", (req.run_id,))
    task_row = db.query_one("SELECT * FROM tasks WHERE task_id = ?", (req.task_id,))
    objective = req.task_objective or (str(task_row["title"]) if task_row is not None else "")
    obj = [objective] if objective else []
    if run_row is not None:
        workspace = workspace or str(run_row["workspace_root"])
        obj.append(f"Run: {req.run_id} | Stage: {req.stage_id} | Spec: {run_row['spec_digest']}")
    if obj:
        items.append(ContextItem("task_objective", "task_objective", "\n".join(obj), pinned=True))
    constraints = list(req.constraints)
    if run_row is not None:
        constraints.append(
            f"Autonomy: {run_row['autonomy_level']} | Isolation: {run_row['isolation_tier']}"
        )
    if task_row is not None:
        ceiling = json.loads(str(task_row["budget_ceiling_json"]))
        eff = ",".join(sorted(str(e) for e in ceiling.get("allowed_effects", ())))
        constraints.append(f"BudgetCeiling: effects=[{eff}] max_tokens={ceiling.get('max_tokens')}")
    if constraints:
        body = "Active Constraints:\n" + "\n".join(f"- {c}" for c in constraints)
        items.append(ContextItem("active_constraints", "constraints", body, pinned=True))
    return items, workspace, objective


def _format_dor_row(r: sqlite3.Row) -> str:
    st = "ANSWERED" if r["answer"] is not None else "OPEN"
    blk = "BLOCKING" if int(r["blocking"]) else "NON-BLOCKING"
    ans = f" -> {r['answer']} (by {r['answered_by']})" if r["answer"] else ""
    return f"- [{st}/{blk}] {r['question_id']} ({r['stage']}): {r['question']}{ans}"


def _load_dor_and_gates(db: KernelDatabase, run_id: str) -> list[ContextItem]:
    items: list[ContextItem] = []
    if db.query_one("SELECT 1 FROM sqlite_master WHERE type='table' AND name='decision_questions'"):
        rows = db.query_all(
            "SELECT question_id, stage, blocking, question, answer, answered_by "
            "FROM decision_questions WHERE run_id = ? ORDER BY created_at ASC, question_id ASC",
            (run_id,),
        )
        if rows:
            body = "DoR Decision Queue:\n" + "\n".join(_format_dor_row(r) for r in rows)
            items.append(ContextItem("dor_decisions", "dor_decisions", body, pinned=True))
    approvals = db.query_all(
        "SELECT gate_id, decision, artifact_digest, principal_id, role "
        "FROM approvals WHERE run_id = ? ORDER BY created_at ASC, approval_id ASC",
        (run_id,),
    )
    if approvals:
        lines = (
            f"- {r['gate_id']}: {r['decision']} digest={r['artifact_digest']} "
            f"by {r['principal_id']} ({r['role']})"
            for r in approvals
        )
        body = "Gate Approval Digests:\n" + "\n".join(lines)
        items.append(ContextItem("gate_digests", "gate_digest", body, pinned=True))
    return items


def _load_recovery_items(
    db: KernelDatabase, req: ContextCompileRequest, role_str: str, store: EvidenceStore | None
) -> list[ContextItem]:
    items: list[ContextItem] = []
    attempts = db.query_all(
        "SELECT attempt_id, verdict, failure_signature, content_attempt_count, infra_retry_count "
        "FROM attempts WHERE task_id = ? ORDER BY started_at ASC, rowid ASC",
        (req.task_id,),
    )
    if attempts:
        att_lines = (
            f"- {r['attempt_id']}: verdict={r['verdict'] or 'pending'} "
            f"failure_signature={r['failure_signature'] or 'none'} "
            f"content={r['content_attempt_count']} infra={r['infra_retry_count']}"
            for r in attempts
        )
        body = "Prior Attempts (Crash Recovery):\n" + "\n".join(att_lines)
        items.append(ContextItem("crash_recovery_attempts", "crash_recovery", body))
    allowed_vis = _allowed_visibilities_for_role(role_str)
    vis_ph = ", ".join("?" for _ in allowed_vis)
    ev_rows = db.query_all(
        "SELECT evidence_id, sha256_hex, byte_length, kind, metadata_json, "
        "visibility, owner_role FROM evidence_index "
        f"WHERE run_id = ? AND visibility IN ({vis_ph}) "
        "ORDER BY created_at ASC, evidence_id ASC",
        (req.run_id, *allowed_vis),
    )
    ev_lines = [
        f"- {r['evidence_id']} | sha256:{r['sha256_hex']} | {r['byte_length']}B | {r['kind']}"
        for r in ev_rows
        if role_str in RUBRIC_ALLOWED_ROLES
        or (
            _role_root(str(r["owner_role"] or "")) not in RUBRIC_ALLOWED_ROLES
            and not _is_rubric_row(
                str(r["evidence_id"]), str(r["kind"]), str(r["metadata_json"]), store
            )
        )
    ]
    if ev_lines:
        body = "Sealed Evidence Pointers:\n" + "\n".join(ev_lines)
        items.append(ContextItem("evidence_pointers", "evidence_pointer", body))
    return items


def _inbox_entry_allowed(
    role_str: str, allowed_vis: tuple[str, ...], vis_raw: str, roles: tuple[str, str]
) -> bool:
    vis = vis_raw.strip().lower().replace("-", "_") or "public"
    if vis not in allowed_vis:
        return False
    if role_str in RUBRIC_ALLOWED_ROLES:
        return True
    return all(_role_root(r) not in RUBRIC_ALLOWED_ROLES for r in roles)


def _load_inbox_item(
    db: KernelDatabase | None, req: ContextCompileRequest, role_str: str
) -> ContextItem | None:
    allowed_vis = _allowed_visibilities_for_role(role_str)
    vis_ph = ", ".join("?" for _ in allowed_vis)
    seen: set[str] = set()
    lines: list[str] = []
    if db is not None:
        rows = db.query_all(
            "SELECT message_id, sender, kind, body, visibility, owner_role FROM inbox "
            f"WHERE run_id = ? AND recipient = ? AND acked_at IS NULL "
            f"AND visibility IN ({vis_ph}) "
            "ORDER BY created_at ASC, rowid ASC",
            (req.run_id, req.task_id, *allowed_vis),
        )
        for r in rows:
            if not _inbox_entry_allowed(
                role_str, allowed_vis, str(r["visibility"] or "public"),
                (str(r["owner_role"] or ""), str(r["sender"] or "")),
            ):
                continue
            seen.add(mid := str(r["message_id"]))
            lines.append(f"- [{r['kind']}] {mid} from {r['sender']}: {r['body']}")
    for msg in req.unread_messages:
        if msg.message_id in seen:
            continue
        if not _inbox_entry_allowed(
            role_str, allowed_vis, str(msg.visibility), (str(msg.owner_role), msg.sender)
        ):
            continue
        seen.add(msg.message_id)
        lines.append(f"- [{msg.kind}] {msg.message_id} from {msg.sender}: {msg.body}")
    if not lines:
        return None
    body = "Unacknowledged Inbox Whispers:\n" + "\n".join(lines)
    return ContextItem("inbox_whispers", "crash_recovery", body)


def _load_okf_item(
    okf_store: OkfKnowledgeStore, stage_id: str, workspace_root: str
) -> ContextItem | None:
    stage_query = stage_id
    with contextlib.suppress(ValueError):
        stage_query = normalize_stage_id(stage_id)
    hits: dict[str, OkfSearchHit] = {h.entry_id: h for h in okf_store.search(stage_query, limit=3)}
    if len(hits) < 3 and (ws_tag := Path(workspace_root).name if workspace_root else ""):
        for hit in okf_store.search(ws_tag, limit=3):
            if hit.entry_id not in hits and len(hits) < 3:
                hits[hit.entry_id] = hit
    if not hits:
        return None
    lines = (
        f"- [{h.entry_id} | {h.source_kind} | {h.evidence_id}] {h.title}: {h.body}"
        for h in hits.values()
    )
    return ContextItem("okf_advisory", "advisory_okf", "\n".join((_ADVISORY_BANNER, *lines)))


def _pack_digest(
    req: ContextCompileRequest,
    role: str,
    uri_groups: tuple[tuple[str, ...], tuple[str, ...], tuple[str, ...]],
    blocks: tuple[ContextItem, ...],
) -> str:
    uris, lens_uris, skill_uris = uri_groups
    return canonical_sha256({
        "run_id": req.run_id, "task_id": req.task_id, "stage_id": req.stage_id, "role": role,
        "playbook_uris": list(uris),
        "recommended_lens_uris": list(lens_uris),
        "recommended_skill_uris": list(skill_uris),
        "blocks": [
            (b.key, b.kind, b.pinned, b.text, b.evidence_ref.evidence_id if b.evidence_ref else "")
            for b in blocks
        ],
    })


class ContextCompiler:
    """Assembles deterministic, budgeted, SHA-256-fingerprinted context packs."""

    def __init__(
        self,
        *,
        db: KernelDatabase | None = None,
        evidence_store: EvidenceStore | None = None,
        okf_store: OkfKnowledgeStore | None = None,
        budget_config: ContextBudgetConfig | None = None,
    ) -> None:
        self._db = db
        self._evidence_store = evidence_store
        self._okf_store = okf_store
        self._budget_config = budget_config if budget_config is not None else ContextBudgetConfig()
        self._router = DomainSkillRouter()

    def compile(
        self, run_id: str, task_id: str, stage_id: str, role: str | AgentRole
    ) -> CompiledContextPack:
        """Compile a deterministic context pack for `(run_id, task_id, stage_id, role)`."""
        return self.compile_request(ContextCompileRequest(run_id, task_id, stage_id, role))

    def compile_request(
        self, request: ContextCompileRequest, *,
        db: KernelDatabase | None = None, evidence_store: EvidenceStore | None = None,
        routed_budget_tokens: int | None = None,
    ) -> CompiledContextPack:
        """Compile from a full `ContextCompileRequest` with optional store overrides."""
        active_db = db if db is not None else self._db
        active_ev = evidence_store if evidence_store is not None else self._evidence_store
        role_str = _normalize_role(request.role)
        items, uris = _load_playbooks(request.stage_id, role_str)
        workspace, objective = request.workspace_root, request.task_objective
        if active_db is not None:
            rt_items, workspace, objective = _load_run_task_items(active_db, request)
            items.extend(rt_items)
            items.extend(_load_dor_and_gates(active_db, request.run_id))
            items.extend(_load_recovery_items(active_db, request, role_str, active_ev))
        else:
            if objective:
                obj_txt = f"Task Objective:\n{objective}"
                items.append(ContextItem("task_objective", "task_objective", obj_txt, pinned=True))
            if request.constraints:
                body = "Active Constraints:\n" + "\n".join(f"- {c}" for c in request.constraints)
                items.append(ContextItem("active_constraints", "constraints", body, pinned=True))
        stack_tags = _resolve_stack_tags(request.stack_tags, workspace)
        ws_path = Path(workspace) if workspace else None
        ws_store = WorkspaceSkillStore(active_db) if active_db is not None else None
        route_req = RoutingRequest(
            request.stage_id, role_str, stack_tags, objective,
            workspace_root=ws_path, workspace_skill_store=ws_store,
        )
        routed = self._router.route(route_req)
        exp_budget = DEFAULT_LIMIT_REGISTRY.get("routed_expertise_budget_tokens").resolve(
            call_value=routed_budget_tokens
        )
        items.extend(_inject_routed_expertise(routed, exp_budget))
        if inbox_item := _load_inbox_item(active_db, request, role_str):
            items.append(inbox_item)
        if self._okf_store is not None and (
            okf_item := _load_okf_item(self._okf_store, request.stage_id, workspace)
        ):
            items.append(okf_item)
        items.extend(request.extra_items)
        compacted = ContextBudgeter(
            self._budget_config, evidence_store=active_ev, run_id=request.run_id
        ).compact_items(items)
        system_prompt = "\n\n".join(b.text for b in compacted.items if b.kind in _PLAYBOOK_KINDS)
        uri_groups = (uris, routed.lens_uris, routed.skill_uris)
        digest = _pack_digest(request, role_str, uri_groups, compacted.items)
        return CompiledContextPack(
            system_prompt, compacted.items, compacted.total_tokens, compacted.pressure,
            compacted.compacted_refs, uris, digest, compacted.warnings,
            routed.lens_uris, routed.skill_uris, routed.detected_stack_tags,
        )

    def compile_for_step(
        self, ctx: WorkerStepContext, *, extra_items: Sequence[ContextItem] = ()
    ) -> CompiledContextPack:
        """Compile a JIT context pack directly from a `WorkerStepContext`."""
        cand = getattr(ctx.deps.task_store, "_db", None)
        inferred_db = self._db or (cand if isinstance(cand, KernelDatabase) else None)
        inferred_ev = self._evidence_store or getattr(ctx.deps, "evidence_store", None)
        redacted = tuple(
            m.model_copy(update={"body": ctx.redactor.redact(m.body)}) for m in ctx.unread_messages
        )
        req = ContextCompileRequest(
            ctx.run.run_id, ctx.task.task_id, ctx.task.stage, ctx.task.role,
            ctx.redactor.redact(ctx.task.title), ctx.run.workspace_root, (),
            redacted, tuple(extra_items),
        )
        return self.compile_request(req, db=inferred_db, evidence_store=inferred_ev)
