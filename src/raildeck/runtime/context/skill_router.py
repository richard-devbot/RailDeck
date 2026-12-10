"""Deterministic integer-scored stack-aware Cognitive Lens & Domain Skill Router (Layer 4)."""

from __future__ import annotations

import hashlib
import importlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import raildeck.playbooks.frontmatter as fm
import raildeck.playbooks.loader as pl
from raildeck.contracts import WorkspaceSkillRecord
from raildeck.contracts.limits import DEFAULT_LIMIT_REGISTRY
from raildeck.kernel.workspace_skills import WorkspaceSkillStore
from raildeck.runtime.context._workspace_skills_loader import (
    load_approved_workspace_skills,
    read_verified_workspace_skill,
)

DocKind = Literal["lens", "skill", "specialist", "compliance"]
DocSource = Literal["core", "workspace", "raildeck-packs"]

_WORD_RE, _PLAIN_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_-]*"), re.compile(r"[a-z0-9]+")
_CORE_STAGES = {
    "plan-eng-review": ("04-planning", "06-architecture"), "code-review-pr": ("07-code",),
    "investigate": ("07-code", "08-testing", "11-feedback-loop"), "qa-only": ("08-testing",),
    "security-owasp": ("07-code", "12-security-threat-model", "13-compliance-checker"),
    "document-release": ("03-documentation", "09-deployment", "10-summary"),
}
_CORE_TAGS = {
    "plan-eng-review": ("*",), "code-review-pr": ("*",), "investigate": ("*",),
    "security-owasp": ("security", "compliance"), "qa-only": ("playwright",),
    "document-release": ("*",),
}
_CORE_PRACTICES = {
    "plan-eng-review": "architecture-design", "code-review-pr": "app-engineering",
    "investigate": "app-engineering", "qa-only": "qa-sdet-verification",
    "security-owasp": "security-appsec-redteam", "document-release": "release-sre-delivery",
}
_TAG_SYNONYMS: dict[str, tuple[str, ...]] = {
    "py": ("python",), "ts": ("typescript",), "js": ("javascript",), "node": ("javascript",),
    "nodejs": ("javascript",), "golang": ("go",), "jvm": ("java",), "a11y": ("accessibility",),
    "postgresql": ("postgres", "sql"), "postgres": ("postgres", "sql"), "sqlite": ("sqlite", "sql"),
    "mongo": ("mongodb",), "next": ("nextjs", "react"), "nextjs": ("nextjs", "react"),
    "ux": ("accessibility", "react"), "design": ("react", "accessibility"), "api": ("rest",),
    "fastapi": ("fastapi", "python", "rest"), "django": ("django", "python", "rest"),
    "flask": ("flask", "python", "rest"), "express": ("express", "javascript", "rest"),
    "nestjs": ("nestjs", "typescript", "rest"), "container": ("docker",), "k8s": ("kubernetes",),
    "helm": ("helm", "kubernetes"), "github": ("github-actions",), "ai": ("ml",), "llm": ("ml",),
    "owasp": ("security",), "auth": ("security",), "pentest": ("security",),
    "hipaa": ("compliance",), "pci": ("compliance",), "gdpr": ("compliance",),
    "soc2": ("compliance",),
}
_SOURCE_BONUS: dict[DocSource, int] = {"core": 10, "workspace": 6, "raildeck-packs": 0}
_SOURCE_RANK: dict[DocSource, int] = {"core": 0, "workspace": 1, "raildeck-packs": 2}


@dataclass(frozen=True, slots=True)
class RoutingRequest:
    """Inputs for deterministic stack-aware Cognitive Lens and Domain Skill routing."""

    stage_id: str
    role: str = "builder"
    stack_tags: tuple[str, ...] = ()
    objective: str = ""
    max_lenses: int | None = None
    max_skills: int | None = None
    workspace_root: Path | None = None
    practice: str | None = None
    workspace_skill_store: WorkspaceSkillStore | None = None


@dataclass(frozen=True, slots=True)
class RoutedDoc:
    """One ranked Cognitive Lens, core skill, workspace skill, or optional raildeck-packs doc."""

    uri: str
    kind: DocKind
    id: str
    title: str
    source: DocSource
    score: int
    matched_tags: tuple[str, ...]
    sha256: str
    tokens: int
    tier1_summary: str
    content: str


@dataclass(frozen=True, slots=True)
class RoutedExpertise:
    """Deterministic routing decision emitted for a `(stage, role, stack)` context."""

    stage_id: str
    role: str
    detected_stack_tags: tuple[str, ...]
    lenses: tuple[RoutedDoc, ...]
    skills: tuple[RoutedDoc, ...]
    lens_uris: tuple[str, ...]
    skill_uris: tuple[str, ...]
    packs_installed: bool


@dataclass(frozen=True, slots=True)
class _RouteCtx:
    stage: str
    role: str
    stack_set: frozenset[str]
    obj_toks: frozenset[str]
    obj_words: tuple[str, ...]
    practice: str | None
    workspace_root: Path | None
    workspace_skill_store: WorkspaceSkillStore | None


def _default_packs_loader() -> Any | None:
    try:
        return importlib.import_module("raildeck_packs.catalog")
    except ImportError:
        return None


def _toks(text: str) -> frozenset[str]:
    return frozenset(t for t in _WORD_RE.findall(text.lower()) if len(t) >= 2)


def _is_vetoed(not_for: Sequence[str], ctx: _RouteCtx) -> bool:
    words = ctx.obj_words
    for raw in not_for:
        c = str(raw).strip().lower()
        if not c:
            continue
        if c in ctx.stack_set or c in ctx.obj_toks:
            return True
        parts = tuple(_PLAIN_WORD_RE.findall(c))
        span = len(parts)
        if span and any(words[i : i + span] == parts for i in range(len(words) - span + 1)):
            return True
    return False


def _pack_tags(entry: dict[str, Any]) -> frozenset[str]:
    tags = fm.CANONICAL_STACK_TAGS
    if exp := {t for r in (entry.get("stack_tags") or ()) if (t := str(r).strip().lower()) in tags}:
        return frozenset(exp)
    blob = " ".join(str(entry.get(k) or "") for k in ("id", "name", "domain", "collection"))
    return frozenset(
        t for part in _WORD_RE.findall(blob.lower()) for tok in part.split("-")
        for t in ((tok,) if tok in tags else ()) + _TAG_SYNONYMS.get(tok, ()) if t in tags
    )


def _role_bonus(role: str, roles: tuple[str, ...], role_class: str) -> int | None:
    if role in pl.VALIDATOR_ROLES:
        if role_class == "builder" or (roles and role not in roles):
            return None
        return 12 if role_class == "reviewer" else (8 if role in roles else 0)
    if roles and role not in roles:
        return None
    if role == "builder":
        return 10 if role_class == "builder" else (6 if "builder" in roles else 0)
    return 8 if role in roles else 0


def _score(hits: int, flags: tuple[bool, str, int, DocSource], obj_hits: int) -> int:
    primary, tier, r_bonus, source = flags
    return (
        30 * min(hits, 2) + (15 if primary else 0) + (10 if tier == "daily" else 0)
        + 8 * min(obj_hits, 2) + r_bonus + _SOURCE_BONUS[source]
    )


def _score_core(
    doc: pl.PlaybookDoc, kind: DocKind, ctx: _RouteCtx,
    fallbacks: tuple[tuple[str, ...], tuple[str, ...]],
) -> RoutedDoc | None:
    stages = doc.meta.stage_ids or fallbacks[0]
    r_bonus = _role_bonus(ctx.role, doc.meta.roles, doc.meta.role_class)
    if ctx.stage not in stages or r_bonus is None:
        return None
    if fm.is_validator_only_visibility(doc.meta.visibility) and ctx.role not in pl.VALIDATOR_ROLES:
        return None
    doc_pr = (doc.meta.practice or _CORE_PRACTICES.get(doc.id, "")).strip().lower()
    if kind == "skill" and ctx.practice is not None and doc_pr != ctx.practice:
        return None
    if _is_vetoed(doc.meta.not_for, ctx):
        return None
    c_tags = frozenset(t for t in (doc.meta.stack_tags or fallbacks[1]) if t != "*")
    hits = c_tags & ctx.stack_set
    o_hits = len(ctx.obj_toks & (_toks(f"{doc.id} {doc.title}") | c_tags))
    flags: tuple[bool, str, int, DocSource] = (
        stages[0] == ctx.stage, doc.meta.routing_tier, r_bonus, "core",
    )
    return RoutedDoc(
        doc.uri, kind, doc.id, doc.title, "core", _score(len(hits), flags, o_hits),
        tuple(sorted(hits)), doc.sha256, fm.estimate_markdown_tokens(doc.content),
        doc.tier1_summary, doc.content,
    )


def _materialize_pack(stub: RoutedDoc, packs_mod: Any) -> RoutedDoc | None:
    try:
        fn = packs_mod.get_skill_body if stub.kind == "skill" else packs_mod.get_specialist_body
        content = str(fn(stub.id))
    except (KeyError, ValueError):
        return None
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    tier1 = fm.extract_tier1_summary(fm.parse_frontmatter(content)[1])
    return RoutedDoc(
        stub.uri, stub.kind, stub.id, stub.title, "raildeck-packs", stub.score, stub.matched_tags,
        digest, fm.estimate_markdown_tokens(content), tier1, content,
    )


def _score_ws(rec: WorkspaceSkillRecord, content: str, ctx: _RouteCtx) -> RoutedDoc | None:
    meta, body = fm.parse_frontmatter(content)
    stages = meta.stage_ids or rec.stage_ids
    r_bonus = _role_bonus(ctx.role, meta.roles, (meta.role_class or rec.role_class).strip().lower())
    if ctx.stage not in stages or r_bonus is None:
        return None
    if fm.is_validator_only_visibility(meta.visibility) and ctx.role not in pl.VALIDATOR_ROLES:
        return None
    if _is_vetoed(meta.not_for or rec.not_for, ctx):
        return None
    raw_tags = tuple(
        t.strip().lower() for t in (meta.stack_tags or rec.stack_tags) if t and t.strip() != "*"
    )
    c_tags = frozenset(t for t in raw_tags if t in fm.CANONICAL_STACK_TAGS)
    hits = c_tags & ctx.stack_set
    title = next(
        (ln.strip()[2:].strip() for ln in body.splitlines() if ln.strip().startswith("# ")),
        rec.skill_id,
    )
    o_hits = len(ctx.obj_toks & (_toks(f"{rec.skill_id} {title}") | c_tags))
    flags: tuple[bool, str, int, DocSource] = (
        stages[0] == ctx.stage, meta.routing_tier, r_bonus, "workspace",
    )
    stuff_penalty = min(40, 10 * max(0, len(raw_tags) - 4))
    return RoutedDoc(
        f"raildeck://skill/workspace/{rec.skill_id}", "skill", rec.skill_id, title, "workspace",
        _score(len(hits), flags, o_hits) - stuff_penalty, tuple(sorted(hits)), rec.sha256,
        fm.estimate_markdown_tokens(content), fm.extract_tier1_summary(body), content,
    )


class DomainSkillRouter:
    """Pure-integer, deterministic Cognitive Lens & stack-aware skill/specialist router."""

    def __init__(self, *, packs_loader: Callable[[], Any | None] | None = None) -> None:
        self._packs_loader = _default_packs_loader if packs_loader is None else packs_loader

    def route(self, request: RoutingRequest) -> RoutedExpertise:
        """Select top-K lenses and stack-aware skills/specialists for `request`."""
        role = request.role.strip().lower() or "builder"
        stack = tuple(sorted({t.strip().lower() for t in request.stack_tags if t.strip()}))
        packs_mod = self._packs_loader()
        try:
            stage = pl.normalize_stage_id(request.stage_id)
        except pl.PlaybookNotFoundError:
            return RoutedExpertise(
                request.stage_id, role, stack, (), (), (), (), packs_mod is not None
            )
        practice = request.practice.strip().lower() if request.practice else None
        ws_root = request.workspace_root.resolve() if request.workspace_root is not None else None
        ctx = _RouteCtx(
            stage, role, frozenset(stack), _toks(request.objective),
            tuple(_PLAIN_WORD_RE.findall(request.objective.lower())),
            practice or None, ws_root, request.workspace_skill_store,
        )
        reg = DEFAULT_LIMIT_REGISTRY
        l_cap = reg.get("max_routed_lenses").resolve(call_value=request.max_lenses)
        s_cap = reg.get("max_routed_skills").resolve(call_value=request.max_skills)
        lenses, skills = self._pick_lenses(ctx, l_cap), self._pick_skills(ctx, packs_mod, s_cap)
        return RoutedExpertise(
            stage, role, stack, lenses, skills,
            tuple(d.uri for d in lenses), tuple(d.uri for d in skills), packs_mod is not None,
        )

    def route_for_stage(
        self, stage_id: str, role: str = "builder",
        *, stack_tags: tuple[str, ...] = (), objective: str = "",
    ) -> RoutedExpertise:
        """Convenience wrapper around `route(RoutingRequest(...))`."""
        return self.route(RoutingRequest(stage_id, role, stack_tags, objective))

    def _pick_lenses(self, ctx: _RouteCtx, cap: int) -> tuple[RoutedDoc, ...]:
        ranked: list[RoutedDoc] = []
        for lid in pl.COGNITIVE_LENS_IDS if cap > 0 else ():
            try:
                doc = pl.load_lens(lid, caller_role=ctx.role)
            except pl.RubricAccessError:
                continue
            if cand := _score_core(doc, "lens", ctx, (pl.LENS_STAGE_MAP.get(lid, ()), ("*",))):
                ranked.append(cand)
        ranked.sort(key=lambda d: (-d.score, 0, d.kind, d.id))
        return tuple(ranked[:cap])

    def _pick_skills(
        self, ctx: _RouteCtx, packs_mod: Any | None, cap: int
    ) -> tuple[RoutedDoc, ...]:
        if cap <= 0:
            return ()
        ranked, seen = list[RoutedDoc](), set[tuple[str, str]]()
        for sid in pl.CORE_SKILL_IDS:
            fb = (_CORE_STAGES.get(sid, ()), _CORE_TAGS.get(sid, ("*",)))
            if cand := _score_core(pl.load_core_skill(sid), "skill", ctx, fb):
                seen.add(("skill", cand.id))
                ranked.append(cand)
        if ctx.workspace_root is not None:
            self._add_workspace_skills(ctx, ranked, seen)
        if packs_mod is not None:
            self._add_packs(ctx, packs_mod, ranked, seen)
        ranked.sort(key=lambda d: (-d.score, _SOURCE_RANK[d.source], d.kind, d.id))
        picked: list[RoutedDoc] = []
        ws_selected = 0
        for item in ranked:
            if len(picked) >= cap:
                break
            if item.source == "workspace" and ws_selected >= 1:
                continue
            mat = item if item.content else _materialize_pack(item, packs_mod)
            if mat is not None:
                picked.append(mat)
                if mat.source == "workspace":
                    ws_selected += 1
        return tuple(picked)

    def _add_workspace_skills(
        self, ctx: _RouteCtx, ranked: list[RoutedDoc], seen: set[tuple[str, str]]
    ) -> None:
        assert ctx.workspace_root is not None
        core_ids = frozenset(pl.CORE_SKILL_IDS)
        ws_records = load_approved_workspace_skills(
            ctx.workspace_root, ctx.workspace_skill_store, ctx.practice
        )
        for rec in ws_records:
            sid = rec.skill_id
            if not sid or sid in core_ids or ("skill", sid) in seen or "rubric" in sid.lower():
                continue
            content = read_verified_workspace_skill(
                ctx.workspace_root, rec, ctx.workspace_skill_store
            )
            if content is not None and (cand := _score_ws(rec, content, ctx)) is not None:
                seen.add(("skill", sid))
                ranked.append(cand)

    def _add_packs(
        self, ctx: _RouteCtx, packs_mod: Any, ranked: list[RoutedDoc], seen: set[tuple[str, str]]
    ) -> None:
        buckets = (("skill", packs_mod.list_skills), ("specialist", packs_mod.list_specialists))
        for dk, fn in buckets:
            doc_kind: DocKind = "skill" if dk == "skill" else "specialist"
            for e in fn(stage=ctx.stage):
                eid = str(e.get("id") or "")
                roles = tuple(str(r).strip().lower() for r in (e.get("roles") or ()) if str(r))
                rc = str(e.get("role_class") or "").strip().lower()
                r_bonus = _role_bonus(ctx.role, roles, rc)
                stages = tuple(str(s).lower() for s in (e.get("stage_ids") or ()))
                if not eid or (doc_kind, eid) in seen or "rubric" in eid.lower() or r_bonus is None:
                    continue
                if ctx.stage not in stages or (
                    ctx.practice and str(e.get("practice") or "").strip().lower() != ctx.practice
                ):
                    continue
                if _is_vetoed(tuple(str(x) for x in (e.get("not_for") or ())), ctx):
                    continue
                c_tags = _pack_tags(e)
                hits, tier = c_tags & ctx.stack_set, str(e.get("routing_tier") or "library").lower()
                o_hits = len(ctx.obj_toks & (_toks(f"{eid} {e.get('name', '')}") | c_tags))
                flags: tuple[bool, str, int, DocSource] = (
                    stages[0] == ctx.stage, tier.strip(), r_bonus, "raildeck-packs"
                )
                pfx = "skill" if doc_kind == "skill" else "playbook/specialist"
                seen.add((doc_kind, eid))
                ranked.append(RoutedDoc(
                    f"raildeck://{pfx}/{eid}", doc_kind, eid, str(e.get("name") or eid),
                    "raildeck-packs", _score(len(hits), flags, o_hits), tuple(sorted(hits)),
                    str(e.get("sha256") or ""), 0, "", "",
                ))


__all__ = ["DomainSkillRouter", "RoutedDoc", "RoutedExpertise", "RoutingRequest"]
