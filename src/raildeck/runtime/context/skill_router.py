"""Deterministic integer-scored stack-aware Cognitive Lens & Domain Skill Router (Layer 4)."""

from __future__ import annotations

import hashlib
import importlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Literal

import raildeck.playbooks.frontmatter as fm
import raildeck.playbooks.loader as pl
from raildeck.contracts.limits import DEFAULT_LIMIT_REGISTRY

DocKind = Literal["lens", "skill", "specialist", "compliance"]
DocSource = Literal["core", "raildeck-packs"]
_Ctx = tuple[str, str, frozenset[str], frozenset[str]]

_WORD_RE = re.compile(r"[a-z0-9][a-z0-9_-]*")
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


@dataclass(frozen=True, slots=True)
class RoutingRequest:
    """Inputs for deterministic stack-aware Cognitive Lens and Domain Skill routing."""

    stage_id: str
    role: str = "builder"
    stack_tags: tuple[str, ...] = ()
    objective: str = ""
    max_lenses: int | None = None
    max_skills: int | None = None


@dataclass(frozen=True, slots=True)
class RoutedDoc:
    """One ranked Cognitive Lens, core skill, or optional raildeck-packs document."""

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


def _default_packs_loader() -> Any | None:
    try:
        return importlib.import_module("raildeck_packs.catalog")
    except ImportError:
        return None


def _toks(text: str) -> frozenset[str]:
    return frozenset(t for t in _WORD_RE.findall(text.lower()) if len(t) >= 2)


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
        30 * hits + (15 if primary else 0) + (10 if tier == "daily" else 0)
        + 8 * obj_hits + r_bonus + (5 if source == "core" else 0)
    )


def _score_core(
    doc: pl.PlaybookDoc, kind: DocKind, ctx: _Ctx,
    fallbacks: tuple[tuple[str, ...], tuple[str, ...]],
) -> RoutedDoc | None:
    stage, role, stack_set, obj_toks = ctx
    stages = doc.meta.stage_ids or fallbacks[0]
    r_bonus = _role_bonus(role, doc.meta.roles, doc.meta.role_class)
    if stage not in stages or r_bonus is None:
        return None
    if fm.is_validator_only_visibility(doc.meta.visibility) and role not in pl.VALIDATOR_ROLES:
        return None
    c_tags = frozenset(t for t in (doc.meta.stack_tags or fallbacks[1]) if t != "*")
    hits = c_tags & stack_set
    o_hits = len(obj_toks & (_toks(f"{doc.id} {doc.title}") | c_tags))
    sc = _score(len(hits), (stages[0] == stage, doc.meta.routing_tier, r_bonus, "core"), o_hits)
    return RoutedDoc(
        doc.uri, kind, doc.id, doc.title, "core", sc, tuple(sorted(hits)),
        doc.sha256, fm.estimate_markdown_tokens(doc.content), doc.tier1_summary, doc.content,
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
        ctx: _Ctx = (stage, role, frozenset(stack), _toks(request.objective))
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

    def _pick_lenses(self, ctx: _Ctx, cap: int) -> tuple[RoutedDoc, ...]:
        ranked: list[RoutedDoc] = []
        for lid in pl.COGNITIVE_LENS_IDS if cap > 0 else ():
            try:
                doc = pl.load_lens(lid, caller_role=ctx[1])
            except pl.RubricAccessError:
                continue
            if cand := _score_core(doc, "lens", ctx, (pl.LENS_STAGE_MAP.get(lid, ()), ("*",))):
                ranked.append(cand)
        ranked.sort(key=lambda d: (-d.score, 0, d.kind, d.id))
        return tuple(ranked[:cap])

    def _pick_skills(self, ctx: _Ctx, packs_mod: Any | None, cap: int) -> tuple[RoutedDoc, ...]:
        if cap <= 0:
            return ()
        ranked, seen = list[RoutedDoc](), set[tuple[str, str]]()
        for sid in pl.CORE_SKILL_IDS:
            fb = (_CORE_STAGES.get(sid, ()), _CORE_TAGS.get(sid, ("*",)))
            if cand := _score_core(pl.load_core_skill(sid), "skill", ctx, fb):
                seen.add(("skill", cand.id))
                ranked.append(cand)
        if packs_mod is not None:
            self._add_packs(ctx, packs_mod, ranked, seen)
        ranked.sort(key=lambda d: (-d.score, 0 if d.source == "core" else 1, d.kind, d.id))
        return tuple(
            r for item in ranked[:cap]
            if (r := (item if item.content else _materialize_pack(item, packs_mod))) is not None
        )

    def _add_packs(
        self, ctx: _Ctx, packs_mod: Any, ranked: list[RoutedDoc], seen: set[tuple[str, str]]
    ) -> None:
        stage, role, stack_set, obj_toks = ctx
        buckets = (("skill", packs_mod.list_skills), ("specialist", packs_mod.list_specialists))
        for dk, fn in buckets:
            doc_kind: DocKind = "skill" if dk == "skill" else "specialist"
            for e in fn(stage=stage):
                eid = str(e.get("id") or "")
                r_bonus = _role_bonus(role, (), str(e.get("role_class") or "").strip().lower())
                stages = tuple(str(s).lower() for s in (e.get("stage_ids") or ()))
                if not eid or (doc_kind, eid) in seen or "rubric" in eid.lower() or r_bonus is None:
                    continue
                if stage not in stages:
                    continue
                c_tags = _pack_tags(e)
                hits, tier = c_tags & stack_set, str(e.get("routing_tier") or "library").lower()
                o_hits = len(obj_toks & (_toks(f"{eid} {e.get('name', '')}") | c_tags))
                flags: tuple[bool, str, int, DocSource] = (
                    stages[0] == stage, tier.strip(), r_bonus, "raildeck-packs"
                )
                uri = (
                    f"raildeck://{'skill' if doc_kind == 'skill' else 'playbook/specialist'}/{eid}"
                )
                seen.add((doc_kind, eid))
                ranked.append(RoutedDoc(
                    uri, doc_kind, eid, str(e.get("name") or eid), "raildeck-packs",
                    _score(len(hits), flags, o_hits), tuple(sorted(hits)),
                    str(e.get("sha256") or ""), 0, "", "",
                ))


__all__ = ["DomainSkillRouter", "RoutedDoc", "RoutedExpertise", "RoutingRequest"]
