"""Deterministic 3-tier workspace skill Markdown drafter, repair, and SKILL.md interop (L4)."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from raildeck.contracts import AgentRole, WorkspaceSkillRecord
from raildeck.playbooks import (
    CANONICAL_PRACTICES,
    CANONICAL_STACK_TAGS,
    CANONICAL_STAGE_IDS,
    LintFinding,
    parse_frontmatter,
)
from raildeck.playbooks._linter_rules import est_tokens

_DEFAULT_STOP_SECTION = (
    "\n## Stop & Escalation Conditions\n"
    "- Escalate `NEEDS_CONTEXT` via `inbox_send` when repo policy or owner is undocumented.\n"
    "- Stop and emit `BLOCKED` after 2 consecutive verification failures; never widen scope.\n"
)
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")
_STOP_HEADING_RE = re.compile(r"^##\s+Stop(?:\s*(?:&|and)\s*Escalation)?\s+Conditions", re.I | re.M)
_FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.S)
_FORBIDDEN_YAML_CHARS = frozenset({"\n", "\r", "\x00", "\x85", "\u2028", "\u2029"})
_FLOW_UNSAFE_CHARS = frozenset({"]", "[", ",", ":", "#", "{", "}", '"', "'"})
_CANONICAL_ROLE_CLASSES = frozenset({
    "orchestrator", "planner", "builder", "reviewer", "adjudicator", "redteam",
})
_CANONICAL_AGENT_ROLES = frozenset(r.value for r in AgentRole)
_CANONICAL_STAGE_SET = frozenset(CANONICAL_STAGE_IDS)
_MAX_WORKSPACE_STACK_TAGS = 6


@dataclass(frozen=True)
class SkillDraftRequest:
    """Structured input for drafting a compact <= 4 KiB 3-tier workspace skill."""

    skill_id: str
    title: str
    practice: str
    stage_ids: tuple[str, ...]
    roles: tuple[str, ...] = ("builder", "validator")
    role_class: str = "builder"
    stack_tags: tuple[str, ...] = ()
    not_for: tuple[str, ...] = ()
    directives: tuple[str, ...] = ()
    checklist: tuple[str, ...] = ()
    stop_conditions: tuple[str, ...] = ()
    policy_refs: tuple[str, ...] = ()
    trigger: str = "explicit_request"
    source_run_id: str = ""
    source_evidence_id: str = ""
    token_budget: int = 950


def slugify_skill_id(raw: str) -> str:
    """Normalize an arbitrary string into a lowercase Raildeck skill slug."""
    cleaned = _SLUG_CLEAN_RE.sub("-", raw.strip().lower()).strip("-_")
    return cleaned or "workspace-skill"


def _reject_yaml_control(value: str, field_name: str) -> None:
    if any(ch in _FORBIDDEN_YAML_CHARS for ch in value):
        raise ValueError(
            f"YAML field {field_name!r} contains forbidden line-break or control characters"
        )


def _sanitize_yaml_scalar(value: str, field_name: str) -> str:
    """Reject YAML 1.2 line-break/control chars and emit an unambiguous JSON-quoted scalar."""
    _reject_yaml_control(value, field_name)
    return json.dumps(value.strip())


def _sanitize_yaml_token(value: str, field_name: str) -> str:
    """Validate an unquoted YAML scalar token (no newlines, control chars, or YAML delimiters)."""
    _reject_yaml_control(value, field_name)
    cleaned = value.strip()
    if not cleaned or any(ch in _FLOW_UNSAFE_CHARS or ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid YAML token for {field_name!r}: {value!r}")
    return cleaned


def _yaml_list(items: tuple[str, ...], field_name: str = "list") -> str:
    cleaned: list[str] = []
    for item in items:
        _reject_yaml_control(item, field_name)
        val = item.strip()
        if not val:
            continue
        if any(ch in _FLOW_UNSAFE_CHARS for ch in val):
            raise ValueError(f"Unsafe YAML flow-list character in {field_name!r}: {item!r}")
        cleaned.append(val)
    return "[" + ", ".join(cleaned) + "]"


def _yaml_quoted_list(items: tuple[str, ...], field_name: str = "list") -> str:
    cleaned: list[str] = []
    for item in items:
        _reject_yaml_control(item, field_name)
        val = item.strip()
        if not val:
            continue
        if any(ch in {"]", ","} for ch in val):
            raise ValueError(f"Unsafe YAML flow-list delimiter in {field_name!r}: {item!r}")
        cleaned.append(_sanitize_yaml_scalar(val, field_name))
    return "[" + ", ".join(cleaned) + "]"


def draft_skill_markdown(request: SkillDraftRequest) -> str:
    """Render a compact 3-tier Markdown workspace skill (`status: proposed`, `trust_tier: T1`)."""
    stages = request.stage_ids or ("07-code", "08-testing")
    roles = request.roles or ("builder", "validator")
    stack = request.stack_tags or ("*",)
    directives = request.directives or (
        f"Apply workspace conventions for `{request.skill_id}` without widening PolicyBroker.",
        "Cite exact `file:line` references and seal outputs via `store_evidence`.",
    )
    checklist = request.checklist or (
        "Inspect referenced workspace policy documents before mutating code.",
        "Verify invariants with bounded tests and attach digests via `store_evidence`.",
    )
    stops = request.stop_conditions or (
        "`NEEDS_CONTEXT`: Undocumented convention or owner -> queue via `inbox_send`.",
        "`BLOCKED`: 2 consecutive check failures or policy conflict -> stop and escalate.",
    )
    safe_id = _sanitize_yaml_token(request.skill_id, "skill_id")
    safe_practice = _sanitize_yaml_token(request.practice, "practice")
    safe_role_class = _sanitize_yaml_token(request.role_class, "role_class")
    safe_run_id = _sanitize_yaml_scalar(request.source_run_id, "source_run_id")
    safe_trigger = _sanitize_yaml_scalar(request.trigger, "trigger")
    safe_ev_id = _sanitize_yaml_scalar(request.source_evidence_id, "source_evidence_id")
    if "\x00" in request.title:
        raise ValueError("Skill title contains NUL byte")
    safe_title = " ".join(request.title.splitlines()).strip() or safe_id
    frontmatter = "\n".join([
        "---",
        f"id: {safe_id}",
        "kind: workspace-skill",
        'version: "1.0.0"',
        f"practice: {safe_practice}",
        "status: proposed",
        "trust_tier: T1",
        f"stage_ids: {_yaml_list(stages, 'stage_ids')}",
        f"roles: {_yaml_list(roles, 'roles')}",
        f"role_class: {safe_role_class}",
        "visibility: public",
        f"stack_tags: {_yaml_list(stack, 'stack_tags')}",
        f"not_for: {_yaml_list(request.not_for, 'not_for')}",
        "output_schema: stage_output.json",
        f"token_budget: {request.token_budget}",
        "provenance:",
        f"  synthesized_from_run: {safe_run_id}",
        f"  trigger: {safe_trigger}",
        f"  policy_refs: {_yaml_quoted_list(request.policy_refs, 'policy_refs')}",
        f"  source_evidence_id: {safe_ev_id}",
        '  approved_by: ""',
        "---",
    ])
    dir_lines = "\n".join(f"- {d.strip()}" for d in directives if d.strip())
    chk_lines = "\n".join(
        f"{idx}. {step.strip()}" for idx, step in enumerate(checklist, start=1) if step.strip()
    )
    stop_lines = "\n".join(f"- {cond.strip()}" for cond in stops if cond.strip())
    return (
        f"{frontmatter}\n\n"
        f"# Workspace Skill: {safe_title}\n\n"
        f"## Directive Summary\n{dir_lines}\n\n"
        f"## Execution Checklist\n{chk_lines}\n\n"
        f"## Stop & Escalation Conditions\n{stop_lines}\n"
    )


def auto_repair_draft(
    raw: str,
    findings: tuple[LintFinding, ...],
    request: SkillDraftRequest,
) -> str | None:
    """Deterministically repair safe structural omissions; never bypass PB-008/PB-013/oversize."""
    errors = [f for f in findings if f.severity == "ERROR"]
    if not errors:
        return None
    blocked_rules = {"PB-008", "PB-013"}
    if any(f.rule in blocked_rules for f in errors):
        return None
    if any(f.rule == "PB-010" and "Size " in f.message for f in errors):
        return None
    if any(f.rule == "PB-009" and "Reviewer mutation" in f.message for f in errors):
        return None
    repaired = raw
    rules = {f.rule for f in errors}
    if "PB-012" in rules and len((repaired + _DEFAULT_STOP_SECTION).encode("utf-8")) <= 4_096:
        repaired = repaired.rstrip() + "\n" + _DEFAULT_STOP_SECTION
    if any(f.rule == "PB-010" and "token_budget" in f.message for f in errors):
        needed = min(1_024, est_tokens(repaired) + 32)
        repaired = re.sub(
            r"(?m)^token_budget:\s*\d+\s*$",
            f"token_budget: {needed}",
            repaired,
            count=1,
        )
    if repaired == raw and "PB-009" in rules and "Missing YAML frontmatter" in errors[0].message:
        return draft_skill_markdown(request)
    return repaired if repaired != raw else None


def rewrite_frontmatter_for_approval(
    raw: str,
    *,
    status: str,
    trust_tier: str,
    approved_by: str,
) -> str:
    """Update `status`, `trust_tier`, and `approved_by` in frontmatter without altering body."""
    match = _FRONTMATTER_RE.match(raw)
    if match is None:
        raise ValueError("Cannot rewrite approval frontmatter: missing YAML frontmatter block")
    header_lines = match.group(1).splitlines()
    body = raw[match.end() :]
    safe_status = _sanitize_yaml_token(status, "status")
    safe_tier = _sanitize_yaml_token(trust_tier, "trust_tier")
    safe_actor = _sanitize_yaml_scalar(approved_by, "approved_by")
    seen_status = seen_tier = seen_approver = False
    updated: list[str] = []
    for line in header_lines:
        if re.match(r"^status\s*:", line):
            updated.append(f"status: {safe_status}")
            seen_status = True
        elif re.match(r"^trust_tier\s*:", line):
            updated.append(f"trust_tier: {safe_tier}")
            seen_tier = True
        elif re.match(r"^\s*approved_by\s*:", line):
            indent = line[: len(line) - len(line.lstrip())]
            updated.append(f"{indent}approved_by: {safe_actor}")
            seen_approver = True
        else:
            updated.append(line)
    if not seen_status:
        updated.append(f"status: {safe_status}")
    if not seen_tier:
        updated.append(f"trust_tier: {safe_tier}")
    if not seen_approver:
        updated.append(f"approved_by: {safe_actor}")
    return "---\n" + "\n".join(updated) + "\n---\n" + body


def normalize_imported_skill(
    raw: str,
    *,
    skill_id: str,
    practice: str,
    source_label: str,
) -> str:
    """Adapt an external community `SKILL.md` into Raildeck `proposed` (`T1`) workspace format."""
    meta, body = parse_frontmatter(raw)
    body_clean = body.strip()
    safe_id = _sanitize_yaml_token(skill_id, "skill_id")
    if not body_clean.startswith("# "):
        body_clean = f"# Workspace Skill: {safe_id}\n\n" + body_clean
    if "## " not in body_clean:
        body_clean = body_clean + "\n\n## Directive Summary\nFollow imported skill instructions.\n"
    if not _STOP_HEADING_RE.search(body_clean):
        body_clean = body_clean.rstrip() + "\n" + _DEFAULT_STOP_SECTION
    stages = (
        tuple(dict.fromkeys(
            s.strip().lower() for s in meta.stage_ids if s.strip().lower() in _CANONICAL_STAGE_SET
        ))
        or ("07-code", "08-testing")
    )
    roles = (
        tuple(dict.fromkeys(
            r.strip().lower() for r in meta.roles if r.strip().lower() in _CANONICAL_AGENT_ROLES
        ))
        or ("builder", "validator")
    )
    stack = (
        tuple(dict.fromkeys(
            t.strip().lower() for t in meta.stack_tags if t.strip().lower() in CANONICAL_STACK_TAGS
        ))[:_MAX_WORKSPACE_STACK_TAGS]
        or ("*",)
    )
    caller_pr = practice.strip().lower()
    meta_pr = meta.practice.strip().lower()
    if caller_pr:
        chosen_practice = _sanitize_yaml_token(caller_pr, "practice")
    elif meta_pr in CANONICAL_PRACTICES:
        chosen_practice = meta_pr
    else:
        chosen_practice = "app-engineering"
    meta_rc = meta.role_class.strip().lower()
    role_class = meta_rc if meta_rc in _CANONICAL_ROLE_CLASSES else "builder"
    budget = min(1_024, max(meta.token_budget, est_tokens(body_clean) + 180))
    safe_source = _sanitize_yaml_scalar(source_label, "source_label")
    safe_version = _sanitize_yaml_scalar(meta.version or "1.0.0", "version")
    header = "\n".join([
        "---",
        f"id: {safe_id}",
        "kind: workspace-skill",
        f"version: {safe_version}",
        f"practice: {chosen_practice}",
        "status: proposed",
        "trust_tier: T1",
        f"stage_ids: {_yaml_list(stages, 'stage_ids')}",
        f"roles: {_yaml_list(roles, 'roles')}",
        f"role_class: {role_class}",
        "visibility: public",
        f"stack_tags: {_yaml_list(stack, 'stack_tags')}",
        f"not_for: {_yaml_quoted_list(meta.not_for, 'not_for')}",
        "output_schema: stage_output.json",
        f"token_budget: {budget}",
        "provenance:",
        f"  imported_from: {safe_source}",
        '  approved_by: ""',
        "---",
    ])
    return f"{header}\n\n{body_clean}\n"


def render_agentskills_export(raw: str, record: WorkspaceSkillRecord) -> str:
    """Render an approved workspace skill as standard AgentSkills `SKILL.md` with provenance."""
    _, body = parse_frontmatter(raw)
    desc = (record.tier1_summary or f"Raildeck workspace skill ({record.practice})").splitlines()[0]
    safe_desc = _sanitize_yaml_scalar(desc.lstrip("#- ").strip()[:180], "description")
    safe_approver = _sanitize_yaml_scalar(record.approved_by, "approved_by")
    safe_run = _sanitize_yaml_scalar(record.source_run_id, "source_run_id")
    safe_ev = _sanitize_yaml_scalar(record.source_evidence_id, "source_evidence_id")
    header = "\n".join([
        "---",
        f"name: {_sanitize_yaml_token(record.skill_id, 'skill_id')}",
        f"description: {safe_desc}",
        f"version: {_sanitize_yaml_scalar(record.version, 'version')}",
        f"practice: {_sanitize_yaml_token(record.practice, 'practice')}",
        f"trust_tier: {_sanitize_yaml_token(record.trust_tier.value, 'trust_tier')}",
        "raildeck_provenance:",
        f"  sha256: {_sanitize_yaml_scalar(record.sha256, 'sha256')}",
        f"  approved_by: {safe_approver}",
        f"  source_run_id: {safe_run}",
        f"  source_evidence_id: {safe_ev}",
        "---",
    ])
    return f"{header}\n\n{body.strip()}\n"


__all__ = [
    "SkillDraftRequest",
    "auto_repair_draft",
    "draft_skill_markdown",
    "normalize_imported_skill",
    "render_agentskills_export",
    "rewrite_frontmatter_for_approval",
    "slugify_skill_id",
]
