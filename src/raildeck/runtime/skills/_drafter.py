"""Deterministic 3-tier workspace skill Markdown drafter, repair, and SKILL.md interop (L4)."""

from __future__ import annotations

import re
from dataclasses import dataclass

from raildeck.contracts import WorkspaceSkillRecord
from raildeck.playbooks import LintFinding, parse_frontmatter
from raildeck.playbooks._linter_rules import est_tokens

_DEFAULT_STOP_SECTION = (
    "\n## Stop & Escalation Conditions\n"
    "- Escalate `NEEDS_CONTEXT` via `inbox_send` when repo policy or owner is undocumented.\n"
    "- Stop and emit `BLOCKED` after 2 consecutive verification failures; never widen scope.\n"
)
_SLUG_CLEAN_RE = re.compile(r"[^a-z0-9_-]+")
_STOP_HEADING_RE = re.compile(r"^##\s+Stop(?:\s*(?:&|and)\s*Escalation)?\s+Conditions", re.I | re.M)
_FRONTMATTER_RE = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n?", re.S)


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


def _yaml_list(items: tuple[str, ...]) -> str:
    cleaned = [item.strip() for item in items if item.strip()]
    return "[" + ", ".join(cleaned) + "]"


def _yaml_quoted_list(items: tuple[str, ...]) -> str:
    cleaned = [item.strip().replace('"', "'") for item in items if item.strip()]
    return "[" + ", ".join(f'"{item}"' for item in cleaned) + "]"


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
    frontmatter = "\n".join([
        "---",
        f"id: {request.skill_id}",
        "kind: workspace-skill",
        'version: "1.0.0"',
        f"practice: {request.practice}",
        "status: proposed",
        "trust_tier: T1",
        f"stage_ids: {_yaml_list(stages)}",
        f"roles: {_yaml_list(roles)}",
        f"role_class: {request.role_class}",
        "visibility: public",
        f"stack_tags: {_yaml_list(stack)}",
        f"not_for: {_yaml_list(request.not_for)}",
        "output_schema: stage_output.json",
        f"token_budget: {request.token_budget}",
        "provenance:",
        f'  synthesized_from_run: "{request.source_run_id}"',
        f'  trigger: "{request.trigger}"',
        f"  policy_refs: {_yaml_quoted_list(request.policy_refs)}",
        f'  source_evidence_id: "{request.source_evidence_id}"',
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
        f"# Workspace Skill: {request.title.strip()}\n\n"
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
    safe_actor = approved_by.strip().replace('"', "'")
    seen_status = seen_tier = seen_approver = False
    updated: list[str] = []
    for line in header_lines:
        if re.match(r"^status\s*:", line):
            updated.append(f"status: {status}")
            seen_status = True
        elif re.match(r"^trust_tier\s*:", line):
            updated.append(f"trust_tier: {trust_tier}")
            seen_tier = True
        elif re.match(r"^\s*approved_by\s*:", line):
            indent = line[: len(line) - len(line.lstrip())]
            updated.append(f'{indent}approved_by: "{safe_actor}"')
            seen_approver = True
        else:
            updated.append(line)
    if not seen_status:
        updated.append(f"status: {status}")
    if not seen_tier:
        updated.append(f"trust_tier: {trust_tier}")
    if not seen_approver:
        updated.append(f'approved_by: "{safe_actor}"')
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
    if not body_clean.startswith("# "):
        body_clean = f"# Workspace Skill: {skill_id}\n\n" + body_clean
    if "## " not in body_clean:
        body_clean = body_clean + "\n\n## Directive Summary\nFollow imported skill instructions.\n"
    if not _STOP_HEADING_RE.search(body_clean):
        body_clean = body_clean.rstrip() + "\n" + _DEFAULT_STOP_SECTION
    stages = meta.stage_ids or ("07-code", "08-testing")
    roles = meta.roles or ("builder", "validator")
    stack = meta.stack_tags or ("*",)
    role_class = meta.role_class or "builder"
    budget = max(meta.token_budget, min(1_024, est_tokens(body_clean) + 180))
    safe_source = source_label.replace('"', "'")
    header = "\n".join([
        "---",
        f"id: {skill_id}",
        "kind: workspace-skill",
        f'version: "{meta.version or "1.0.0"}"',
        f"practice: {meta.practice or practice}",
        "status: proposed",
        "trust_tier: T1",
        f"stage_ids: {_yaml_list(stages)}",
        f"roles: {_yaml_list(roles)}",
        f"role_class: {role_class}",
        "visibility: public",
        f"stack_tags: {_yaml_list(stack)}",
        f"not_for: {_yaml_list(meta.not_for)}",
        f"output_schema: {meta.output_schema or 'stage_output.json'}",
        f"token_budget: {budget}",
        "provenance:",
        f'  imported_from: "{safe_source}"',
        '  approved_by: ""',
        "---",
    ])
    return f"{header}\n\n{body_clean}\n"


def render_agentskills_export(raw: str, record: WorkspaceSkillRecord) -> str:
    """Render an approved workspace skill as standard AgentSkills `SKILL.md` with provenance."""
    _, body = parse_frontmatter(raw)
    desc = (record.tier1_summary or f"Raildeck workspace skill ({record.practice})").splitlines()[0]
    safe_desc = desc.lstrip("#- ").strip().replace('"', "'")[:180]
    safe_approver = record.approved_by.replace('"', "'")
    header = "\n".join([
        "---",
        f"name: {record.skill_id}",
        f'description: "{safe_desc}"',
        f'version: "{record.version}"',
        f"practice: {record.practice}",
        f"trust_tier: {record.trust_tier.value}",
        "raildeck_provenance:",
        f'  sha256: "{record.sha256}"',
        f'  approved_by: "{safe_approver}"',
        f'  source_run_id: "{record.source_run_id}"',
        f'  source_evidence_id: "{record.source_evidence_id}"',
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
