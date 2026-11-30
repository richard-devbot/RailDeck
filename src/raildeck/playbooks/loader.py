"""Pure-stdlib loader and URI resolver for Raildeck core playbooks, rubrics, and skills.

Enforces `#483` anti-leak isolation: validator-only stage rubrics (`rubrics/*.md`) are
inaccessible unless `caller_role` is in `VALIDATOR_ROLES` (`validator`, `adjudicator`, `redteam`).
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path

_PLAYBOOKS_ROOT = Path(__file__).resolve().parent

VALIDATOR_ROLES: frozenset[str] = frozenset({"validator", "adjudicator", "redteam"})
CORE_ROLES: tuple[str, ...] = ("orchestrator", "builder", "validator")
STAGE_TASK_SUFFIXES: tuple[str, ...] = (".initial", ".final", ".approve")

CANONICAL_STAGE_IDS: tuple[str, ...] = (
    "00-environment",
    "01-transcript",
    "02-requirements",
    "03-documentation",
    "04-planning",
    "05-jira",
    "06-architecture",
    "07-code",
    "08-testing",
    "09-deployment",
    "10-summary",
    "11-feedback-loop",
    "12-security-threat-model",
    "13-compliance-checker",
    "14-cost-estimation",
)

CORE_SKILL_IDS: tuple[str, ...] = (
    "plan-eng-review",
    "code-review-pr",
    "investigate",
    "security-owasp",
    "qa-only",
    "document-release",
)

_CANONICAL_STAGE_SET = frozenset(CANONICAL_STAGE_IDS)
_CORE_ROLE_SET = frozenset(CORE_ROLES)
_CORE_SKILL_SET = frozenset(CORE_SKILL_IDS)


class RubricAccessError(PermissionError):
    """Raised when a non-validator caller attempts to access a validator-only stage rubric."""


class PlaybookNotFoundError(ValueError):
    """Raised when a requested playbook, role, stage, skill, or URI does not exist."""


@dataclass(frozen=True, slots=True)
class PlaybookDoc:
    """Immutable, SHA-256-fingerprinted playbook, rubric, or skill Markdown document."""

    uri: str
    kind: str
    id: str
    title: str
    sha256: str
    bytes_len: int
    content: str


def _assert_validator_role(caller_role: str, target: str) -> str:
    normalized = caller_role.strip().lower()
    if normalized not in VALIDATOR_ROLES:
        raise RubricAccessError(
            f"Access denied (#483 anti-leak): role {caller_role!r} cannot read validator-only "
            f"rubric {target!r}; permitted roles: {sorted(VALIDATOR_ROLES)}"
        )
    return normalized


def _extract_title(content: str, fallback: str) -> str:
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("# "):
            return stripped[2:].strip()
    return fallback


@lru_cache(maxsize=64)
def _load_markdown(uri: str, kind: str, doc_id: str, rel_path: str) -> PlaybookDoc:
    target = (_PLAYBOOKS_ROOT / rel_path).resolve()
    if not target.is_relative_to(_PLAYBOOKS_ROOT) or not target.is_file():
        raise PlaybookNotFoundError(f"Playbook file missing for {uri!r}: {rel_path}")
    raw = target.read_bytes()
    content = raw.decode("utf-8")
    digest = hashlib.sha256(raw).hexdigest()
    title = _extract_title(content, doc_id)
    return PlaybookDoc(
        uri=uri,
        kind=kind,
        id=doc_id,
        title=title,
        sha256=digest,
        bytes_len=len(raw),
        content=content,
    )


def normalize_stage_id(stage_id: str) -> str:
    """Normalize a canonical stage ID or task ID (`.initial`/`.final`/`.approve`) to base stage."""
    cleaned = stage_id.strip().lower()
    for suffix in STAGE_TASK_SUFFIXES:
        if cleaned.endswith(suffix):
            cleaned = cleaned[: -len(suffix)]
            break
    if cleaned not in _CANONICAL_STAGE_SET:
        raise PlaybookNotFoundError(f"Unknown SDLC stage id: {stage_id!r}")
    return cleaned


def load_operating_standard() -> PlaybookDoc:
    """Load the Raildeck Agent Operating Standard."""
    return _load_markdown(
        "raildeck://playbook/operating-standard",
        "operating-standard",
        "operating-standard",
        "operating-standard.md",
    )


def load_core_role(role: str) -> PlaybookDoc:
    """Load a core role playbook (`orchestrator`, `builder`, or `validator`)."""
    normalized = role.strip().lower()
    if normalized not in _CORE_ROLE_SET:
        raise PlaybookNotFoundError(
            f"Unknown core role {role!r}; expected one of {list(CORE_ROLES)}"
        )
    return _load_markdown(
        f"raildeck://playbook/core/{normalized}",
        "core",
        normalized,
        f"core/{normalized}.md",
    )


def load_stage_playbook(stage_id: str) -> PlaybookDoc:
    """Load a canonical SDLC stage playbook (normalizes `.initial`/`.final`/`.approve`)."""
    canonical = normalize_stage_id(stage_id)
    return _load_markdown(
        f"raildeck://playbook/stage/{canonical}",
        "stage",
        canonical,
        f"stages/{canonical}.md",
    )


def load_stage_rubric(stage_id: str, *, caller_role: str) -> PlaybookDoc:
    """Load a validator-only stage grading rubric (`#483` anti-leak enforced)."""
    _assert_validator_role(caller_role, stage_id)
    canonical = normalize_stage_id(stage_id)
    return _load_markdown(
        f"raildeck://playbook/rubric/{canonical}",
        "rubric",
        canonical,
        f"rubrics/{canonical}.md",
    )


def load_core_skill(skill_id: str) -> PlaybookDoc:
    """Load one of the 6 distilled Raildeck core workflow skills."""
    normalized = skill_id.strip().lower()
    if normalized not in _CORE_SKILL_SET:
        raise PlaybookNotFoundError(
            f"Unknown core skill {skill_id!r}; expected one of {list(CORE_SKILL_IDS)}"
        )
    return _load_markdown(
        f"raildeck://skill/{normalized}",
        "skill",
        normalized,
        f"skills/{normalized}.md",
    )


def _catalog_entry(doc: PlaybookDoc, visibility: str) -> dict[str, str | int]:
    return {
        "uri": doc.uri,
        "kind": doc.kind,
        "id": doc.id,
        "title": doc.title,
        "sha256": doc.sha256,
        "bytes_len": doc.bytes_len,
        "visibility": visibility,
    }


def list_playbooks(
    *,
    include_rubrics: bool = False,
    caller_role: str = "builder",
) -> list[dict[str, str | int]]:
    """Return lightweight catalog metadata and SHA-256 digests without dumping document bodies."""
    if include_rubrics:
        _assert_validator_role(caller_role, "rubrics/*")
    entries: list[dict[str, str | int]] = [
        _catalog_entry(load_operating_standard(), "public"),
    ]
    for role in CORE_ROLES:
        entries.append(_catalog_entry(load_core_role(role), "public"))
    for stage_id in CANONICAL_STAGE_IDS:
        entries.append(_catalog_entry(load_stage_playbook(stage_id), "public"))
    for skill_id in CORE_SKILL_IDS:
        entries.append(_catalog_entry(load_core_skill(skill_id), "public"))
    if include_rubrics:
        for stage_id in CANONICAL_STAGE_IDS:
            doc = load_stage_rubric(stage_id, caller_role=caller_role)
            entries.append(_catalog_entry(doc, "validator_only"))
    return entries


def resolve_playbook_uri(uri: str, *, caller_role: str = "builder") -> PlaybookDoc:
    """Resolve any `raildeck://playbook/...` or `raildeck://skill/...` URI with role enforcement."""
    cleaned = uri.strip()
    if cleaned == "raildeck://playbook/operating-standard":
        return load_operating_standard()
    if cleaned.startswith("raildeck://playbook/core/"):
        return load_core_role(cleaned.removeprefix("raildeck://playbook/core/"))
    if cleaned.startswith("raildeck://playbook/stage/"):
        return load_stage_playbook(cleaned.removeprefix("raildeck://playbook/stage/"))
    if cleaned.startswith("raildeck://playbook/rubric/"):
        stage = cleaned.removeprefix("raildeck://playbook/rubric/")
        return load_stage_rubric(stage, caller_role=caller_role)
    if cleaned.startswith("raildeck://skill/"):
        return load_core_skill(cleaned.removeprefix("raildeck://skill/"))
    raise PlaybookNotFoundError(f"Unsupported or unknown playbook URI: {uri!r}")


__all__ = [
    "CANONICAL_STAGE_IDS",
    "CORE_ROLES",
    "CORE_SKILL_IDS",
    "PlaybookDoc",
    "PlaybookNotFoundError",
    "RubricAccessError",
    "STAGE_TASK_SUFFIXES",
    "VALIDATOR_ROLES",
    "list_playbooks",
    "load_core_role",
    "load_core_skill",
    "load_operating_standard",
    "load_stage_playbook",
    "load_stage_rubric",
    "normalize_stage_id",
    "resolve_playbook_uri",
]
