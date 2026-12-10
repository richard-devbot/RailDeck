"""Cold MCP `propose_skill` tool and read-only workspace skill verification helpers (Layer 5)."""

from __future__ import annotations

import hashlib
import hmac
import sqlite3
from pathlib import Path
from typing import Any

_PROPOSE_DESC = (
    "Draft and lint (PB-001..PB-014 + CSO Phase-8) a compact <=4 KiB workspace skill under "
    ".raildeck/skills/<id>.md in status='proposed' (trust_tier='T1'). Never auto-approves; "
    "human approval via rdk skill approve or Hub is mandatory before routing activation."
)
_ROLE_CLASSES = ("orchestrator", "planner", "builder", "reviewer", "adjudicator", "redteam")
_TRIGGERS = ("explicit_request", "router_miss", "repeated_failure", "policy_codification")


def propose_skill_schema_props() -> tuple[str, dict[str, Any], tuple[str, ...]]:
    """Return `(description, input_props, required_fields)` for cold tool `propose_skill`."""
    arr: dict[str, Any] = {
        "type": "array", "items": {"type": "string", "minLength": 1}, "maxItems": 20,
    }
    props: dict[str, Any] = {
        "skill_id": {"type": "string", "minLength": 2, "description": "Kebab-case skill ID."},
        "title": {"type": "string", "minLength": 3, "description": "Concise human skill title."},
        "practice": {"type": "string", "minLength": 3, "description": "Canonical practice ID."},
        "stage_ids": {**arr, "description": "Target SDLC stage IDs (default 07-code)."},
        "roles": {**arr, "description": "Permitted Raildeck roles."},
        "role_class": {"type": "string", "enum": list(_ROLE_CLASSES), "description": "Role class."},
        "stack_tags": {**arr, "description": "Applicable stack tags."},
        "not_for": {**arr, "description": "Negative routing veto constraints."},
        "directives": {**arr, "description": "Tier-1 directive bullets (<=250 tok)."},
        "checklist": {**arr, "description": "Tier-2 numbered execution steps."},
        "stop_conditions": {**arr, "description": "Explicit stop/escalation triggers."},
        "policy_refs": {**arr, "description": "Workspace-relative policy file refs."},
        "trigger": {"type": "string", "enum": list(_TRIGGERS), "description": "Gap trigger."},
        "run_id": {"type": "string", "minLength": 1, "description": "Optional source run ID."},
        "source_evidence_id": {"type": "string", "minLength": 1, "description": "Evidence ID."},
    }
    return _PROPOSE_DESC, props, ("skill_id", "title", "practice")


def _to_tuple(raw: Any, default: tuple[str, ...] = ()) -> tuple[str, ...]:
    if not isinstance(raw, list):
        return default
    cleaned = tuple(str(x).strip() for x in raw if isinstance(x, str) and str(x).strip())
    return cleaned or default


def execute_propose_skill(runtime: Any, args: dict[str, Any]) -> dict[str, Any]:
    """Execute cold MCP tool `propose_skill` via SkillSynthesizer (Gates G1-G3, T1 proposed)."""
    from raildeck.kernel.decisions import DecisionQueueStore
    from raildeck.kernel.workspace_skills import WorkspaceSkillStore
    from raildeck.runtime.skills import SkillDraftRequest, SkillSynthesizer, SynthesizerDeps

    deps = SynthesizerDeps(
        workspace_root=runtime.workspace_root,
        store=WorkspaceSkillStore(runtime._db),
        evidence_store=runtime._evidence,
        decisions=DecisionQueueStore(runtime._db),
        outbox=runtime._outbox,
    )
    req = SkillDraftRequest(
        skill_id=str(args["skill_id"]).strip(),
        title=str(args["title"]).strip(),
        practice=str(args["practice"]).strip(),
        stage_ids=_to_tuple(args.get("stage_ids"), ("07-code", "08-testing")),
        roles=_to_tuple(args.get("roles"), ("builder", "validator")),
        role_class=str(args.get("role_class") or "builder").strip().lower(),
        stack_tags=_to_tuple(args.get("stack_tags"), ("*",)),
        not_for=_to_tuple(args.get("not_for")),
        directives=_to_tuple(args.get("directives")),
        checklist=_to_tuple(args.get("checklist")),
        stop_conditions=_to_tuple(args.get("stop_conditions")),
        policy_refs=_to_tuple(args.get("policy_refs")),
        trigger=str(args.get("trigger") or "explicit_request").strip(),
        source_run_id=str(args.get("run_id") or "").strip(),
        source_evidence_id=str(args.get("source_evidence_id") or "").strip(),
    )
    outcome = SkillSynthesizer(deps).propose_skill(req)
    lr = outcome.lint_report
    return {
        "ok": True, "skill_id": outcome.record.skill_id, "practice": outcome.record.practice,
        "status": outcome.record.status.value, "trust_tier": outcome.record.trust_tier.value,
        "sha256": outcome.record.sha256, "content_path": outcome.record.content_path,
        "requires_human_approval": True, "advisory_banner": outcome.advisory_banner,
        "repair_attempts": outcome.repair_attempts,
        "lint_summary": {
            "ok": lr.ok, "error_count": lr.error_count, "warn_count": lr.warn_count,
            "findings": [f.model_dump(mode="json") for f in lr.findings],
        },
    }


def query_ws_skill_rows(
    workspace_root: Path,
    statuses: tuple[str, ...],
    *,
    practice: str | None = None,
    skill_id: str | None = None,
) -> list[dict[str, Any]]:
    """Read `workspace_skills` rows read-only without initializing SQLite when absent."""
    db_path = workspace_root.resolve() / ".raildeck" / "kernel.sqlite3"
    if not db_path.is_file() or db_path.is_symlink():
        return []
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        clauses = [f"status IN ({','.join('?' for _ in statuses)})"]
        params: list[object] = list(statuses)
        if practice is not None:
            clauses.append("practice = ?")
            params.append(practice)
        if skill_id is not None:
            clauses.append("skill_id = ?")
            params.append(skill_id)
        sql = f"SELECT * FROM workspace_skills WHERE {' AND '.join(clauses)} ORDER BY skill_id ASC"
        return [dict(r) for r in conn.execute(sql, tuple(params)).fetchall()]
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()


def verify_ws_skill_bytes(ws_root: Path, file_path: str, expected_sha: str) -> bytes | None:
    """Fail-closed SHA-256 and path-containment verification of a workspace skill file."""
    from raildeck.kernel.os_compat import SecurityPathError
    from raildeck.kernel.workspace_skills import (
        WorkspaceSkillTamperError,
        resolve_workspace_skill_path,
    )

    try:
        resolved = resolve_workspace_skill_path(ws_root, file_path)
        raw = resolved.read_bytes() if resolved.is_file() else b""
    except (WorkspaceSkillTamperError, SecurityPathError, OSError):
        return None
    digest = hashlib.sha256(raw).hexdigest()
    if not raw or len(raw) > 4_096 or not hmac.compare_digest(digest, expected_sha):
        return None
    return raw
