"""SQLite STRICT kernel ledger for dynamically synthesized workspace skills (Layer 3)."""

from __future__ import annotations

import hmac
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    FORBIDDEN_SKILL_APPROVERS,
    SkillPromotionReceipt,
    SkillStatus,
    SkillTrustTier,
    WorkspaceSkillRecord,
    sha256_hex,
    utc_now,
)
from raildeck.kernel.db import (
    KernelDatabase,
    dt_to_iso,
    iso_to_dt,
    json_dumps_canonical,
    json_loads_dict,
)
from raildeck.kernel.os_compat import SecurityPathError, reject_symlink_or_foreign_owner
from raildeck.kernel.trust import sign_workspace_skill_approval

_ACTIVE_STATUSES = (SkillStatus.PROPOSED.value, SkillStatus.APPROVED.value)
_APPROVED_TIERS = frozenset({
    SkillTrustTier.T3_WORKSPACE_APPROVED,
    SkillTrustTier.T4_ORG_CERTIFIED,
})


class WorkspaceSkillNotFoundError(KeyError):
    """Raised when a requested workspace skill ID is not present in the kernel ledger."""


class WorkspaceSkillTamperError(PermissionError):
    """Raised when a workspace skill fails SHA-256 integrity, symlink, or path containment."""


class WorkspaceSkillApprovalError(PermissionError):
    """Raised when an unauthorized/agent actor attempts skill approval or invalid transition."""


def require_human_approver(actor: str) -> str:
    """Validate that `actor` identifies an accountable human (never an agent or blank string)."""
    cleaned = actor.strip()
    if cleaned.lower() in FORBIDDEN_SKILL_APPROVERS:
        raise WorkspaceSkillApprovalError(
            f"Actor {actor!r} is forbidden from approving workspace skills; human gate required"
        )
    return cleaned


def _walk_no_symlink_to_root(candidate: Path, ws_root: Path, file_path: str) -> None:
    cur = candidate
    while cur != ws_root and cur != cur.parent:
        if cur.is_symlink():
            raise WorkspaceSkillTamperError(f"Symlink workspace skill rejected: {file_path!r}")
        reject_symlink_or_foreign_owner(cur)
        cur = cur.parent


def _resolve_candidate_path(workspace_root: Path, ws_root: Path, raw_path: Path) -> Path:
    if not raw_path.is_absolute():
        return ws_root / raw_path
    if raw_path.is_relative_to(ws_root):
        return raw_path
    if raw_path.is_relative_to(workspace_root):
        return ws_root / raw_path.relative_to(workspace_root)
    raise WorkspaceSkillTamperError(f"Workspace skill path escapes .raildeck/skills/: {raw_path!r}")


def resolve_workspace_skill_path(workspace_root: Path, file_path: str) -> Path:
    """Resolve a workspace skill path strictly inside `<workspace_root>/.raildeck/skills/`."""
    if not file_path or "\x00" in file_path:
        raise WorkspaceSkillTamperError(f"Invalid workspace skill path: {file_path!r}")
    raw_path = Path(file_path)
    if ".." in raw_path.parts:
        raise WorkspaceSkillTamperError(f"Parent traversal rejected in skill path: {file_path!r}")
    ws_root = workspace_root.resolve()
    raildeck_raw = ws_root / ".raildeck"
    skills_raw = raildeck_raw / "skills"
    for ancestor in (raildeck_raw, skills_raw):
        if ancestor.is_symlink():
            raise WorkspaceSkillTamperError(f"Symlink ancestor rejected: {file_path!r}")
        reject_symlink_or_foreign_owner(ancestor)
    skills_dir = skills_raw.resolve()
    if not skills_dir.is_relative_to(ws_root):
        raise WorkspaceSkillTamperError(
            f"Workspace skills directory escapes workspace root: {file_path!r}"
        )
    candidate = _resolve_candidate_path(workspace_root, ws_root, raw_path)
    _walk_no_symlink_to_root(candidate, ws_root, file_path)
    resolved = candidate.resolve()
    if (
        not resolved.is_relative_to(ws_root)
        or not resolved.is_relative_to(skills_dir)
        or resolved.parent != skills_dir
        or resolved.suffix != ".md"
    ):
        raise WorkspaceSkillTamperError(
            f"Workspace skill path escapes .raildeck/skills/: {file_path!r}"
        )
    return resolved


def _row_to_record(row: sqlite3.Row) -> WorkspaceSkillRecord:
    meta = json_loads_dict(str(row["metadata_json"]))
    approved_raw = row["approved_at"]
    return WorkspaceSkillRecord(
        skill_id=str(row["skill_id"]), version=str(row["version"]),
        practice=str(row["practice"]), role_class=str(row["role_class"]),
        status=SkillStatus(str(row["status"])), trust_tier=SkillTrustTier(str(row["trust_tier"])),
        content_path=str(row["file_path"]), sha256=str(row["sha256"]),
        bytes_len=int(meta.get("bytes_len", 0)),
        stage_ids=tuple(str(x) for x in meta.get("stage_ids", ())),
        stack_tags=tuple(str(x) for x in meta.get("stack_tags", ())),
        not_for=tuple(str(x) for x in meta.get("not_for", ())),
        tier1_summary=str(meta.get("tier1_summary", "")),
        source_run_id=str(row["source_run_id"]), source_evidence_id=str(row["source_evidence_id"]),
        approved_by=str(row["approved_by"]),
        approved_at=None if approved_raw is None else iso_to_dt(str(approved_raw)),
        created_at=iso_to_dt(str(row["created_at"])),
        updated_at=iso_to_dt(str(row["updated_at"])),
    )


class WorkspaceSkillStore:
    """SHA-256-pinned SQLite STRICT ledger for dynamically synthesized workspace skills."""

    def __init__(self, db: KernelDatabase, *, workspace_root: Path | None = None) -> None:
        self._db = db
        self.workspace_root: Path | None = workspace_root

    def _effective_workspace_root(self) -> Path:
        if self.workspace_root is not None:
            return self.workspace_root
        return (
            self._db.path.parent.parent
            if self._db.path.parent.name == ".raildeck"
            else self._db.path.parent
        )

    @property
    def db(self) -> KernelDatabase:
        """Return the backing `KernelDatabase` for multi-store atomic transactions."""
        return self._db

    def upsert_proposal(
        self,
        record: WorkspaceSkillRecord,
        *,
        trigger: str = "explicit_request",
        token_budget: int = 950,
        metadata: dict[str, Any] | None = None,
    ) -> WorkspaceSkillRecord:
        """Persist a `proposed` (`T1`/`T2`) workspace skill draft; never admits `approved`."""
        if record.status is not SkillStatus.PROPOSED:
            raise WorkspaceSkillApprovalError(
                f"upsert_proposal requires status='proposed', got {record.status.value!r}"
            )
        if record.trust_tier in _APPROVED_TIERS:
            raise WorkspaceSkillApprovalError(
                "upsert_proposal cannot assign T3/T4 trust tier without human approval"
            )
        meta_payload: dict[str, Any] = dict(metadata or {})
        meta_payload.update({
            "bytes_len": record.bytes_len, "stage_ids": list(record.stage_ids),
            "stack_tags": list(record.stack_tags), "not_for": list(record.not_for),
            "tier1_summary": record.tier1_summary,
        })
        now_iso, created_iso = dt_to_iso(utc_now()), dt_to_iso(record.created_at)
        sql = """
            INSERT INTO workspace_skills (
                skill_id, version, practice, role_class, status, trust_tier, file_path,
                sha256, token_budget, trigger, source_run_id, source_evidence_id,
                approved_by, approved_at, rejection_reason, created_at, updated_at, metadata_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, '', NULL, '', ?, ?, ?)
            ON CONFLICT(skill_id) DO UPDATE SET
                version = excluded.version, practice = excluded.practice,
                role_class = excluded.role_class, status = excluded.status,
                trust_tier = excluded.trust_tier, file_path = excluded.file_path,
                sha256 = excluded.sha256, token_budget = excluded.token_budget,
                trigger = excluded.trigger, source_run_id = excluded.source_run_id,
                source_evidence_id = excluded.source_evidence_id, approved_by = '',
                approved_at = NULL, rejection_reason = '', updated_at = excluded.updated_at,
                metadata_json = excluded.metadata_json
        """
        vals = (
            record.skill_id, record.version, record.practice, record.role_class,
            record.status.value, record.trust_tier.value, record.content_path,
            record.sha256, max(1, int(token_budget)), trigger.strip() or "explicit_request",
            record.source_run_id, record.source_evidence_id,
            created_iso, now_iso, json_dumps_canonical(meta_payload),
        )
        with self._db.transaction() as conn:
            conn.execute(sql, vals)
        loaded = self.get(record.skill_id)
        assert loaded is not None
        return loaded

    def get(self, skill_id: str) -> WorkspaceSkillRecord | None:
        """Fetch a workspace skill record by canonical `skill_id`."""
        row = self._db.query_one("SELECT * FROM workspace_skills WHERE skill_id = ?", (skill_id,))
        return None if row is None else _row_to_record(row)

    def list_skills(
        self,
        *,
        status: SkillStatus | str | None = None,
        practice: str | None = None,
    ) -> list[WorkspaceSkillRecord]:
        """List workspace skills optionally filtered by lifecycle `status` and `practice`."""
        clauses: list[str] = []
        params: list[object] = []
        if status is not None:
            clauses.append("status = ?")
            params.append(status.value if isinstance(status, SkillStatus) else str(status))
        if practice is not None:
            clauses.append("practice = ?")
            params.append(practice)
        where = f"WHERE {' AND '.join(clauses)} " if clauses else ""
        rows = self._db.query_all(
            f"SELECT * FROM workspace_skills {where}ORDER BY created_at ASC, skill_id ASC",
            tuple(params),
        )
        return [_row_to_record(row) for row in rows]

    def count_active(self) -> int:
        """Return count of active (`proposed` + `approved`) skills for anti-sprawl caps."""
        row = self._db.query_one(
            "SELECT COUNT(*) AS cnt FROM workspace_skills WHERE status IN (?, ?)",
            _ACTIVE_STATUSES,
        )
        return int(row["cnt"]) if row is not None else 0

    def count_for_run(self, run_id: str) -> int:
        """Return count of workspace skills synthesized during `run_id`."""
        row = self._db.query_one(
            "SELECT COUNT(*) AS cnt FROM workspace_skills WHERE source_run_id = ?",
            (run_id,),
        )
        return int(row["cnt"]) if row is not None else 0

    def approve(
        self,
        skill_id: str,
        *,
        expected_sha256: str,
        approved_by: str,
        trust_tier: SkillTrustTier = SkillTrustTier.T3_WORKSPACE_APPROVED,
    ) -> SkillPromotionReceipt:
        """Promote a proposed skill after human validation and constant-time SHA-256 check."""
        approver = require_human_approver(approved_by)
        if trust_tier not in _APPROVED_TIERS:
            raise WorkspaceSkillApprovalError(
                f"Approved trust_tier must be T3 or T4, got {trust_tier.value!r}"
            )
        now = utc_now()
        now_iso = dt_to_iso(now)
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT status, trust_tier, sha256, metadata_json "
                "FROM workspace_skills WHERE skill_id = ?",
                (skill_id,),
            ).fetchone()
            if row is None:
                raise WorkspaceSkillNotFoundError(f"Workspace skill not found: {skill_id!r}")
            prev_status = SkillStatus(str(row["status"]))
            prev_tier = SkillTrustTier(str(row["trust_tier"]))
            stored_sha = str(row["sha256"])
            if prev_status is not SkillStatus.PROPOSED:
                raise WorkspaceSkillApprovalError(
                    f"Skill {skill_id!r} cannot be approved from status {prev_status.value!r}"
                )
            if not hmac.compare_digest(stored_sha, expected_sha256):
                raise WorkspaceSkillTamperError(
                    f"SHA-256 mismatch for {skill_id!r}: possible TOCTOU tampering"
                )
            meta = json_loads_dict(str(row["metadata_json"]))
            op_kid, op_sig = sign_workspace_skill_approval(
                skill_id, stored_sha, self._effective_workspace_root(), approver
            )
            meta["operator_key_id"] = op_kid
            meta["operator_sig_hex"] = op_sig
            conn.execute(
                "UPDATE workspace_skills SET status = ?, trust_tier = ?, approved_by = ?, "
                "approved_at = ?, rejection_reason = '', metadata_json = ?, updated_at = ? "
                "WHERE skill_id = ?",
                (SkillStatus.APPROVED.value, trust_tier.value, approver,
                 now_iso, json_dumps_canonical(meta), now_iso, skill_id),
            )
        return SkillPromotionReceipt(
            receipt_id=f"rcpt_{secrets.token_hex(10)}", skill_id=skill_id,
            previous_status=prev_status, new_status=SkillStatus.APPROVED,
            previous_tier=prev_tier, new_tier=trust_tier,
            sha256=stored_sha, approved_by=approver, promoted_at=now,
        )

    def pin_digest(
        self,
        skill_id: str,
        *,
        expected_sha256: str,
        new_sha256: str,
        bytes_len: int,
    ) -> WorkspaceSkillRecord:
        """Atomically update pinned SHA-256 after rewriting approved frontmatter metadata."""
        now_iso = dt_to_iso(utc_now())
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT status, approved_by, sha256, metadata_json "
                "FROM workspace_skills WHERE skill_id = ?",
                (skill_id,),
            ).fetchone()
            if row is None:
                raise WorkspaceSkillNotFoundError(f"Workspace skill not found: {skill_id!r}")
            if not hmac.compare_digest(str(row["sha256"]), expected_sha256):
                raise WorkspaceSkillTamperError(f"Expected SHA-256 mismatch pinning {skill_id!r}")
            meta = json_loads_dict(str(row["metadata_json"]))
            meta["bytes_len"] = bytes_len
            if str(row["status"]) == SkillStatus.APPROVED.value:
                op_kid, op_sig = sign_workspace_skill_approval(
                    skill_id, new_sha256, self._effective_workspace_root(), str(row["approved_by"])
                )
                meta["operator_key_id"] = op_kid
                meta["operator_sig_hex"] = op_sig
            conn.execute(
                "UPDATE workspace_skills SET sha256 = ?, metadata_json = ?, updated_at = ? "
                "WHERE skill_id = ?",
                (new_sha256, json_dumps_canonical(meta), now_iso, skill_id),
            )
        loaded = self.get(skill_id)
        assert loaded is not None
        return loaded

    def reject(self, skill_id: str, *, rejected_by: str, reason: str) -> SkillPromotionReceipt:
        """Mark a workspace skill rejected with an explicit human actor and reason."""
        actor, cleaned = require_human_approver(rejected_by), reason.strip()
        if not cleaned:
            raise ValueError("rejection reason must be non-empty")
        return self._transition_terminal(
            skill_id, SkillStatus.REJECTED, actor=actor, reason=cleaned
        )

    def deprecate(self, skill_id: str, *, actor: str, reason: str) -> SkillPromotionReceipt:
        """Mark a workspace skill deprecated so routers stop loading it."""
        cleaned_actor, cleaned = require_human_approver(actor), reason.strip()
        if not cleaned:
            raise ValueError("deprecation reason must be non-empty")
        return self._transition_terminal(
            skill_id, SkillStatus.DEPRECATED, actor=cleaned_actor, reason=cleaned
        )

    def _transition_terminal(
        self, skill_id: str, new_status: SkillStatus, *, actor: str, reason: str
    ) -> SkillPromotionReceipt:
        now = utc_now()
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT status, trust_tier, sha256 FROM workspace_skills WHERE skill_id = ?",
                (skill_id,),
            ).fetchone()
            if row is None:
                raise WorkspaceSkillNotFoundError(f"Workspace skill not found: {skill_id!r}")
            prev_status = SkillStatus(str(row["status"]))
            prev_tier = SkillTrustTier(str(row["trust_tier"]))
            stored_sha = str(row["sha256"])
            conn.execute(
                "UPDATE workspace_skills SET status = ?, rejection_reason = ?, updated_at = ? "
                "WHERE skill_id = ?",
                (new_status.value, reason, dt_to_iso(now), skill_id),
            )
        return SkillPromotionReceipt(
            receipt_id=f"rcpt_{secrets.token_hex(10)}", skill_id=skill_id,
            previous_status=prev_status, new_status=new_status,
            previous_tier=prev_tier, new_tier=prev_tier,
            sha256=stored_sha, approved_by=actor, reason=reason, promoted_at=now,
        )

    def verify_file_integrity(self, skill_id: str, workspace_root: Path) -> bool:
        """Fail-closed constant-time SHA-256 verification of live disk file vs kernel ledger."""
        record = self.get(skill_id)
        if record is None:
            return False
        try:
            resolved = resolve_workspace_skill_path(workspace_root, record.content_path)
        except (WorkspaceSkillTamperError, SecurityPathError, OSError):
            return False
        if not resolved.is_file():
            return False
        raw = resolved.read_bytes()
        return len(raw) <= 4_096 and hmac.compare_digest(sha256_hex(raw), record.sha256)


__all__ = [
    "WorkspaceSkillApprovalError", "WorkspaceSkillNotFoundError", "WorkspaceSkillStore",
    "WorkspaceSkillTamperError", "require_human_approver", "resolve_workspace_skill_path",
]
