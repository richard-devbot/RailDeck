"""Read-only SHA-256-verified workspace skill loader for DomainSkillRouter (Layer 4)."""

from __future__ import annotations

import hmac
import logging
import sqlite3
from pathlib import Path

from raildeck.contracts import SkillStatus, SkillTrustTier, WorkspaceSkillRecord, sha256_hex
from raildeck.kernel.db import iso_to_dt, json_loads_dict
from raildeck.kernel.os_compat import SecurityPathError
from raildeck.kernel.trust import verify_workspace_skill_row
from raildeck.kernel.workspace_skills import (
    WorkspaceSkillStore,
    WorkspaceSkillTamperError,
    resolve_workspace_skill_path,
)

logger = logging.getLogger(__name__)


def _row_to_ws_record(row: sqlite3.Row) -> WorkspaceSkillRecord:
    meta, approved_raw = json_loads_dict(str(row["metadata_json"])), row["approved_at"]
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
        created_at=iso_to_dt(str(row["created_at"])), updated_at=iso_to_dt(str(row["updated_at"])),
    )


def load_approved_workspace_skills(
    ws_root: Path, store: WorkspaceSkillStore | None, practice: str | None
) -> list[WorkspaceSkillRecord]:
    """Load approved workspace skill records without creating SQLite when absent."""
    if store is not None:
        rows = store.db.query_all(
            "SELECT * FROM workspace_skills WHERE status = ?"
            + (" AND practice = ?" if practice is not None else "")
            + " ORDER BY skill_id",
            (SkillStatus.APPROVED.value, practice)
            if practice is not None
            else (SkillStatus.APPROVED.value,),
        )
        return [_row_to_ws_record(r) for r in rows if verify_workspace_skill_row(r, ws_root)]
    db_path = ws_root / ".raildeck" / "kernel.sqlite3"
    if not db_path.is_file() or db_path.is_symlink():
        return []
    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"{db_path.resolve().as_uri()}?mode=ro", uri=True, timeout=2.0)
        conn.row_factory = sqlite3.Row
        sql = "SELECT * FROM workspace_skills WHERE status = ?"
        params: tuple[object, ...] = (SkillStatus.APPROVED.value,)
        if practice is not None:
            sql, params = sql + " AND practice = ?", (SkillStatus.APPROVED.value, practice)
        return [
            _row_to_ws_record(r)
            for r in conn.execute(sql + " ORDER BY skill_id", params)
            if verify_workspace_skill_row(r, ws_root)
        ]
    except sqlite3.Error:
        return []
    finally:
        if conn is not None:
            conn.close()


def read_verified_workspace_skill(
    ws_root: Path, rec: WorkspaceSkillRecord, store: WorkspaceSkillStore | None
) -> str | None:
    """Read an approved workspace skill file fail-closed on SHA-256 or path violations."""
    if store is not None and not store.verify_file_integrity(rec.skill_id, ws_root):
        logger.warning("Dropping tampered workspace skill %r (integrity failure).", rec.skill_id)
        return None
    try:
        resolved = resolve_workspace_skill_path(ws_root, rec.content_path)
        raw = resolved.read_bytes() if resolved.is_file() else b""
    except (WorkspaceSkillTamperError, SecurityPathError, OSError):
        logger.warning("Dropping unreadable/escaped workspace skill %r.", rec.skill_id)
        return None
    if not raw or len(raw) > 4_096 or not hmac.compare_digest(sha256_hex(raw), rec.sha256):
        logger.warning("Dropping workspace skill %r: SHA-256 or size mismatch.", rec.skill_id)
        return None
    return raw.decode("utf-8")
