"""Quiescent legacy `.rstack/` importer into isolated SQLite STRICT WAL storage (Layer 4)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from raildeck.contracts import utc_now
from raildeck.kernel.db import dt_to_iso, ensure_utc, json_dumps_canonical
from raildeck.kernel.os_compat import (
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

_SAFE_RUN_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,200}$")
_DIGEST_RE = re.compile(r"^(?:sha256:)?[0-9a-fA-F]{8,128}$")
_RUN_OK = frozenset(
    {"STARTED", "CLARIFYING", "PLANNED", "IN_PROGRESS", "BLOCKED", "DONE", "PASS", "FAIL", "FAILED"}
)
_STAGE_OK = frozenset(
    {"PASS", "FAIL", "FAILED", "BLOCKED", "PENDING", "READY", "IN_PROGRESS",
     "DONE", "DONE_WITH_CONCERNS", "SKIPPED", "UNRUN", "NEEDS_CONTEXT"}
)
_APP_OK = frozenset({"APPROVED", "REJECTED", "PENDING", "CONSUMED"})
_FORBIDDEN_KERNEL_DB_NAMES = frozenset({"kernel.db", "kernel.sqlite3"})
_MANIFESTS = ("manifest.json", "state.json", "run.json")
_FK_IMP = "REFERENCES legacy_imports(import_id) ON DELETE CASCADE"
_FK_RUN = "REFERENCES legacy_runs(run_id) ON DELETE CASCADE"
_SCHEMA_SQL = (
    "CREATE TABLE IF NOT EXISTS legacy_imports(import_id TEXT PRIMARY KEY,source_dir TEXT NOT NULL,"
    "source_sha256 TEXT NOT NULL,imported_at TEXT NOT NULL,runs_count INTEGER NOT NULL,"
    "stages_count INTEGER NOT NULL,approvals_count INTEGER NOT NULL,"
    "quarantined_count INTEGER NOT NULL) STRICT;"
    f"CREATE TABLE IF NOT EXISTS legacy_runs(run_id TEXT PRIMARY KEY,import_id TEXT NOT NULL "
    f"{_FK_IMP},live INTEGER NOT NULL DEFAULT 0 CHECK(live=0),status TEXT NOT NULL,goal TEXT NOT "
    "NULL,profile TEXT NOT NULL,mode TEXT NOT NULL,created_at TEXT NOT NULL,updated_at TEXT NOT "
    "NULL,manifest_digest TEXT NOT NULL,source_path TEXT NOT NULL,raw_json TEXT NOT NULL) STRICT;"
    f"CREATE TABLE IF NOT EXISTS legacy_stages(stage_record_id TEXT PRIMARY KEY,run_id TEXT NOT "
    f"NULL {_FK_RUN},stage_id TEXT NOT NULL,task_id TEXT NOT NULL,claimed_status TEXT NOT NULL,"
    "validation_status TEXT NOT NULL,artifact_digest TEXT NOT NULL,checks_json TEXT NOT NULL,"
    "source_path TEXT NOT NULL,raw_json TEXT NOT NULL) STRICT;"
    "CREATE INDEX IF NOT EXISTS idx_legacy_stages_run ON legacy_stages(run_id,stage_id);"
    f"CREATE TABLE IF NOT EXISTS legacy_approvals(approval_record_id TEXT PRIMARY KEY,run_id TEXT "
    f"NOT NULL {_FK_RUN},approval_id TEXT NOT NULL,gate_id TEXT NOT NULL,principal_id TEXT NOT "
    "NULL,decision TEXT NOT NULL,artifact_digest TEXT NOT NULL,approved_at TEXT NOT NULL,"
    "source_path TEXT NOT NULL,raw_json TEXT NOT NULL) STRICT;"
    "CREATE INDEX IF NOT EXISTS idx_legacy_approvals_run ON legacy_approvals(run_id,gate_id);"
    f"CREATE TABLE IF NOT EXISTS legacy_quarantine(quarantine_id TEXT PRIMARY KEY,import_id TEXT "
    f"NOT NULL {_FK_IMP},run_id TEXT,record_kind TEXT NOT NULL,reason TEXT NOT NULL,source_path "
    "TEXT NOT NULL,raw_excerpt TEXT NOT NULL,quarantined_at TEXT NOT NULL) STRICT;"
    "CREATE INDEX IF NOT EXISTS idx_legacy_quarantine_run ON legacy_quarantine(import_id,run_id);"
)


class LegacyImportError(RuntimeError):
    """Base error raised when a legacy `.rstack/` import fails safety checks."""


class ActiveRstackLockError(LegacyImportError):
    """Raised when an active lockfile exists inside `.rstack/`."""


class LegacyPathSecurityError(LegacyImportError, PermissionError):
    """Raised when a symlink or path-traversal entry escapes the `.rstack/` root."""


@dataclass(frozen=True)
class LegacyImportConfig:
    """Bounded safety and SQLite configuration for quiescent `.rstack/` imports."""

    max_file_bytes: int = 4 * 1024 * 1024
    max_total_bytes: int = 64 * 1024 * 1024
    busy_timeout_ms: int = 5_000


@dataclass(frozen=True)
class LegacyImportResult:
    """Summary of an isolated `live = 0` legacy `.rstack/` import."""

    import_id: str
    source_dir: str
    db_path: str
    imported_at: str
    runs_imported: int
    stages_imported: int
    approvals_imported: int
    quarantined_count: int
    run_ids: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize import summary to a JSON-compatible dictionary."""
        return {**asdict(self), "run_ids": list(self.run_ids)}


@dataclass
class _Session:
    conn: sqlite3.Connection
    import_id: str
    root: Path
    cfg: LegacyImportConfig
    imported_at: str
    bytes_read: int = 0
    counts: dict[str, int] = field(
        default_factory=lambda: {"runs": 0, "stages": 0, "approvals": 0, "quarantined": 0}
    )
    run_ids: list[str] = field(default_factory=list)

    def rel(self, p: Path) -> str:
        return p.resolve().relative_to(self.root).as_posix()

    def quar(self, kind: str, reason: str, src: str, meta: tuple[str | None, str]) -> None:
        self.counts["quarantined"] += 1
        row = (f"quar_{uuid.uuid4().hex[:16]}", self.import_id, meta[0], kind, reason, src,
               meta[1][:512], self.imported_at)
        self.conn.execute("INSERT INTO legacy_quarantine VALUES (?,?,?,?,?,?,?,?)", row)


def is_valid_digest(raw: str) -> bool:
    """Return True iff `raw` matches a non-empty hex or `sha256:<hex>` digest."""
    return bool(_DIGEST_RE.match(raw.strip()))


def _digest_of(raw: dict[str, Any]) -> str:
    return str(raw.get("artifact_digest") or raw.get("digest") or raw.get("sha256") or "").strip()


def _verify_quiescent_and_safe(src: Path) -> Path:
    if not src.exists() and not src.is_symlink():
        raise FileNotFoundError(f"Legacy .rstack directory not found: {src}")
    if src.is_symlink() or not src.is_dir():
        cls = LegacyPathSecurityError if src.is_symlink() else LegacyImportError
        raise cls(f"Invalid or symlinked .rstack root: {src}")
    root, stack = src.resolve(), [src.resolve()]
    while stack:
        for e in sorted(stack.pop().iterdir(), key=lambda p: p.name):
            if e.is_symlink() or not e.resolve().is_relative_to(root):
                raise LegacyPathSecurityError(f"Unsafe symlink or escape path in .rstack: {e}")
            if e.is_dir():
                stack.append(e)
            elif e.name.lower() in {"lock", ".lock"} or e.name.endswith(".lock"):
                raise ActiveRstackLockError(f"Active lockfile prevents quiescent import: {e}")
    return root


def _read_json(sess: _Session, path: Path, kind: str, run_id: str | None = None) -> Any | None:
    rel, size = sess.rel(path), path.lstat().st_size
    if size > sess.cfg.max_file_bytes or sess.bytes_read + size > sess.cfg.max_total_bytes:
        sess.quar(kind, "file_size_exceeded", rel, (run_id, f"size={size}"))
        return None
    sess.bytes_read += size
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        sess.quar(kind, "corrupt_json", rel, (run_id, str(exc)))
        return None


def _derive_validation(raw: dict[str, Any]) -> tuple[str, list[dict[str, Any]]]:
    rc, val = raw.get("checks"), raw.get("validation")
    checks = [c for c in rc if isinstance(c, dict)] if isinstance(rc, list) else []
    exp = raw.get("validation_status") or raw.get("validator_status") or (
        val.get("status") if isinstance(val, dict) else None
    )
    if raw.get("validation_ran") is False or (not exp and not checks):
        return "UNRUN", checks
    if exp is not None and str(exp).strip():
        return str(exp).strip().upper(), checks
    st = {str(c.get("status", "")).strip().upper() for c in checks}
    if st & {"FAIL", "FAILED", "ERROR", "BLOCKED"}:
        return "FAIL", checks
    return ("SKIPPED", checks) if st & {"SKIPPED", "UNRUN", "NOT_RUN", ""} else ("PASS", checks)


def _check_dict(sess: _Session, rid: str, raw: Any, ks: tuple[str, str]) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        sess.quar(ks[0], f"malformed_{ks[0]}", ks[1], (rid, str(raw)))
        return None
    if raw.get("run_id") is not None and str(raw["run_id"]) != rid:
        sess.quar(ks[0], "contradictory_run_id", ks[1], (rid, str(raw["run_id"])))
        return None
    return raw


def _import_stage(sess: _Session, run_id: str, raw: Any, src: str) -> None:
    if (rec := _check_dict(sess, run_id, raw, ("stage", src))) is None:
        return
    sid = str(rec.get("stage_id") or rec.get("stage") or "").strip()
    claimed = str(rec.get("claimed_status") or rec.get("status") or "").strip().upper()
    if not sid or claimed not in _STAGE_OK:
        reason = "missing_stage_id" if not sid else f"impossible_stage_status:{claimed}"
        sess.quar("stage", reason, src, (run_id, json_dumps_canonical(rec)))
        return
    val_st, checks = _derive_validation(rec)
    sess.counts["stages"] += 1
    tid = str(rec.get("task_id") or rec.get("id") or sid).strip()
    row = (f"stg_{uuid.uuid4().hex[:16]}", run_id, sid, tid, claimed, val_st,
           _digest_of(rec), json_dumps_canonical(checks), src, json_dumps_canonical(rec))
    sess.conn.execute("INSERT INTO legacy_stages VALUES (?,?,?,?,?,?,?,?,?,?)", row)


def _import_tasks(sess: _Session, run_id: str, run_dir: Path) -> None:
    tmap: dict[str, dict[str, Any]] = {}
    if (tf := run_dir / "tasks.json").is_file() and (
        p := _read_json(sess, tf, "tasks", run_id)
    ) is not None:
        if isinstance(p, dict) and isinstance(p.get("tasks"), list):
            tmap = {str(e["id"]): e for e in p["tasks"] if isinstance(e, dict) and e.get("id")}
        else:
            sess.quar("tasks", "malformed_tasks_file", sess.rel(tf), (run_id, ""))
    for sub in sorted((run_dir / "tasks").iterdir()) if (run_dir / "tasks").is_dir() else ():
        vf = sub / "validation.json"
        if not (sub.is_dir() and vf.is_file()):
            continue
        if (vd := _read_json(sess, vf, "stage", run_id)) is None:
            continue
        if not isinstance(vd, dict):
            _import_stage(sess, run_id, vd, sess.rel(vf))
            continue
        info, prof = tmap.get(sub.name, {}), vd.get("validator_profile")
        a0 = (info.get("stage_artifacts") or [{}])[0]
        sid = str((prof.get("stage_id") if isinstance(prof, dict) else None)
                  or (a0.get("stage_id") if isinstance(a0, dict) else None)
                  or vd.get("stage_id") or sub.name)
        st = str(vd.get("status") or "UNRUN")
        _import_stage(sess, run_id, {**vd, "stage_id": sid, "task_id": sub.name,
                      "claimed_status": str(info.get("status") or st), "validation_status": st},
                      sess.rel(vf))


def _import_artifacts(sess: _Session, run_id: str, run_dir: Path) -> None:
    if not (mp := run_dir / "artifacts" / "manifest.json").is_file():
        return
    data, rel = _read_json(sess, mp, "artifact", run_id), sess.rel(mp)
    items = data.get("artifacts", []) if isinstance(data, dict) else data
    if not isinstance(items, list):
        if data is not None:
            sess.quar("artifact", "malformed_artifact_manifest", rel, (run_id, ""))
        return
    for e in items:
        if not isinstance(e, dict):
            sess.quar("artifact", "malformed_artifact_entry", rel, (run_id, str(e)))
        elif not is_valid_digest(_digest_of(e)):
            sess.quar("artifact", "missing_digest", rel, (run_id, json_dumps_canonical(e)))


def _import_approvals(sess: _Session, run_id: str, entries: Any, src: str) -> None:
    items = entries.get("approvals") if isinstance(entries, dict) else entries
    if not isinstance(items, list):
        return sess.quar("approval", "malformed_approvals_container", src, (run_id, ""))
    seen: set[str] = set()
    for raw in items:
        if (rec := _check_dict(sess, run_id, raw, ("approval", src))) is None:
            continue
        aid = str(rec.get("approval_id") or rec.get("id") or f"app_{uuid.uuid4().hex[:10]}")
        if aid in seen:
            sess.quar("approval", "duplicate_approval_id", src, (run_id, aid))
            continue
        seen.add(aid)
        gate = str(rec.get("gate_id") or rec.get("artifact") or "").strip()
        who = str(rec.get("principal_id") or rec.get("approver") or "").strip()
        dec = str(rec.get("decision") or rec.get("status") or "").strip().upper()
        raw_j, digest = json_dumps_canonical(rec), _digest_of(rec)
        if not gate or not who or dec not in _APP_OK:
            sess.quar("approval", "malformed_approval", src, (run_id, raw_j))
            continue
        if dec == "APPROVED" and not is_valid_digest(digest):
            sess.quar("approval", "missing_artifact_digest", src, (run_id, raw_j))
        sess.counts["approvals"] += 1
        ts = str(rec.get("approved_at") or rec.get("timestamp") or "")
        sess.conn.execute("INSERT INTO legacy_approvals VALUES (?,?,?,?,?,?,?,?,?,?)", (
            f"apv_{uuid.uuid4().hex[:16]}", run_id, aid, gate, who, dec, digest, ts, src, raw_j))
    return None


def _iso_dt(raw: str) -> datetime | None:
    try:
        return ensure_utc(datetime.fromisoformat(raw.replace("Z", "+00:00"))) if raw else None
    except ValueError:
        return None


def _insert_run(sess: _Session, run_id: str, manifest: dict[str, Any], src: str) -> bool:
    if _check_dict(sess, run_id, manifest, ("run", src)) is None:
        return False
    status = str(manifest.get("status") or "").strip().upper()
    if status not in _RUN_OK:
        sess.quar("run", f"impossible_run_status:{status}", src, (run_id, ""))
        return False
    c_s, u_s = str(manifest.get("created_at") or ""), str(manifest.get("updated_at") or "")
    u_raw, c_dt, u_dt = u_s or c_s, _iso_dt(c_s), _iso_dt(u_s or c_s)
    if c_dt and u_dt and u_dt < c_dt:
        sess.quar("run", "contradictory_timestamps", src, (run_id, f"{c_s}>{u_s}"))
        return False
    raw_j = json_dumps_canonical(manifest)
    sess.counts["runs"] += 1
    sess.run_ids.append(run_id)
    # Idempotent re-import: remove prior snapshot of this run_id (cascades stages/approvals).
    sess.conn.execute("DELETE FROM legacy_runs WHERE run_id = ?", (run_id,))
    sess.conn.execute("DELETE FROM legacy_quarantine WHERE run_id = ?", (run_id,))
    sess.conn.execute("INSERT INTO legacy_runs VALUES (?,?,0,?,?,?,?,?,?,?,?,?)", (
        run_id, sess.import_id, status, str(manifest.get("goal") or ""),
        str(manifest.get("profile") or "legacy"), str(manifest.get("mode") or "interactive"),
        c_s, u_raw, f"sha256:{hashlib.sha256(raw_j.encode()).hexdigest()}", src, raw_j))
    return True


def _import_run_dir(sess: _Session, run_dir: Path) -> None:
    run_id, dir_rel = run_dir.name, sess.rel(run_dir)
    if not _SAFE_RUN_ID_RE.match(run_id) or ".." in run_id:
        return sess.quar("run", "unsafe_run_id", dir_rel, (None, run_id))
    if (mf := next((run_dir / n for n in _MANIFESTS if (run_dir / n).is_file()), None)) is None:
        return sess.quar("run", "missing_manifest", dir_rel, (run_id, ""))
    manifest, rel = _read_json(sess, mf, "run", run_id), sess.rel(mf)
    if not isinstance(manifest, dict):
        if manifest is not None:
            sess.quar("run", "invalid_manifest_shape", rel, (run_id, ""))
        return None
    if not _insert_run(sess, run_id, manifest, rel):
        return None
    for stage in manifest.get("stages") or ():
        _import_stage(sess, run_id, stage, rel)
    for folder in ("stages", "receipts", "stage_receipts"):
        sub = run_dir / folder
        for child in sorted(sub.glob("*.json")) if sub.is_dir() else ():
            if (parsed := _read_json(sess, child, "stage", run_id)) is not None:
                _import_stage(sess, run_id, parsed, sess.rel(child))
    _import_tasks(sess, run_id, run_dir)
    _import_artifacts(sess, run_id, run_dir)
    if isinstance(manifest.get("approvals"), list):
        _import_approvals(sess, run_id, manifest["approvals"], rel)
    if (af := run_dir / "approvals.json").is_file() and (
        parsed := _read_json(sess, af, "approval", run_id)
    ) is not None:
        _import_approvals(sess, run_id, parsed, sess.rel(af))
    return None


def import_rstack_directory(
    source_dir: Path | str, db_path: Path | str | None = None,
    *, config: LegacyImportConfig | None = None,
) -> LegacyImportResult:
    """Import a quiescent legacy `.rstack/` tree into an isolated `live = 0` SQLite DB."""
    cfg, root = config or LegacyImportConfig(), _verify_quiescent_and_safe(Path(source_dir))
    target = (
        Path(db_path)
        if db_path is not None
        else root.parent / ".raildeck" / "legacy" / "rstack.db"
    )
    if (
        target.name.lower() in _FORBIDDEN_KERNEL_DB_NAMES
        or target.resolve().name.lower() in _FORBIDDEN_KERNEL_DB_NAMES
    ):
        raise LegacyPathSecurityError(
            f"Refusing to import legacy state into live kernel DB: {target.name}"
        )
    set_private_dir(target.parent)
    reject_symlink_or_foreign_owner(target)
    imp_id, imp_at = f"imp_{uuid.uuid4().hex[:16]}", dt_to_iso(utc_now())
    conn = sqlite3.connect(str(target), timeout=cfg.busy_timeout_ms / 1000.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.executescript(f"PRAGMA journal_mode=WAL;PRAGMA synchronous=FULL;PRAGMA foreign_keys=ON"
                           f";PRAGMA busy_timeout={cfg.busy_timeout_ms};{_SCHEMA_SQL}")
        set_private_file(target)
        conn.execute("BEGIN IMMEDIATE")
        sha = hashlib.sha256(str(root).encode()).hexdigest()
        conn.execute(
            "DELETE FROM legacy_quarantine WHERE import_id IN "
            "(SELECT import_id FROM legacy_imports WHERE source_dir = ?)",
            (str(root),),
        )
        conn.execute("INSERT INTO legacy_imports VALUES (?,?,?,?,0,0,0,0)",
                     (imp_id, str(root), sha, imp_at))
        sess = _Session(conn, imp_id, root, cfg, imp_at)
        rdirs = ([p for p in sorted((root / "runs").iterdir()) if p.is_dir()]
                 if (root / "runs").is_dir()
                 else ([root] if any((root / n).is_file() for n in _MANIFESTS) else []))
        for rdir in rdirs:
            _import_run_dir(sess, rdir)
        for top in (p for p in sorted(root.glob("*.json")) if p.name not in _MANIFESTS):
            _read_json(sess, top, "config", None)
        c = sess.counts
        conn.execute("UPDATE legacy_imports SET runs_count=?,stages_count=?,approvals_count=?,"
                     "quarantined_count=? WHERE import_id=?",
                     (c["runs"], c["stages"], c["approvals"], c["quarantined"], imp_id))
        conn.execute("COMMIT")
    except BaseException:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()
    return LegacyImportResult(imp_id, str(root), str(target.resolve()), imp_at, c["runs"],
                              c["stages"], c["approvals"], c["quarantined"], tuple(sess.run_ids))
