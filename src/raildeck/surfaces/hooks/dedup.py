"""Pure-stdlib SQLite deduplication stores for hook tool calls and prompts (zero pydantic)."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
from contextlib import closing
from pathlib import Path
from typing import Any

from raildeck.contracts._canonical import utc_now
from raildeck.contracts._policy_types import HookDecision

_DEDUP_BUSY_TIMEOUT_MS = 5_000

_HOOK_DEDUP_SCHEMA = """
CREATE TABLE IF NOT EXISTS hook_dedup (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    session_id TEXT NOT NULL,
    call_id TEXT NOT NULL,
    action_digest TEXT NOT NULL,
    decision_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(session_id, call_id, action_digest)
) STRICT
"""

_PROMPT_DEDUP_SCHEMA = """
CREATE TABLE IF NOT EXISTS prompt_dedup (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    conversation_id TEXT NOT NULL,
    prompt_sha256 TEXT NOT NULL,
    policy_mode TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(conversation_id, prompt_sha256, policy_mode)
) STRICT
"""


def _reject_symlink_or_foreign_owner(path: Path, *, label: str) -> None:
    if os.path.islink(path):
        raise ValueError(f"Refusing symlinked {label}: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f"Refusing symlinked {label}: {path}")
    if os.name == "posix" and st.st_uid != os.geteuid():
        raise ValueError(f"Refusing foreign-owned {label}: {path} (uid={st.st_uid})")


def _chmod_private(path: Path, mode: int) -> None:
    if os.name == "posix":
        os.chmod(path, mode)


def _serialize_decision(decision: Any) -> str:
    to_json = getattr(decision, "to_json", None)
    if callable(to_json):
        return str(to_json())
    payload = {
        "outcome": decision.outcome.value,
        "reason": decision.reason,
        "rule_id": decision.rule_id,
        "blast_radius": decision.blast_radius.value,
        "redacted_fields": list(decision.redacted_fields),
        "enforcement_tier": decision.enforcement_tier.value,
    }
    return json.dumps(payload, separators=(",", ":"), ensure_ascii=False)


def resolve_prompt_dedup_path(state_dir: Path | None = None) -> Path:
    """Resolve user-home or explicit test-isolated path for `prompt_dedup.sqlite3`."""
    if state_dir is not None:
        return state_dir / "prompt_dedup.sqlite3"
    env_dir = os.environ.get("RDK_STATE_DIR", "").strip()
    if env_dir:
        return Path(env_dir) / "prompt_dedup.sqlite3"
    from raildeck.kernel.trust import resolve_raildeck_home

    return resolve_raildeck_home() / "state" / "prompt_dedup.sqlite3"


class HookDedupStore:
    """Cross-process SQLite ring cache keyed by (session_id, call_id, action_digest) (#627)."""

    def __init__(self, db_path: Path, ring_size: int = 2048) -> None:
        if ring_size < 1:
            raise ValueError("HookDedupStore ring_size must be >= 1")
        self._db_path = db_path
        self._ring_size = ring_size

    def _connect(self, *, create: bool = True) -> sqlite3.Connection:
        if self._db_path.is_symlink() or self._db_path.parent.is_symlink():
            raise ValueError(f"Refusing symlinked hook dedup store: {self._db_path}")
        timeout_sec = _DEDUP_BUSY_TIMEOUT_MS / 1000.0
        if create:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            conn = sqlite3.connect(self._db_path, timeout=timeout_sec)
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(f"PRAGMA busy_timeout={_DEDUP_BUSY_TIMEOUT_MS}")
            conn.execute(_HOOK_DEDUP_SCHEMA)
            return conn
        conn = sqlite3.connect(self._db_path, timeout=timeout_sec)
        conn.execute(f"PRAGMA busy_timeout={_DEDUP_BUSY_TIMEOUT_MS}")
        return conn

    def get(self, key: tuple[str, str, str]) -> HookDecision | None:
        """Return cached HookDecision for (session_id, call_id, action_digest), or None."""
        if self._db_path.is_symlink() or self._db_path.parent.is_symlink():
            raise ValueError(f"Refusing symlinked hook dedup store: {self._db_path}")
        if not self._db_path.is_file():
            return None
        session_id, call_id, digest = key
        try:
            with closing(self._connect(create=False)) as conn:
                row = conn.execute(
                    "SELECT decision_json FROM hook_dedup "
                    "WHERE session_id = ? AND call_id = ? AND action_digest = ?",
                    (session_id, call_id, digest),
                ).fetchone()
        except sqlite3.OperationalError:
            return None
        return None if row is None else HookDecision.from_json(str(row[0]))

    def put(self, key: tuple[str, str, str], decision: Any) -> None:
        """Persist a decision and bound cache size to `ring_size` most recent rows."""
        session_id, call_id, digest = key
        payload = _serialize_decision(decision)
        now = utc_now().isoformat()
        with closing(self._connect(create=True)) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO hook_dedup "
                "(session_id, call_id, action_digest, decision_json, created_at) "
                "VALUES (?, ?, ?, ?, ?)",
                (session_id, call_id, digest, payload, now),
            )
            conn.execute(
                "DELETE FROM hook_dedup WHERE seq <= ("
                "SELECT seq FROM hook_dedup ORDER BY seq DESC LIMIT 1 OFFSET ?"
                ")",
                (self._ring_size,),
            )


class PromptDedupStore:
    """Content-addressed ring cache of ALLOWED `(conversation_id, prompt_sha256, policy_mode)`."""

    def __init__(self, db_path: Path, ring_size: int = 512) -> None:
        if ring_size < 1:
            raise ValueError("PromptDedupStore ring_size must be >= 1")
        self._db_path = db_path
        self._ring_size = ring_size

    def _check_hygiene(self) -> None:
        _reject_symlink_or_foreign_owner(self._db_path.parent, label="prompt dedup directory")
        _reject_symlink_or_foreign_owner(self._db_path, label="prompt dedup store")

    def _connect(self, *, create: bool) -> sqlite3.Connection:
        self._check_hygiene()
        if create:
            self._db_path.parent.mkdir(parents=True, exist_ok=True)
            _reject_symlink_or_foreign_owner(self._db_path.parent, label="prompt dedup directory")
            _chmod_private(self._db_path.parent, 0o700)
        timeout_sec = _DEDUP_BUSY_TIMEOUT_MS / 1000.0
        conn = sqlite3.connect(self._db_path, timeout=timeout_sec)
        conn.execute(f"PRAGMA busy_timeout={_DEDUP_BUSY_TIMEOUT_MS}")
        if create:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute(_PROMPT_DEDUP_SCHEMA)
            _chmod_private(self._db_path, 0o600)
        return conn

    def is_allowed(self, conversation_id: str, prompt_sha256: str, policy_mode: str) -> bool:
        """Return True iff this exact `(conversation_id, sha256, policy_mode)` was allowed."""
        self._check_hygiene()
        if not self._db_path.is_file():
            return False
        try:
            with closing(self._connect(create=False)) as conn:
                row = conn.execute(
                    "SELECT 1 FROM prompt_dedup "
                    "WHERE conversation_id = ? AND prompt_sha256 = ? AND policy_mode = ? LIMIT 1",
                    (conversation_id, prompt_sha256, policy_mode),
                ).fetchone()
        except sqlite3.OperationalError:
            return False
        return row is not None

    def mark_allowed(self, conversation_id: str, prompt_sha256: str, policy_mode: str) -> None:
        """Record an ALLOWED prompt hash (never raw prompt text, never blocked prompts)."""
        now = utc_now().isoformat()
        with closing(self._connect(create=True)) as conn, conn:
            conn.execute(
                "INSERT OR REPLACE INTO prompt_dedup "
                "(conversation_id, prompt_sha256, policy_mode, created_at) "
                "VALUES (?, ?, ?, ?)",
                (conversation_id, prompt_sha256, policy_mode, now),
            )
            conn.execute(
                "DELETE FROM prompt_dedup WHERE seq <= ("
                "SELECT seq FROM prompt_dedup ORDER BY seq DESC LIMIT 1 OFFSET ?"
                ")",
                (self._ring_size,),
            )
