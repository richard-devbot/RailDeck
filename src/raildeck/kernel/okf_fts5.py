"""SQLite FTS5 Operational Knowledge Fabric (advisory-only) and CrystallizedRuleStore (Layer 3)."""

from __future__ import annotations

import json
import re
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from types import TracebackType
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator

from raildeck.contracts import (
    ContractModel,
    canonical_json_bytes,
    canonical_sha256,
    sha256_hex,
    utc_now,
)
from raildeck.governance.crystallizer import CrystallizedRule
from raildeck.kernel.db import dt_to_iso, iso_to_dt
from raildeck.kernel.os_compat import (
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

OkfSourceKind = Literal[
    "post_run_evidence",
    "manager_rejection",
    "manager_whisper",
    "crystallized_rule",
]
VALID_OKF_SOURCE_KINDS: frozenset[str] = frozenset(
    {"post_run_evidence", "manager_rejection", "manager_whisper", "crystallized_rule"}
)

_TOKEN_RE = re.compile(r"[^\W_]+", flags=re.UNICODE)
_QUERY_TOKEN_BOUND = 32
_RESULT_ROW_BOUND = 100
_BUSY_TIMEOUT_MS = 5000

_OKF_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """CREATE TABLE IF NOT EXISTS okf_entries (
        entry_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, evidence_id TEXT NOT NULL,
        actor TEXT NOT NULL, source_kind TEXT NOT NULL, title TEXT NOT NULL,
        body TEXT NOT NULL, tags_json TEXT NOT NULL,
        advisory_only INTEGER NOT NULL CHECK (advisory_only = 1),
        payload_sha256 TEXT NOT NULL, created_at TEXT NOT NULL
    ) STRICT""",
    "CREATE INDEX IF NOT EXISTS idx_okf_entries_source ON okf_entries(source_kind, created_at)",
    """CREATE VIRTUAL TABLE IF NOT EXISTS okf_fts USING fts5(
        entry_id UNINDEXED, title, body, tags, tokenize='unicode61'
    )""",
    """CREATE TABLE IF NOT EXISTS crystallized_rules (
        rule_id TEXT PRIMARY KEY, source_run_id TEXT NOT NULL, source_evidence_id TEXT NOT NULL,
        approved_by TEXT NOT NULL, payload_json TEXT NOT NULL,
        payload_sha256 TEXT NOT NULL, created_at TEXT NOT NULL
    ) STRICT""",
    "CREATE INDEX IF NOT EXISTS idx_cryst_rules_created ON crystallized_rules(created_at, rule_id)",
)


class OkfTamperError(RuntimeError):
    """Raised when an OKF entry or crystallized rule fails SHA-256 integrity verification."""


def _require_stripped(value: str, label: str) -> str:
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"{label} must be a non-empty string")
    return cleaned


def _normalize_tags(tags: tuple[str, ...]) -> tuple[str, ...]:
    seen: dict[str, None] = {}
    for raw in tags:
        cleaned = raw.strip()
        if cleaned:
            seen[cleaned] = None
    return tuple(seen.keys())


class OkfEntry(ContractModel):
    """Provenance-bound, strictly advisory operational knowledge entry."""

    entry_id: str = ""
    run_id: str = Field(min_length=1)
    evidence_id: str = Field(min_length=1)
    actor: str = Field(min_length=1)
    source_kind: OkfSourceKind
    title: str = Field(min_length=1)
    body: str = Field(min_length=1)
    tags: tuple[str, ...] = ()
    advisory_only: Literal[True] = True
    created_at: datetime = Field(default_factory=utc_now)

    @field_validator("run_id", "evidence_id", "actor", "title", "body")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        return _require_stripped(value, "field")

    @field_validator("tags")
    @classmethod
    def _validate_tags(cls, value: tuple[str, ...]) -> tuple[str, ...]:
        return _normalize_tags(value)

    @model_validator(mode="after")
    def _ensure_entry_id(self) -> OkfEntry:
        if self.entry_id.strip():
            return self
        digest = canonical_sha256(
            {
                "run_id": self.run_id,
                "evidence_id": self.evidence_id,
                "actor": self.actor,
                "source_kind": self.source_kind,
                "title": self.title,
                "body": self.body,
                "tags": list(self.tags),
            }
        )
        object.__setattr__(self, "entry_id", f"okf_{digest[:16]}")
        return self


class OkfSearchHit(ContractModel):
    """Advisory-only FTS5 BM25 recall hit with mandatory provenance citations."""

    entry_id: str
    run_id: str
    evidence_id: str
    actor: str
    source_kind: OkfSourceKind
    title: str
    body: str
    snippet: str
    tags: tuple[str, ...] = ()
    rank: float
    advisory_only: Literal[True] = True
    created_at: datetime


def sanitize_fts5_query(query: str) -> str:
    """Convert raw user/agent text into a syntax-safe FTS5 MATCH expression."""
    tokens = _TOKEN_RE.findall(query)[:_QUERY_TOKEN_BOUND]
    if not tokens:
        return ""
    # Double-quoting every token neutralizes FTS5 operators (NEAR, OR, NOT, *, column:).
    return " ".join(f'"{tok}"' for tok in tokens)


def _entry_payload_sha256(entry: OkfEntry) -> str:
    return canonical_sha256(
        {
            "entry_id": entry.entry_id,
            "run_id": entry.run_id,
            "evidence_id": entry.evidence_id,
            "actor": entry.actor,
            "source_kind": entry.source_kind,
            "title": entry.title,
            "body": entry.body,
            "tags": list(entry.tags),
            "advisory_only": True,
            "created_at": dt_to_iso(entry.created_at),
        }
    )


def _row_to_entry(row: sqlite3.Row) -> OkfEntry:
    loaded = json.loads(str(row["tags_json"]))
    if not isinstance(loaded, list):
        raise OkfTamperError("Corrupted OKF tags_json payload")
    entry = OkfEntry(
        entry_id=str(row["entry_id"]),
        run_id=str(row["run_id"]),
        evidence_id=str(row["evidence_id"]),
        actor=str(row["actor"]),
        source_kind=row["source_kind"],
        title=str(row["title"]),
        body=str(row["body"]),
        tags=tuple(str(item) for item in loaded),
        advisory_only=True,
        created_at=iso_to_dt(str(row["created_at"])),
    )
    if _entry_payload_sha256(entry) != str(row["payload_sha256"]) or int(row["advisory_only"]) != 1:
        raise OkfTamperError(f"OKF entry '{entry.entry_id}' failed integrity verification")
    return entry


class _SqliteWalBase:
    """Shared WAL SQLite connection and transaction boundary for OKF & crystallized stores."""

    def __init__(self, db_path: Path | str) -> None:
        self._path = Path(db_path)
        set_private_dir(self._path.parent)
        reject_symlink_or_foreign_owner(self._path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self._path),
            timeout=_BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
            check_same_thread=False,
        )
        self._conn.row_factory = sqlite3.Row
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.execute("PRAGMA synchronous=FULL")
        self._conn.execute("PRAGMA foreign_keys=ON")
        self._conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
        with self._transaction() as conn:
            for stmt in _OKF_SCHEMA_STATEMENTS:
                conn.execute(stmt)
        set_private_file(self._path)

    @property
    def db_path(self) -> Path:
        """Return the SQLite database path."""
        return self._path

    @contextmanager
    def _transaction(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def close(self) -> None:
        """Close the SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> Any:
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()


class OkfKnowledgeStore(_SqliteWalBase):
    """Advisory-only SQLite FTS5 operational knowledge store with mandatory provenance."""

    def __enter__(self) -> OkfKnowledgeStore:
        return self

    def record(self, entry: OkfEntry) -> OkfEntry:
        """Persist a provenance-bound OKF entry and update FTS5 index atomically."""
        if not entry.evidence_id.strip() or not entry.run_id.strip():
            raise ValueError("OKF entry requires non-empty evidence_id and run_id")
        tags_json = canonical_json_bytes(list(entry.tags)).decode("utf-8")
        digest = _entry_payload_sha256(entry)
        created_iso = dt_to_iso(entry.created_at)
        upsert_sql = """
            INSERT INTO okf_entries (
                entry_id, run_id, evidence_id, actor, source_kind,
                title, body, tags_json, advisory_only, payload_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
            ON CONFLICT(entry_id) DO UPDATE SET
                run_id = excluded.run_id, evidence_id = excluded.evidence_id,
                actor = excluded.actor, source_kind = excluded.source_kind,
                title = excluded.title, body = excluded.body, tags_json = excluded.tags_json,
                advisory_only = 1, payload_sha256 = excluded.payload_sha256,
                created_at = excluded.created_at
        """
        row_vals = (
            entry.entry_id, entry.run_id, entry.evidence_id, entry.actor, entry.source_kind,
            entry.title, entry.body, tags_json, digest, created_iso,
        )
        with self._transaction() as conn:
            conn.execute(upsert_sql, row_vals)
            conn.execute("DELETE FROM okf_fts WHERE entry_id = ?", (entry.entry_id,))
            conn.execute(
                "INSERT INTO okf_fts (entry_id, title, body, tags) VALUES (?, ?, ?, ?)",
                (entry.entry_id, entry.title, entry.body, " ".join(entry.tags)),
            )
        return entry

    def get(self, entry_id: str) -> OkfEntry | None:
        """Fetch and verify a single OKF entry by ID."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM okf_entries WHERE entry_id = ?",
                (entry_id,),
            ).fetchone()
        return None if row is None else _row_to_entry(row)

    def search(
        self,
        query: str,
        *,
        limit: int = 10,
        source_kind: str | None = None,
    ) -> list[OkfSearchHit]:
        """Run BM25 FTS5 recall with syntax-injection sanitization and provenance checks."""
        if source_kind is not None and source_kind not in VALID_OKF_SOURCE_KINDS:
            raise ValueError(f"Unsupported source_kind: {source_kind!r}")
        bounded_limit = max(1, min(limit, _RESULT_ROW_BOUND))
        match_expr = sanitize_fts5_query(query)
        if not match_expr:
            return []
        params: list[Any] = [match_expr]
        where_extra = ""
        if source_kind is not None:
            where_extra = " AND e.source_kind = ?"
            params.append(source_kind)
        params.append(bounded_limit)
        sql = (
            "SELECT e.*, bm25(okf_fts) AS rank, "
            "snippet(okf_fts, 2, '[', ']', '...', 16) AS body_snippet "
            "FROM okf_fts JOIN okf_entries AS e ON e.entry_id = okf_fts.entry_id "
            f"WHERE okf_fts MATCH ?{where_extra} "
            "ORDER BY rank ASC, e.created_at DESC LIMIT ?"
        )
        with self._lock:
            rows = self._conn.execute(sql, tuple(params)).fetchall()
        hits: list[OkfSearchHit] = []
        for row in rows:
            entry = _row_to_entry(row)
            hits.append(
                OkfSearchHit(
                    entry_id=entry.entry_id,
                    run_id=entry.run_id,
                    evidence_id=entry.evidence_id,
                    actor=entry.actor,
                    source_kind=entry.source_kind,
                    title=entry.title,
                    body=entry.body,
                    snippet=str(row["body_snippet"] or entry.title),
                    tags=entry.tags,
                    rank=float(row["rank"]),
                    advisory_only=True,
                    created_at=entry.created_at,
                )
            )
        return hits

    def list_entries(
        self,
        *,
        limit: int = 50,
        source_kind: str | None = None,
    ) -> list[OkfEntry]:
        """List recent provenance-verified OKF entries."""
        if source_kind is not None and source_kind not in VALID_OKF_SOURCE_KINDS:
            raise ValueError(f"Unsupported source_kind: {source_kind!r}")
        bounded = max(1, min(limit, _RESULT_ROW_BOUND))
        with self._lock:
            if source_kind is None:
                rows = self._conn.execute(
                    "SELECT * FROM okf_entries ORDER BY created_at DESC, entry_id ASC LIMIT ?",
                    (bounded,),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM okf_entries WHERE source_kind = ? "
                    "ORDER BY created_at DESC, entry_id ASC LIMIT ?",
                    (source_kind, bounded),
                ).fetchall()
        return [_row_to_entry(row) for row in rows]


def _decode_rule_row(row: sqlite3.Row) -> CrystallizedRule:
    payload_json = str(row["payload_json"])
    if sha256_hex(payload_json.encode("utf-8")) != str(row["payload_sha256"]):
        raise OkfTamperError(f"CrystallizedRule '{row['rule_id']}' failed SHA-256 verification")
    rule = CrystallizedRule.model_validate_json(payload_json)
    if rule.rule_id != str(row["rule_id"]):
        raise OkfTamperError(f"CrystallizedRule ID mismatch for '{row['rule_id']}'")
    return rule


class CrystallizedRuleStore(_SqliteWalBase):
    """Atomic SHA-256-verified SQLite store for DENY-only CrystallizedRule guardrails."""

    def __enter__(self) -> CrystallizedRuleStore:
        return self

    def save(self, rule: CrystallizedRule) -> CrystallizedRule:
        """Atomically persist a CrystallizedRule with its canonical JSON SHA-256 digest."""
        payload_bytes = canonical_json_bytes(rule)
        payload_json = payload_bytes.decode("utf-8")
        digest = sha256_hex(payload_bytes)
        sql = """
            INSERT INTO crystallized_rules (
                rule_id, source_run_id, source_evidence_id, approved_by,
                payload_json, payload_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(rule_id) DO UPDATE SET
                source_run_id = excluded.source_run_id,
                source_evidence_id = excluded.source_evidence_id,
                approved_by = excluded.approved_by, payload_json = excluded.payload_json,
                payload_sha256 = excluded.payload_sha256, created_at = excluded.created_at
        """
        vals = (
            rule.rule_id, rule.source_run_id, rule.source_evidence_id, rule.approved_by,
            payload_json, digest, dt_to_iso(rule.created_at),
        )
        with self._transaction() as conn:
            conn.execute(sql, vals)
        return rule

    def get(self, rule_id: str) -> CrystallizedRule | None:
        """Load and SHA-256-verify a single CrystallizedRule by ID."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM crystallized_rules WHERE rule_id = ?",
                (rule_id,),
            ).fetchone()
        return None if row is None else _decode_rule_row(row)

    def list_rules(self) -> list[CrystallizedRule]:
        """Load and SHA-256-verify all persisted CrystallizedRules."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM crystallized_rules ORDER BY created_at ASC, rule_id ASC",
            ).fetchall()
        return [_decode_rule_row(row) for row in rows]


__all__ = [
    "VALID_OKF_SOURCE_KINDS",
    "CrystallizedRuleStore",
    "OkfEntry",
    "OkfKnowledgeStore",
    "OkfSearchHit",
    "OkfSourceKind",
    "OkfTamperError",
    "sanitize_fts5_query",
]
