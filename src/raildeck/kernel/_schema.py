"""SQLite Schema V3 DDL, immutability triggers, outbox hash chain, and V2->V3 rebuilds (L3)."""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass
from typing import TypedDict, Unpack

from raildeck.contracts._canonical import canonical_sha256
from raildeck.kernel._migrations import ensure_approval_sig_columns

OUTBOX_GENESIS_HASH = "0" * 64
OUTBOX_CHAIN_VERSION = "v2"

_CHAIN_FIELD_KEYS = frozenset({
    "seq", "event_id", "run_id", "task_id", "event_type",
    "actor", "payload_json", "occurred_at", "prev_hash",
})


class OutboxChainFields(TypedDict):
    """Exact keyword arguments for canonical v2 outbox hash-chain computation."""

    seq: int
    event_id: str
    run_id: str
    task_id: str | None
    event_type: str
    actor: str
    payload_json: str
    occurred_at: str
    prev_hash: str


def compute_outbox_chain_sha256(**fields: Unpack[OutboxChainFields]) -> str:
    """Compute canonical v2 SHA-256 chain hash over an immutable outbox row."""
    if set(fields) != _CHAIN_FIELD_KEYS:
        raise TypeError(
            f"Invalid outbox chain fields (missing={sorted(_CHAIN_FIELD_KEYS - set(fields))}, "
            f"extra={sorted(set(fields) - _CHAIN_FIELD_KEYS)})"
        )
    return canonical_sha256({"chain_version": OUTBOX_CHAIN_VERSION, **fields})


_SUSP_CHK = (
    "CHECK (suspension_kind IS NULL OR suspension_kind IN ("
    "'dor_blocked', 'approval_gate', 'manager_pause', "
    "'circuit_breaker', 'external_harness', 'manual'))"
)
_VIS_CHK = "CHECK (visibility IN ('public', 'validator_only', 'human_only'))"

_ATTEMPTS_DDL = (
    "CREATE TABLE {name} ("
    "attempt_id TEXT PRIMARY KEY, "
    "task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE RESTRICT, "
    "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT, "
    "fencing_epoch INTEGER NOT NULL, infra_retry_count INTEGER NOT NULL, "
    "content_attempt_count INTEGER NOT NULL, human_wait_ms INTEGER NOT NULL, "
    "agent_exec_ms INTEGER NOT NULL, cost_usd TEXT, input_tokens INTEGER NOT NULL, "
    "output_tokens INTEGER NOT NULL, verdict TEXT, failure_signature TEXT, "
    "started_at TEXT NOT NULL, finished_at TEXT) STRICT"
)
_APPROVALS_DDL = (
    "CREATE TABLE {name} ("
    "approval_id TEXT PRIMARY KEY, "
    "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT, "
    "gate_id TEXT NOT NULL, "
    "principal_id TEXT NOT NULL REFERENCES principals(principal_id) ON DELETE RESTRICT, "
    "role TEXT NOT NULL, artifact_digest TEXT NOT NULL, decision TEXT NOT NULL, "
    "reason TEXT NOT NULL, created_at TEXT NOT NULL, expires_at TEXT NOT NULL, "
    "operator_key_id TEXT, operator_sig_hex TEXT) STRICT"
)
_BUDGET_DDL = (
    "CREATE TABLE {name} ("
    "entry_id TEXT PRIMARY KEY, "
    "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT, "
    "task_id TEXT, attempt_id TEXT, cost_usd TEXT, input_tokens INTEGER NOT NULL, "
    "output_tokens INTEGER NOT NULL, agent_exec_ms INTEGER NOT NULL, "
    "human_wait_ms INTEGER NOT NULL, infra_retry_delta INTEGER NOT NULL, "
    "content_attempt_delta INTEGER NOT NULL, recorded_at TEXT NOT NULL) STRICT"
)
_OUTBOX_DDL = (
    "CREATE TABLE {name} ("
    "seq INTEGER PRIMARY KEY AUTOINCREMENT, event_id TEXT NOT NULL UNIQUE, "
    "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT, "
    "task_id TEXT, event_type TEXT NOT NULL, actor TEXT NOT NULL, "
    "payload_json TEXT NOT NULL, occurred_at TEXT NOT NULL, "
    f"visibility TEXT NOT NULL DEFAULT 'public' {_VIS_CHK}, "
    "owner_role TEXT NOT NULL DEFAULT 'kernel', "
    "prev_hash TEXT NOT NULL, chain_sha256 TEXT NOT NULL) STRICT"
)
_COMMANDS_DDL = (
    "CREATE TABLE {name} ("
    "command_id TEXT PRIMARY KEY, "
    "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT, "
    "expected_revision INTEGER NOT NULL, "
    "applied_revision INTEGER NOT NULL DEFAULT 0, "
    "actor TEXT NOT NULL, command_type TEXT NOT NULL, "
    "payload_json TEXT NOT NULL, result_json TEXT NOT NULL, "
    "issued_at TEXT NOT NULL, applied_at TEXT NOT NULL) STRICT"
)
_POLICY_PROPOSALS_DDL = (
    "CREATE TABLE IF NOT EXISTS policy_proposals ("
    "proposal_id TEXT PRIMARY KEY, "
    "run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE RESTRICT, "
    "stage_id TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL, "
    "cedar_forbid_expr TEXT NOT NULL, tool_name TEXT NOT NULL, effect TEXT, "
    "path_globs_json TEXT NOT NULL, host_globs_json TEXT NOT NULL, "
    "source_evidence_id TEXT NOT NULL, "
    "status TEXT NOT NULL CHECK (status IN ('proposed', 'approved', 'rejected')), "
    "approved_by TEXT, approved_at TEXT, rule_id TEXT, created_at TEXT NOT NULL) STRICT"
)
_POLICY_PROPOSALS_IDX = (
    "CREATE INDEX IF NOT EXISTS idx_policy_proposals_run "
    "ON policy_proposals(run_id, status, created_at)"
)

V3_FRESH_TABLE_STATEMENTS: tuple[str, ...] = (
    "CREATE TABLE IF NOT EXISTS schema_migrations "
    "(version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL) STRICT",
    "CREATE TABLE IF NOT EXISTS runs ("
    "run_id TEXT PRIMARY KEY, workspace_root TEXT NOT NULL, spec_digest TEXT NOT NULL, "
    "stage TEXT NOT NULL, autonomy_level TEXT NOT NULL, isolation_tier TEXT NOT NULL, "
    "state TEXT NOT NULL, revision INTEGER NOT NULL, budget_ceiling_json TEXT NOT NULL, "
    "created_at TEXT NOT NULL, updated_at TEXT NOT NULL) STRICT",
    "CREATE TABLE IF NOT EXISTS tasks ("
    "task_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE, "
    "stage TEXT NOT NULL, role TEXT NOT NULL, title TEXT NOT NULL, state TEXT NOT NULL, "
    "depends_on_json TEXT NOT NULL, lease_owner TEXT, lease_expires_at TEXT, "
    "fencing_epoch INTEGER NOT NULL, revision INTEGER NOT NULL, "
    "budget_ceiling_json TEXT NOT NULL, max_content_attempts INTEGER NOT NULL, "
    "max_infra_retries INTEGER NOT NULL, content_attempts_used INTEGER NOT NULL DEFAULT 0, "
    "infra_retries_used INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL, "
    f"updated_at TEXT NOT NULL, suspension_kind TEXT {_SUSP_CHK}) STRICT",
    "CREATE INDEX IF NOT EXISTS idx_tasks_run_state ON tasks(run_id, state)",
    _ATTEMPTS_DDL.format(name="IF NOT EXISTS attempts"),
    "CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id, started_at)",
    "CREATE TABLE IF NOT EXISTS principals ("
    "principal_id TEXT PRIMARY KEY, display_name TEXT NOT NULL, roles_json TEXT NOT NULL, "
    "secret_salt TEXT NOT NULL, secret_hash TEXT NOT NULL, created_at TEXT NOT NULL, "
    "active INTEGER NOT NULL DEFAULT 1) STRICT",
    _APPROVALS_DDL.format(name="IF NOT EXISTS approvals"),
    "CREATE INDEX IF NOT EXISTS idx_approvals_run_gate ON approvals(run_id, gate_id, created_at)",
    _BUDGET_DDL.format(name="IF NOT EXISTS budget_entries"),
    "CREATE INDEX IF NOT EXISTS idx_budget_run_task ON budget_entries(run_id, task_id)",
    "CREATE TABLE IF NOT EXISTS inbox ("
    "message_id TEXT PRIMARY KEY, run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE, "
    "sender TEXT NOT NULL, recipient TEXT NOT NULL, direction TEXT NOT NULL, kind TEXT NOT NULL, "
    "body TEXT NOT NULL, payload_json TEXT NOT NULL, created_at TEXT NOT NULL, acked_at TEXT, "
    f"visibility TEXT NOT NULL DEFAULT 'public' {_VIS_CHK}, "
    "owner_role TEXT NOT NULL DEFAULT 'agent') STRICT",
    "CREATE INDEX IF NOT EXISTS idx_inbox_recipient ON inbox(run_id, recipient, acked_at)",
    "CREATE INDEX IF NOT EXISTS idx_inbox_run_vis ON inbox(run_id, visibility, recipient)",
    _OUTBOX_DDL.format(name="IF NOT EXISTS outbox"),
    "CREATE INDEX IF NOT EXISTS idx_outbox_run_seq ON outbox(run_id, seq)",
    "CREATE INDEX IF NOT EXISTS idx_outbox_run_vis_seq ON outbox(run_id, visibility, seq)",
    _COMMANDS_DDL.format(name="IF NOT EXISTS commands"),
    "CREATE TABLE IF NOT EXISTS evidence_index ("
    "evidence_id TEXT PRIMARY KEY, run_id TEXT, blob_path TEXT NOT NULL, "
    "sha256_hex TEXT NOT NULL, byte_length INTEGER NOT NULL, kind TEXT NOT NULL, "
    "metadata_json TEXT NOT NULL, created_at TEXT NOT NULL, "
    f"visibility TEXT NOT NULL DEFAULT 'public' {_VIS_CHK}, "
    "owner_role TEXT NOT NULL DEFAULT 'builder') STRICT",
    "CREATE INDEX IF NOT EXISTS idx_evidence_run_vis ON evidence_index(run_id, visibility)",
    "CREATE TABLE IF NOT EXISTS workspace_skills ("
    "skill_id TEXT PRIMARY KEY, version TEXT NOT NULL, practice TEXT NOT NULL, "
    "role_class TEXT NOT NULL, status TEXT NOT NULL, trust_tier TEXT NOT NULL, "
    "file_path TEXT NOT NULL, sha256 TEXT NOT NULL, token_budget INTEGER NOT NULL, "
    "trigger TEXT NOT NULL, source_run_id TEXT NOT NULL, source_evidence_id TEXT NOT NULL, "
    "approved_by TEXT NOT NULL DEFAULT '', approved_at TEXT, "
    "rejection_reason TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL, "
    "updated_at TEXT NOT NULL, metadata_json TEXT NOT NULL) STRICT",
    "CREATE INDEX IF NOT EXISTS idx_ws_skills_status ON workspace_skills(status, practice)",
    _POLICY_PROPOSALS_DDL,
    _POLICY_PROPOSALS_IDX,
)

V3_TRIGGER_STATEMENTS: tuple[str, ...] = (
    "CREATE TRIGGER IF NOT EXISTS trg_outbox_no_update "
    "BEFORE UPDATE ON outbox BEGIN SELECT RAISE(ABORT, 'outbox is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_outbox_no_delete "
    "BEFORE DELETE ON outbox BEGIN SELECT RAISE(ABORT, 'outbox is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_approvals_no_update "
    "BEFORE UPDATE ON approvals BEGIN SELECT RAISE(ABORT, 'approvals is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_approvals_no_delete "
    "BEFORE DELETE ON approvals BEGIN SELECT RAISE(ABORT, 'approvals is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_attempts_no_update "
    "BEFORE UPDATE ON attempts BEGIN SELECT RAISE(ABORT, 'attempts is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_attempts_no_delete "
    "BEFORE DELETE ON attempts BEGIN SELECT RAISE(ABORT, 'attempts is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_budget_entries_no_update "
    "BEFORE UPDATE ON budget_entries "
    "BEGIN SELECT RAISE(ABORT, 'budget_entries is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_budget_entries_no_delete "
    "BEFORE DELETE ON budget_entries "
    "BEGIN SELECT RAISE(ABORT, 'budget_entries is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_evidence_index_no_update BEFORE UPDATE ON evidence_index "
    "WHEN NEW.evidence_id IS NOT OLD.evidence_id OR NEW.sha256_hex IS NOT OLD.sha256_hex "
    "OR NEW.byte_length IS NOT OLD.byte_length OR NEW.blob_path IS NOT OLD.blob_path "
    "OR NEW.kind IS NOT OLD.kind OR NEW.created_at IS NOT OLD.created_at "
    "OR NEW.metadata_json IS NOT OLD.metadata_json "
    "OR (OLD.run_id IS NOT NULL AND NEW.run_id IS NOT OLD.run_id) "
    "OR (OLD.visibility = 'human_only' AND NEW.visibility != 'human_only') "
    "OR (OLD.visibility = 'validator_only' AND NEW.visibility = 'public') "
    "OR (NEW.visibility = OLD.visibility AND NEW.owner_role IS NOT OLD.owner_role) "
    "BEGIN SELECT RAISE(ABORT, 'evidence_index is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_evidence_index_no_delete "
    "BEFORE DELETE ON evidence_index "
    "BEGIN SELECT RAISE(ABORT, 'evidence_index is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_policy_proposals_no_delete "
    "BEFORE DELETE ON policy_proposals "
    "BEGIN SELECT RAISE(ABORT, 'policy_proposals cannot be deleted'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_commands_no_update "
    "BEFORE UPDATE ON commands BEGIN SELECT RAISE(ABORT, 'commands is append-only'); END",
    "CREATE TRIGGER IF NOT EXISTS trg_commands_no_delete "
    "BEFORE DELETE ON commands BEGIN SELECT RAISE(ABORT, 'commands is append-only'); END",
)


@dataclass(frozen=True)
class _RebuildSpec:
    table: str
    ddl_tmpl: str
    columns: str
    indexes: tuple[str, ...]


_SIMPLE_REBUILDS: tuple[_RebuildSpec, ...] = (
    _RebuildSpec(
        "attempts",
        _ATTEMPTS_DDL,
        "attempt_id, task_id, run_id, fencing_epoch, infra_retry_count, "
        "content_attempt_count, human_wait_ms, agent_exec_ms, cost_usd, "
        "input_tokens, output_tokens, verdict, failure_signature, started_at, finished_at",
        ("CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id, started_at)",),
    ),
    _RebuildSpec(
        "approvals",
        _APPROVALS_DDL,
        "approval_id, run_id, gate_id, principal_id, role, artifact_digest, decision, "
        "reason, created_at, expires_at, operator_key_id, operator_sig_hex",
        (
            "CREATE INDEX IF NOT EXISTS idx_approvals_run_gate "
            "ON approvals(run_id, gate_id, created_at)",
        ),
    ),
    _RebuildSpec(
        "budget_entries",
        _BUDGET_DDL,
        "entry_id, run_id, task_id, attempt_id, cost_usd, input_tokens, output_tokens, "
        "agent_exec_ms, human_wait_ms, infra_retry_delta, content_attempt_delta, recorded_at",
        ("CREATE INDEX IF NOT EXISTS idx_budget_run_task ON budget_entries(run_id, task_id)",),
    ),
)

_CORE_TABLES = frozenset({
    "runs", "tasks", "attempts", "approvals", "budget_entries",
    "inbox", "outbox", "commands", "evidence_index",
})


def has_existing_kernel_tables(conn: sqlite3.Connection) -> bool:
    """Return True if any core kernel table already exists in `sqlite_master`."""
    rows = conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'").fetchall()
    return any(str(row[0]) in _CORE_TABLES for row in rows)


def ensure_v3_triggers(conn: sqlite3.Connection) -> None:
    """Idempotently install all V3 append-only / monotonic immutability triggers."""
    for stmt in V3_TRIGGER_STATEMENTS:
        conn.execute(stmt)


def apply_fresh_v3_schema(conn: sqlite3.Connection, applied_at: str) -> None:
    """Create a fresh V3 database cleanly and record migration versions 1, 2, and 3."""
    for stmt in V3_FRESH_TABLE_STATEMENTS:
        conn.execute(stmt)
    ensure_v3_triggers(conn)
    for ver in (1, 2, 3):
        conn.execute(
            "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (ver, applied_at),
        )


def _rebuild_simple_table(conn: sqlite3.Connection, spec: _RebuildSpec) -> None:
    shadow = f"{spec.table}_v3"
    conn.execute(f"DROP TABLE IF EXISTS {shadow}")
    conn.execute(spec.ddl_tmpl.format(name=shadow))
    conn.execute(
        f"INSERT INTO {shadow} ({spec.columns}) SELECT {spec.columns} FROM {spec.table}"
    )
    conn.execute(f"DROP TABLE {spec.table}")
    conn.execute(f"ALTER TABLE {shadow} RENAME TO {spec.table}")
    for idx in spec.indexes:
        conn.execute(idx)


def _sync_outbox_sequence(conn: sqlite3.Connection, target_seq: int) -> None:
    if target_seq <= 0:
        return
    seq_exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
    ).fetchone()
    if seq_exists is None:
        return
    row = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'outbox'").fetchone()
    if row is None:
        conn.execute("INSERT INTO sqlite_sequence (name, seq) VALUES ('outbox', ?)", (target_seq,))
    elif int(row[0]) < target_seq:
        conn.execute("UPDATE sqlite_sequence SET seq = ? WHERE name = 'outbox'", (target_seq,))


def _rebuild_outbox_v3(conn: sqlite3.Connection) -> None:
    max_seq = int(conn.execute("SELECT COALESCE(MAX(seq), 0) FROM outbox").fetchone()[0])
    seq_exists = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
    ).fetchone()
    seq_val = 0
    if seq_exists is not None:
        srow = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'outbox'").fetchone()
        if srow is not None:
            seq_val = int(srow[0])
    target_seq = max(max_seq, seq_val)

    conn.execute("DROP TABLE IF EXISTS outbox_v3")
    conn.execute(_OUTBOX_DDL.format(name="outbox_v3"))
    rows = conn.execute(
        "SELECT seq, event_id, run_id, task_id, event_type, actor, payload_json, "
        "occurred_at, visibility, owner_role FROM outbox ORDER BY seq ASC"
    ).fetchall()
    last_hash_by_run: dict[str, str] = {}
    for row in rows:
        run_id = str(row["run_id"])
        prev_hash = last_hash_by_run.get(run_id, OUTBOX_GENESIS_HASH)
        chain_hash = compute_outbox_chain_sha256(
            seq=int(row["seq"]), event_id=str(row["event_id"]), run_id=run_id,
            task_id=row["task_id"], event_type=str(row["event_type"]), actor=str(row["actor"]),
            payload_json=str(row["payload_json"]), occurred_at=str(row["occurred_at"]),
            prev_hash=prev_hash,
        )
        last_hash_by_run[run_id] = chain_hash
        conn.execute(
            "INSERT INTO outbox_v3 (seq, event_id, run_id, task_id, event_type, actor, "
            "payload_json, occurred_at, visibility, owner_role, prev_hash, chain_sha256) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                int(row["seq"]), str(row["event_id"]), run_id, row["task_id"],
                str(row["event_type"]), str(row["actor"]), str(row["payload_json"]),
                str(row["occurred_at"]), str(row["visibility"]), str(row["owner_role"]),
                prev_hash, chain_hash,
            ),
        )
    conn.execute("DROP TABLE outbox")
    conn.execute("ALTER TABLE outbox_v3 RENAME TO outbox")
    _sync_outbox_sequence(conn, target_seq)
    conn.execute("CREATE INDEX IF NOT EXISTS idx_outbox_run_seq ON outbox(run_id, seq)")
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_outbox_run_vis_seq ON outbox(run_id, visibility, seq)"
    )


def needs_commands_v3_rebuild(conn: sqlite3.Connection) -> bool:
    """Return True if `commands` lacks `applied_revision` or `ON DELETE RESTRICT`."""
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(commands)").fetchall()}
    if not cols:
        return False
    if "applied_revision" not in cols:
        return True
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'commands'"
    ).fetchone()
    return row is None or "ON DELETE RESTRICT" not in str(row[0]).upper()


def rebuild_commands_v3(conn: sqlite3.Connection) -> None:
    """Rebuild `commands` with `ON DELETE RESTRICT` and `applied_revision`, preserving rows."""
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(commands)").fetchall()}
    conn.execute("DROP TRIGGER IF EXISTS trg_commands_no_update")
    conn.execute("DROP TRIGGER IF EXISTS trg_commands_no_delete")
    conn.execute("DROP TABLE IF EXISTS commands_v3")
    conn.execute(_COMMANDS_DDL.format(name="commands_v3"))
    rev_expr = (
        "CASE WHEN applied_revision > 0 THEN applied_revision ELSE expected_revision + 1 END"
        if "applied_revision" in cols
        else "expected_revision + 1"
    )
    conn.execute(
        "INSERT INTO commands_v3 (command_id, run_id, expected_revision, applied_revision, "
        "actor, command_type, payload_json, result_json, issued_at, applied_at) "
        f"SELECT command_id, run_id, expected_revision, {rev_expr}, "
        "actor, command_type, payload_json, result_json, issued_at, applied_at FROM commands"
    )
    conn.execute("DROP TABLE commands")
    conn.execute("ALTER TABLE commands_v3 RENAME TO commands")


def apply_migration_v3(conn: sqlite3.Connection, applied_at: str) -> None:
    """Upgrade a V2 database to V3: RESTRICT FKs, outbox hash chain, proposals, & triggers."""
    ensure_approval_sig_columns(conn)
    task_cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(tasks)").fetchall()}
    if "suspension_kind" not in task_cols:
        conn.execute(f"ALTER TABLE tasks ADD COLUMN suspension_kind TEXT {_SUSP_CHK}")
    conn.execute(_POLICY_PROPOSALS_DDL)
    conn.execute(_POLICY_PROPOSALS_IDX)
    for spec in _SIMPLE_REBUILDS:
        _rebuild_simple_table(conn, spec)
    _rebuild_outbox_v3(conn)
    rebuild_commands_v3(conn)
    ensure_v3_triggers(conn)
    fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
    if fk_violations:
        raise sqlite3.IntegrityError(
            f"V3 migration aborted due to foreign key violations: {fk_violations!r}"
        )
    conn.execute(
        "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (3, ?)",
        (applied_at,),
    )
