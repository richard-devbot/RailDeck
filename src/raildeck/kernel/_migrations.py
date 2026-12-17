"""SQLite STRICT WAL schema DDL and idempotent V1 -> V2 visibility/ACL migrations (Layer 3)."""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime

MIGRATION_V1_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_migrations (
        version INTEGER PRIMARY KEY,
        applied_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS runs (
        run_id TEXT PRIMARY KEY,
        workspace_root TEXT NOT NULL,
        spec_digest TEXT NOT NULL,
        stage TEXT NOT NULL,
        autonomy_level TEXT NOT NULL,
        isolation_tier TEXT NOT NULL,
        state TEXT NOT NULL,
        revision INTEGER NOT NULL,
        budget_ceiling_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS tasks (
        task_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        stage TEXT NOT NULL,
        role TEXT NOT NULL,
        title TEXT NOT NULL,
        state TEXT NOT NULL,
        depends_on_json TEXT NOT NULL,
        lease_owner TEXT,
        lease_expires_at TEXT,
        fencing_epoch INTEGER NOT NULL,
        revision INTEGER NOT NULL,
        budget_ceiling_json TEXT NOT NULL,
        max_content_attempts INTEGER NOT NULL,
        max_infra_retries INTEGER NOT NULL,
        content_attempts_used INTEGER NOT NULL DEFAULT 0,
        infra_retries_used INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_tasks_run_state ON tasks(run_id, state)",
    """
    CREATE TABLE IF NOT EXISTS attempts (
        attempt_id TEXT PRIMARY KEY,
        task_id TEXT NOT NULL REFERENCES tasks(task_id) ON DELETE CASCADE,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        fencing_epoch INTEGER NOT NULL,
        infra_retry_count INTEGER NOT NULL,
        content_attempt_count INTEGER NOT NULL,
        human_wait_ms INTEGER NOT NULL,
        agent_exec_ms INTEGER NOT NULL,
        cost_usd TEXT,
        input_tokens INTEGER NOT NULL,
        output_tokens INTEGER NOT NULL,
        verdict TEXT,
        failure_signature TEXT,
        started_at TEXT NOT NULL,
        finished_at TEXT
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_attempts_task ON attempts(task_id, started_at)",
    """
    CREATE TABLE IF NOT EXISTS principals (
        principal_id TEXT PRIMARY KEY,
        display_name TEXT NOT NULL,
        roles_json TEXT NOT NULL,
        secret_salt TEXT NOT NULL,
        secret_hash TEXT NOT NULL,
        created_at TEXT NOT NULL,
        active INTEGER NOT NULL DEFAULT 1
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS approvals (
        approval_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        gate_id TEXT NOT NULL,
        principal_id TEXT NOT NULL REFERENCES principals(principal_id),
        role TEXT NOT NULL,
        artifact_digest TEXT NOT NULL,
        decision TEXT NOT NULL,
        reason TEXT NOT NULL,
        created_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        operator_key_id TEXT,
        operator_sig_hex TEXT
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_approvals_run_gate ON approvals(run_id, gate_id, created_at)",
    """
    CREATE TABLE IF NOT EXISTS budget_entries (
        entry_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        task_id TEXT,
        attempt_id TEXT,
        cost_usd TEXT,
        input_tokens INTEGER NOT NULL,
        output_tokens INTEGER NOT NULL,
        agent_exec_ms INTEGER NOT NULL,
        human_wait_ms INTEGER NOT NULL,
        infra_retry_delta INTEGER NOT NULL,
        content_attempt_delta INTEGER NOT NULL,
        recorded_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_budget_run_task ON budget_entries(run_id, task_id)",
    """
    CREATE TABLE IF NOT EXISTS inbox (
        message_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        sender TEXT NOT NULL,
        recipient TEXT NOT NULL,
        direction TEXT NOT NULL,
        kind TEXT NOT NULL,
        body TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        acked_at TEXT
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_inbox_recipient ON inbox(run_id, recipient, acked_at)",
    """
    CREATE TABLE IF NOT EXISTS outbox (
        seq INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id TEXT NOT NULL UNIQUE,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        task_id TEXT,
        event_type TEXT NOT NULL,
        actor TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        occurred_at TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_outbox_run_seq ON outbox(run_id, seq)",
    """
    CREATE TABLE IF NOT EXISTS commands (
        command_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
        expected_revision INTEGER NOT NULL,
        actor TEXT NOT NULL,
        command_type TEXT NOT NULL,
        payload_json TEXT NOT NULL,
        result_json TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        applied_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_index (
        evidence_id TEXT PRIMARY KEY,
        run_id TEXT,
        blob_path TEXT NOT NULL,
        sha256_hex TEXT NOT NULL,
        byte_length INTEGER NOT NULL,
        kind TEXT NOT NULL,
        metadata_json TEXT NOT NULL,
        created_at TEXT NOT NULL
    ) STRICT
    """,
    """
    CREATE TABLE IF NOT EXISTS workspace_skills (
        skill_id TEXT PRIMARY KEY,
        version TEXT NOT NULL,
        practice TEXT NOT NULL,
        role_class TEXT NOT NULL,
        status TEXT NOT NULL,
        trust_tier TEXT NOT NULL,
        file_path TEXT NOT NULL,
        sha256 TEXT NOT NULL,
        token_budget INTEGER NOT NULL,
        trigger TEXT NOT NULL,
        source_run_id TEXT NOT NULL,
        source_evidence_id TEXT NOT NULL,
        approved_by TEXT NOT NULL DEFAULT '',
        approved_at TEXT,
        rejection_reason TEXT NOT NULL DEFAULT '',
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        metadata_json TEXT NOT NULL
    ) STRICT
    """,
    "CREATE INDEX IF NOT EXISTS idx_ws_skills_status ON workspace_skills(status, practice)",
)

_V2_COLUMN_DDLS: tuple[tuple[str, str, str], ...] = (
    (
        "evidence_index",
        "visibility",
        "ALTER TABLE evidence_index ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public' "
        "CHECK (visibility IN ('public', 'validator_only', 'human_only'))",
    ),
    (
        "evidence_index",
        "owner_role",
        "ALTER TABLE evidence_index ADD COLUMN owner_role TEXT NOT NULL DEFAULT 'builder'",
    ),
    (
        "outbox",
        "visibility",
        "ALTER TABLE outbox ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public' "
        "CHECK (visibility IN ('public', 'validator_only', 'human_only'))",
    ),
    (
        "outbox",
        "owner_role",
        "ALTER TABLE outbox ADD COLUMN owner_role TEXT NOT NULL DEFAULT 'kernel'",
    ),
    (
        "inbox",
        "visibility",
        "ALTER TABLE inbox ADD COLUMN visibility TEXT NOT NULL DEFAULT 'public' "
        "CHECK (visibility IN ('public', 'validator_only', 'human_only'))",
    ),
    (
        "inbox",
        "owner_role",
        "ALTER TABLE inbox ADD COLUMN owner_role TEXT NOT NULL DEFAULT 'agent'",
    ),
)

_V2_INDEX_STATEMENTS: tuple[str, ...] = (
    "CREATE INDEX IF NOT EXISTS idx_evidence_run_vis ON evidence_index(run_id, visibility)",
    "CREATE INDEX IF NOT EXISTS idx_outbox_run_vis_seq ON outbox(run_id, visibility, seq)",
    "CREATE INDEX IF NOT EXISTS idx_inbox_run_vis ON inbox(run_id, visibility, recipient)",
)

UPSERT_EVIDENCE_INDEX_SQL = """
INSERT INTO evidence_index (
    evidence_id, run_id, blob_path, sha256_hex, byte_length,
    kind, metadata_json, created_at, visibility, owner_role
)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
ON CONFLICT(evidence_id) DO UPDATE SET
    visibility = CASE
        WHEN excluded.visibility = 'human_only' THEN 'human_only'
        WHEN evidence_index.visibility = 'human_only' THEN 'human_only'
        WHEN excluded.visibility = 'validator_only' THEN 'validator_only'
        ELSE evidence_index.visibility
    END,
    owner_role = CASE
        WHEN (excluded.visibility = 'human_only' AND evidence_index.visibility != 'human_only')
          OR (excluded.visibility = 'validator_only' AND evidence_index.visibility = 'public')
        THEN excluded.owner_role
        ELSE evidence_index.owner_role
    END
"""

_V2_BACKFILL_STATEMENTS: tuple[str, ...] = (
    """
    UPDATE evidence_index
    SET visibility = 'validator_only', owner_role = 'validator'
    WHERE visibility = 'public'
      AND (
        lower(kind) LIKE '%rubric%'
        OR lower(metadata_json) LIKE '%validator_only%'
        OR lower(metadata_json) LIKE '%rubric%'
        OR lower(metadata_json) LIKE '%hidden_test%'
        OR lower(metadata_json) LIKE '%raildeck.validation.v1%'
        OR lower(metadata_json) LIKE '%raildeck.stage_validation.v1%'
        OR lower(metadata_json) LIKE '%raildeck.runtime.validator.%'
        OR lower(metadata_json) LIKE '%raildeck.validator.%'
        OR lower(metadata_json) LIKE '%"provider":"validator"%'
        OR lower(metadata_json) LIKE '%"provider":"validator.%'
        OR lower(metadata_json) LIKE '%answer_key%'
        OR lower(metadata_json) LIKE '%"role":"validator"%'
      )
    """,
    """
    UPDATE outbox
    SET visibility = 'validator_only', owner_role = 'validator'
    WHERE visibility = 'public'
      AND (
        lower(actor) IN ('validator', 'adjudicator', 'redteam')
        OR lower(actor) LIKE 'validator:%'
        OR lower(actor) LIKE 'adjudicator:%'
        OR lower(actor) LIKE 'redteam:%'
        OR lower(event_type) LIKE '%rubric%'
        OR lower(event_type) LIKE '%hidden_test%'
        OR lower(event_type) LIKE '%validator_only%'
      )
    """,
    """
    UPDATE inbox
    SET visibility = 'validator_only', owner_role = 'validator'
    WHERE visibility = 'public'
      AND (
        lower(sender) LIKE 'validator%' OR lower(recipient) LIKE 'validator%'
        OR lower(sender) LIKE 'adjudicator%' OR lower(recipient) LIKE 'adjudicator%'
        OR lower(sender) LIKE 'redteam%' OR lower(recipient) LIKE 'redteam%'
      )
    """,
)


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    return {str(row[1]) for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()}


def ensure_approval_sig_columns(conn: sqlite3.Connection) -> None:
    """Idempotently ensure Wave A Ed25519 signature columns exist on `approvals`."""
    cols = _table_columns(conn, "approvals")
    if "operator_key_id" not in cols:
        conn.execute("ALTER TABLE approvals ADD COLUMN operator_key_id TEXT")
    if "operator_sig_hex" not in cols:
        conn.execute("ALTER TABLE approvals ADD COLUMN operator_sig_hex TEXT")


def apply_migration_v2(conn: sqlite3.Connection, applied_at: str | None = None) -> None:
    """Idempotently upgrade a V1 database to V2 visibility/ACL schema + deterministic backfill."""
    ts = applied_at if applied_at is not None else datetime.now(UTC).isoformat()
    col_cache: dict[str, set[str]] = {}
    for table_name, col_name, alter_sql in _V2_COLUMN_DDLS:
        if table_name not in col_cache:
            col_cache[table_name] = _table_columns(conn, table_name)
        if col_name not in col_cache[table_name]:
            conn.execute(alter_sql)
            col_cache[table_name].add(col_name)
    for idx_sql in _V2_INDEX_STATEMENTS:
        conn.execute(idx_sql)
    row = conn.execute("SELECT version FROM schema_migrations WHERE version = 2").fetchone()
    if row is None:
        for backfill_sql in _V2_BACKFILL_STATEMENTS:
            conn.execute(backfill_sql)
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (2, ts),
        )


def apply_all_migrations(conn: sqlite3.Connection, applied_at: str) -> None:
    """Apply V1 DDL, Wave A approval signature columns, and V2 visibility/ACL migration."""
    for stmt in MIGRATION_V1_STATEMENTS:
        conn.execute(stmt)
    ensure_approval_sig_columns(conn)
    if conn.execute("SELECT version FROM schema_migrations WHERE version = 1").fetchone() is None:
        conn.execute(
            "INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)",
            (1, applied_at),
        )
    apply_migration_v2(conn, applied_at)
