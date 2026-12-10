"""Pure-stdlib redacted outbox telemetry, kernel summary, and compact handoff for hooks."""

from __future__ import annotations

import json
import os
import sqlite3
import sys
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from raildeck.contracts._canonical import canonical_json_bytes, canonical_sha256, utc_now
from raildeck.contracts._enums import ToolEffect
from raildeck.contracts._policy_types import HookDecision
from raildeck.governance.secrets import SecretRedactor
from raildeck.surfaces.hooks.adapters import NormalizedHookEvent, map_host_tool

_TELEMETRY_BUSY_MS = 250
_TERMINAL_STATES = ("succeeded", "completed", "done", "failed", "cancelled")
_CANARY_SESSION_ID = "rdk-live-canary"
_OUTBOX_GENESIS_HASH = "0" * 64
_OUTBOX_CHAIN_VERSION = "v2"


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in {"1", "true", "yes", "on"}


def _debug_hook_error(context: str, exc: Exception) -> None:
    if _env_flag("RDK_HOOK_DEBUG"):
        msg = SecretRedactor().redact(f"[rdk-hook] {context}: {type(exc).__name__}: {exc}\n")
        sys.stderr.write(msg)


def _first_text(payload: Mapping[str, Any], keys: tuple[str, ...]) -> str:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return ""


def _truncate(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 3] + "..."


def _existing_kernel_db(workspace_root: Path) -> Path | None:
    raildeck_dir = workspace_root / ".raildeck"
    if raildeck_dir.is_symlink() or not raildeck_dir.is_dir():
        return None
    db_path = raildeck_dir / "kernel.sqlite3"
    if db_path.is_symlink() or not db_path.is_file():
        return None
    return db_path


def _connect_existing_db(db_path: Path, *, autocommit: bool = False) -> sqlite3.Connection:
    conn = sqlite3.connect(
        str(db_path),
        timeout=_TELEMETRY_BUSY_MS / 1000.0,
        isolation_level=None if autocommit else "DEFERRED",
    )
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout={_TELEMETRY_BUSY_MS}")
    return conn


def _next_outbox_seq(conn: sqlite3.Connection) -> int:
    max_row = conn.execute("SELECT COALESCE(MAX(seq), 0) AS m FROM outbox").fetchone()
    max_seq = int(max_row["m"]) if max_row is not None else 0
    seq_tbl = conn.execute(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
    ).fetchone()
    seq_val = 0
    if seq_tbl is not None:
        srow = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'outbox'").fetchone()
        if srow is not None:
            seq_val = int(srow["seq"])
    return max(max_seq, seq_val) + 1


def _insert_hook_outbox_row(
    conn: sqlite3.Connection,
    run_id: str,
    event_type: str,
    meta: tuple[str, str, str],
) -> None:
    actor, payload_json, occurred_iso = meta
    event_id = f"evt_hook_{os.urandom(12).hex()}"
    cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(outbox)").fetchall()}
    if {"prev_hash", "chain_sha256"} <= cols:
        next_seq = _next_outbox_seq(conn)
        prev_row = conn.execute(
            "SELECT chain_sha256 FROM outbox WHERE run_id = ? ORDER BY seq DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        prev_hash = str(prev_row["chain_sha256"]) if prev_row is not None else _OUTBOX_GENESIS_HASH
        chain_sha256 = canonical_sha256({
            "chain_version": _OUTBOX_CHAIN_VERSION,
            "seq": next_seq,
            "event_id": event_id,
            "run_id": run_id,
            "task_id": None,
            "event_type": event_type,
            "actor": actor,
            "payload_json": payload_json,
            "occurred_at": occurred_iso,
            "prev_hash": prev_hash,
        })
        conn.execute(
            "INSERT INTO outbox "
            "(seq, event_id, run_id, task_id, event_type, actor, payload_json, "
            "occurred_at, prev_hash, chain_sha256) "
            "VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?)",
            (
                next_seq, event_id, run_id, event_type, actor,
                payload_json, occurred_iso, prev_hash, chain_sha256,
            ),
        )
        return
    conn.execute(
        "INSERT INTO outbox "
        "(event_id, run_id, task_id, event_type, actor, payload_json, occurred_at) "
        "VALUES (?, ?, NULL, ?, ?, ?, ?)",
        (event_id, run_id, event_type, actor, payload_json, occurred_iso),
    )


def _resolve_outbox_run_id(conn: sqlite3.Connection, session_id: str) -> str:
    row = conn.execute("SELECT run_id FROM runs WHERE run_id = ?", (session_id,)).fetchone()
    if row is not None:
        return str(row["run_id"])
    placeholders = ",".join("?" for _ in _TERMINAL_STATES)
    active = conn.execute(
        f"SELECT run_id FROM runs WHERE state NOT IN ({placeholders}) "
        "ORDER BY updated_at DESC LIMIT 1",
        _TERMINAL_STATES,
    ).fetchone()
    if active is not None:
        return str(active["run_id"])
    latest = conn.execute("SELECT run_id FROM runs ORDER BY updated_at DESC LIMIT 1").fetchone()
    return str(latest["run_id"]) if latest is not None else session_id


def emit_hook_outbox(
    workspace_root: Path,
    event_type: str,
    session_id: str,
    payload: Mapping[str, Any],
) -> bool:
    """Best-effort redacted outbox write ONLY when `.raildeck/kernel.sqlite3` already exists."""
    if session_id == _CANARY_SESSION_ID:
        return False
    db_path = _existing_kernel_db(workspace_root)
    if db_path is None:
        return False
    redactor = SecretRedactor()
    clean_payload, _ = redactor.redact_data(dict(payload))
    meta = (
        f"hook:{clean_payload.get('harness', 'unknown')}",
        canonical_json_bytes(clean_payload).decode("utf-8"),
        utc_now().isoformat(),
    )
    try:
        with closing(_connect_existing_db(db_path, autocommit=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                has_outbox = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'outbox'"
                ).fetchone()
                if has_outbox is None:
                    conn.execute("ROLLBACK")
                    return False
                run_id = _resolve_outbox_run_id(conn, session_id)
                _insert_hook_outbox_row(conn, run_id, event_type, meta)
                conn.execute("COMMIT")
                return True
            except BaseException:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
    except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
        _debug_hook_error("emit_hook_outbox", exc)
        return False


def _query_runs_and_tasks(
    conn: sqlite3.Connection,
    tables: set[str],
    redactor: SecretRedactor,
    summary: dict[str, list[dict[str, str]]],
) -> None:
    placeholders = ",".join("?" for _ in _TERMINAL_STATES)
    if "runs" in tables:
        run_rows = conn.execute(
            f"SELECT run_id, stage, state FROM runs WHERE state NOT IN ({placeholders}) "
            "ORDER BY updated_at DESC LIMIT 5",
            _TERMINAL_STATES,
        ).fetchall()
        summary["active_runs"] = [
            {
                "run_id": redactor.redact(str(r["run_id"])),
                "stage": redactor.redact(str(r["stage"])),
                "state": str(r["state"]),
            }
            for r in run_rows
        ]
    if "tasks" in tables:
        task_rows = conn.execute(
            f"SELECT task_id, run_id, title, stage, state FROM tasks "
            f"WHERE state NOT IN ({placeholders}) ORDER BY updated_at DESC LIMIT 20",
            _TERMINAL_STATES,
        ).fetchall()
        summary["incomplete_tasks"] = [
            {
                "task_id": redactor.redact(str(r["task_id"])),
                "run_id": redactor.redact(str(r["run_id"])),
                "title": _truncate(redactor.redact(str(r["title"])), 120),
                "stage": redactor.redact(str(r["stage"])),
                "state": str(r["state"]),
            }
            for r in task_rows
        ]
        summary["pending_gates"].extend(
            {
                "kind": "task_input_required",
                "id": t["task_id"],
                "run_id": t["run_id"],
                "summary": t["title"],
            }
            for t in summary["incomplete_tasks"]
            if t["state"] == "input_required"
        )


def query_kernel_summary(workspace_root: Path) -> dict[str, list[dict[str, str]]]:
    """Read active runs, incomplete tasks, and pending gates from an existing kernel DB."""
    empty: dict[str, list[dict[str, str]]] = {
        "active_runs": [],
        "incomplete_tasks": [],
        "pending_gates": [],
    }
    db_path = _existing_kernel_db(workspace_root)
    if db_path is None:
        return empty
    redactor = SecretRedactor()
    try:
        with closing(_connect_existing_db(db_path)) as conn:
            tables = {
                str(r["name"])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            _query_runs_and_tasks(conn, tables, redactor, empty)
            if "inbox" in tables:
                inbox_rows = conn.execute(
                    "SELECT message_id, run_id, kind, body FROM inbox "
                    "WHERE acked_at IS NULL ORDER BY created_at DESC LIMIT 10"
                ).fetchall()
                empty["pending_gates"].extend(
                    {
                        "kind": redactor.redact(str(r["kind"])),
                        "id": redactor.redact(str(r["message_id"])),
                        "run_id": redactor.redact(str(r["run_id"])),
                        "summary": _truncate(redactor.redact(str(r["body"])), 120),
                    }
                    for r in inbox_rows
                )
    except (sqlite3.Error, OSError, ValueError) as exc:
        _debug_hook_error("query_kernel_summary", exc)
        return empty
    return empty


def write_compact_handoff(
    workspace_root: Path,
    event: NormalizedHookEvent,
    raw_payload: Mapping[str, Any],
) -> Path | None:
    """Atomically write `.raildeck/state/compact_handoff.json` ONLY if `.raildeck/` exists."""
    raildeck_dir = workspace_root / ".raildeck"
    if raildeck_dir.is_symlink() or not raildeck_dir.is_dir():
        return None
    state_dir = raildeck_dir / "state"
    target = state_dir / "compact_handoff.json"
    if state_dir.is_symlink() or target.is_symlink():
        return None
    summary = query_kernel_summary(workspace_root)
    snapshot, _ = SecretRedactor().redact_data(
        {
            "schema_version": 1,
            "workspace_root": str(workspace_root),
            "session_id": event.session_id,
            "harness": event.harness,
            "trigger": _first_text(raw_payload, ("trigger", "compact_trigger", "reason")) or "auto",
            "active_runs": summary["active_runs"],
            "pending_gates": summary["pending_gates"],
            "incomplete_tasks": summary["incomplete_tasks"],
            "timestamp": utc_now().isoformat(),
        }
    )
    import tempfile

    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        raw_bytes = (json.dumps(snapshot, indent=2, sort_keys=True) + "\n").encode("utf-8")
        fd, tmp_name = tempfile.mkstemp(dir=state_dir, prefix=".compact_handoff_", suffix=".tmp")
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(raw_bytes)
            os.replace(tmp_name, target)
        except BaseException:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
        return target
    except (OSError, TypeError, ValueError) as exc:
        _debug_hook_error("write_compact_handoff", exc)
        return None


def _is_antigravity_subagent_tool(event: NormalizedHookEvent) -> bool:
    if event.harness != "antigravity" or not event.raw_tool_name:
        return False
    tool = event.raw_tool_name.strip()
    if tool == "invoke_subagent":
        return True
    action = event.arguments.get("action") if tool == "swarm" else None
    return isinstance(action, str) and action.strip().lower() == "add"


def _antigravity_subagent_meta(event: NormalizedHookEvent) -> dict[str, Any]:
    args = event.arguments
    name = _first_text(args, ("name", "Name", "agent_name", "subagent_name", "role"))
    explicit_id = _first_text(args, ("agent_id", "agentId", "subagent_id"))
    agent_id = explicit_id or name or event.call_id or ""
    return {
        "harness": event.harness,
        "session_id": event.session_id,
        "agent_id": agent_id,
        "role": name or (event.raw_tool_name or "subagent"),
        "call_id": event.call_id,
        "raw_tool_name": event.raw_tool_name,
        "synthesized": True,
    }


def emit_pre_tool_telemetry(
    workspace_root: Path,
    event: NormalizedHookEvent,
    decision: HookDecision,
) -> bool:
    """Emit best-effort redacted outbox telemetry for PreToolUse decisions and subagent spawns."""
    if decision.is_allowed:
        if _is_antigravity_subagent_tool(event):
            meta = _antigravity_subagent_meta(event)
            return emit_hook_outbox(workspace_root, "hook.subagent_start", event.session_id, meta)
        return False
    event_type = "hook.pre_tool_denied" if decision.is_denied else "hook.pre_tool_approval"
    canonical, effect = (
        map_host_tool(event.raw_tool_name) if event.raw_tool_name else ("unknown", None)
    )
    from raildeck.surfaces.hooks.shell_scan import extract_target_paths

    paths = extract_target_paths(event.arguments, is_exec=(effect is ToolEffect.EXEC))
    return emit_hook_outbox(
        workspace_root,
        event_type,
        event.session_id,
        {
            "harness": event.harness,
            "call_id": event.call_id,
            "raw_tool_name": event.raw_tool_name,
            "canonical_tool": canonical,
            "effect": effect.value if effect is not None else "unknown",
            "outcome": decision.outcome.value,
            "rule_id": decision.rule_id,
            "reason": _truncate(decision.reason, 256),
            "target_paths": list(paths)[:16],
        },
    )
