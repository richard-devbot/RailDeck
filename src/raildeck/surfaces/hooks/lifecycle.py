"""12-event lifecycle handlers, redacted outbox telemetry, compact handoff, and loop guards."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import sys
import tempfile
from collections.abc import Mapping
from contextlib import closing
from pathlib import Path
from typing import Any

from raildeck.contracts import (
    BlastRadius,
    Decision,
    DecisionOutcome,
    EnforcementTier,
    canonical_json_bytes,
    utc_now,
)
from raildeck.governance.secrets import SecretRedactor
from raildeck.surfaces.hooks.adapters import (
    HarnessAdapter,
    NormalizedHookEvent,
    map_host_tool,
)
from raildeck.surfaces.hooks.shell_scan import extract_target_paths

_TELEMETRY_BUSY_MS = 250
_TERMINAL_STATES = ("succeeded", "completed", "done", "failed", "cancelled")
_HARD_BLOCK_PROMPT_SECRETS: frozenset[str] = frozenset({
    "pem_private_key", "ed25519_seed_hex", "openai_anthropic_key", "github_token",
    "aws_access_key", "google_api_key", "slack_token", "url_credentials",
})
_CANARY_SESSION_ID = "rdk-live-canary"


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


def _connect_existing_db(db_path: Path) -> sqlite3.Connection:
    conn = sqlite3.connect(str(db_path), timeout=_TELEMETRY_BUSY_MS / 1000.0)
    conn.row_factory = sqlite3.Row
    conn.execute(f"PRAGMA busy_timeout={_TELEMETRY_BUSY_MS}")
    return conn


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
    actor = f"hook:{clean_payload.get('harness', 'unknown')}"
    try:
        with closing(_connect_existing_db(db_path)) as conn, conn:
            has_outbox = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'outbox'"
            ).fetchone()
            if has_outbox is None:
                return False
            run_id = _resolve_outbox_run_id(conn, session_id)
            conn.execute(
                "INSERT INTO outbox "
                "(event_id, run_id, task_id, event_type, actor, payload_json, occurred_at) "
                "VALUES (?, ?, NULL, ?, ?, ?, ?)",
                (
                    f"evt_hook_{secrets.token_hex(12)}",
                    run_id,
                    event_type,
                    actor,
                    canonical_json_bytes(clean_payload).decode("utf-8"),
                    utc_now().isoformat(),
                ),
            )
            return True
    except (sqlite3.Error, OSError, TypeError, ValueError) as exc:
        _debug_hook_error("emit_hook_outbox", exc)
        return False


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
    placeholders = ",".join("?" for _ in _TERMINAL_STATES)
    try:
        with closing(_connect_existing_db(db_path)) as conn:
            tables = {
                str(r["name"])
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
            }
            if "runs" in tables:
                run_rows = conn.execute(
                    f"SELECT run_id, stage, state FROM runs WHERE state NOT IN ({placeholders}) "
                    "ORDER BY updated_at DESC LIMIT 5",
                    _TERMINAL_STATES,
                ).fetchall()
                empty["active_runs"] = [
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
                empty["incomplete_tasks"] = [
                    {
                        "task_id": redactor.redact(str(r["task_id"])),
                        "run_id": redactor.redact(str(r["run_id"])),
                        "title": _truncate(redactor.redact(str(r["title"])), 120),
                        "stage": redactor.redact(str(r["stage"])),
                        "state": str(r["state"]),
                    }
                    for r in task_rows
                ]
                empty["pending_gates"].extend(
                    {
                        "kind": "task_input_required",
                        "id": t["task_id"],
                        "run_id": t["run_id"],
                        "summary": t["title"],
                    }
                    for t in empty["incomplete_tasks"]
                    if t["state"] == "input_required"
                )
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
    if state_dir.is_symlink():
        return None
    target = state_dir / "compact_handoff.json"
    if target.is_symlink():
        return None
    summary = query_kernel_summary(workspace_root)
    redactor = SecretRedactor()
    snapshot, _ = redactor.redact_data(
        {
            "schema_version": 1, "workspace_root": str(workspace_root),
            "session_id": event.session_id, "harness": event.harness,
            "trigger": _first_text(raw_payload, ("trigger", "compact_trigger", "reason")) or "auto",
            "active_runs": summary["active_runs"], "pending_gates": summary["pending_gates"],
            "incomplete_tasks": summary["incomplete_tasks"], "timestamp": utc_now().isoformat(),
        }
    )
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
        "harness": event.harness, "session_id": event.session_id,
        "agent_id": agent_id, "role": name or (event.raw_tool_name or "subagent"),
        "call_id": event.call_id, "raw_tool_name": event.raw_tool_name, "synthesized": True,
    }


def emit_pre_tool_telemetry(
    workspace_root: Path,
    event: NormalizedHookEvent,
    decision: Decision,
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
    return emit_hook_outbox(
        workspace_root, event_type, event.session_id,
        {
            "harness": event.harness, "call_id": event.call_id,
            "raw_tool_name": event.raw_tool_name, "canonical_tool": canonical,
            "effect": effect.value if effect is not None else "unknown",
            "outcome": decision.outcome.value, "rule_id": decision.rule_id,
            "reason": _truncate(decision.reason, 256),
            "target_paths": list(extract_target_paths(event.arguments))[:16],
        },
    )


def _allow_decision(tier: EnforcementTier, phase: str) -> Decision:
    return Decision(
        outcome=DecisionOutcome.ALLOW,
        reason=f"Lifecycle hook phase '{phase}' recorded.",
        rule_id="HOOK_LIFECYCLE_AUDIT",
        blast_radius=BlastRadius.NONE,
        enforcement_tier=tier,
    )


def _format_session_context(harness: str, context: str) -> tuple[int, dict[str, Any]]:
    if harness in {"claude-code", "codex"}:
        body: dict[str, Any] = {
            "continue": True,
            "hookSpecificOutput": {"hookEventName": "SessionStart", "additionalContext": context},
        }
        if harness == "codex":
            body["additionalContext"] = context
        return (0, body)
    if harness == "antigravity":
        return (0, {"injectSteps": [{"systemMessage": {"systemMessage": context}}]})
    if harness == "opencode":
        return (0, {"allow": True, "additionalContext": context})
    return (0, {"additionalContext": context})


def _format_block(harness: str, reason: str, *, ag_mode: str) -> tuple[int, dict[str, Any]]:
    if harness == "antigravity":
        if ag_mode == "stop":
            return (0, {"decision": "continue", "reason": reason})
        return (
            0,
            {"injectSteps": [{"errorMessage": {"userMessage": reason}}],
             "terminationBehavior": "terminate"},
        )
    if harness == "claude-code" and ag_mode == "prompt":
        return (2, {"decision": "block", "reason": reason, "continue": False, "stopReason": reason})
    if harness in {"claude-code", "codex"}:
        return (2, {"decision": "block", "reason": reason})
    if harness == "gemini-cli":
        return (0, {"decision": "deny", "reason": reason})
    if harness == "cursor":
        body = {"permission": "deny", "decision": "block", "reason": reason, "userMessage": reason}
        return (0, body)
    return (0, {"allow": False, "decision": "block", "reason": reason})


def _handle_session_start(
    event: NormalizedHookEvent,
    adapter: HarnessAdapter,
    workspace_root: Path,
) -> tuple[Decision, int, dict[str, Any]]:
    summary = query_kernel_summary(workspace_root)
    runs = summary["active_runs"]
    gates = summary["pending_gates"]
    tasks = summary["incomplete_tasks"]
    emit_hook_outbox(
        workspace_root, "hook.session_start", event.session_id,
        {
            "harness": event.harness, "session_id": event.session_id,
            "active_runs": len(runs), "pending_gates": len(gates), "incomplete_tasks": len(tasks),
        },
    )
    decision = _allow_decision(adapter.enforcement_tier, "session_start")
    if runs or gates:
        run_desc = f"run={runs[0]['run_id']} stage={runs[0]['stage']}" if runs else "run=none"
        ctx = (
            f"Raildeck governance active ({run_desc}; "
            f"pending_gates={len(gates)}, incomplete_tasks={len(tasks)})."
        )
        code, body = _format_session_context(adapter.name, ctx)
        return (decision, code, body)
    code, body = adapter.format_output(decision, "session_start")
    return (decision, code, body)


def _optional_int(payload: Mapping[str, Any], *keys: str) -> int | None:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, int) and not isinstance(val, bool):
            return val
    return None


def _handle_user_prompt(
    event: NormalizedHookEvent,
    adapter: HarnessAdapter,
    workspace_root: Path,
    raw_payload: Mapping[str, Any],
) -> tuple[Decision, int, dict[str, Any]]:
    if event.raw_event_name.strip().lower() in {"preinvocation", "pre_invocation"}:
        inv_num = _optional_int(raw_payload, "invocationNum", "invocation_num")
        if inv_num is not None and inv_num > 1:
            return (_allow_decision(adapter.enforcement_tier, "user_prompt_submit"), 0, {})
    prompt_text = _first_text(
        raw_payload, ("prompt", "user_prompt", "userPrompt", "lastUserInput", "message", "text")
    )
    redacted_prompt, matches = SecretRedactor().redact_with_matches(prompt_text)
    blocked = not _env_flag("RDK_HOOK_ALLOW_PROMPT_SECRETS") and (
        bool(set(matches) & _HARD_BLOCK_PROMPT_SECRETS)
        or (bool(matches) and _env_flag("RDK_HOOK_BLOCK_PROMPT_SECRETS"))
    )
    emit_hook_outbox(
        workspace_root,
        "hook.user_prompt",
        event.session_id,
        {
            "harness": event.harness, "session_id": event.session_id,
            "prompt_preview": _truncate(redacted_prompt, 256),
            "secret_categories": list(matches), "blocked": blocked,
        },
    )
    if blocked:
        cats = ", ".join(matches)
        reason = (
            f"Blocked prompt containing sensitive secret material ({cats}). "
            f"Remove raw secrets before submitting. [{adapter.enforcement_tier.value}]"
        )
        decision = Decision(
            outcome=DecisionOutcome.DENY, reason=reason, rule_id="PROMPT_SECRET_BLOCKED",
            blast_radius=BlastRadius.HIGH, enforcement_tier=adapter.enforcement_tier,
        )
        code, body = _format_block(adapter.name, reason, ag_mode="prompt")
        return (decision, code, body)
    decision = _allow_decision(adapter.enforcement_tier, "user_prompt_submit")
    return (decision, 0, {"allow": True} if adapter.name == "opencode" else {})


def _handle_stop(
    event: NormalizedHookEvent,
    adapter: HarnessAdapter,
    workspace_root: Path,
    raw_payload: Mapping[str, Any],
) -> tuple[Decision, int, dict[str, Any]]:
    loop_guard = bool(
        raw_payload.get("stop_hook_active")
        or raw_payload.get("stopHookActive")
        or raw_payload.get("continuationActive")
        or raw_payload.get("continuation_active")
    )
    termination_reason = _first_text(
        raw_payload, ("terminationReason", "termination_reason", "stop_reason", "reason")
    )
    fully_idle = raw_payload.get("fullyIdle", raw_payload.get("fully_idle"))
    enforce_gate = _env_flag("RDK_HOOK_ENFORCE_STOP_GATE") and not loop_guard
    incomplete = query_kernel_summary(workspace_root)["incomplete_tasks"] if enforce_gate else []
    blocked = bool(incomplete)
    emit_hook_outbox(
        workspace_root, "hook.stop", event.session_id,
        {
            "harness": event.harness, "session_id": event.session_id,
            "termination_reason": termination_reason,
            "fully_idle": bool(fully_idle) if isinstance(fully_idle, bool) else None,
            "loop_guard_active": loop_guard, "blocked": blocked,
        },
    )
    if blocked:
        titles = ", ".join(t["title"] for t in incomplete[:3])
        reason = (
            f"Stop blocked: {len(incomplete)} incomplete Raildeck task(s) remain ({titles}). "
            f"[{adapter.enforcement_tier.value}]"
        )
        decision = Decision(
            outcome=DecisionOutcome.DENY, reason=reason, rule_id="STOP_GATE_INCOMPLETE_TASKS",
            blast_radius=BlastRadius.LOW, enforcement_tier=adapter.enforcement_tier,
        )
        code, body = _format_block(adapter.name, reason, ag_mode="stop")
        return (decision, code, body)
    decision = _allow_decision(adapter.enforcement_tier, "stop")
    code, body = adapter.format_output(decision, "stop")
    return (decision, code, body)


_ERROR_KEYS = ("error", "tool_error", "toolError", "error_message", "errorMessage")


def _extract_error_summary(raw_payload: Mapping[str, Any]) -> str:
    direct = _first_text(raw_payload, _ERROR_KEYS)
    if direct:
        return _truncate(direct, 512)
    resp = raw_payload.get("tool_response") or raw_payload.get("toolResponse")
    if isinstance(resp, Mapping):
        nested = _first_text(resp, ("error", "message", "stderr"))
        if nested:
            return _truncate(nested, 512)
    err_obj = raw_payload.get("error") or raw_payload.get("tool_error")
    return _truncate(json.dumps(err_obj, sort_keys=True), 512) if err_obj else "tool_error"


def _build_audit_payload(
    event: NormalizedHookEvent,
    raw_payload: Mapping[str, Any],
) -> tuple[str, dict[str, Any]]:
    canonical, effect = (
        map_host_tool(event.raw_tool_name) if event.raw_tool_name else ("none", None)
    )
    base: dict[str, Any] = {"harness": event.harness, "session_id": event.session_id}
    if event.phase == "permission_request":
        base.update({
            "call_id": event.call_id, "raw_tool_name": event.raw_tool_name,
            "canonical_tool": canonical, "effect": effect.value if effect else "none",
            "target_paths": list(extract_target_paths(event.arguments))[:16],
            "message": _truncate(_first_text(raw_payload, ("message", "reason")), 256),
        })
        return ("hook.permission_request", base)
    if event.phase == "post_tool":
        base.update({
            "call_id": event.call_id, "raw_tool_name": event.raw_tool_name,
            "canonical_tool": canonical, "effect": effect.value if effect else "none",
            "target_paths": list(extract_target_paths(event.arguments))[:16],
        })
        return ("hook.post_tool", base)
    if event.phase == "post_invocation":
        base.update({
            "invocation_num": _optional_int(raw_payload, "invocationNum", "invocation_num"),
            "initial_num_steps": _optional_int(raw_payload, "initialNumSteps", "initial_num_steps"),
        })
        return ("hook.post_invocation", base)
    if event.phase == "post_tool_failure":
        base.update({
            "call_id": event.call_id, "raw_tool_name": event.raw_tool_name,
            "canonical_tool": canonical, "effect": effect.value if effect else "none",
            "error_summary": _extract_error_summary(raw_payload),
        })
        return ("hook.post_tool_failure", base)
    if event.phase == "notification":
        base.update({
            "type": _first_text(raw_payload, ("notification_type", "type", "level")) or "info",
            "title": _truncate(_first_text(raw_payload, ("title",)), 128),
            "message": _truncate(_first_text(raw_payload, ("message", "body", "text")), 512),
        })
        return ("hook.notification", base)
    if event.phase == "subagent_start":
        base.update({
            "agent_id": _first_text(raw_payload, ("agent_id", "agentId", "subagent_id")),
            "role": _first_text(raw_payload, ("agent_type", "agentType", "role", "subagent_type")),
        })
        return ("hook.subagent_start", base)
    if event.phase == "subagent_stop":
        base.update({
            "agent_id": _first_text(raw_payload, ("agent_id", "agentId", "subagent_id")),
            "status": _first_text(raw_payload, ("status", "outcome", "stop_reason", "stopReason")),
            "transcript_path": _first_text(
                raw_payload, ("agent_transcript_path", "transcript_path", "transcriptPath")
            ),
            "stop_hook_active": bool(raw_payload.get("stop_hook_active")),
        })
        return ("hook.subagent_stop", base)
    if event.phase == "pre_compact":
        trig = _first_text(raw_payload, ("trigger", "compact_trigger", "reason"))
        base["trigger"] = trig or "auto"
        return ("hook.pre_compact", base)
    base["reason"] = _first_text(raw_payload, ("reason", "end_reason", "endReason"))
    return ("hook.session_end", base)


def evaluate_lifecycle_event(
    event: NormalizedHookEvent,
    adapter: HarnessAdapter,
    workspace_root: Path,
    raw_payload: Mapping[str, Any],
) -> tuple[Decision, int, dict[str, Any]]:
    """Evaluate any of the 11 non-PreToolUse lifecycle hook phases."""
    if event.phase == "session_start":
        return _handle_session_start(event, adapter, workspace_root)
    if event.phase == "user_prompt_submit":
        return _handle_user_prompt(event, adapter, workspace_root, raw_payload)
    if event.phase == "stop":
        return _handle_stop(event, adapter, workspace_root, raw_payload)
    event_type, telemetry = _build_audit_payload(event, raw_payload)
    emit_hook_outbox(workspace_root, event_type, event.session_id, telemetry)
    if event.phase == "post_tool" and _is_antigravity_subagent_tool(event):
        sub_meta = _antigravity_subagent_meta(event)
        sub_meta["status"] = _first_text(raw_payload, ("status", "outcome")) or "completed"
        emit_hook_outbox(workspace_root, "hook.subagent_stop", event.session_id, sub_meta)
    if event.phase == "pre_compact":
        write_compact_handoff(workspace_root, event, raw_payload)
    decision = _allow_decision(adapter.enforcement_tier, event.phase)
    code, body = adapter.format_output(decision, event.phase)
    return (decision, code, body)
