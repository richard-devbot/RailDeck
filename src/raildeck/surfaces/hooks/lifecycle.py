"""Pure-stdlib 12-event lifecycle handlers, prompt-secret dedup, and loop guards."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from raildeck.contracts._enums import BlastRadius, DecisionOutcome, EnforcementTier, ToolEffect
from raildeck.contracts._policy_types import HookDecision
from raildeck.surfaces.hooks.adapters import (
    HarnessAdapter,
    NormalizedHookEvent,
    get_adapter,
    map_host_tool,
)
from raildeck.surfaces.hooks.telemetry import (
    _antigravity_subagent_meta,
    _debug_hook_error,
    _env_flag,
    _first_text,
    _is_antigravity_subagent_tool,
    _truncate,
    emit_hook_outbox,
    query_kernel_summary,
    write_compact_handoff,
)

_ERROR_KEYS = ("error", "tool_error", "toolError", "error_message", "errorMessage")
_PROMPT_KEYS = ("prompt", "user_prompt", "userPrompt", "lastUserInput", "message", "text")


def _allow_decision(tier: EnforcementTier, phase: str) -> HookDecision:
    return HookDecision(
        outcome=DecisionOutcome.ALLOW, reason=f"Lifecycle hook phase '{phase}' recorded.",
        rule_id="HOOK_LIFECYCLE_AUDIT", blast_radius=BlastRadius.NONE, enforcement_tier=tier,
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
        return (0, {
            "injectSteps": [{"errorMessage": {"userMessage": reason}}],
            "terminationBehavior": "terminate",
        })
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
    event: NormalizedHookEvent, adapter: HarnessAdapter, workspace_root: Path
) -> tuple[HookDecision, int, dict[str, Any]]:
    summary = query_kernel_summary(workspace_root)
    runs = summary["active_runs"]
    gates = summary["pending_gates"]
    tasks = summary["incomplete_tasks"]
    emit_hook_outbox(workspace_root, "hook.session_start", event.session_id, {
        "harness": event.harness, "session_id": event.session_id,
        "active_runs": len(runs), "pending_gates": len(gates), "incomplete_tasks": len(tasks),
    })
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
    return next(
        (v for k in keys if isinstance(v := payload.get(k), int) and not isinstance(v, bool)), None
    )


def _prompt_policy_mode() -> str:
    if _env_flag("RDK_HOOK_ALLOW_PROMPT_SECRETS"):
        return "allow_all"
    return "strict" if _env_flag("RDK_HOOK_BLOCK_PROMPT_SECRETS") else "default"


def _open_prompt_store(state_dir: Path | None) -> Any:
    try:
        from raildeck.surfaces.hooks.dedup import PromptDedupStore, resolve_prompt_dedup_path

        return PromptDedupStore(resolve_prompt_dedup_path(state_dir))
    except (OSError, PermissionError, ValueError) as exc:
        _debug_hook_error("open_prompt_dedup", exc)
        return None


def _is_prompt_cached(
    store: Any, session_id: str, prompt_sha256: str, policy_mode: str
) -> bool:
    if store is None:
        return False
    try:
        return bool(store.is_allowed(session_id, prompt_sha256, policy_mode))
    except (OSError, PermissionError, sqlite3.Error, ValueError) as exc:
        _debug_hook_error("prompt_dedup_read", exc)
        return False


def _mark_prompt_cached(
    store: Any, session_id: str, prompt_sha256: str, policy_mode: str
) -> None:
    if store is None:
        return
    try:
        store.mark_allowed(session_id, prompt_sha256, policy_mode)
    except (OSError, PermissionError, sqlite3.Error, ValueError) as exc:
        _debug_hook_error("prompt_dedup_write", exc)


def _all_prompt_texts(raw_payload: Mapping[str, Any]) -> str:
    parts: list[str] = []
    seen: set[str] = set()
    for key in _PROMPT_KEYS:
        val = raw_payload.get(key)
        if isinstance(val, str) and (s := val.strip()) and s not in seen:
            seen.add(s)
            parts.append(s)
    return "\n".join(parts)


def _handle_user_prompt(
    event: NormalizedHookEvent, raw_payload: Mapping[str, Any], workspace_root: Path,
    state_dir: Path | None,
) -> tuple[HookDecision, int, dict[str, Any]]:
    adapter = get_adapter(event.harness)
    prompt_text = _all_prompt_texts(raw_payload)
    if not prompt_text:
        decision = _allow_decision(adapter.enforcement_tier, "user_prompt_submit")
        return (decision, 0, {"allow": True} if adapter.name == "opencode" else {})

    is_pre_inv = event.raw_event_name.strip().lower() in {"preinvocation", "pre_invocation"}
    policy_mode = _prompt_policy_mode()
    prompt_sha256 = hashlib.sha256(prompt_text.encode("utf-8")).hexdigest()
    prompt_store = _open_prompt_store(state_dir) if is_pre_inv else None
    if is_pre_inv and _is_prompt_cached(prompt_store, event.session_id, prompt_sha256, policy_mode):
        return (_allow_decision(adapter.enforcement_tier, "user_prompt_submit"), 0, {})

    from raildeck.governance.secrets import PROMPT_BLOCK_CATEGORIES, SecretRedactor

    redacted_prompt, matches = SecretRedactor().redact_with_matches(prompt_text)
    blocked = policy_mode != "allow_all" and (
        bool(set(matches) & PROMPT_BLOCK_CATEGORIES) or (bool(matches) and policy_mode == "strict")
    )
    outbox_payload: dict[str, Any] = {
        "harness": event.harness, "session_id": event.session_id,
        "prompt_sha256": prompt_sha256, "prompt_len": len(prompt_text),
        "secret_categories": list(matches), "blocked": blocked,
    }
    if os.environ.get("RDK_LOG_PROMPT_PREVIEW", "").strip() == "1":
        outbox_payload["prompt_preview"] = _truncate(redacted_prompt, 256)
    emit_hook_outbox(workspace_root, "hook.user_prompt", event.session_id, outbox_payload)
    if blocked:
        cats = ", ".join(matches)
        reason = (
            f"Blocked prompt containing sensitive secret material ({cats}). "
            f"Remove raw secrets before submitting. [{adapter.enforcement_tier.value}]"
        )
        decision = HookDecision(
            outcome=DecisionOutcome.DENY, reason=reason, rule_id="PROMPT_SECRET_BLOCKED",
            blast_radius=BlastRadius.HIGH, enforcement_tier=adapter.enforcement_tier,
        )
        code, body = _format_block(adapter.name, reason, ag_mode="prompt")
        return (decision, code, body)

    if is_pre_inv:
        _mark_prompt_cached(prompt_store, event.session_id, prompt_sha256, policy_mode)
    decision = _allow_decision(adapter.enforcement_tier, "user_prompt_submit")
    return (decision, 0, {"allow": True} if adapter.name == "opencode" else {})


def _handle_stop(
    event: NormalizedHookEvent, adapter: HarnessAdapter, workspace_root: Path,
    raw_payload: Mapping[str, Any],
) -> tuple[HookDecision, int, dict[str, Any]]:
    loop_guard = bool(
        raw_payload.get("stop_hook_active") or raw_payload.get("stopHookActive")
        or raw_payload.get("continuationActive") or raw_payload.get("continuation_active")
    )
    termination_reason = _first_text(
        raw_payload, ("terminationReason", "termination_reason", "stop_reason", "reason")
    )
    fully_idle = raw_payload.get("fullyIdle", raw_payload.get("fully_idle"))
    enforce_gate = _env_flag("RDK_HOOK_ENFORCE_STOP_GATE") and not loop_guard
    incomplete = query_kernel_summary(workspace_root)["incomplete_tasks"] if enforce_gate else []
    blocked = bool(incomplete)
    emit_hook_outbox(workspace_root, "hook.stop", event.session_id, {
        "harness": event.harness, "session_id": event.session_id,
        "termination_reason": termination_reason,
        "fully_idle": bool(fully_idle) if isinstance(fully_idle, bool) else None,
        "loop_guard_active": loop_guard, "blocked": blocked,
    })
    if blocked:
        titles = ", ".join(t["title"] for t in incomplete[:3])
        reason = (
            f"Stop blocked: {len(incomplete)} incomplete Raildeck task(s) remain ({titles}). "
            f"[{adapter.enforcement_tier.value}]"
        )
        decision = HookDecision(
            outcome=DecisionOutcome.DENY, reason=reason, rule_id="STOP_GATE_INCOMPLETE_TASKS",
            blast_radius=BlastRadius.LOW, enforcement_tier=adapter.enforcement_tier,
        )
        code, body = _format_block(adapter.name, reason, ag_mode="stop")
        return (decision, code, body)
    decision = _allow_decision(adapter.enforcement_tier, "stop")
    code, body = adapter.format_output(decision, "stop")
    return (decision, code, body)


def _extract_error_summary(raw_payload: Mapping[str, Any]) -> str:
    if direct := _first_text(raw_payload, _ERROR_KEYS):
        return _truncate(direct, 512)
    resp = raw_payload.get("tool_response") or raw_payload.get("toolResponse")
    if isinstance(resp, Mapping) and (nested := _first_text(resp, ("error", "message", "stderr"))):
        return _truncate(nested, 512)
    err_obj = raw_payload.get("error") or raw_payload.get("tool_error")
    return _truncate(json.dumps(err_obj, sort_keys=True), 512) if err_obj else "tool_error"


_SIMPLE_AUDIT_PATH_KEYS = frozenset({
    "path", "Path", "file_path", "filePath", "FilePath", "TargetFile", "target_file",
    "AbsolutePath", "absolute_path", "DirectoryPath", "directory_path",
})


def _extract_audit_paths(arguments: Mapping[str, Any], *, is_exec: bool) -> list[str]:
    if not arguments:
        return []
    if not is_exec and len(arguments) <= 4 and all(
        k in _SIMPLE_AUDIT_PATH_KEYS and isinstance(v, str) and "file://" not in v.lower()
        for k, v in arguments.items()
    ):
        return [v.strip() for v in arguments.values() if isinstance(v, str) and v.strip()][:16]
    from raildeck.surfaces.hooks.shell_scan import extract_target_paths

    return list(extract_target_paths(arguments, is_exec=is_exec))[:16]


def _build_audit_payload(
    event: NormalizedHookEvent, raw_payload: Mapping[str, Any]
) -> tuple[str, dict[str, Any]]:
    canonical, effect = (
        map_host_tool(event.raw_tool_name) if event.raw_tool_name else ("none", None)
    )
    is_exec = effect is ToolEffect.EXEC
    base: dict[str, Any] = {"harness": event.harness, "session_id": event.session_id}
    if event.phase == "permission_request":
        base.update({
            "call_id": event.call_id, "raw_tool_name": event.raw_tool_name,
            "canonical_tool": canonical, "effect": effect.value if effect else "none",
            "target_paths": _extract_audit_paths(event.arguments, is_exec=is_exec),
            "message": _truncate(_first_text(raw_payload, ("message", "reason")), 256),
        })
        return ("hook.permission_request", base)
    if event.phase == "post_tool":
        base.update({
            "call_id": event.call_id, "raw_tool_name": event.raw_tool_name,
            "canonical_tool": canonical, "effect": effect.value if effect else "none",
            "target_paths": _extract_audit_paths(event.arguments, is_exec=is_exec),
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


def evaluate_lifecycle_with_state(
    event: NormalizedHookEvent, workspace_root: Path, raw_payload: Mapping[str, Any],
    state_dir: Path | None = None,
) -> tuple[HookDecision, int, dict[str, Any]]:
    """Evaluate any non-PreToolUse lifecycle hook phase with optional state_dir isolation."""
    adapter = get_adapter(event.harness)
    if event.phase == "session_start":
        return _handle_session_start(event, adapter, workspace_root)
    if event.phase == "user_prompt_submit":
        return _handle_user_prompt(event, raw_payload, workspace_root, state_dir)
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


def evaluate_lifecycle_event(
    event: NormalizedHookEvent, adapter: HarnessAdapter, workspace_root: Path,
    raw_payload: Mapping[str, Any],
) -> tuple[HookDecision, int, dict[str, Any]]:
    """Evaluate any of the 11 non-PreToolUse lifecycle hook phases."""
    if event.phase == "session_start":
        return _handle_session_start(event, adapter, workspace_root)
    if event.phase == "user_prompt_submit":
        return _handle_user_prompt(event, raw_payload, workspace_root, None)
    if event.phase == "stop":
        return _handle_stop(event, adapter, workspace_root, raw_payload)
    return evaluate_lifecycle_with_state(event, workspace_root, raw_payload, None)
