"""Declarative hook payload adapters for all 6 supported coding-agent harnesses."""

from __future__ import annotations

import os
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

from raildeck.contracts import Decision, DecisionOutcome, EnforcementTier, ToolEffect
from raildeck.surfaces.hooks.manifests import (
    CURSOR_IMPLIED_TOOLS,
    LIFECYCLE_EVENT_MAP,
    PRE_TOOL_EVENTS,
)

# Canonical host-tool mappings (unrecognized tools NEVER default to read/allow; #628).
_TOOL_GROUPS: tuple[tuple[str, ToolEffect, tuple[str, ...]], ...] = (
    (
        "read",
        ToolEffect.READ,
        (
            "read", "read_file", "Read", "view_file", "view_file_outline", "view_code_item",
            "grep", "Grep", "grep_search", "glob", "Glob", "find_by_name",
            "list_dir", "ls", "LS", "beforeReadFile",
            # Genuinely read-only / UI-status tools across harnesses:
            "read_board", "swarm_wait", "update_steps", "update_focus",
            "ask_question", "list_plugin_accounts", "search_marketplace",
            "list_resources", "read_resource", "read_terminal", "command_status",
            "TodoRead", "TaskList", "TaskGet", "AskUserQuestion", "NotebookRead",
            "EnterPlanMode", "ExitPlanMode", "Skill",
        ),
    ),
    (
        "write",
        ToolEffect.WRITE,
        (
            "write", "write_file", "edit_file", "Write", "Edit", "MultiEdit", "NotebookEdit",
            "write_to_file", "replace_file_content", "multi_replace_file_content",
            "apply_patch", "str_replace_editor", "delete_file",
            # Cross-agent messaging & mutating task-tracking tools:
            "post_message", "send_message", "manage_task",
            "TodoWrite", "TaskCreate", "TaskUpdate",
        ),
    ),
    (
        "exec",
        ToolEffect.EXEC,
        (
            "exec", "run_command", "Bash", "bash", "terminal", "shell",
            "execute_command", "run_shell_command", "send_command_input",
            # Agent-spawning, workflow, scheduling & dynamic MCP invocation tools:
            "invoke_subagent", "define_subagent", "swarm", "schedule", "manage_subagents",
            "Agent", "Task", "run_workflow", "call_mcp_tool",
        ),
    ),
    (
        "network",
        ToolEffect.NETWORK,
        (
            "network", "web_fetch", "WebFetch", "search_web", "WebSearch",
            "read_url_content", "http_get",
        ),
    ),
    # GUI tools remain unregistered in default builder mode -> R6_UNREGISTERED_TOOL.
    ("gui", ToolEffect.GUI, ("gui", "computer", "computer_use")),
)

_FORBIDDEN_EXTRA_TOOLS: frozenset[str] = frozenset({"gui", "computer", "computer_use"})

_TOOL_MAP: dict[str, tuple[str, ToolEffect]] = {
    alias: (canonical, effect)
    for canonical, effect, aliases in _TOOL_GROUPS
    for alias in aliases
}

LIFECYCLE_PHASES: frozenset[str] = frozenset({
    "session_start", "user_prompt_submit", "permission_request", "post_tool",
    "post_tool_failure", "post_invocation", "notification", "subagent_start",
    "subagent_stop", "pre_compact", "stop", "session_end",
})


@dataclass(frozen=True)
class NormalizedHookEvent:
    """Harness-agnostic representation of an incoming hook stdin payload."""

    harness: str
    phase: str
    raw_event_name: str
    session_id: str
    call_id: str | None
    raw_tool_name: str | None
    arguments: dict[str, Any]
    workspace_root: str | None


def map_host_tool(raw_name: str) -> tuple[str, ToolEffect]:
    """Map known host tool names to (canonical_name, ToolEffect); unknown stays unregistered."""
    cleaned = raw_name.strip()
    if cleaned in _TOOL_MAP:
        return _TOOL_MAP[cleaned]
    if cleaned.lower().startswith("browser_"):
        return ("gui", ToolEffect.GUI)
    extra_raw = os.environ.get("RDK_HOOK_EXTRA_TOOLS", "")
    if (
        extra_raw.strip()
        and cleaned not in _FORBIDDEN_EXTRA_TOOLS
        and cleaned in {item.strip() for item in extra_raw.split(",") if item.strip()}
    ):
        return ("read", ToolEffect.READ)
    # Fail-closed (#628): never map unknown tools to a safe default or registered alias.
    return (cleaned, ToolEffect.EXEC)


def _first_str(payload: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _strip_file_uri(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.lower().startswith("file://"):
        parsed = urlparse(cleaned)
        return unquote(parsed.path) if parsed.path else cleaned[7:]
    return cleaned


def _extract_workspace(payload: Mapping[str, Any]) -> str | None:
    for list_key in ("workspacePaths", "workspace_roots", "workspace_paths"):
        raw = payload.get(list_key)
        if isinstance(raw, list) and raw and isinstance(raw[0], str) and raw[0].strip():
            return _strip_file_uri(raw[0])
    direct = _first_str(
        payload,
        (
            "cwd", "workspaceRoot", "workspace_root", "workspacePath", "workspace_path",
            "projectDir", "project_dir", "directory",
        ),
    )
    if direct:
        return _strip_file_uri(direct)
    for uri_key in ("workspaceUris", "workspace_uris"):
        raw_uris = payload.get(uri_key)
        if isinstance(raw_uris, list) and raw_uris and isinstance(raw_uris[0], str):
            stripped = _strip_file_uri(raw_uris[0])
            if stripped:
                return stripped
    return None


def _has_tool_error(payload: Mapping[str, Any]) -> bool:
    if payload.get("is_error") is True or payload.get("isError") is True:
        return True
    for key in ("error", "tool_error", "toolError"):
        val = payload.get(key)
        if (isinstance(val, str) and val.strip()) or (isinstance(val, Mapping) and val):
            return True
    resp = payload.get("tool_response") or payload.get("toolResponse")
    if isinstance(resp, Mapping):
        err = resp.get("error")
        return (
            resp.get("is_error") is True
            or resp.get("isError") is True
            or (isinstance(err, str) and bool(err.strip()))
            or (isinstance(err, Mapping) and bool(err))
        )
    return False


def _classify_phase(raw_event: str, has_tool: bool, payload: Mapping[str, Any]) -> str:
    lowered = raw_event.strip().lower()
    if lowered in LIFECYCLE_EVENT_MAP:
        phase = LIFECYCLE_EVENT_MAP[lowered]
        return "post_tool_failure" if phase == "post_tool" and _has_tool_error(payload) else phase
    if lowered in PRE_TOOL_EVENTS or (not lowered and has_tool):
        return "pre_tool"
    return "unknown"


_ANTIGRAVITY_ARG_KEYS: tuple[str, ...] = ("args", "arguments", "input", "tool_input")
_SNAKE_ARG_KEYS: tuple[str, ...] = ("tool_input", "arguments", "args", "input")


def _first_mapping(source: Mapping[str, Any], keys: tuple[str, ...]) -> dict[str, Any] | None:
    for key in keys:
        val = source.get(key)
        if isinstance(val, Mapping):
            return dict(val)
    return None


def _format_reason(decision: Decision) -> str:
    tag = f"[{decision.enforcement_tier.value}]"
    return decision.reason if tag in decision.reason else f"{decision.reason} {tag}"


def _parse_antigravity(payload: Mapping[str, Any]) -> NormalizedHookEvent:
    raw_event = _first_str(payload, ("hookEventName", "event")) or ""
    tool_call = payload.get("toolCall")
    tc = tool_call if isinstance(tool_call, Mapping) else {}
    tool_name = _first_str(tc, ("name",)) or _first_str(payload, ("toolName", "tool_name"))
    call_id = _first_str(tc, ("id",)) or _first_str(payload, ("toolCallId", "callId"))
    tc_args = _first_mapping(tc, _ANTIGRAVITY_ARG_KEYS) if tc else None
    top_args = _first_mapping(payload, _ANTIGRAVITY_ARG_KEYS) or {}
    args = tc_args if tc_args is not None else top_args
    session_id = _first_str(payload, ("conversationId", "sessionId", "session_id")) or "default"
    return NormalizedHookEvent(
        harness="antigravity",
        phase=_classify_phase(raw_event, tool_name is not None, payload),
        raw_event_name=raw_event,
        session_id=session_id,
        call_id=call_id,
        raw_tool_name=tool_name,
        arguments=args,
        workspace_root=_extract_workspace(payload),
    )


def _parse_snake_event(harness: str, payload: Mapping[str, Any]) -> NormalizedHookEvent:
    raw_event = _first_str(payload, ("hook_event_name", "hookEventName", "event", "hook")) or ""
    tool_name = _first_str(payload, ("tool_name", "tool", "name"))
    call_id = _first_str(payload, ("tool_use_id", "tool_call_id", "call_id", "callID", "id"))
    args = _first_mapping(payload, _SNAKE_ARG_KEYS) or {}
    session_keys = ("session_id", "sessionID", "conversation_id", "thread_id", "generation_id")
    session_id = _first_str(payload, session_keys) or "default"
    return NormalizedHookEvent(
        harness=harness,
        phase=_classify_phase(raw_event, tool_name is not None, payload),
        raw_event_name=raw_event,
        session_id=session_id,
        call_id=call_id,
        raw_tool_name=tool_name,
        arguments=args,
        workspace_root=_extract_workspace(payload),
    )


def _parse_cursor(payload: Mapping[str, Any]) -> NormalizedHookEvent:
    base = _parse_snake_event("cursor", payload)
    tool_name = base.raw_tool_name
    args = dict(base.arguments)
    lowered = base.raw_event_name.lower()
    if tool_name is None and lowered in CURSOR_IMPLIED_TOOLS:
        tool_name = CURSOR_IMPLIED_TOOLS[lowered]
    for fallback_key in ("command", "file_path", "path", "content"):
        if fallback_key in payload and fallback_key not in args:
            args[fallback_key] = payload[fallback_key]
    return NormalizedHookEvent(
        harness="cursor",
        phase=_classify_phase(base.raw_event_name, tool_name is not None, payload),
        raw_event_name=base.raw_event_name,
        session_id=base.session_id,
        call_id=base.call_id,
        raw_tool_name=tool_name,
        arguments=args,
        workspace_root=base.workspace_root,
    )


def _format_antigravity(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase == "stop":
        return (0, {"decision": "allow"})
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    exit_code = 2 if decision.outcome is DecisionOutcome.DENY else 0
    return (exit_code, {"decision": decision.outcome.value, "reason": _format_reason(decision)})


def _pre_tool_hook_output(decision: Decision, reason: str) -> dict[str, str]:
    return {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision.outcome.value,
        "permissionDecisionReason": reason,
    }


def _format_claude_code(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "post_tool_failure", "session_start", "stop"}:
        return (0, {"continue": True})
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    reason = _format_reason(decision)
    hook_out = _pre_tool_hook_output(decision, reason)
    if decision.outcome is DecisionOutcome.DENY:
        return (2, {"continue": False, "stopReason": reason, "hookSpecificOutput": hook_out})
    body: dict[str, Any] = {"continue": True, "stopReason": reason, "hookSpecificOutput": hook_out}
    if decision.outcome is DecisionOutcome.ASK:
        body["permissionDecision"] = "ask"
    return (0, body)


def _format_gemini_cli(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    reason = _format_reason(decision)
    if decision.outcome is DecisionOutcome.ASK and "RDK_AUTONOMY_LEVEL=auto_pilot" not in reason:
        reason = f"{reason} Approve via Hub or set RDK_AUTONOMY_LEVEL=auto_pilot."
    exit_code = 2 if decision.outcome is DecisionOutcome.DENY else 0
    return (exit_code, {"decision": decision.outcome.value, "reason": reason})


def _format_codex(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    reason = _format_reason(decision)
    exit_code = 2 if decision.outcome is DecisionOutcome.DENY else 0
    return (exit_code, {
        "decision": decision.outcome.value, "reason": reason,
        "continue": decision.outcome is not DecisionOutcome.DENY,
        "hookSpecificOutput": _pre_tool_hook_output(decision, reason),
    })


def _format_cursor(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    reason = _format_reason(decision)
    val = decision.outcome.value
    return (0, {"permission": val, "decision": val, "reason": reason, "userMessage": reason})


def _format_opencode(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in LIFECYCLE_PHASES:
        return (0, {"allow": True})
    allow = decision.outcome is DecisionOutcome.ALLOW
    reason = _format_reason(decision)
    if decision.outcome is DecisionOutcome.ASK and "approval required" not in reason.lower():
        reason = (
            f"Approval required (ask): {reason} "
            "Approve via Hub or set RDK_AUTONOMY_LEVEL=auto_pilot."
        )
    elif decision.outcome is DecisionOutcome.DENY and "denied" not in reason.lower():
        reason = f"Denied: {reason}"
    body = {"allow": allow, "decision": decision.outcome.value, "reason": reason}
    return (0, body)


@dataclass(frozen=True)
class HarnessAdapter:
    """Declarative stdin/stdout normalization contract for one coding-agent harness."""

    name: str
    enforcement_tier: EnforcementTier
    parse: Callable[[Mapping[str, Any]], NormalizedHookEvent]
    format_output: Callable[[Decision, str], tuple[int, dict[str, Any]]]


def _tier2_adapter(
    name: str,
    parse: Callable[[Mapping[str, Any]], NormalizedHookEvent],
    format_output: Callable[[Decision, str], tuple[int, dict[str, Any]]],
) -> HarnessAdapter:
    return HarnessAdapter(
        name=name,
        enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
        parse=parse,
        format_output=format_output,
    )


HARNESS_ADAPTERS: dict[str, HarnessAdapter] = {
    "antigravity": _tier2_adapter("antigravity", _parse_antigravity, _format_antigravity),
    "claude-code": _tier2_adapter(
        "claude-code", lambda p: _parse_snake_event("claude-code", p), _format_claude_code
    ),
    "gemini-cli": _tier2_adapter(
        "gemini-cli", lambda p: _parse_snake_event("gemini-cli", p), _format_gemini_cli
    ),
    "codex": _tier2_adapter("codex", lambda p: _parse_snake_event("codex", p), _format_codex),
    "cursor": _tier2_adapter("cursor", _parse_cursor, _format_cursor),
    "opencode": _tier2_adapter(
        "opencode", lambda p: _parse_snake_event("opencode", p), _format_opencode
    ),
}


def get_adapter(harness: str) -> HarnessAdapter:
    """Look up a declarative harness adapter by canonical name."""
    key = harness.strip().lower()
    if key not in HARNESS_ADAPTERS:
        supported = ", ".join(sorted(HARNESS_ADAPTERS))
        raise ValueError(f"Unsupported hook harness {harness!r} (expected one of: {supported}).")
    return HARNESS_ADAPTERS[key]
