"""Declarative hook payload adapters for all 6 supported coding-agent harnesses."""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse

from raildeck.contracts import Decision, DecisionOutcome, EnforcementTier, ToolEffect

# Canonical host-tool mappings (unrecognized tools NEVER default to read/allow; #628).
_TOOL_GROUPS: tuple[tuple[str, ToolEffect, tuple[str, ...]], ...] = (
    (
        "read",
        ToolEffect.READ,
        (
            "read", "read_file", "Read", "view_file", "view_file_outline", "view_code_item",
            "grep", "Grep", "grep_search", "glob", "Glob", "find_by_name",
            "list_dir", "ls", "LS", "beforeReadFile",
        ),
    ),
    (
        "write",
        ToolEffect.WRITE,
        (
            "write", "write_file", "edit_file", "Write", "Edit", "MultiEdit", "NotebookEdit",
            "write_to_file", "replace_file_content", "multi_replace_file_content",
            "apply_patch", "str_replace_editor", "delete_file",
        ),
    ),
    (
        "exec",
        ToolEffect.EXEC,
        (
            "exec", "run_command", "Bash", "bash", "terminal", "shell",
            "execute_command", "run_shell_command", "command_status", "send_command_input",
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

_TOOL_MAP: dict[str, tuple[str, ToolEffect]] = {
    alias: (canonical, effect)
    for canonical, effect, aliases in _TOOL_GROUPS
    for alias in aliases
}

_PATH_SCALAR_KEYS: tuple[str, ...] = (
    "Path", "path", "file_path", "filePath", "target_file", "TargetFile",
    "TargetPath", "target_path", "AbsolutePath", "absolute_path",
    "DirectoryPath", "directory_path", "SearchPath", "search_path",
    "filename", "file", "destination", "dest", "source", "src",
)
_PATH_LIST_KEYS: tuple[str, ...] = ("paths", "Paths", "files", "Files", "target_paths")
_URL_KEYS: tuple[str, ...] = ("url", "Url", "URL", "uri", "endpoint")
_HOST_KEYS: tuple[str, ...] = ("host", "Host", "hostname", "Hostname")

_PASSIVE_EVENT_MAP: dict[str, str] = {
    "posttooluse": "post_tool",
    "aftertool": "post_tool",
    "aftershellexecution": "post_tool",
    "aftermcpexecution": "post_tool",
    "afterfileedit": "post_tool",
    "tool.execute.after": "post_tool",
    "sessionstart": "session_start",
    "session.start": "session_start",
    "stop": "stop",
    "session.stop": "stop",
    "preinvocation": "session_start",
    "postinvocation": "post_tool",
}

_PRE_TOOL_EVENTS: frozenset[str] = frozenset(
    {
        "pretooluse", "beforetool", "beforeshellexecution", "beforemcpexecution",
        "beforereadfile", "beforewritefile", "beforeeditfile",
        "tool.execute", "tool.execute.before",
    }
)

_CURSOR_IMPLIED_TOOLS: dict[str, str] = {
    "beforeshellexecution": "shell",
    "aftershellexecution": "shell",
    "beforereadfile": "read_file",
    "beforewritefile": "write_file",
    "beforeeditfile": "edit_file",
    "afterfileedit": "edit_file",
}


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
    # Fail-closed (#628): never map unknown tools to a safe default or registered alias.
    return (cleaned, ToolEffect.EXEC)


def _append_unique(items: list[str], seen: set[str], value: str) -> None:
    stripped = value.strip()
    if stripped and stripped not in seen:
        seen.add(stripped)
        items.append(stripped)


def extract_target_paths(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target file/directory paths from camelCase or snake_case tool arguments."""
    paths: list[str] = []
    seen: set[str] = set()
    for key in _PATH_SCALAR_KEYS:
        val = arguments.get(key)
        if isinstance(val, str):
            _append_unique(paths, seen, val)
    for key in _PATH_LIST_KEYS:
        val = arguments.get(key)
        if isinstance(val, list):
            for entry in val:
                if isinstance(entry, str):
                    _append_unique(paths, seen, entry)
    return tuple(paths)


def extract_target_hosts(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target hostnames from URL/host tool arguments."""
    hosts: list[str] = []
    seen: set[str] = set()
    for key in _HOST_KEYS:
        val = arguments.get(key)
        if isinstance(val, str):
            _append_unique(hosts, seen, val)
    for key in _URL_KEYS:
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            hostname = urlparse(val.strip()).hostname
            if hostname:
                _append_unique(hosts, seen, hostname)
    return tuple(hosts)


def _first_str(payload: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _extract_workspace(payload: Mapping[str, Any]) -> str | None:
    direct = _first_str(payload, ("cwd", "workspaceRoot", "workspace_root", "directory"))
    if direct:
        return direct
    for list_key in ("workspacePaths", "workspace_roots", "workspace_paths"):
        raw = payload.get(list_key)
        if isinstance(raw, list) and raw and isinstance(raw[0], str) and raw[0].strip():
            return raw[0].strip()
    return None


def _classify_phase(raw_event: str, has_tool: bool) -> str:
    lowered = raw_event.strip().lower()
    if lowered in _PASSIVE_EVENT_MAP:
        return _PASSIVE_EVENT_MAP[lowered]
    if lowered in _PRE_TOOL_EVENTS or (not lowered and has_tool):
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
    if tag in decision.reason:
        return decision.reason
    return f"{decision.reason} {tag}"


def _parse_antigravity(payload: Mapping[str, Any]) -> NormalizedHookEvent:
    raw_event = _first_str(payload, ("hookEventName", "event")) or ""
    tool_call = payload.get("toolCall")
    tc = tool_call if isinstance(tool_call, Mapping) else {}
    tool_name = _first_str(tc, ("name",)) or _first_str(payload, ("toolName", "tool_name"))
    call_id = _first_str(tc, ("id",)) or _first_str(payload, ("toolCallId", "callId"))
    tc_args = _first_mapping(tc, _ANTIGRAVITY_ARG_KEYS) if tc else None
    top_args = _first_mapping(payload, _ANTIGRAVITY_ARG_KEYS)
    args = tc_args if tc_args is not None else (top_args or {})
    session_id = _first_str(payload, ("conversationId", "sessionId", "session_id")) or "default"
    phase = _classify_phase(raw_event, tool_name is not None)
    return NormalizedHookEvent(
        harness="antigravity",
        phase=phase,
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
    session_id = (
        _first_str(
            payload,
            ("session_id", "sessionID", "conversation_id", "thread_id", "generation_id"),
        )
        or "default"
    )
    phase = _classify_phase(raw_event, tool_name is not None)
    return NormalizedHookEvent(
        harness=harness,
        phase=phase,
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
    if tool_name is None and lowered in _CURSOR_IMPLIED_TOOLS:
        tool_name = _CURSOR_IMPLIED_TOOLS[lowered]
    for fallback_key in ("command", "file_path", "path", "content"):
        if fallback_key in payload and fallback_key not in args:
            args[fallback_key] = payload[fallback_key]
    phase = _classify_phase(base.raw_event_name, tool_name is not None)
    return NormalizedHookEvent(
        harness="cursor",
        phase=phase,
        raw_event_name=base.raw_event_name,
        session_id=base.session_id,
        call_id=base.call_id,
        raw_tool_name=tool_name,
        arguments=args,
        workspace_root=base.workspace_root,
    )


def _format_antigravity(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "session_start"}:
        return (0, {})
    if phase == "stop":
        return (0, {"decision": "allow"})
    return (0, {"decision": decision.outcome.value, "reason": _format_reason(decision)})


def _format_claude_code(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "session_start", "stop"}:
        return (0, {"continue": True})
    reason = _format_reason(decision)
    if decision.outcome is DecisionOutcome.DENY:
        return (2, {"continue": False, "stopReason": reason})
    if decision.outcome is DecisionOutcome.ASK:
        return (0, {"continue": True, "permissionDecision": "ask", "stopReason": reason})
    return (0, {"continue": True, "stopReason": reason})


def _format_gemini_cli(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "session_start", "stop"}:
        return (0, {})
    # Gemini CLI hook contract supports allow|deny; map ASK fail-closed to deny.
    mapped = "allow" if decision.outcome is DecisionOutcome.ALLOW else "deny"
    return (0, {"decision": mapped, "reason": _format_reason(decision)})


def _format_codex(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "session_start", "stop"}:
        return (0, {})
    exit_code = 2 if decision.outcome is DecisionOutcome.DENY else 0
    return (exit_code, {"decision": decision.outcome.value, "reason": _format_reason(decision)})


def _format_cursor(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "session_start", "stop"}:
        return (0, {})
    reason = _format_reason(decision)
    return (
        0,
        {
            "permission": decision.outcome.value,
            "decision": decision.outcome.value,
            "reason": reason,
            "userMessage": reason,
        },
    )


def _format_opencode(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "session_start", "stop"}:
        return (0, {"allow": True})
    allow = decision.outcome is DecisionOutcome.ALLOW
    return (
        0,
        {
            "allow": allow,
            "decision": decision.outcome.value,
            "reason": _format_reason(decision),
        },
    )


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
