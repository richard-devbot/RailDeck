"""Single-source-of-truth native hook manifests and event maps across all harnesses."""

from __future__ import annotations

from typing import Any

SUPPORTED_HOOK_HARNESSES: frozenset[str] = frozenset(
    {"antigravity", "claude-code", "cursor", "gemini-cli", "codex"}
)

_ANTIGRAVITY_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "PreToolUse",
    "PostToolUse",
    "PreInvocation",
    "PostInvocation",
    "Stop",
)
_ANTIGRAVITY_GROUPED: frozenset[str] = frozenset({"PreToolUse", "PostToolUse"})

_CLAUDE_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
    "PostToolUseFailure",
    "Notification",
    "SubagentStart",
    "SubagentStop",
    "PreCompact",
    "Stop",
    "SessionEnd",
)
_CLAUDE_MATCHED: frozenset[str] = frozenset(
    {"PreToolUse", "PermissionRequest", "PostToolUse", "PostToolUseFailure"}
)

_CURSOR_EVENTS: tuple[str, ...] = (
    "sessionStart",
    "beforeSubmitPrompt",
    "beforeShellExecution",
    "beforeMCPExecution",
    "beforeReadFile",
    "afterFileEdit",
    "afterShellExecution",
    "afterMCPExecution",
    "subagentStart",
    "subagentStop",
    "stop",
    "sessionEnd",
)

_GEMINI_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "BeforeAgent",
    "BeforeTool",
    "AfterTool",
    "PreCompress",
    "Notification",
    "AfterAgent",
    "SessionEnd",
)
_GEMINI_MATCHED: frozenset[str] = frozenset({"BeforeTool", "AfterTool"})

_CODEX_EVENTS: tuple[str, ...] = (
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PermissionRequest",
    "PostToolUse",
    "PreCompact",
    "SubagentStart",
    "SubagentStop",
    "Stop",
    "SessionEnd",
)
_CODEX_MATCHED: frozenset[str] = frozenset({"PreToolUse", "PermissionRequest", "PostToolUse"})

_HARNESS_EVENT_TUPLES: dict[str, tuple[str, ...]] = {
    "antigravity": _ANTIGRAVITY_EVENTS,
    "claude-code": _CLAUDE_EVENTS,
    "cursor": _CURSOR_EVENTS,
    "gemini-cli": _GEMINI_EVENTS,
    "codex": _CODEX_EVENTS,
}

# Pure-stdlib lowercase native event -> canonical lifecycle phase mapping shared by adapters.
LIFECYCLE_EVENT_MAP: dict[str, str] = {
    "sessionstart": "session_start",
    "session.start": "session_start",
    "session_start": "session_start",
    "userpromptsubmit": "user_prompt_submit",
    "user_prompt_submit": "user_prompt_submit",
    "preinvocation": "user_prompt_submit",
    "pre_invocation": "user_prompt_submit",
    "beforesubmitprompt": "user_prompt_submit",
    "beforeagent": "user_prompt_submit",
    "before_agent": "user_prompt_submit",
    "permissionrequest": "permission_request",
    "permission_request": "permission_request",
    "posttooluse": "post_tool",
    "aftertool": "post_tool",
    "post_tool": "post_tool",
    "aftershellexecution": "post_tool",
    "aftermcpexecution": "post_tool",
    "afterfileedit": "post_tool",
    "tool.execute.after": "post_tool",
    "postinvocation": "post_invocation",
    "post_invocation": "post_invocation",
    "posttoolusefailure": "post_tool_failure",
    "aftertoolfailure": "post_tool_failure",
    "post_tool_failure": "post_tool_failure",
    "post_tool_use_failure": "post_tool_failure",
    "notification": "notification",
    "subagentstart": "subagent_start",
    "subagent_start": "subagent_start",
    "subagentstop": "subagent_stop",
    "subagent_stop": "subagent_stop",
    "precompact": "pre_compact",
    "pre_compact": "pre_compact",
    "precompress": "pre_compact",
    "pre_compress": "pre_compact",
    "stop": "stop",
    "session.stop": "stop",
    "afteragent": "stop",
    "after_agent": "stop",
    "sessionend": "session_end",
    "session.end": "session_end",
    "session_end": "session_end",
}

PRE_TOOL_EVENTS: frozenset[str] = frozenset(
    {
        "pretooluse",
        "beforetool",
        "beforeshellexecution",
        "beforemcpexecution",
        "beforereadfile",
        "beforewritefile",
        "beforeeditfile",
        "tool.execute",
        "tool.execute.before",
        "pre_tool",
        "pre_tool_use",
    }
)

CURSOR_IMPLIED_TOOLS: dict[str, str] = {
    "beforeshellexecution": "shell",
    "aftershellexecution": "shell",
    "beforereadfile": "read_file",
    "beforewritefile": "write_file",
    "beforeeditfile": "edit_file",
    "afterfileedit": "edit_file",
}


def _normalize_harness(harness: str) -> str:
    key = harness.strip().lower()
    if key not in SUPPORTED_HOOK_HARNESSES:
        supported = ", ".join(sorted(SUPPORTED_HOOK_HARNESSES))
        raise ValueError(
            f"Unsupported hook manifest harness {harness!r} (expected one of: {supported})."
        )
    return key


def _cmd_entry(command: str, timeout: int) -> dict[str, Any]:
    return {"type": "command", "command": command, "timeout": timeout}


def _build_grouped_hooks(
    events: tuple[str, ...],
    matched: frozenset[str],
    command: str,
    timeout: int,
) -> dict[str, Any]:
    hooks: dict[str, list[dict[str, Any]]] = {}
    for event in events:
        if event in matched:
            hooks[event] = [{"matcher": "*", "hooks": [_cmd_entry(command, timeout)]}]
        else:
            hooks[event] = [{"hooks": [_cmd_entry(command, timeout)]}]
    return {"hooks": hooks}


def format_hook_command(harness: str, hook_binary: str = "rdk-hook") -> str:
    """Build a shell-safe `rdk-hook --harness <h>` command string, quoting spaces/commas."""
    key = _normalize_harness(harness)
    binary = hook_binary.strip()
    if not binary:
        raise ValueError("hook_binary must be a non-empty executable name or path.")
    if any(ch.isspace() for ch in binary) or "," in binary:
        escaped = binary.replace('"', '\\"')
        return f'"{escaped}" --harness {key}'
    return f"{binary} --harness {key}"


def list_harness_hook_events(harness: str) -> tuple[str, ...]:
    """Return the ordered tuple of native hook event names for `harness`."""
    return _HARNESS_EVENT_TUPLES[_normalize_harness(harness)]


def build_harness_hooks_payload(
    harness: str,
    hook_binary: str = "rdk-hook",
    *,
    timeout: int = 15,
) -> dict[str, Any]:
    """Return the exact native hooks JSON manifest structure for `harness`."""
    if timeout < 1:
        raise ValueError("timeout must be >= 1 second.")
    key = _normalize_harness(harness)
    cmd = format_hook_command(key, hook_binary)
    if key == "antigravity":
        entries: dict[str, list[dict[str, Any]]] = {}
        for event in _ANTIGRAVITY_EVENTS:
            if event in _ANTIGRAVITY_GROUPED:
                entries[event] = [{"matcher": "*", "hooks": [_cmd_entry(cmd, timeout)]}]
            else:
                entries[event] = [_cmd_entry(cmd, timeout)]
        return {"raildeck-policy-gate": entries}
    if key == "claude-code":
        return _build_grouped_hooks(_CLAUDE_EVENTS, _CLAUDE_MATCHED, cmd, timeout)
    if key == "cursor":
        return {"version": 1, "hooks": {evt: [{"command": cmd}] for evt in _CURSOR_EVENTS}}
    if key == "gemini-cli":
        return _build_grouped_hooks(_GEMINI_EVENTS, _GEMINI_MATCHED, cmd, timeout)
    return _build_grouped_hooks(_CODEX_EVENTS, _CODEX_MATCHED, cmd, timeout)
