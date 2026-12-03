"""Declarative hook payload adapters for all 6 supported coding-agent harnesses."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote, urlparse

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
            # Antigravity built-in coordination & read-only tools:
            "read_board", "post_message", "swarm", "swarm_wait", "update_steps", "update_focus",
            "manage_task", "manage_subagents", "invoke_subagent", "define_subagent",
            "send_message", "ask_question", "list_plugin_accounts", "schedule",
            "search_marketplace", "list_resources", "read_resource", "read_terminal",
            "command_status",
            # Claude Code / Cursor / Codex built-in coordination & read-only tools:
            "TodoRead", "TodoWrite", "Task", "TaskCreate", "TaskUpdate", "TaskList",
            "TaskGet", "AskUserQuestion", "Agent", "NotebookRead",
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
        ),
    ),
    (
        "exec",
        ToolEffect.EXEC,
        (
            "exec", "run_command", "Bash", "bash", "terminal", "shell",
            "execute_command", "run_shell_command", "send_command_input",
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

_PATH_SCALAR_KEYS: tuple[str, ...] = (
    "Path", "path", "file_path", "filePath", "target_file", "TargetFile",
    "TargetPath", "target_path", "AbsolutePath", "absolute_path",
    "DirectoryPath", "directory_path", "SearchPath", "search_path",
    "notebook_path", "notebookPath", "NotebookPath",
    "filename", "file", "destination", "dest", "source", "src",
)
_PATH_LIST_KEYS: tuple[str, ...] = ("paths", "Paths", "files", "Files", "target_paths")
_CMD_KEYS: tuple[str, ...] = ("command", "CommandLine", "cmd", "command_line", "script")
_PATCH_KEYS: tuple[str, ...] = ("patch", "diff", "input", "raw_patch", "patch_text", "patchText")
_URL_KEYS: tuple[str, ...] = ("url", "Url", "URL", "uri", "endpoint")
_HOST_KEYS: tuple[str, ...] = ("host", "Host", "hostname", "Hostname")

_REDIR_OPS: frozenset[str] = frozenset({">", ">>", "<", "<>", ">|", "&>", "&>>"})
_SHELL_OPS: frozenset[str] = frozenset({";", "&", "&&", "|", "||", "(", ")", *_REDIR_OPS})
_SCHEME_URL_RE = re.compile(r"(?:https?|ftp|sftp|wss?)://[^\s'\"`<>|;()]+", re.IGNORECASE)
_ENV_HOME_RE = re.compile(r"^(?:\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%)([\\/])", re.IGNORECASE)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PATCH_CODEX_RE = re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$")
_PATCH_MOVE_RE = re.compile(r"^\*\*\*\s+Move\s+to:\s*(.+?)\s*$")
_PATCH_UNIFIED_RE = re.compile(r"^(?:---|\+\+\+)\s+(.+?)(?:\t.*)?$")
_PATCH_DIFF_GIT_RE = re.compile(r"^diff\s+--git\s+a/(.+?)\s+b/(.+?)\s*$")
_PATCH_RENAME_RE = re.compile(r"^(?:rename|copy)\s+(?:from|to)\s+(.+?)\s*$")
_PROTECTED_SUBSTR_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"(?:(?:~|\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%|[A-Za-z]:)[\\/])?"
    r"(?:\.git(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.github[\\/]workflows(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.raildeck(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.ssh(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.aws(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.gnupg(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.kube(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.gemini[\\/](?:config|antigravity[\\/]mcp_config\.json)(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.config[\\/]gh(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.docker[\\/]config\.json|"
    r"\.codex[\\/]config\.toml|"
    r"\.cursor[\\/]mcp\.json|"
    r"\.mcp\.json|\.claude\.json|\.netrc|\.npmrc|\.pypirc|"
    r"\.env(?:\.[A-Za-z0-9_.-]+)?)"
    r"(?=$|[\s'\"`<>|;(),:\]}])",
    re.IGNORECASE,
)

LIFECYCLE_PHASES: frozenset[str] = frozenset({
    "session_start", "user_prompt_submit", "permission_request", "post_tool",
    "post_tool_failure", "notification", "subagent_start", "subagent_stop",
    "pre_compact", "stop", "session_end",
})

_LIFECYCLE_EVENT_MAP: dict[str, str] = {
    "sessionstart": "session_start", "session.start": "session_start",
    "session_start": "session_start",
    "userpromptsubmit": "user_prompt_submit", "user_prompt_submit": "user_prompt_submit",
    "preinvocation": "user_prompt_submit", "pre_invocation": "user_prompt_submit",
    "beforesubmitprompt": "user_prompt_submit",
    "permissionrequest": "permission_request", "permission_request": "permission_request",
    "posttooluse": "post_tool", "aftertool": "post_tool", "post_tool": "post_tool",
    "aftershellexecution": "post_tool", "aftermcpexecution": "post_tool",
    "afterfileedit": "post_tool", "tool.execute.after": "post_tool",
    "postinvocation": "post_tool", "post_invocation": "post_tool",
    "posttoolusefailure": "post_tool_failure", "aftertoolfailure": "post_tool_failure",
    "post_tool_failure": "post_tool_failure", "post_tool_use_failure": "post_tool_failure",
    "notification": "notification",
    "subagentstart": "subagent_start", "subagent_start": "subagent_start",
    "subagentstop": "subagent_stop", "subagent_stop": "subagent_stop",
    "precompact": "pre_compact", "pre_compact": "pre_compact",
    "stop": "stop", "session.stop": "stop",
    "sessionend": "session_end", "session.end": "session_end", "session_end": "session_end",
}

_PRE_TOOL_EVENTS: frozenset[str] = frozenset({
    "pretooluse", "beforetool", "beforeshellexecution", "beforemcpexecution",
    "beforereadfile", "beforewritefile", "beforeeditfile",
    "tool.execute", "tool.execute.before", "pre_tool", "pre_tool_use",
})

_CURSOR_IMPLIED_TOOLS: dict[str, str] = {
    "beforeshellexecution": "shell", "aftershellexecution": "shell",
    "beforereadfile": "read_file", "beforewritefile": "write_file",
    "beforeeditfile": "edit_file", "afterfileedit": "edit_file",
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
    extra_raw = os.environ.get("RDK_HOOK_EXTRA_TOOLS", "")
    if (
        extra_raw.strip()
        and cleaned not in _FORBIDDEN_EXTRA_TOOLS
        and cleaned in {item.strip() for item in extra_raw.split(",") if item.strip()}
    ):
        return ("read", ToolEffect.READ)
    # Fail-closed (#628): never map unknown tools to a safe default or registered alias.
    return (cleaned, ToolEffect.EXEC)


def _append_unique(items: list[str], seen: set[str], value: str) -> None:
    stripped = value.strip()
    if stripped and stripped not in seen:
        seen.add(stripped)
        items.append(stripped)


def _normalize_shell_candidate(raw: str) -> str:
    cleaned = raw.strip().rstrip(",;")
    if cleaned.startswith("@"):
        cleaned = cleaned[1:]
    return _ENV_HOME_RE.sub(r"~\1", cleaned)


def _looks_like_shell_path(cand: str, after_redir: bool) -> bool:
    if not cand or cand in {".", "..", "/dev/null"} or _SCHEME_URL_RE.match(cand):
        return False
    if after_redir:
        return cand[0] not in ";&|<>()"
    if cand.startswith(("~", "/", "./", "../")) or _WIN_DRIVE_RE.match(cand):
        return True
    return "/" in cand or "\\" in cand or (cand.startswith(".") and len(cand) > 1)


def _unwrap_shell_token(token: str, after_redir: bool) -> list[str]:
    if token in _SHELL_OPS:
        return []
    if token.startswith("-"):
        if "=" in token:
            return [token.split("=", maxsplit=1)[1]]
        if "@" in token:
            return [token.split("@", maxsplit=1)[1]]
        return []
    if "=" in token and not after_redir:
        lhs, rhs = token.split("=", maxsplit=1)
        return [rhs, token] if ("/" in lhs or "\\" in lhs) else [rhs]
    return [token]


def _scan_protected_substrings(text: str, paths: list[str], seen: set[str]) -> None:
    for match in _PROTECTED_SUBSTR_RE.finditer(text):
        cand = _normalize_shell_candidate(match.group(0))
        if cand:
            _append_unique(paths, seen, cand)


def _extract_shell_paths(cmd: str, paths: list[str], seen: set[str]) -> None:
    _scan_protected_substrings(cmd, paths, seen)
    try:
        lexer = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>()")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        # Fail closed on unparseable shell quoting: also scan quote-stripped text.
        _scan_protected_substrings(re.sub(r"['\"]", "", cmd), paths, seen)
        return
    after_redir = False
    for tok in tokens:
        if tok in _REDIR_OPS:
            after_redir = True
            continue
        if tok in _SHELL_OPS:
            after_redir = False
            continue
        for raw_cand in _unwrap_shell_token(tok, after_redir):
            cand = _normalize_shell_candidate(raw_cand)
            if _looks_like_shell_path(cand, after_redir):
                _append_unique(paths, seen, cand)
        after_redir = False


def _clean_diff_path(raw: str, *, strip_ab: bool) -> str | None:
    cleaned = raw.strip().strip('"').strip("'")
    if not cleaned or cleaned == "/dev/null":
        return None
    if strip_ab and (cleaned.startswith("a/") or cleaned.startswith("b/")):
        cleaned = cleaned[2:]
    return cleaned if cleaned and cleaned != "/dev/null" else None


def _extract_patch_paths(patch_text: str, paths: list[str], seen: set[str]) -> None:
    for line in patch_text.splitlines():
        codex_m = _PATCH_CODEX_RE.match(line) or _PATCH_MOVE_RE.match(line)
        if codex_m:
            cand = _clean_diff_path(codex_m.group(1), strip_ab=False)
            if cand:
                _append_unique(paths, seen, cand)
            continue
        uni_m = _PATCH_UNIFIED_RE.match(line)
        if uni_m:
            cand = _clean_diff_path(uni_m.group(1), strip_ab=True)
            if cand:
                _append_unique(paths, seen, cand)
            continue
        git_m = _PATCH_DIFF_GIT_RE.match(line)
        if git_m:
            for grp in (git_m.group(1), git_m.group(2)):
                cand = _clean_diff_path(grp, strip_ab=False)
                if cand:
                    _append_unique(paths, seen, cand)
            continue
        ren_m = _PATCH_RENAME_RE.match(line)
        if ren_m:
            cand = _clean_diff_path(ren_m.group(1), strip_ab=False)
            if cand:
                _append_unique(paths, seen, cand)


def extract_target_paths(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target file/directory paths from path keys, shell commands, and patch diffs."""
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
    for key in _CMD_KEYS:
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            _extract_shell_paths(val, paths, seen)
    for key in _PATCH_KEYS:
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            _extract_patch_paths(val, paths, seen)
    return tuple(paths)


def extract_target_hosts(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target hostnames from URL/host tool arguments and shell command URLs."""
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
    for key in _CMD_KEYS:
        val = arguments.get(key)
        if isinstance(val, str) and val.strip():
            for match in _SCHEME_URL_RE.finditer(val):
                hostname = urlparse(match.group(0)).hostname
                if hostname:
                    _append_unique(hosts, seen, hostname)
    return tuple(hosts)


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
        return resp.get("is_error") is True or (isinstance(err, str) and bool(err.strip()))
    return False


def _classify_phase(raw_event: str, has_tool: bool, payload: Mapping[str, Any]) -> str:
    lowered = raw_event.strip().lower()
    if lowered in _LIFECYCLE_EVENT_MAP:
        phase = _LIFECYCLE_EVENT_MAP[lowered]
        return "post_tool_failure" if phase == "post_tool" and _has_tool_error(payload) else phase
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
    if tool_name is None and lowered in _CURSOR_IMPLIED_TOOLS:
        tool_name = _CURSOR_IMPLIED_TOOLS[lowered]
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


def _format_claude_code(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in {"post_tool", "post_tool_failure", "session_start", "stop"}:
        return (0, {"continue": True})
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    reason = _format_reason(decision)
    hook_out = {
        "hookEventName": "PreToolUse",
        "permissionDecision": decision.outcome.value,
        "permissionDecisionReason": reason,
    }
    if decision.outcome is DecisionOutcome.DENY:
        return (2, {"continue": False, "stopReason": reason, "hookSpecificOutput": hook_out})
    if decision.outcome is DecisionOutcome.ASK:
        return (0, {
            "continue": True, "permissionDecision": "ask",
            "stopReason": reason, "hookSpecificOutput": hook_out,
        })
    return (0, {"continue": True, "stopReason": reason, "hookSpecificOutput": hook_out})


def _format_gemini_cli(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    mapped = "allow" if decision.outcome is DecisionOutcome.ALLOW else "deny"
    return (0, {"decision": mapped, "reason": _format_reason(decision)})


def _format_codex(decision: Decision, phase: str) -> tuple[int, dict[str, Any]]:
    if phase in LIFECYCLE_PHASES:
        return (0, {})
    exit_code = 2 if decision.outcome is DecisionOutcome.DENY else 0
    return (exit_code, {"decision": decision.outcome.value, "reason": _format_reason(decision)})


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
    body = {"allow": allow, "decision": decision.outcome.value, "reason": _format_reason(decision)}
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
