"""Pure-stdlib fast-path evaluator for zero-risk `rdk-hook` invocations (zero pydantic)."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from raildeck.surfaces.hooks.manifests import (
    CURSOR_IMPLIED_TOOLS,
    LIFECYCLE_EVENT_MAP,
    PRE_TOOL_EVENTS,
)

_TIER_TAG = "[tier_2_host_hook]"
_ALLOW_REASON = f"Read/non-mutating action 'read' permitted. {_TIER_TAG}"
_SUPPORTED_HARNESSES = frozenset(
    {"antigravity", "claude-code", "cursor", "gemini-cli", "codex", "opencode"}
)
_VALID_AUTONOMY = frozenset({"", "read_only_recon", "supervised_writes", "auto_pilot"})
_FAST_READ_TOOLS = frozenset({
    "read_board", "swarm_wait", "update_steps", "update_focus",
    "list_plugin_accounts", "TodoRead", "TaskList", "TaskGet", "AskUserQuestion",
})
_FAST_PASSIVE_PHASES = frozenset(
    {"session_start", "post_tool", "post_invocation", "notification", "stop", "session_end"}
)
_AG_ARG_KEYS = ("args", "arguments", "input", "tool_input")
_SNAKE_ARG_KEYS = ("tool_input", "arguments", "args", "input")
_WS_DIRECT_KEYS = (
    "cwd", "workspaceRoot", "workspace_root", "workspacePath",
    "workspace_path", "projectDir", "project_dir", "directory",
)
_SENSITIVE_ARG_KEYS = frozenset({
    "path", "file_path", "filepath", "target_file", "targetfile", "target_path",
    "targetpath", "absolute_path", "absolutepath", "directory_path", "directorypath",
    "search_path", "searchpath", "notebook_path", "notebookpath", "filename", "file",
    "destination", "dest", "source", "src", "paths", "files", "target_paths",
    "command", "commandline", "cmd", "command_line", "script",
    "patch", "diff", "input", "raw_patch", "patch_text", "patchtext",
    "url", "uri", "endpoint", "host", "hostname",
})


def _first_str(source: Mapping[str, Any], keys: tuple[str, ...]) -> str | None:
    return next(
        (v.strip() for k in keys if isinstance(v := source.get(k), str) and v.strip()), None
    )


def _first_mapping(source: Mapping[str, Any], keys: tuple[str, ...]) -> dict[str, Any] | None:
    return next((dict(v) for k in keys if isinstance(v := source.get(k), Mapping)), None)


def _optional_int(payload: Mapping[str, Any], *keys: str) -> int | None:
    return next(
        (v for k in keys if isinstance(v := payload.get(k), int) and not isinstance(v, bool)), None
    )


def _strip_file_uri(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.lower().startswith("file://"):
        from urllib.parse import unquote, urlparse

        parsed = urlparse(cleaned)
        return unquote(parsed.path) if parsed.path else cleaned[7:]
    return cleaned


def _extract_workspace(payload: Mapping[str, Any]) -> str | None:
    for list_key in ("workspacePaths", "workspace_roots", "workspace_paths"):
        raw = payload.get(list_key)
        if isinstance(raw, list) and raw and isinstance(raw[0], str) and raw[0].strip():
            return _strip_file_uri(raw[0])
    if direct := _first_str(payload, _WS_DIRECT_KEYS):
        return _strip_file_uri(direct)
    for uri_key in ("workspaceUris", "workspace_uris"):
        raw_uris = payload.get(uri_key)
        if (
            isinstance(raw_uris, list) and raw_uris and isinstance(raw_uris[0], str)
            and (stripped := _strip_file_uri(raw_uris[0]))
        ):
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
            resp.get("is_error") is True or resp.get("isError") is True
            or (isinstance(err, str) and bool(err.strip()))
            or (isinstance(err, Mapping) and bool(err))
        )
    return False


def _workspace_state_flags(
    explicit_workspace: Path | None, payload_ws: str | None
) -> tuple[bool, bool]:
    """Return `(has_okf_or_symlink, has_kernel_or_symlink)` across candidate workspaces."""
    if explicit_workspace is not None:
        candidates = [explicit_workspace]
    elif env_ws := os.environ.get("RDK_WORKSPACE_ROOT", "").strip():
        candidates = [Path(env_ws)]
    else:
        candidates = [Path.cwd(), *(Path(payload_ws) for _ in (1,) if payload_ws)]
    has_okf = has_kernel = False
    for ws in candidates:
        rd = ws / ".raildeck"
        if os.path.islink(str(rd)):
            return (True, True)
        if os.path.isdir(str(rd)):
            has_okf = has_okf or os.path.lexists(str(rd / "okf.sqlite3"))
            has_kernel = has_kernel or os.path.lexists(str(rd / "kernel.sqlite3"))
    return (has_okf, has_kernel)


def _extract_event_fields(
    harness: str, payload: Mapping[str, Any]
) -> tuple[str, str | None, dict[str, Any]]:
    if harness == "antigravity":
        raw_event = _first_str(payload, ("hookEventName", "event")) or ""
        tc_raw = payload.get("toolCall")
        tc = tc_raw if isinstance(tc_raw, Mapping) else {}
        tool_name = _first_str(tc, ("name",)) or _first_str(payload, ("toolName", "tool_name"))
        tc_args = _first_mapping(tc, _AG_ARG_KEYS) if tc else None
        args = tc_args if tc_args is not None else (_first_mapping(payload, _AG_ARG_KEYS) or {})
        return (raw_event, tool_name, args)

    raw_event = _first_str(payload, ("hook_event_name", "hookEventName", "event", "hook")) or ""
    tool_name = _first_str(payload, ("tool_name", "tool", "name"))
    args = _first_mapping(payload, _SNAKE_ARG_KEYS) or {}
    if harness == "cursor":
        if tool_name is None and raw_event.lower() in CURSOR_IMPLIED_TOOLS:
            tool_name = CURSOR_IMPLIED_TOOLS[raw_event.lower()]
        for fallback_key in ("command", "file_path", "path", "content"):
            if fallback_key in payload and fallback_key not in args:
                args[fallback_key] = payload[fallback_key]
    return (raw_event, tool_name, args)


def _format_passive(harness: str, phase: str) -> tuple[int, dict[str, Any]]:
    if harness == "antigravity":
        return (0, {"decision": "allow"}) if phase == "stop" else (0, {})
    if harness == "claude-code":
        return (0, {"continue": True}) if phase in {
            "post_tool", "post_tool_failure", "session_start", "stop"
        } else (0, {})
    return (0, {"allow": True}) if harness == "opencode" else (0, {})


def _format_pre_tool_decision(
    harness: str, outcome: str, reason: str
) -> tuple[int, dict[str, Any]]:
    is_allow, exit_code = outcome == "allow", (0 if outcome == "allow" else 2)
    hook_out = {
        "hookEventName": "PreToolUse", "permissionDecision": outcome,
        "permissionDecisionReason": reason,
    }
    if harness == "claude-code":
        return (exit_code, {"continue": is_allow, "stopReason": reason,
                            "hookSpecificOutput": hook_out})
    if harness == "codex":
        return (exit_code, {"decision": outcome, "reason": reason,
                            "continue": is_allow, "hookSpecificOutput": hook_out})
    if harness == "cursor":
        return (0, {"permission": outcome, "decision": outcome,
                    "reason": reason, "userMessage": reason})
    if harness == "opencode":
        oc_reason = reason if (is_allow or "denied" in reason.lower()) else f"Denied: {reason}"
        return (0, {"allow": is_allow, "decision": outcome, "reason": oc_reason})
    return (exit_code, {"decision": outcome, "reason": reason})


def fast_fail_closed(harness: str, reason: str) -> tuple[int, dict[str, Any]]:
    """Produce a pure-stdlib fail-closed DENY response matching `bridge.fail_closed_response`."""
    key = harness.strip().lower()
    tagged = reason if _TIER_TAG in reason else f"{reason} {_TIER_TAG}"
    return _format_pre_tool_decision(key, "deny", tagged)


def try_fast_evaluate(
    harness: str, payload: dict[str, Any], *, workspace_root: Path | None = None
) -> tuple[int, dict[str, Any]] | None:
    """Evaluate strictly zero-risk hook events in pure stdlib, else return None for bridge."""
    key = harness.strip().lower()
    if key not in _SUPPORTED_HARNESSES:
        supported = ", ".join(sorted(_SUPPORTED_HARNESSES))
        msg = (
            f"Fail-closed hook bridge error (ValueError): "
            f"Unsupported hook harness {harness!r} (expected one of: {supported})."
        )
        return fast_fail_closed(harness, msg)

    raw_event, tool_name, args = _extract_event_fields(key, payload)
    lowered = raw_event.strip().lower()

    if key == "antigravity" and lowered in {"preinvocation", "pre_invocation"}:
        inv_num = _optional_int(payload, "invocationNum", "invocation_num")
        return (0, {}) if (inv_num is not None and inv_num > 1) else None

    if lowered in LIFECYCLE_EVENT_MAP:
        phase = LIFECYCLE_EVENT_MAP[lowered]
        is_ag_sub = (
            phase == "post_tool" and key == "antigravity"
            and tool_name in {"invoke_subagent", "swarm"}
        )
        if phase not in _FAST_PASSIVE_PHASES or (phase == "post_tool" and _has_tool_error(payload)):
            return None
        if is_ag_sub:
            return None
        _, has_kernel = _workspace_state_flags(workspace_root, _extract_workspace(payload))
        return None if has_kernel else _format_passive(key, phase)

    is_pre = lowered in PRE_TOOL_EVENTS or (not lowered and tool_name is not None)
    if (
        not is_pre or tool_name not in _FAST_READ_TOOLS
        or os.environ.get("RDK_AUTONOMY_LEVEL", "").strip().lower() not in _VALID_AUTONOMY
        or any(isinstance(k, str) and k.lower() in _SENSITIVE_ARG_KEYS for k in args)
    ):
        return None
    has_okf, has_kernel = _workspace_state_flags(workspace_root, _extract_workspace(payload))
    if has_okf or has_kernel:
        return None
    return _format_pre_tool_decision(key, "allow", _ALLOW_REASON)
