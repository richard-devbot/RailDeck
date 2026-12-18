"""Zero-typing pure-stdlib fast-path evaluator for `rdk-hook` invocations (zero pydantic)."""

from __future__ import annotations

import json
import os

_TIER_TAG = "[tier_2_host_hook]"
_ALLOW_REASON = f"Read/non-mutating action 'read' permitted. {_TIER_TAG}"
_SUPPORTED_HARNESSES = frozenset(
    {"antigravity", "claude-code", "cursor", "gemini-cli", "codex", "opencode"}
)
_VALID_AUTONOMY = frozenset({"", "read_only_recon", "supervised_writes", "auto_pilot"})
_PRE_TOOL_LOWER = frozenset({
    "pretooluse", "pre_tool_use", "beforetool", "before_tool",
    "beforeshellexecution", "beforereadfile", "beforemcpeexecution",
    "beforemcpexecution", "tool.execute.before",
})
_ZERO_STATE_FAST_READ_TOOLS = frozenset({
    "read_board", "swarm_wait", "update_steps", "update_focus",
    "list_plugin_accounts", "TodoRead", "TaskList", "TaskGet", "AskUserQuestion",
})
_FAST_READ_TOOLS = _ZERO_STATE_FAST_READ_TOOLS | frozenset({
    "read", "read_file", "Read", "view_file", "view_file_outline", "view_code_item",
    "grep", "Grep", "grep_search", "glob", "Glob", "find_by_name",
    "list_dir", "ls", "LS", "beforeReadFile",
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
_SAFE_PATH_KEYS = frozenset({
    "path", "Path", "file_path", "filePath", "FilePath", "TargetFile", "target_file",
    "AbsolutePath", "absolute_path", "DirectoryPath", "directory_path",
    "SearchPath", "search_path", "SearchDirectory", "search_directory", "filename",
})
_SAFE_SCALAR_KEYS = frozenset({
    "StartLine", "EndLine", "ByteOffset", "start_line", "end_line", "offset", "limit",
    "since", "max_results", "Query", "query", "IsRegex", "CaseInsensitive",
})
_PROTECTED_SUBSTRS = (
    ".env", ".git", ".ssh", ".aws", ".gnupg", ".kube", ".netrc", ".npmrc", ".pypirc",
    ".raildeck", ".claude", ".cursor", ".codex", ".gemini", ".opencode", ".mcp.json",
    "id_rsa", "id_ed25519", "credentials", "secrets", ".pem", ".key",
    "operator.json", "operator.enc.json", "operator.pub.json",
    "attestation.json", "trusted_workspaces.json", "hook_policy.json", "rdk_home",
)


def parse_arg_mapping(source: dict[str, object], keys: tuple[str, ...]) -> dict[str, object] | None:
    """Extract first tool argument mapping; parse JSON-object strings, fail-closed otherwise."""
    for key in keys:
        if key not in source:
            continue
        val = source[key]
        if val is None:
            continue
        if isinstance(val, dict):
            return dict(val)
        if isinstance(val, str):
            if not val.strip():
                return {}
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return dict(parsed)
            raise ValueError("Hook tool arguments JSON string must decode to an object.")
        raise ValueError("Hook tool arguments must be a JSON object or JSON-object string.")
    return None


def _first_str(source: dict[str, object], keys: tuple[str, ...]) -> str | None:
    for key in keys:
        val = source.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def _extract_ws_raw(payload: dict[str, object]) -> str | None:
    for list_key in ("workspacePaths", "workspace_roots", "workspace_paths"):
        raw = payload.get(list_key)
        if isinstance(raw, list) and raw and isinstance(raw[0], str) and raw[0].strip():
            return raw[0].strip()
    return _first_str(payload, _WS_DIRECT_KEYS)


def _resolve_fast_workspace(
    explicit_workspace: object | None, payload_ws: str | None
) -> str | None:
    if explicit_workspace is not None:
        return os.path.realpath(str(explicit_workspace))
    if env_ws := os.environ.get("RDK_WORKSPACE_ROOT", "").strip():
        return os.path.realpath(env_ws)
    base_cwd = os.path.realpath(os.getcwd())
    if not payload_ws:
        return base_cwd
    if payload_ws.lower().startswith("file://"):
        return None
    cand = os.path.realpath(payload_ws)
    if cand == base_cwd or cand.startswith(base_cwd + os.sep):
        return cand
    return None


def _has_unsafe_link_or_nlink(path: str) -> bool:
    import stat

    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISLNK(st.st_mode) or (stat.S_ISREG(st.st_mode) and st.st_nlink > 1)


def _is_safe_read_path(raw: str, ws_real: str) -> bool:
    cleaned = raw.strip()
    if (
        not cleaned
        or not cleaned.isascii()
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned)
        or cleaned.startswith("~")
        or "file://" in cleaned.lower()
        or ".." in cleaned
        or "\\" in cleaned
        or any(ch in cleaned for ch in "*?[")
    ):
        return False
    lowered = cleaned.lower()
    if any(tok in lowered for tok in _PROTECTED_SUBSTRS):
        return False
    joined = (
        cleaned
        if cleaned.startswith("/") or (len(cleaned) >= 2 and cleaned[1] == ":")
        else os.path.join(ws_real, cleaned)
    )
    if _has_unsafe_link_or_nlink(joined):
        return False
    if "/" not in cleaned and ":" not in cleaned and not cleaned.startswith("."):
        return True
    resolved = os.path.realpath(joined)
    if resolved != ws_real and not resolved.startswith(ws_real + os.sep):
        return False
    if _has_unsafe_link_or_nlink(resolved):
        return False
    rel = os.path.relpath(resolved, ws_real)
    return not any(p.startswith(".") for p in rel.split(os.sep) if p not in {"", "."})


def _args_safe_for_fast_read(args: dict[str, object], ws_real: str) -> bool:
    for key, val in args.items():
        if key in _SAFE_PATH_KEYS:
            if not isinstance(val, str) or not _is_safe_read_path(val, ws_real):
                return False
        elif key in _SAFE_SCALAR_KEYS:
            if not isinstance(val, (str, int, float, bool, type(None))):
                return False
        else:
            return False
    return True


def _verify_okf_row(row: tuple[object, object, object], raw_tool: str) -> bool:
    """Return True iff row is valid, SHA-256 verified, and does NOT match a builder READ."""
    import hashlib

    row_id, payload_json, expected_sha = row
    if not isinstance(row_id, str) or not row_id.startswith("cryst_"):
        return False
    if not isinstance(payload_json, str) or not isinstance(expected_sha, str):
        return False
    if hashlib.sha256(payload_json.encode("utf-8")).hexdigest() != expected_sha:
        return False
    try:
        data = json.loads(payload_json)
    except ValueError:
        return False
    if not isinstance(data, dict) or data.get("rule_id") != row_id:
        return False
    cedar = data.get("cedar_forbid_expr")
    if not isinstance(cedar, str):
        return False
    cedar_s = cedar.strip()
    if (
        not cedar_s.startswith("forbid(")
        or not cedar_s.endswith(";")
        or "permit(" in cedar_s.lower()
    ):
        return False
    if data.get("effect") not in {None, "read"} or data.get("role") not in {None, "builder"}:
        return True
    if data.get("effect") == "read":
        return False
    return data.get("tool_name") not in (_FAST_READ_TOOLS | {"*", "read", raw_tool, None})


def _okf_allows_fast_read(ws_real: str, raw_tool: str) -> bool:
    """Verify okf.sqlite3 SHA-256 & ensure no crystallized rule matches READ; False -> delegate."""
    rd = os.path.join(ws_real, ".raildeck")
    okf_db = os.path.join(rd, "okf.sqlite3")
    if os.path.islink(rd) or os.path.islink(okf_db):
        return False
    if not os.path.lexists(okf_db):
        return True
    if not os.path.isfile(okf_db) or "?" in okf_db or "#" in okf_db:
        return False
    import sqlite3

    conn = sqlite3.connect(f"file:{okf_db}?mode=ro", uri=True, timeout=0.25)
    try:
        conn.execute("PRAGMA busy_timeout=250")
        conn.execute("PRAGMA query_only=ON")
        rows = conn.execute(
            "SELECT rule_id, payload_json, payload_sha256 FROM crystallized_rules"
        ).fetchall()
    except sqlite3.OperationalError as exc:
        return "no such table" in str(exc).lower()
    except sqlite3.Error:
        return False
    finally:
        conn.close()
    return all(_verify_okf_row(row, raw_tool) for row in rows)


def _extract_event_fields(
    harness: str, payload: dict[str, object]
) -> tuple[str, str | None, dict[str, object]]:
    if harness == "antigravity":
        raw_event = _first_str(payload, ("hookEventName", "event")) or ""
        tc_raw = payload.get("toolCall")
        tc = tc_raw if isinstance(tc_raw, dict) else {}
        tool_name = _first_str(tc, ("name",)) or _first_str(payload, ("toolName", "tool_name"))
        tc_args = parse_arg_mapping(tc, _AG_ARG_KEYS) if tc else None
        args = tc_args if tc_args is not None else (parse_arg_mapping(payload, _AG_ARG_KEYS) or {})
        return (raw_event, tool_name, args)
    raw_event = _first_str(payload, ("hook_event_name", "hookEventName", "event", "hook")) or ""
    tool_name = _first_str(payload, ("tool_name", "tool", "name"))
    args = parse_arg_mapping(payload, _SNAKE_ARG_KEYS) or {}
    if harness == "cursor":
        if tool_name is None and raw_event:
            from raildeck.surfaces.hooks.manifests import CURSOR_IMPLIED_TOOLS

            tool_name = CURSOR_IMPLIED_TOOLS.get(raw_event.lower())
        for fallback_key in ("command", "file_path", "path", "content"):
            if fallback_key in payload and fallback_key not in args:
                args[fallback_key] = payload[fallback_key]
    return (raw_event, tool_name, args)


def _has_tool_error(payload: dict[str, object]) -> bool:
    if payload.get("is_error") is True or payload.get("isError") is True:
        return True
    for key in ("error", "tool_error", "toolError"):
        val = payload.get(key)
        if (isinstance(val, str) and val.strip()) or (isinstance(val, dict) and val):
            return True
    resp = payload.get("tool_response") or payload.get("toolResponse")
    if isinstance(resp, dict):
        err = resp.get("error")
        return (
            resp.get("is_error") is True or resp.get("isError") is True
            or (isinstance(err, str) and bool(err.strip()))
            or (isinstance(err, dict) and bool(err))
        )
    return False


def _format_passive(harness: str, phase: str) -> tuple[int, dict[str, object]]:
    if harness == "antigravity":
        return (0, {"decision": "allow"}) if phase == "stop" else (0, {})
    if harness == "claude-code":
        return (0, {"continue": True}) if phase in {
            "post_tool", "post_tool_failure", "session_start", "stop"
        } else (0, {})
    return (0, {"allow": True}) if harness == "opencode" else (0, {})


def _format_pre_tool_decision(
    harness: str, outcome: str, reason: str
) -> tuple[int, dict[str, object]]:
    is_allow, exit_code = outcome == "allow", (0 if outcome == "allow" else 2)
    hook_out: dict[str, object] = {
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


def fast_fail_closed(harness: str, reason: str) -> tuple[int, dict[str, object]]:
    """Produce a pure-stdlib fail-closed DENY response matching `bridge.fail_closed_response`."""
    key = harness.strip().lower()
    tagged = reason if _TIER_TAG in reason else f"{reason} {_TIER_TAG}"
    return _format_pre_tool_decision(key, "deny", tagged)


def _has_kernel_db(ws_real: str) -> bool:
    rd = os.path.join(ws_real, ".raildeck")
    return os.path.islink(rd) or (
        os.path.isdir(rd) and os.path.lexists(os.path.join(rd, "kernel.sqlite3"))
    )


def _try_fast_lifecycle(
    key: str, phase: str, tool_name: str | None, payload: dict[str, object],
) -> tuple[int, dict[str, object]] | None:
    if phase not in _FAST_PASSIVE_PHASES or (phase == "post_tool" and _has_tool_error(payload)):
        return None
    if phase == "post_tool" and key == "antigravity" and tool_name in {"invoke_subagent", "swarm"}:
        return None
    if phase == "stop" and os.environ.get("RDK_HOOK_ENFORCE_STOP_GATE", "").strip().lower() in {
        "1", "true", "yes", "on",
    }:
        return None
    return _format_passive(key, phase)


def _has_custom_hook_policy() -> bool:
    import sys

    env_home = os.environ.get("RDK_HOME", "").strip()
    home = (
        os.path.expanduser(env_home)
        if env_home
        else os.path.join(os.path.expanduser("~"), ".raildeck")
    )
    plat = str(sys.platform)
    if plat == "darwin":
        org = "/Library/Application Support/Raildeck/hook_policy.json"
    elif plat == "win32" or os.name == "nt":
        org = r"C:\ProgramData\Raildeck\hook_policy.json"
    else:
        org = "/etc/raildeck/hook_policy.json"
    hp_mod = sys.modules.get("raildeck.kernel.hook_policy")
    if hp_mod is not None:
        patched = getattr(hp_mod, "_ORG_POLICY_PATH", None)
        if patched is not None:
            org = str(patched)
    return os.path.lexists(os.path.join(home, "hook_policy.json")) or os.path.lexists(org)


def try_fast_evaluate(
    harness: str, payload: dict[str, object], *,
    workspace_root: object | None = None, state_dir: object | None = None,
) -> tuple[int, dict[str, object]] | None:
    """Evaluate fast-path hook events in zero-typing pure stdlib (including verified OKF reads)."""
    key = harness.strip().lower()
    if key not in _SUPPORTED_HARNESSES:
        return None
    try:
        raw_event, tool_name, args = _extract_event_fields(key, payload)
    except Exception as exc:  # noqa: BLE001
        return fast_fail_closed(
            harness, f"Fail-closed hook bridge error ({type(exc).__name__}): {exc}"
        )

    lowered = raw_event.strip().lower()
    ws_real = _resolve_fast_workspace(workspace_root, _extract_ws_raw(payload))
    if ws_real is None:
        return None

    is_pre = lowered in _PRE_TOOL_LOWER or (not lowered and tool_name is not None)
    if not is_pre:
        from raildeck.surfaces.hooks.manifests import LIFECYCLE_EVENT_MAP

        phase = LIFECYCLE_EVENT_MAP.get(lowered)
        if phase is None or _has_kernel_db(ws_real):
            return None
        return _try_fast_lifecycle(key, phase, tool_name, payload)

    if (
        tool_name not in _FAST_READ_TOOLS
        or (state_dir is not None and tool_name not in _ZERO_STATE_FAST_READ_TOOLS)
        or os.environ.get("RDK_AUTONOMY_LEVEL", "").strip().lower() not in _VALID_AUTONOMY
        or _has_custom_hook_policy()
        or not _args_safe_for_fast_read(args, ws_real)
        or not _okf_allows_fast_read(ws_real, tool_name)
    ):
        return None
    return _format_pre_tool_decision(key, "allow", _ALLOW_REASON)
