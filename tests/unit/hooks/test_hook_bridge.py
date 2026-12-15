"""Unit tests for the universal Tier-2 hook bridge, 6 harness adapters, dedup, and live canary."""

from __future__ import annotations

import io
import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import Decision, DecisionOutcome, EnforcementTier, ToolEffect
from raildeck.surfaces.hooks import (
    HARNESS_ADAPTERS,
    HookDedupStore,
    evaluate_hook_payload,
    main,
    map_host_tool,
    run_live_canary,
)


def _antigravity_payload(
    tool_name: str,
    args: dict[str, Any],
    *,
    event: str = "PreToolUse",
    call_id: str = "call-ag-1",
    session_id: str = "conv-1",
    cwd: Path | None = None,
) -> dict[str, Any]:
    return {
        "hookEventName": event,
        "conversationId": session_id,
        "cwd": str(cwd) if cwd else "/tmp/ws",
        "toolCall": {"id": call_id, "name": tool_name, "args": args},
    }


# --- 1. All 6 Harness Payload & Output Contracts ---


@pytest.mark.unit
def test_all_six_harnesses_registered_as_tier_2() -> None:
    expected = {"antigravity", "claude-code", "gemini-cli", "codex", "cursor", "opencode"}
    assert set(HARNESS_ADAPTERS) == expected
    for adapter in HARNESS_ADAPTERS.values():
        assert adapter.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK


@pytest.mark.unit
def test_antigravity_allow_ask_deny_and_lifecycle(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = tmp_path / "state"
    allow_resp = evaluate_hook_payload(
        "antigravity",
        _antigravity_payload("read_file", {"Path": "src/main.py"}, cwd=tmp_path),
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allow_resp.exit_code == 0
    assert allow_resp.decision.is_allowed
    assert allow_resp.stdout_payload["decision"] == "allow"
    assert allow_resp.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK
    assert allow_resp.decision.enforcement_tier is EnforcementTier.TIER_2_HOST_HOOK
    assert "tier_2_host_hook" in allow_resp.stdout_payload["reason"]

    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    ask_resp = evaluate_hook_payload(
        "antigravity",
        _antigravity_payload("write_file", {"Path": "src/main.py"}, call_id="c-ask", cwd=tmp_path),
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ask_resp.exit_code == 0
    assert ask_resp.decision.requires_approval
    assert ask_resp.stdout_payload["decision"] == "ask"
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL")

    post_resp = evaluate_hook_payload(
        "antigravity",
        _antigravity_payload("run_command", {"CommandLine": "pytest"}, event="PostToolUse"),
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert post_resp.exit_code == 0
    assert post_resp.stdout_payload == {}

    stop_resp = evaluate_hook_payload(
        "antigravity",
        {"hookEventName": "Stop", "conversationId": "conv-1"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert stop_resp.exit_code == 0
    assert stop_resp.stdout_payload == {"decision": "allow"}

    start_resp = evaluate_hook_payload(
        "antigravity",
        {"hookEventName": "SessionStart", "conversationId": "conv-1"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert start_resp.exit_code == 0
    assert start_resp.stdout_payload == {}


@pytest.mark.unit
def test_claude_code_allow_and_exit_2_on_deny(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    state = tmp_path / "state"
    allow_resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-1",
            "tool_use_id": "tu-1",
            "tool_name": "Bash",
            "tool_input": {"command": "pytest -q"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allow_resp.exit_code == 0
    assert allow_resp.decision.is_allowed
    assert allow_resp.stdout_payload["continue"] is True

    deny_resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "cc-1",
            "tool_use_id": "tu-2",
            "tool_name": "Write",
            "tool_input": {"file_path": ".git/config", "content": "x"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert deny_resp.exit_code == 2
    assert deny_resp.decision.is_denied
    assert deny_resp.decision.rule_id == "HOST_PROTECTED_PATH"
    assert deny_resp.stdout_payload["continue"] is False
    assert "HOST_PROTECTED" in deny_resp.stdout_payload["stopReason"]


@pytest.mark.unit
def test_gemini_cli_before_after_and_fail_closed_ask(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state = tmp_path / "state"
    allow_resp = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool",
            "session_id": "gem-1",
            "tool_use_id": "g-1",
            "tool_name": "read_file",
            "tool_input": {"path": "README.md"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allow_resp.exit_code == 0
    assert allow_resp.stdout_payload["decision"] == "allow"

    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    ask_resp = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool",
            "session_id": "gem-1",
            "tool_use_id": "g-2",
            "tool_name": "write_file",
            "tool_input": {"path": "app.py"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ask_resp.exit_code == 0
    assert ask_resp.stdout_payload["decision"] == "ask"
    assert "Approve via Hub or 'rdk trust'." in ask_resp.stdout_payload["reason"]
    assert "auto_pilot" not in ask_resp.stdout_payload["reason"]
    deny_resp = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool",
            "session_id": "gem-1",
            "tool_use_id": "g-3",
            "tool_name": "write_file",
            "tool_input": {"path": ".git/config"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert deny_resp.exit_code == 2
    assert deny_resp.stdout_payload["decision"] == "deny"
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL")

    after_resp = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "AfterTool", "session_id": "gem-1", "tool_name": "read_file"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert after_resp.exit_code == 0
    assert after_resp.stdout_payload == {}


@pytest.mark.unit
def test_codex_allow_deny_exit_2_and_stop(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    state = tmp_path / "state"
    allow_resp = evaluate_hook_payload(
        "codex",
        {
            "hook_event_name": "PreToolUse",
            "thread_id": "codex-1",
            "call_id": "cx-1",
            "tool_name": "terminal",
            "tool_input": {"cmd": "ls"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allow_resp.exit_code == 0
    assert allow_resp.stdout_payload["decision"] == "allow"

    deny_resp = evaluate_hook_payload(
        "codex",
        {
            "hook_event_name": "PreToolUse",
            "thread_id": "codex-1",
            "call_id": "cx-2",
            "tool_name": "computer",
            "tool_input": {"action": "click"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert deny_resp.exit_code == 2
    assert deny_resp.decision.rule_id == "R6_UNREGISTERED_TOOL"
    assert deny_resp.stdout_payload["decision"] == "deny"

    stop_resp = evaluate_hook_payload(
        "codex",
        {"hook_event_name": "Stop", "thread_id": "codex-1"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert stop_resp.exit_code == 0
    assert stop_resp.stdout_payload == {}


@pytest.mark.unit
def test_cursor_shell_file_and_mcp_normalization(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    state = tmp_path / "state"
    shell_resp = evaluate_hook_payload(
        "cursor",
        {
            "hook_event_name": "beforeShellExecution",
            "conversation_id": "cur-1",
            "command": "pytest -q",
            "workspace_roots": [str(tmp_path)],
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert shell_resp.exit_code == 0
    assert shell_resp.decision.is_allowed
    assert shell_resp.stdout_payload["permission"] == "allow"

    file_deny = evaluate_hook_payload(
        "cursor",
        {
            "hook_event_name": "beforeWriteFile",
            "conversation_id": "cur-1",
            "file_path": ".git/config",
            "workspace_roots": [str(tmp_path)],
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert file_deny.decision.is_denied
    assert file_deny.decision.rule_id == "HOST_PROTECTED_PATH"
    assert file_deny.stdout_payload["permission"] == "deny"

    mcp_deny = evaluate_hook_payload(
        "cursor",
        {
            "hook_event_name": "beforeMCPExecution",
            "conversation_id": "cur-1",
            "tool_name": "unknown_mcp_plugin",
            "tool_input": {"x": 1},
            "workspace_roots": [str(tmp_path)],
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert mcp_deny.decision.is_denied
    assert mcp_deny.decision.rule_id == "R6_UNREGISTERED_TOOL"


@pytest.mark.unit
def test_opencode_tool_execute_before_and_after(tmp_path: Path) -> None:
    state = tmp_path / "state"
    allow_resp = evaluate_hook_payload(
        "opencode",
        {
            "event": "tool.execute",
            "sessionID": "oc-1",
            "callID": "oc-call-1",
            "tool": "grep",
            "args": {"path": "src"},
            "directory": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allow_resp.exit_code == 0
    assert allow_resp.stdout_payload["allow"] is True
    assert allow_resp.stdout_payload["decision"] == "allow"

    deny_resp = evaluate_hook_payload(
        "opencode",
        {
            "event": "tool.execute.before",
            "sessionID": "oc-1",
            "callID": "oc-call-2",
            "tool": "edit_file",
            "args": {"target_file": ".git/config"},
            "directory": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert deny_resp.decision.is_denied
    assert deny_resp.decision.rule_id == "HOST_PROTECTED_PATH"
    assert deny_resp.stdout_payload["allow"] is False
    assert deny_resp.stdout_payload["decision"] == "deny"

    after_resp = evaluate_hook_payload(
        "opencode",
        {"event": "tool.execute.after", "sessionID": "oc-1", "tool": "grep"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert after_resp.stdout_payload == {"allow": True}


# --- 2. Rule R6 Fail-Closed (#628) & HOST_PROTECTED Across Arg Styles ---


@pytest.mark.unit
@pytest.mark.parametrize(
    "raw_tool",
    ["computer", "browser_click", "mystery_unregistered_tool", "approve_gate", "relax_policy"],
)
def test_r6_unregistered_and_gui_tools_denied(tmp_path: Path, raw_tool: str) -> None:
    resp = evaluate_hook_payload(
        "antigravity",
        _antigravity_payload(raw_tool, {"action": "run"}, call_id=f"c-{raw_tool}", cwd=tmp_path),
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.decision.is_denied
    assert resp.decision.rule_id == "R6_UNREGISTERED_TOOL"
    assert resp.stdout_payload["decision"] == "deny"


@pytest.mark.unit
def test_map_host_tool_never_maps_unknown_to_safe_default() -> None:
    name, effect = map_host_tool("brand_new_vendor_tool")
    assert name == "brand_new_vendor_tool"
    assert effect is ToolEffect.EXEC


@pytest.mark.unit
@pytest.mark.parametrize("arg_key", ["Path", "path", "file_path", "target_file", "TargetFile"])
def test_host_protected_git_config_denied_all_arg_keys(tmp_path: Path, arg_key: str) -> None:
    resp = evaluate_hook_payload(
        "antigravity",
        _antigravity_payload(
            "write_file",
            {arg_key: ".git/config", "content": "[core]"},
            call_id=f"prot-{arg_key}",
            cwd=tmp_path,
        ),
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.decision.is_denied
    assert resp.decision.rule_id == "HOST_PROTECTED_PATH"


@pytest.mark.unit
@pytest.mark.parametrize("container_key", ["arguments", "input", "tool_input"])
def test_antigravity_alternate_arg_containers_still_deny_host_protected(
    tmp_path: Path,
    container_key: str,
) -> None:
    payload: dict[str, Any] = {
        "hookEventName": "PreToolUse",
        "conversationId": "conv-alt-args",
        "cwd": str(tmp_path),
        "toolCall": {
            "id": f"alt-tc-{container_key}",
            "name": "write_file",
            container_key: {"Path": ".git/config", "Content": "[core]\n"},
        },
    }
    resp = evaluate_hook_payload(
        "antigravity",
        payload,
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.decision.is_denied
    assert resp.decision.rule_id == "HOST_PROTECTED_PATH"

    top_level_payload: dict[str, Any] = {
        "hookEventName": "PreToolUse",
        "conversationId": "conv-alt-args",
        "cwd": str(tmp_path),
        "toolName": "write_file",
        "toolCallId": f"alt-top-{container_key}",
        container_key: {"file_path": ".git/config"},
    }
    top_resp = evaluate_hook_payload(
        "antigravity",
        top_level_payload,
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert top_resp.decision.is_denied
    assert top_resp.decision.rule_id == "HOST_PROTECTED_PATH"


@pytest.mark.unit
def test_host_protected_credential_read_denied(tmp_path: Path) -> None:
    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s-cred",
            "tool_use_id": "tu-cred",
            "tool_name": "Read",
            "tool_input": {"file_path": "~/.ssh/id_rsa"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 2
    assert resp.decision.is_denied
    assert resp.decision.rule_id == "HOST_PROTECTED_PATH"


# --- 3. Persistent Call-ID Deduplication (#627) ---


@pytest.mark.unit
def test_duplicate_call_id_invokes_broker_exactly_once(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from raildeck.governance import policy_core as policy_core_mod

    calls = 0
    real_decide = policy_core_mod.decide_core

    def spy_decide(action: Any, ctx: Any, **kwargs: Any) -> Any:
        nonlocal calls
        calls += 1
        return real_decide(action, ctx, **kwargs)

    monkeypatch.setattr(policy_core_mod, "decide_core", spy_decide)
    state = tmp_path / "state"
    payload = _antigravity_payload(
        "run_command",
        {"CommandLine": "pytest -q"},
        call_id="dup-call-42",
        session_id="sess-dup",
        cwd=tmp_path,
    )

    first = evaluate_hook_payload("antigravity", payload, workspace_root=tmp_path, state_dir=state)
    second = evaluate_hook_payload("antigravity", payload, workspace_root=tmp_path, state_dir=state)

    assert calls == 1
    assert first.deduplicated is False
    assert second.deduplicated is True
    assert first.decision == second.decision
    assert (state / "hook_dedup.sqlite3").is_file()

    # Different args with same call_id must NOT reuse stale cached decision.
    mutated = _antigravity_payload(
        "run_command",
        {"CommandLine": "rm -rf /"},
        call_id="dup-call-42",
        session_id="sess-dup",
        cwd=tmp_path,
    )
    third = evaluate_hook_payload("antigravity", mutated, workspace_root=tmp_path, state_dir=state)
    assert calls == 2
    assert third.deduplicated is False


@pytest.mark.unit
def test_dedup_store_ring_eviction_and_symlink_rejection(tmp_path: Path) -> None:
    db_path = tmp_path / "hook_dedup.sqlite3"
    store = HookDedupStore(db_path, ring_size=2)
    sample = Decision(
        outcome=DecisionOutcome.ALLOW,
        reason="ok",
        rule_id="POLICY_ALLOW",
        enforcement_tier=EnforcementTier.TIER_2_HOST_HOOK,
    )
    store.put(("s", "c1", "d1"), sample)
    store.put(("s", "c2", "d2"), sample)
    store.put(("s", "c3", "d3"), sample)

    with closing(sqlite3.connect(db_path)) as conn:
        count = conn.execute("SELECT COUNT(*) FROM hook_dedup").fetchone()[0]
    assert count == 2
    assert store.get(("s", "c1", "d1")) is None
    assert store.get(("s", "c3", "d3")) == sample

    link_path = tmp_path / "evil_link.sqlite3"
    link_path.symlink_to(db_path)
    with pytest.raises(ValueError, match="symlinked"):
        HookDedupStore(link_path).get(("s", "c3", "d3"))


# --- 4. Fail-Closed Error Handling & Live Canary ---


@pytest.mark.unit
def test_fail_closed_on_unknown_harness_and_broker_exception(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    bad_harness = evaluate_hook_payload("nonexistent-host", {"tool_name": "read_file"})
    assert bad_harness.exit_code == 2
    assert bad_harness.decision.is_denied
    assert bad_harness.decision.rule_id == "FAIL_CLOSED_ERROR"

    from raildeck.governance import policy_core as policy_core_mod

    def boom(_action: Any, _ctx: Any, **_kwargs: Any) -> Any:
        raise RuntimeError("simulated broker fault")

    monkeypatch.setattr(policy_core_mod, "decide_core", boom)
    fault = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s-err",
            "tool_name": "Read",
            "tool_input": {"file_path": "a.py"},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert fault.exit_code == 2
    assert fault.decision.is_denied
    assert fault.decision.rule_id == "FAIL_CLOSED_ERROR"
    assert fault.stdout_payload["continue"] is False


@pytest.mark.unit
def test_run_live_canary_passes_and_is_read_only_on_workspace(tmp_path: Path) -> None:
    result = run_live_canary(workspace_root=tmp_path)
    assert result["ok"] is True
    assert result["unknown_tool_denied"] is True
    assert result["host_protected_denied"] is True
    assert result["enforcement_tier"] == EnforcementTier.TIER_2_HOST_HOOK.value
    assert isinstance(result["details"], list) and len(result["details"]) == 2
    # Live canary must leave workspace_root untouched (strictly read-only for doctor --deep).
    assert list(tmp_path.iterdir()) == []


# --- 5. CLI End-to-End (Stdin/Stdout, Malformed JSON, Real Subprocess) ---


@pytest.mark.unit
def test_cli_main_malformed_json_and_non_object_fail_closed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    monkeypatch.setattr(sys, "stdin", io.StringIO("{not-valid-json"))
    code = main(["--harness", "claude-code", "--workspace", str(tmp_path)])
    out = json.loads(capsys.readouterr().out)
    assert code == 2
    assert out["continue"] is False
    assert "malformed" in out["stopReason"].lower()

    monkeypatch.setattr(sys, "stdin", io.StringIO('["array-not-object"]'))
    code2 = main(["--harness", "antigravity", "--workspace", str(tmp_path)])
    out2 = json.loads(capsys.readouterr().out)
    assert code2 == 2
    assert out2["decision"] == "deny"


@pytest.mark.unit
def test_cli_subprocess_e2e_allow_deny_and_cross_process_dedup(tmp_path: Path) -> None:
    state = tmp_path / "state"
    cmd = [
        sys.executable,
        "-m",
        "raildeck.surfaces.hooks.cli",
        "--harness",
        "antigravity",
        "--workspace",
        str(tmp_path),
        "--state-dir",
        str(state),
    ]
    allow_in = json.dumps(
        _antigravity_payload("read_file", {"Path": "README.md"}, call_id="sub-1", cwd=tmp_path)
    )
    proc1 = subprocess.run(cmd, input=allow_in, text=True, capture_output=True, check=False)
    proc2 = subprocess.run(cmd, input=allow_in, text=True, capture_output=True, check=False)
    assert proc1.returncode == 0 and proc2.returncode == 0
    out1 = json.loads(proc1.stdout)
    out2 = json.loads(proc2.stdout)
    assert out1["decision"] == "allow"
    assert out2 == out1

    with closing(sqlite3.connect(state / "hook_dedup.sqlite3")) as conn:
        rows = conn.execute("SELECT COUNT(*) FROM hook_dedup WHERE call_id = 'sub-1'").fetchone()
    assert rows == (1,)

    deny_in = json.dumps(
        _antigravity_payload("computer", {"action": "screenshot"}, call_id="sub-2", cwd=tmp_path)
    )
    proc_deny = subprocess.run(cmd, input=deny_in, text=True, capture_output=True, check=False)
    assert proc_deny.returncode == 2
    assert json.loads(proc_deny.stdout)["decision"] == "deny"
