"""Cross-harness hooks parity tests: manifests, all 6 harnesses, and Antigravity subagents."""

from __future__ import annotations

import json
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    Run,
    Task,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.hooks import (
    HARNESS_ADAPTERS,
    SUPPORTED_HOOK_HARNESSES,
    build_harness_hooks_payload,
    evaluate_hook_payload,
    format_hook_command,
    list_harness_hook_events,
)

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]


def _seed_kernel(ws: Path, *, run_id: str = "run-parity") -> Path:
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        outbox = OutboxStore(db)
        tasks = TaskStore(db, outbox=outbox)
        tasks.create_run(
            Run(
                run_id=run_id,
                workspace_root=str(ws),
                spec_digest="b" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
        tasks.create_task(
            Task(
                task_id=f"task-{run_id}",
                run_id=run_id,
                stage="07-code",
                role=AgentRole.BUILDER,
                title="Verify cross-harness hooks parity",
                budget_ceiling=BudgetCeiling(),
            )
        )
    return db_path


def _read_hook_outbox(db_path: Path) -> list[tuple[str, dict[str, Any]]]:
    with closing(sqlite3.connect(str(db_path))) as conn:
        rows = conn.execute(
            "SELECT event_type, payload_json FROM outbox "
            "WHERE event_type LIKE 'hook.%' ORDER BY seq ASC"
        ).fetchall()
    return [(str(et), json.loads(str(pj))) for et, pj in rows]


# --- 1. Single-Source Manifests Contract & Plugin Bundle Parity ---


def test_manifests_contract_command_quoting_and_native_schemas() -> None:
    expected_harnesses = frozenset({"antigravity", "claude-code", "cursor", "gemini-cli", "codex"})
    assert expected_harnesses == SUPPORTED_HOOK_HARNESSES
    assert format_hook_command("claude-code") == "rdk-hook --harness claude-code"
    assert (
        format_hook_command("antigravity", "/Users/dev/OneDrive-F5,Inc./.venv/bin/rdk-hook")
        == '"/Users/dev/OneDrive-F5,Inc./.venv/bin/rdk-hook" --harness antigravity'
    )
    assert (
        format_hook_command("codex", r"C:\Program Files\Raildeck\rdk-hook.exe")
        == r'"C:\Program Files\Raildeck\rdk-hook.exe" --harness codex'
    )

    with pytest.raises(ValueError, match="Unsupported hook manifest harness"):
        format_hook_command("unknown-harness")
    with pytest.raises(ValueError, match="non-empty"):
        format_hook_command("codex", "   ")
    with pytest.raises(ValueError, match="timeout"):
        build_harness_hooks_payload("codex", timeout=0)

    expected_counts = {
        "antigravity": 6,
        "claude-code": 12,
        "cursor": 12,
        "gemini-cli": 8,
        "codex": 10,
    }
    for harness, count in expected_counts.items():
        events = list_harness_hook_events(harness)
        assert len(events) == count, harness

    # Antigravity flat vs grouped schema
    ag = build_harness_hooks_payload("antigravity")["raildeck-policy-gate"]
    assert tuple(ag) == list_harness_hook_events("antigravity")
    for flat in ("SessionStart", "PreInvocation", "PostInvocation", "Stop"):
        assert "matcher" not in ag[flat][0]
        assert ag[flat][0]["command"] == "rdk-hook --harness antigravity"
    for grouped in ("PreToolUse", "PostToolUse"):
        assert ag[grouped][0]["matcher"] == "*"
        assert ag[grouped][0]["hooks"][0]["command"] == "rdk-hook --harness antigravity"

    # Cursor version=1 + 12 native events
    cur = build_harness_hooks_payload("cursor")
    assert cur["version"] == 1
    assert tuple(cur["hooks"]) == list_harness_hook_events("cursor")
    for ev_entries in cur["hooks"].values():
        assert ev_entries == [{"command": "rdk-hook --harness cursor"}]

    # Gemini CLI 8 events with matcher only on BeforeTool / AfterTool
    gem = build_harness_hooks_payload("gemini-cli")["hooks"]
    assert tuple(gem) == list_harness_hook_events("gemini-cli")
    assert gem["BeforeTool"][0]["matcher"] == "*" and gem["AfterTool"][0]["matcher"] == "*"
    for unmatched in (
        "SessionStart", "BeforeAgent", "PreCompress", "Notification", "AfterAgent", "SessionEnd"
    ):
        assert "matcher" not in gem[unmatched][0]

    # Codex 10 events with matcher on PreToolUse / PermissionRequest / PostToolUse
    cx = build_harness_hooks_payload("codex")["hooks"]
    assert tuple(cx) == list_harness_hook_events("codex")
    for matched in ("PreToolUse", "PermissionRequest", "PostToolUse"):
        assert cx[matched][0]["matcher"] == "*"
    for unmatched in (
        "SessionStart", "UserPromptSubmit", "PreCompact",
        "SubagentStart", "SubagentStop", "Stop", "SessionEnd",
    ):
        assert "matcher" not in cx[unmatched][0]

    # Ensure returned dicts are independent copies (mutating one does not corrupt another).
    cx["SessionStart"][0]["hooks"][0]["timeout"] = 999
    assert cx["Stop"][0]["hooks"][0]["timeout"] == 15


def test_generated_plugin_bundles_match_single_source_manifests() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/generate_skills.py"), "--check"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr

    plugin_map = (
        ("antigravity", "plugins/antigravity/hooks.json"),
        ("claude-code", "plugins/claude-plugin/hooks/hooks.json"),
        ("cursor", "plugins/cursor-plugin/hooks.json"),
        ("gemini-cli", "plugins/gemini-cli/hooks/hooks.json"),
        ("codex", "plugins/codex-plugin/hooks.json"),
    )
    for harness, rel_path in plugin_map:
        on_disk = json.loads((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        assert on_disk == build_harness_hooks_payload(harness), rel_path

    codex_manifest = json.loads(
        (REPO_ROOT / "plugins/codex-plugin/.codex-plugin/plugin.json").read_text(encoding="utf-8")
    )
    assert codex_manifest["hooks"] == "./hooks.json"


# --- 2. Gemini CLI All 8 Native Events ---


def test_gemini_cli_all_8_native_events_and_error_promotion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_HOOK_ENFORCE_STOP_GATE", raising=False)
    db_path = _seed_kernel(tmp_path, run_id="run-gem")
    state = tmp_path / "state"
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAt\n-----END RSA PRIVATE KEY-----"

    # 1. SessionStart -> context injection
    s_resp = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "SessionStart", "session_id": "run-gem", "cwd": str(tmp_path)},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert s_resp.exit_code == 0 and "run=run-gem" in s_resp.stdout_payload["additionalContext"]

    # 2. BeforeAgent -> user_prompt_submit (clean + PEM block)
    ba_ok = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "BeforeAgent", "session_id": "run-gem", "prompt": "List tests"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ba_ok.exit_code == 0 and ba_ok.decision.is_allowed

    ba_deny = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "BeforeAgent", "session_id": "run-gem", "prompt": f"key: {pem}"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ba_deny.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert ba_deny.stdout_payload["decision"] == "deny"

    # 3. BeforeTool -> allow safe read, deny .git/config, deny unknown computer
    bt_ok = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool", "session_id": "run-gem", "tool_use_id": "g-ok",
            "tool_name": "read_file", "tool_input": {"path": "README.md"}, "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert bt_ok.exit_code == 0 and bt_ok.stdout_payload["decision"] == "allow"

    bt_deny = evaluate_hook_payload(
        "gemini-cli",
        {
            "hook_event_name": "BeforeTool", "session_id": "run-gem", "tool_use_id": "g-deny",
            "tool_name": "write_file", "tool_input": {"path": ".git/config"}, "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert bt_deny.decision.rule_id == "HOST_PROTECTED_PATH"
    assert bt_deny.stdout_payload["decision"] == "deny"

    # 4. AfterTool (ok + error -> post_tool_failure + is_error -> post_tool_failure)
    for payload in (
        {"hook_event_name": "AfterTool", "session_id": "run-gem", "tool_name": "read_file"},
        {
            "hook_event_name": "AfterTool", "session_id": "run-gem",
            "tool_name": "run_shell_command", "error": "exit status 1",
        },
        {
            "hook_event_name": "AfterTool", "session_id": "run-gem",
            "tool_name": "run_shell_command", "is_error": True,
        },
    ):
        resp = evaluate_hook_payload(
            "gemini-cli", payload, workspace_root=tmp_path, state_dir=state
        )
        assert resp.exit_code == 0

    # 5. PreCompress -> pre_compact + compact_handoff.json
    pc = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "PreCompress", "session_id": "run-gem", "trigger": "auto"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert pc.exit_code == 0
    handoff = json.loads(
        (tmp_path / ".raildeck/state/compact_handoff.json").read_text(encoding="utf-8")
    )
    assert handoff["harness"] == "gemini-cli" and handoff["session_id"] == "run-gem"

    # 6. Notification
    notif = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "Notification", "session_id": "run-gem", "message": "Idle"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert notif.exit_code == 0

    # 7. AfterAgent -> stop (allow + enforce stop gate + loop guard)
    aa_ok = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "AfterAgent", "session_id": "run-gem"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert aa_ok.exit_code == 0 and aa_ok.decision.is_allowed

    monkeypatch.setenv("RDK_HOOK_ENFORCE_STOP_GATE", "1")
    aa_blk = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "AfterAgent", "session_id": "run-gem"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert aa_blk.decision.rule_id == "STOP_GATE_INCOMPLETE_TASKS"
    assert aa_blk.stdout_payload["decision"] == "deny"

    aa_guard = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "AfterAgent", "session_id": "run-gem", "stop_hook_active": True},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert aa_guard.exit_code == 0 and aa_guard.decision.is_allowed
    monkeypatch.delenv("RDK_HOOK_ENFORCE_STOP_GATE")

    # 8. SessionEnd
    se = evaluate_hook_payload(
        "gemini-cli",
        {"hook_event_name": "SessionEnd", "session_id": "run-gem", "reason": "exit"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert se.exit_code == 0

    events = _read_hook_outbox(db_path)
    event_types = [et for et, _ in events]
    assert {
        "hook.session_start", "hook.user_prompt", "hook.pre_tool_denied", "hook.post_tool",
        "hook.post_tool_failure", "hook.pre_compact", "hook.notification", "hook.stop",
        "hook.session_end",
    } <= set(event_types)
    assert event_types.count("hook.post_tool_failure") == 2
    assert pem not in json.dumps(events)


# --- 3. Cursor All 12 Native Events ---


def test_cursor_all_12_native_events_and_failure_promotion(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    db_path = _seed_kernel(tmp_path, run_id="run-cur")
    state = tmp_path / "state"
    ws = [str(tmp_path)]

    lifecycle_payloads: list[dict[str, Any]] = [
        {"hook_event_name": "sessionStart", "conversation_id": "run-cur", "workspace_roots": ws},
        {
            "hook_event_name": "beforeSubmitPrompt", "conversation_id": "run-cur",
            "prompt": "Run unit tests", "workspace_roots": ws,
        },
        {
            "hook_event_name": "beforeShellExecution", "conversation_id": "run-cur",
            "command": "pytest -q", "workspace_roots": ws,
        },
        {
            "hook_event_name": "beforeMCPExecution", "conversation_id": "run-cur",
            "tool_name": "read_file", "tool_input": {"path": "README.md"}, "workspace_roots": ws,
        },
        {
            "hook_event_name": "beforeReadFile", "conversation_id": "run-cur",
            "file_path": "src/app.py", "workspace_roots": ws,
        },
        {
            "hook_event_name": "afterFileEdit", "conversation_id": "run-cur",
            "file_path": "src/app.py", "workspace_roots": ws,
        },
        {
            "hook_event_name": "afterShellExecution", "conversation_id": "run-cur",
            "command": "pytest -q", "workspace_roots": ws,
        },
        {
            "hook_event_name": "afterMCPExecution", "conversation_id": "run-cur",
            "tool_name": "read_file", "workspace_roots": ws,
        },
        {
            "hook_event_name": "afterShellExecution", "conversation_id": "run-cur",
            "command": "false", "error": "Command failed with exit 1", "workspace_roots": ws,
        },
        {
            "hook_event_name": "afterMCPExecution", "conversation_id": "run-cur",
            "tool_name": "read_file", "error": "MCP transport closed", "workspace_roots": ws,
        },
        {
            "hook_event_name": "afterFileEdit", "conversation_id": "run-cur",
            "file_path": "src/app.py", "error": "disk full", "workspace_roots": ws,
        },
        {
            "hook_event_name": "subagentStart", "conversation_id": "run-cur",
            "agent_id": "cur-sub-1", "agent_type": "reviewer", "workspace_roots": ws,
        },
        {
            "hook_event_name": "subagentStop", "conversation_id": "run-cur",
            "agent_id": "cur-sub-1", "status": "completed", "workspace_roots": ws,
        },
        {"hook_event_name": "stop", "conversation_id": "run-cur", "workspace_roots": ws},
        {"hook_event_name": "sessionEnd", "conversation_id": "run-cur", "workspace_roots": ws},
    ]
    for payload in lifecycle_payloads:
        resp = evaluate_hook_payload("cursor", payload, workspace_root=tmp_path, state_dir=state)
        assert resp.exit_code == 0, (payload["hook_event_name"], resp)

    # Verify malicious shell & read are still denied
    bad_shell = evaluate_hook_payload(
        "cursor",
        {
            "hook_event_name": "beforeShellExecution", "conversation_id": "run-cur",
            "command": "cat .env", "workspace_roots": ws,
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert bad_shell.decision.rule_id == "HOST_PROTECTED_PATH"
    assert bad_shell.stdout_payload["permission"] == "deny"

    events = _read_hook_outbox(db_path)
    event_types = [et for et, _ in events]
    assert {
        "hook.session_start", "hook.user_prompt", "hook.post_tool", "hook.post_tool_failure",
        "hook.subagent_start", "hook.subagent_stop", "hook.stop", "hook.session_end",
        "hook.pre_tool_denied",
    } <= set(event_types)
    assert event_types.count("hook.post_tool_failure") == 3


# --- 4. Codex All 10 Native Events & Claude/Codex hookSpecificOutput ---


def test_codex_all_10_native_events_and_hook_specific_output(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = _seed_kernel(tmp_path, run_id="run-cx")
    state = tmp_path / "state"

    # 1. SessionStart returns hookSpecificOutput.additionalContext
    start = evaluate_hook_payload(
        "codex",
        {"hook_event_name": "SessionStart", "thread_id": "run-cx", "cwd": str(tmp_path)},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert start.exit_code == 0
    assert start.stdout_payload["continue"] is True
    assert "run=run-cx" in start.stdout_payload["additionalContext"]
    assert start.stdout_payload["hookSpecificOutput"]["hookEventName"] == "SessionStart"
    assert "run=run-cx" in start.stdout_payload["hookSpecificOutput"]["additionalContext"]

    # 2. PreToolUse ALLOW, ASK, and DENY emit Claude/Codex-compatible hookSpecificOutput
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    allow = evaluate_hook_payload(
        "codex",
        {
            "hook_event_name": "PreToolUse", "thread_id": "run-cx", "call_id": "cx-allow",
            "tool_name": "read_file", "tool_input": {"path": "README.md"}, "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert allow.exit_code == 0 and allow.stdout_payload["decision"] == "allow"
    assert allow.stdout_payload["continue"] is True
    assert allow.stdout_payload["hookSpecificOutput"]["permissionDecision"] == "allow"
    assert "tier_2_host_hook" in allow.stdout_payload["hookSpecificOutput"][
        "permissionDecisionReason"
    ]

    ask = evaluate_hook_payload(
        "codex",
        {
            "hook_event_name": "PreToolUse", "thread_id": "run-cx", "call_id": "cx-ask",
            "tool_name": "write_file", "tool_input": {"path": "src/a.py"}, "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ask.exit_code == 0 and ask.decision.outcome is DecisionOutcome.ASK
    assert ask.stdout_payload["hookSpecificOutput"]["permissionDecision"] == "ask"

    deny = evaluate_hook_payload(
        "codex",
        {
            "hook_event_name": "PreToolUse", "thread_id": "run-cx", "call_id": "cx-deny",
            "tool_name": "write_file", "tool_input": {"path": ".git/config"}, "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert deny.exit_code == 2 and deny.decision.rule_id == "HOST_PROTECTED_PATH"
    assert deny.stdout_payload["continue"] is False
    assert deny.stdout_payload["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "HOST_PROTECTED" in deny.stdout_payload["hookSpecificOutput"]["permissionDecisionReason"]

    # Remaining 8 Codex lifecycle events
    for payload in (
        {"hook_event_name": "UserPromptSubmit", "thread_id": "run-cx", "prompt": "Check tests"},
        {"hook_event_name": "PermissionRequest", "thread_id": "run-cx", "tool_name": "terminal"},
        {"hook_event_name": "PostToolUse", "thread_id": "run-cx", "tool_name": "read_file"},
        {"hook_event_name": "PreCompact", "thread_id": "run-cx", "trigger": "auto"},
        {"hook_event_name": "SubagentStart", "thread_id": "run-cx", "agent_id": "cx-sub"},
        {"hook_event_name": "SubagentStop", "thread_id": "run-cx", "agent_id": "cx-sub"},
        {"hook_event_name": "Stop", "thread_id": "run-cx"},
        {"hook_event_name": "SessionEnd", "thread_id": "run-cx", "reason": "done"},
    ):
        resp = evaluate_hook_payload("codex", payload, workspace_root=tmp_path, state_dir=state)
        assert resp.exit_code == 0, payload["hook_event_name"]

    events = _read_hook_outbox(db_path)
    assert {
        "hook.session_start", "hook.user_prompt", "hook.pre_tool_approval", "hook.pre_tool_denied",
        "hook.permission_request", "hook.post_tool", "hook.pre_compact", "hook.subagent_start",
        "hook.subagent_stop", "hook.stop", "hook.session_end",
    } <= {et for et, _ in events}


# --- 5. Antigravity Synthesized Subagent Telemetry ---


def test_antigravity_synthesized_subagent_telemetry_and_no_db_creation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # A. Workspace WITHOUT .raildeck/kernel.sqlite3 MUST stay 100% untouched.
    clean_ws = tmp_path / "non-raildeck"
    clean_ws.mkdir()
    clean_state = tmp_path / "state-clean"
    for ev, tool, args in (
        ("PreToolUse", "invoke_subagent", {"Name": "verifier", "Task": "check"}),
        ("PostToolUse", "invoke_subagent", {"Name": "verifier", "Task": "check"}),
        ("PreToolUse", "swarm", {"action": "add", "name": "worker-1", "brief": "build"}),
        ("PostToolUse", "swarm", {"action": "add", "name": "worker-1", "brief": "build"}),
    ):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": ev, "conversationId": "ag-clean", "cwd": str(clean_ws),
                "toolCall": {"id": f"c-{ev}-{tool}", "name": tool, "args": args},
            },
            workspace_root=clean_ws,
            state_dir=clean_state,
        )
        assert resp.exit_code == 0
    assert list(clean_ws.iterdir()) == []

    # B. Workspace WITH existing .raildeck/kernel.sqlite3 emits redacted subagent lifecycle events
    #    once subagent spawning is allowed (auto_pilot or approved_digest).
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    ws = tmp_path / "raildeck-ws"
    ws.mkdir()
    db_path = _seed_kernel(ws, run_id="run-ag-sub")
    state = tmp_path / "state-ag"
    secret = "sk-proj-1234567890abcdefghijklmnop"

    # 1. invoke_subagent PreToolUse (allowed) + PostToolUse (success)
    r_pre = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse", "conversationId": "run-ag-sub", "cwd": str(ws),
            "toolCall": {
                "id": "ag-sub-1", "name": "invoke_subagent",
                "args": {"Name": f"auditor-{secret}", "Task": "review"},
            },
        },
        workspace_root=ws,
        state_dir=state,
    )
    assert r_pre.exit_code == 0 and r_pre.decision.is_allowed

    r_post = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PostToolUse", "conversationId": "run-ag-sub", "cwd": str(ws),
            "toolCall": {"id": "ag-sub-1", "name": "invoke_subagent", "args": {"Name": "auditor"}},
        },
        workspace_root=ws,
        state_dir=state,
    )
    assert r_post.exit_code == 0

    # 2. swarm(action="add") PreToolUse + PostToolUse (success) + PostToolUse (error)
    for ev, cid, extra in (
        ("PreToolUse", "ag-sw-1", {}),
        ("PostToolUse", "ag-sw-1", {}),
        ("PostToolUse", "ag-sw-err", {"error": f"spawn failed {secret}"}),
    ):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": ev, "conversationId": "run-ag-sub", "cwd": str(ws), **extra,
                "toolCall": {
                    "id": cid, "name": "swarm",
                    "args": {"action": "add", "name": "hooks-worker"},
                },
            },
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 0

    # 3. swarm(action="status") MUST NOT emit subagent_start or subagent_stop
    for ev in ("PreToolUse", "PostToolUse"):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": ev, "conversationId": "run-ag-sub", "cwd": str(ws),
                "toolCall": {"id": f"st-{ev}", "name": "swarm", "args": {"action": "status"}},
            },
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 0

    events = _read_hook_outbox(db_path)
    starts = [p for et, p in events if et == "hook.subagent_start"]
    stops = [p for et, p in events if et == "hook.subagent_stop"]
    failures = [p for et, p in events if et == "hook.post_tool_failure"]
    assert len(starts) == 2 and all(p["synthesized"] is True for p in starts)
    assert len(stops) == 2 and all(p["synthesized"] is True for p in stops)
    assert len(failures) == 1 and failures[0]["call_id"] == "ag-sw-err"
    assert secret not in json.dumps(events)


# --- 6. All-6-Harness Adapter Matrix Smoke ---


@pytest.mark.parametrize("harness", sorted(HARNESS_ADAPTERS))
def test_all_6_harnesses_enforce_r6_and_host_protected(tmp_path: Path, harness: str) -> None:
    state = tmp_path / f"st-{harness}"
    if harness == "antigravity":
        safe = {"hookEventName": "PreToolUse", "conversationId": "m", "cwd": str(tmp_path),
                "toolCall": {"id": "1", "name": "read_file", "args": {"Path": "README.md"}}}
        bad = {"hookEventName": "PreToolUse", "conversationId": "m", "cwd": str(tmp_path),
               "toolCall": {"id": "2", "name": "computer", "args": {}}}
        prot = {"hookEventName": "PreToolUse", "conversationId": "m", "cwd": str(tmp_path),
                "toolCall": {"id": "3", "name": "write_file", "args": {"Path": ".git/config"}}}
    elif harness == "cursor":
        ws = [str(tmp_path)]
        safe = {"hook_event_name": "beforeReadFile", "conversation_id": "m",
                "file_path": "README.md", "workspace_roots": ws}
        bad = {"hook_event_name": "beforeMCPExecution", "conversation_id": "m",
               "tool_name": "computer", "tool_input": {}, "workspace_roots": ws}
        prot = {"hook_event_name": "beforeMCPExecution", "conversation_id": "m",
                "tool_name": "write_file", "tool_input": {"path": ".git/config"},
                "workspace_roots": ws}
    elif harness == "opencode":
        safe = {"event": "tool.execute.before", "sessionID": "m", "callID": "1",
                "tool": "read_file", "args": {"path": "README.md"}, "directory": str(tmp_path)}
        bad = {"event": "tool.execute.before", "sessionID": "m", "callID": "2",
               "tool": "computer", "args": {}, "directory": str(tmp_path)}
        prot = {"event": "tool.execute.before", "sessionID": "m", "callID": "3",
                "tool": "write_file", "args": {"path": ".git/config"}, "directory": str(tmp_path)}
    else:
        ev = "BeforeTool" if harness == "gemini-cli" else "PreToolUse"
        safe = {"hook_event_name": ev, "session_id": "m", "tool_use_id": "1",
                "tool_name": "read_file", "tool_input": {"path": "README.md"}, "cwd": str(tmp_path)}
        bad = {"hook_event_name": ev, "session_id": "m", "tool_use_id": "2",
               "tool_name": "computer", "tool_input": {}, "cwd": str(tmp_path)}
        prot = {"hook_event_name": ev, "session_id": "m", "tool_use_id": "3",
                "tool_name": "write_file", "tool_input": {"path": ".git/config"},
                "cwd": str(tmp_path)}

    safe_resp = evaluate_hook_payload(harness, safe, workspace_root=tmp_path, state_dir=state)
    assert safe_resp.decision.is_allowed
    assert evaluate_hook_payload(
        harness, bad, workspace_root=tmp_path, state_dir=state
    ).decision.rule_id == "R6_UNREGISTERED_TOOL"
    assert evaluate_hook_payload(
        harness, prot, workspace_root=tmp_path, state_dir=state
    ).decision.rule_id == "HOST_PROTECTED_PATH"
