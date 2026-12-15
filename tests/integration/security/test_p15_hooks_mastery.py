"""Phase 15 W5A: 12-event Hooks Mastery & live Antigravity Bug A/B regression tests."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    DecisionOutcome,
    InboxMessage,
    Run,
    Task,
    TaskState,
    ToolEffect,
)
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.surfaces.hooks import (
    evaluate_hook_payload,
    map_host_tool,
    run_live_canary,
)

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]


def _seed_kernel_workspace(ws: Path, *, with_active_run: bool = True) -> Path:
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    with KernelDatabase(db_path) as db:
        if with_active_run:
            outbox = OutboxStore(db)
            tasks = TaskStore(db, outbox=outbox)
            inbox = InboxStore(db, outbox=outbox)
            tasks.create_run(
                Run(
                    run_id="run-w5a",
                    workspace_root=str(ws),
                    spec_digest="a" * 64,
                    stage="07-code",
                    autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                    budget_ceiling=BudgetCeiling(),
                )
            )
            tasks.create_task(
                Task(
                    task_id="task-w5a-1",
                    run_id="run-w5a",
                    stage="07-code",
                    role=AgentRole.BUILDER,
                    title="Implement 12-event hooks mastery",
                    budget_ceiling=BudgetCeiling(),
                )
            )
            inbox.send(
                InboxMessage(
                    message_id="msg-w5a-1",
                    run_id="run-w5a",
                    sender="agent:builder",
                    recipient="human:operator",
                    direction="agent_to_manager",
                    kind="escalation",
                    body="Please approve release gate",
                )
            )
    return db_path


def _read_outbox(db_path: Path) -> list[tuple[str, dict[str, Any]]]:
    with closing(sqlite3.connect(str(db_path))) as conn:
        rows = conn.execute(
            "SELECT event_type, payload_json FROM outbox WHERE event_type LIKE 'hook.%' "
            "ORDER BY seq ASC"
        ).fetchall()
    return [(str(et), json.loads(str(pj))) for et, pj in rows]


# --- 1. Live Antigravity Bug A: Coordination & Read-Only Tools + Closed-World R6 ---


@pytest.mark.parametrize(
    "tool_name",
    [
        "read_board", "swarm_wait", "update_steps", "update_focus",
        "ask_question", "list_plugin_accounts", "search_marketplace",
        "list_resources", "read_resource", "read_terminal", "list_dir", "find_by_name",
        "grep_search", "view_file", "view_file_outline", "view_code_item", "command_status",
    ],
)
def test_bug_a_antigravity_coordination_and_read_tools_allowed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-a-ag",
            "workspacePaths": [str(tmp_path)],
            "cwd": str(tmp_path),
            "toolCall": {"id": f"ag-{tool_name}", "name": tool_name, "args": {}},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 0
    assert resp.decision.is_allowed, f"{tool_name} denied: {resp.decision}"
    assert resp.stdout_payload["decision"] == "allow"


@pytest.mark.parametrize(
    "tool_name",
    [
        "TodoRead", "TaskList", "TaskGet", "AskUserQuestion", "NotebookRead",
        "EnterPlanMode", "ExitPlanMode", "Skill",
    ],
)
def test_bug_a_claude_cursor_codex_coordination_tools_allowed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
) -> None:
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)
    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "bug-a-cc",
            "tool_use_id": f"cc-{tool_name}",
            "tool_name": tool_name,
            "tool_input": {},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 0
    assert resp.decision.is_allowed, f"{tool_name} denied: {resp.decision}"


def test_bug_a_r6_closed_world_and_extra_tools_opt_in(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Mutating tools still map to exec/write and require approval in default supervised_writes.
    assert map_host_tool("run_command") == ("exec", ToolEffect.EXEC)
    assert map_host_tool("send_command_input") == ("exec", ToolEffect.EXEC)
    assert map_host_tool("write_file") == ("write", ToolEffect.WRITE)
    assert map_host_tool("edit_file") == ("write", ToolEffect.WRITE)

    monkeypatch.delenv("RDK_HOOK_EXTRA_TOOLS", raising=False)
    for blocked in ("computer", "computer_use", "browser_click", "mystery_tool_xyz"):
        resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "bug-a-r6",
                "cwd": str(tmp_path),
                "toolCall": {"id": f"b-{blocked}", "name": blocked, "args": {}},
            },
            workspace_root=tmp_path,
            state_dir=tmp_path / "state",
        )
        assert resp.exit_code == 2
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "R6_UNREGISTERED_TOOL"
        assert resp.stdout_payload["decision"] == "deny"

    # Opt-in RDK_HOOK_EXTRA_TOOLS registers listed tools at EXEC risk (never READ or GUI).
    monkeypatch.setenv("RDK_HOOK_EXTRA_TOOLS", "custom_readonly_mcp,computer,browser_open")
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "read_only_recon")
    ro_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-a-extra-ro",
            "cwd": str(tmp_path),
            "toolCall": {"id": "extra-ro-1", "name": "custom_readonly_mcp", "args": {}},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert ro_resp.exit_code == 2
    assert ro_resp.decision.is_denied
    assert ro_resp.decision.rule_id != "R6_UNREGISTERED_TOOL"

    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    ask_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-a-extra",
            "cwd": str(tmp_path),
            "toolCall": {"id": "extra-1", "name": "custom_readonly_mcp", "args": {}},
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert ask_resp.decision.outcome is DecisionOutcome.ASK
    assert ask_resp.decision.rule_id != "R6_UNREGISTERED_TOOL"

    for still_blocked in ("computer", "browser_open"):
        deny_resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "bug-a-extra",
                "cwd": str(tmp_path),
                "toolCall": {"id": f"still-{still_blocked}", "name": still_blocked, "args": {}},
            },
            workspace_root=tmp_path,
            state_dir=tmp_path / "state",
        )
        assert deny_resp.exit_code == 2
        assert deny_resp.decision.rule_id == "R6_UNREGISTERED_TOOL"


# --- 2. Live Antigravity Bug B: Plugin CWD vs Workspace Root & Output Contracts ---


def test_bug_b_plugin_root_resolves_real_project_workspace_and_blocks_escapes(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugin_dir = tmp_path / ".gemini" / "antigravity" / "plugins" / "raildeck"
    plugin_dir.mkdir(parents=True)
    real_repo = tmp_path / "my-project"
    real_repo.mkdir()
    (real_repo / ".git").mkdir()
    target_py = real_repo / "src" / "app.py"
    target_py.parent.mkdir()
    target_py.write_text("print('ok')\n", encoding="utf-8")

    non_project = tmp_path / "scratch-no-markers"
    non_project.mkdir()
    (non_project / "notes.txt").write_text("x\n", encoding="utf-8")

    monkeypatch.chdir(plugin_dir)
    monkeypatch.setenv("PLUGIN_ROOT", str(plugin_dir))
    monkeypatch.delenv("RDK_WORKSPACE_ROOT", raising=False)
    state = tmp_path / "state"

    # Real workspace passed via workspacePaths[0] succeeds cleanly!
    ok_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-b-1",
            "workspacePaths": [str(real_repo)],
            "cwd": str(real_repo),
            "toolCall": {"id": "b-read-1", "name": "read_file", "args": {"Path": str(target_py)}},
        },
        workspace_root=None,
        state_dir=state,
    )
    assert ok_resp.exit_code == 0
    assert ok_resp.decision.is_allowed

    # workspaceUris with file:// prefix also resolves cleanly.
    uri_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-b-uri",
            "workspaceUris": [real_repo.as_uri()],
            "toolCall": {"id": "b-read-uri", "name": "read_file", "args": {"Path": str(target_py)}},
        },
        workspace_root=None,
        state_dir=state,
    )
    assert uri_resp.exit_code == 0
    assert uri_resp.decision.is_allowed

    # HOST_PROTECTED inside resolved workspace is still hard-denied with exit_code=2.
    git_deny = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-b-1",
            "workspacePaths": [str(real_repo)],
            "toolCall": {
                "id": "b-git-1",
                "name": "write_file",
                "args": {"Path": ".git/config", "Content": "[core]\n"},
            },
        },
        workspace_root=None,
        state_dir=state,
    )
    assert git_deny.exit_code == 2
    assert git_deny.decision.rule_id == "HOST_PROTECTED_PATH"

    # Forbidden roots (/etc, /, home, ~/.ssh) and non-project dirs MUST be rejected!
    for bad_ws, read_target in (
        ("/etc", "/etc/hosts"),
        ("/", "/etc/hosts"),
        (str(Path.home()), str(Path.home() / "secret.txt")),
        (str(non_project), str(non_project / "notes.txt")),
    ):
        bad_resp = evaluate_hook_payload(
            "antigravity",
            {
                "hookEventName": "PreToolUse",
                "conversationId": "bug-b-evil",
                "workspacePaths": [bad_ws],
                "toolCall": {"id": f"evil-{abs(hash(bad_ws))}", "name": "read_file",
                             "args": {"Path": read_target}},
            },
            workspace_root=None,
            state_dir=state,
        )
        assert bad_resp.exit_code == 2
        assert bad_resp.decision.is_denied

    # RDK_WORKSPACE_ROOT pins workspace even when PLUGIN_ROOT is set.
    monkeypatch.setenv("RDK_WORKSPACE_ROOT", str(plugin_dir))
    pinned_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-b-pin",
            "workspacePaths": [str(real_repo)],
            "toolCall": {"id": "b-pin-1", "name": "read_file", "args": {"Path": str(target_py)}},
        },
        workspace_root=None,
        state_dir=state,
    )
    assert pinned_resp.exit_code == 2
    assert pinned_resp.decision.rule_id == "PATH_OUT_OF_SCOPE"


def test_bug_b_multi_repo_parent_workspace_resolves_under_plugin_root(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    plugin_dir = tmp_path / ".gemini" / "antigravity" / "plugins" / "raildeck"
    plugin_dir.mkdir(parents=True)
    parent_ws = tmp_path / "sh-sdlc"
    subrepo = parent_ws / "raildeck"
    (subrepo / ".git").mkdir(parents=True)
    sub_file = subrepo / "src" / "main.py"
    sub_file.parent.mkdir(parents=True)
    sub_file.write_text("x = 1\n", encoding="utf-8")

    # Non-project container with only a symlinked child must still fail closed.
    fake_parent = tmp_path / "evil-container"
    fake_parent.mkdir()
    (fake_parent / "empty_subdir").mkdir()
    (fake_parent / "linked_repo").symlink_to(subrepo)
    (fake_parent / "secret.txt").write_text("nope\n", encoding="utf-8")

    monkeypatch.chdir(plugin_dir)
    monkeypatch.setenv("PLUGIN_ROOT", str(plugin_dir))
    monkeypatch.delenv("RDK_WORKSPACE_ROOT", raising=False)
    state = tmp_path / "state"

    ok_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-b-multi",
            "workspacePaths": [str(parent_ws)],
            "cwd": str(parent_ws),
            "toolCall": {
                "id": "multi-read-1",
                "name": "read_file",
                "args": {"Path": str(sub_file)},
            },
        },
        workspace_root=None,
        state_dir=state,
    )
    assert ok_resp.exit_code == 0
    assert ok_resp.decision.is_allowed

    deny_resp = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "bug-b-multi",
            "workspacePaths": [str(fake_parent)],
            "cwd": str(fake_parent),
            "toolCall": {
                "id": "multi-evil-1",
                "name": "read_file",
                "args": {"Path": str(fake_parent / "secret.txt")},
            },
        },
        workspace_root=None,
        state_dir=state,
    )
    assert deny_resp.exit_code == 2
    assert deny_resp.decision.is_denied
    assert deny_resp.decision.rule_id == "PATH_OUT_OF_SCOPE"


def test_bug_b_antigravity_and_claude_require_approval_output_contracts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")
    state = tmp_path / "state"

    ag_ask = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreToolUse",
            "conversationId": "ask-ag",
            "cwd": str(tmp_path),
            "toolCall": {"id": "ask-1", "name": "write_file", "args": {"Path": "a.py"}},
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_ask.exit_code == 0
    assert ag_ask.decision.outcome is DecisionOutcome.ASK
    assert ag_ask.stdout_payload["decision"] == "ask"

    cc_ask = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "ask-cc",
            "tool_use_id": "ask-2",
            "tool_name": "Write",
            "tool_input": {"file_path": "a.py"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_ask.exit_code == 0
    assert cc_ask.stdout_payload["hookSpecificOutput"]["permissionDecision"] == "ask"


# --- 3. All 12 Disler Lifecycle Hooks, Redacted Outbox, Compact Handoff & Stop Loop Guard ---


def test_lifecycle_session_prompt_pretool_and_posttool_redaction(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_HOOK_BLOCK_PROMPT_SECRETS", raising=False)
    db_path = _seed_kernel_workspace(tmp_path, with_active_run=True)
    state = tmp_path / "state"

    # 1. SessionStart -> context injection for Claude Code & Antigravity
    cc_start = evaluate_hook_payload(
        "claude-code",
        {"hook_event_name": "SessionStart", "session_id": "run-w5a", "cwd": str(tmp_path)},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_start.exit_code == 0
    assert "run=run-w5a" in cc_start.stdout_payload["hookSpecificOutput"]["additionalContext"]

    ag_start = evaluate_hook_payload(
        "antigravity",
        {"hookEventName": "SessionStart", "conversationId": "run-w5a", "cwd": str(tmp_path)},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_start.exit_code == 0
    ag_msg = ag_start.stdout_payload["injectSteps"][0]["systemMessage"]["systemMessage"]
    assert "run=run-w5a" in ag_msg

    # 2. UserPromptSubmit (clean + PEM secret block + Antigravity PreInvocation block)
    clean_prompt = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "run-w5a",
            "prompt": "Fix the unit tests for hooks",
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert clean_prompt.exit_code == 0 and clean_prompt.stdout_payload == {}

    pem_secret = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAt\n-----END RSA PRIVATE KEY-----"
    cc_pem = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "run-w5a",
            "prompt": f"Use this key: {pem_secret}",
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_pem.exit_code == 2 and cc_pem.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert cc_pem.stdout_payload["decision"] == "block"

    seed_hex = "ab" * 32
    ag_pre = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "PreInvocation",
            "conversationId": "run-w5a",
            "lastUserInput": f'{{"seed_hex": "{seed_hex}"}}',
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_pre.exit_code == 0 and ag_pre.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    assert ag_pre.stdout_payload["terminationBehavior"] == "terminate"
    assert "userMessage" in ag_pre.stdout_payload["injectSteps"][0]["errorMessage"]

    api_tok = "sk-proj-1234567890abcdefghijklmnop"
    monkeypatch.setenv("RDK_HOOK_BLOCK_PROMPT_SECRETS", "1")
    strict_prompt = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "UserPromptSubmit",
            "session_id": "run-w5a",
            "prompt": f"My token is {api_tok}",
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert strict_prompt.exit_code == 2
    assert strict_prompt.decision.rule_id == "PROMPT_SECRET_BLOCKED"
    monkeypatch.delenv("RDK_HOOK_BLOCK_PROMPT_SECRETS")

    # 3. PreToolUse (denied + approval), 4. PermissionRequest, 5. PostToolUse, 6. PostToolUseFailure
    for payload in (
        {
            "hookEventName": "PreToolUse", "conversationId": "run-w5a", "cwd": str(tmp_path),
            "toolCall": {"id": "pt-deny", "name": "write_file", "args": {"Path": ".git/config"}},
        },
        {
            "hookEventName": "PreToolUse", "conversationId": "run-w5a", "cwd": str(tmp_path),
            "toolCall": {"id": "pt-ask", "name": "write_file", "args": {"Path": "src/ok.py"}},
        },
        {
            "hookEventName": "PostToolUse", "conversationId": "run-w5a", "cwd": str(tmp_path),
            "toolCall": {"id": "pt-1", "name": "read_file", "args": {"Path": "README.md"}},
        },
        {
            "hookEventName": "PostToolUse", "conversationId": "run-w5a", "cwd": str(tmp_path),
            "error": f"Auth failed for token {api_tok}",
            "toolCall": {"id": "pt-2", "name": "run_command", "args": {"CommandLine": "curl x"}},
        },
    ):
        evaluate_hook_payload("antigravity", payload, workspace_root=tmp_path, state_dir=state)

    perm_resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PermissionRequest", "session_id": "run-w5a",
            "tool_name": "Bash", "tool_input": {"command": "pytest"}, "message": "Allow test?",
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert perm_resp.exit_code == 0

    events = _read_outbox(db_path)
    event_types = {et for et, _ in events}
    assert {
        "hook.session_start", "hook.user_prompt", "hook.pre_tool_denied",
        "hook.pre_tool_approval", "hook.permission_request", "hook.post_tool",
        "hook.post_tool_failure",
    } <= event_types
    serialized = json.dumps(events)
    assert pem_secret not in serialized and seed_hex not in serialized and api_tok not in serialized


def test_lifecycle_subagent_compact_handoff_and_stop_loop_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("RDK_HOOK_ENFORCE_STOP_GATE", raising=False)
    db_path = _seed_kernel_workspace(tmp_path, with_active_run=True)
    state = tmp_path / "state"
    api_tok = "sk-proj-1234567890abcdefghijklmnop"

    # 7. Notification, 8. SubagentStart, 9. SubagentStop, 10. PreCompact
    for payload in (
        {
            "hook_event_name": "Notification", "session_id": "run-w5a",
            "notification_type": "idle_prompt", "message": "Waiting for user approval",
        },
        {
            "hook_event_name": "SubagentStart", "session_id": "run-w5a",
            "agent_id": "sub-1", "agent_type": "verifier",
        },
        {
            "hook_event_name": "SubagentStop", "session_id": "run-w5a",
            "agent_id": "sub-1", "status": "completed",
            "agent_transcript_path": f"/tmp/t-{api_tok}.jsonl",
        },
        {"hook_event_name": "PreCompact", "session_id": "run-w5a", "trigger": "auto"},
    ):
        resp = evaluate_hook_payload(
            "claude-code", payload, workspace_root=tmp_path, state_dir=state
        )
        assert resp.exit_code == 0

    handoff_path = tmp_path / ".raildeck" / "state" / "compact_handoff.json"
    assert handoff_path.is_file()
    handoff = json.loads(handoff_path.read_text(encoding="utf-8"))
    assert handoff["harness"] == "claude-code" and handoff["session_id"] == "run-w5a"
    assert handoff["active_runs"][0]["run_id"] == "run-w5a"
    assert len(handoff["incomplete_tasks"]) == 1 and len(handoff["pending_gates"]) == 1

    # 11. Stop (default allow + enforce gate + infinite-loop guard for Antigravity & Claude Code!)
    stop_allow = evaluate_hook_payload(
        "antigravity",
        {
            "hookEventName": "Stop", "conversationId": "run-w5a",
            "terminationReason": "NO_TOOL_CALL", "fullyIdle": True,
        },
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert stop_allow.exit_code == 0 and stop_allow.stdout_payload == {"decision": "allow"}

    monkeypatch.setenv("RDK_HOOK_ENFORCE_STOP_GATE", "1")
    ag_block = evaluate_hook_payload(
        "antigravity",
        {"hookEventName": "Stop", "conversationId": "run-w5a", "continuationActive": False},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_block.exit_code == 0 and ag_block.decision.rule_id == "STOP_GATE_INCOMPLETE_TASKS"
    assert ag_block.stdout_payload["decision"] == "continue"

    ag_guard = evaluate_hook_payload(
        "antigravity",
        {"hookEventName": "Stop", "conversationId": "run-w5a", "continuationActive": True},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert ag_guard.exit_code == 0 and ag_guard.decision.is_allowed
    assert ag_guard.stdout_payload == {"decision": "allow"}

    cc_block = evaluate_hook_payload(
        "claude-code",
        {"hook_event_name": "Stop", "session_id": "run-w5a"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_block.exit_code == 2 and cc_block.stdout_payload["decision"] == "block"

    cc_guard = evaluate_hook_payload(
        "claude-code",
        {"hook_event_name": "Stop", "session_id": "run-w5a", "stop_hook_active": True},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert cc_guard.exit_code == 0 and cc_guard.decision.is_allowed
    monkeypatch.delenv("RDK_HOOK_ENFORCE_STOP_GATE")

    # 12. SessionEnd
    sess_end = evaluate_hook_payload(
        "claude-code",
        {"hook_event_name": "SessionEnd", "session_id": "run-w5a", "reason": "logout"},
        workspace_root=tmp_path,
        state_dir=state,
    )
    assert sess_end.exit_code == 0

    events = _read_outbox(db_path)
    event_types = {et for et, _ in events}
    assert {
        "hook.notification", "hook.subagent_start", "hook.subagent_stop",
        "hook.pre_compact", "hook.stop", "hook.session_end",
    } <= event_types
    assert api_tok not in json.dumps(events)


def test_lifecycle_hooks_never_create_raildeck_dir_in_non_raildeck_repo(tmp_path: Path) -> None:
    """Outbox telemetry & compact handoff MUST leave non-Raildeck repos completely untouched."""
    events: list[dict[str, Any]] = [
        {"hook_event_name": "SessionStart", "session_id": "clean-1"},
        {"hook_event_name": "UserPromptSubmit", "session_id": "clean-1", "prompt": "hi"},
        {"hook_event_name": "PermissionRequest", "session_id": "clean-1", "tool_name": "Bash"},
        {"hook_event_name": "PostToolUse", "session_id": "clean-1", "tool_name": "Read"},
        {"hook_event_name": "PostToolUseFailure", "session_id": "clean-1", "error": "boom"},
        {"hook_event_name": "Notification", "session_id": "clean-1", "message": "done"},
        {"hook_event_name": "SubagentStart", "session_id": "clean-1", "agent_id": "a1"},
        {"hook_event_name": "SubagentStop", "session_id": "clean-1", "agent_id": "a1"},
        {"hook_event_name": "PreCompact", "session_id": "clean-1", "trigger": "auto"},
        {"hook_event_name": "Stop", "session_id": "clean-1"},
        {"hook_event_name": "SessionEnd", "session_id": "clean-1", "reason": "exit"},
    ]
    for payload in events:
        resp = evaluate_hook_payload("claude-code", payload, workspace_root=tmp_path)
        assert resp.exit_code == 0
    assert list(tmp_path.iterdir()) == []

    # Live canary must also stay 100% read-only even when kernel.sqlite3 DOES exist!
    db_path = _seed_kernel_workspace(tmp_path, with_active_run=False)
    before = _read_outbox(db_path)
    canary = run_live_canary(workspace_root=tmp_path)
    assert canary["ok"] is True
    assert _read_outbox(db_path) == before


# --- 4. Multi-Harness Plugin Manifests Parity ---


def test_plugin_manifests_wire_12_claude_and_6_spec_exact_antigravity_events() -> None:
    claude_hooks = json.loads(
        (REPO_ROOT / "plugins/claude-plugin/hooks/hooks.json").read_text(encoding="utf-8")
    )["hooks"]
    expected_claude = {
        "SessionStart", "UserPromptSubmit", "PreToolUse", "PermissionRequest",
        "PostToolUse", "PostToolUseFailure", "Notification", "SubagentStart",
        "SubagentStop", "PreCompact", "Stop", "SessionEnd",
    }
    assert set(claude_hooks) == expected_claude

    ag_hooks = json.loads(
        (REPO_ROOT / "plugins/antigravity/hooks.json").read_text(encoding="utf-8")
    )["raildeck-policy-gate"]
    expected_ag = {
        "SessionStart", "PreToolUse", "PostToolUse", "PreInvocation", "PostInvocation", "Stop"
    }
    assert set(ag_hooks) == expected_ag

    # Flat structure for SessionStart, PreInvocation, PostInvocation, Stop (docs/hooks.md:87-107).
    for flat_evt in ("SessionStart", "PreInvocation", "PostInvocation", "Stop"):
        entries = ag_hooks[flat_evt]
        assert isinstance(entries, list) and len(entries) == 1
        assert entries[0]["command"] == "rdk-hook --harness antigravity"
        assert "matcher" not in entries[0]

    # Grouped structure for PreToolUse, PostToolUse.
    for grouped_evt in ("PreToolUse", "PostToolUse"):
        entries = ag_hooks[grouped_evt]
        assert isinstance(entries, list) and len(entries) == 1
        assert entries[0]["matcher"] == "*"
        assert entries[0]["hooks"][0]["command"] == "rdk-hook --harness antigravity"

    assert TaskState.RUNNING.value == "running"
