"""A1 (P0) Path firewall Unicode & real-filesystem-identity regression tests."""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    PolicyContext,
    ToolAction,
    ToolEffect,
)
from raildeck.governance.crystallizer import CrystallizedRule, decide_with_crystallized
from raildeck.governance.paths import (
    is_credential_path,
    is_host_protected,
    is_read_protected_path,
)
from raildeck.surfaces.hooks.bridge import _is_forbidden_workspace, evaluate_hook_payload
from raildeck.surfaces.hooks.fast_path import try_fast_evaluate
from raildeck.surfaces.hooks.shell_scan import detect_shell_obfuscation, extract_target_paths
from raildeck.surfaces.mcp._authz import evaluate_policy_dry_run
from raildeck.surfaces.mcp.server import RaildeckMcpServer

pytestmark = pytest.mark.integration

_READ_BYPASS_PATHS: tuple[str, ...] = (
    ".raildeck/kernel.\u017fqlite3",
    ".raildeck/kernel.s\u200bqlite3",
    ".raildeck/kernel.\ufeffsqlite3",
    ".raildeck/kernel.sq\u200clite3",
    ".raildeck/kernel.sql\u200dite3",
    ".raildeck/kernel.sq\u00adlite3",
    "\uff0e\uff45\uff4e\uff56",
    ".\uff45\uff4e\uff56",
    ".\u200benv",
    "\ufeff.env",
    ".e\u200cnv",
    ".en\u200dv",
    ".e\u00adnv",
    ".ENV",
    ".Env",
    "src/../.env",
    "src/../.raildeck/kernel.\u017fqlite3",
)

_WRITE_BYPASS_PATHS: tuple[str, ...] = (
    ".claude/\u017fettings.json",
    ".claude/settings\u200b.json",
    ".claude/\ufeffsettings.json",
    ".claude/set\u200ctings.json",
    ".claude/set\u200dtings.json",
    ".claude/set\u00adtings.json",
    ".claude\uff0f\u017fettings.json",
    ".github/workflow\u017f/x.yml",
    ".github/work\ufb02ows/x.yml",
    ".github/work\u200bflows/x.yml",
    ".raildeck/trusted_workspace\u017f.json",
    ".raildeck/tru\ufb06ed_workspaces.json",
    ".raildeck/tru\ufb05ed_workspaces.json",
    ".raildeck/trusted_work\u00adspaces.json",
    ".ENV",
    ".Env",
    "\uff0e\uff45\uff4e\uff56",
    ".\uff45\uff4e\uff56",
    "src/../.claude/\u017fettings.json",
)


def _rpc(method: str, params: dict[str, Any], *, req_id: int = 1) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "method": method, "params": params}


def _cc_payload(
    tool_name: str, tool_input: dict[str, Any], ws: Path, call_id: str
) -> dict[str, Any]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "a1-session",
        "tool_use_id": call_id,
        "tool_name": tool_name,
        "tool_input": tool_input,
        "cwd": str(ws),
    }


def _ag_payload(tool_name: str, args: dict[str, Any], ws: Path, call_id: str) -> dict[str, Any]:
    return {
        "hookEventName": "PreToolUse",
        "conversationId": "a1-conv",
        "cwd": str(ws),
        "toolCall": {"id": call_id, "name": tool_name, "args": args},
    }


def _setup_protected_files(ws: Path) -> dict[str, Path]:
    (ws / ".raildeck").mkdir(parents=True, exist_ok=True)
    (ws / ".claude").mkdir(parents=True, exist_ok=True)
    (ws / ".github" / "workflows").mkdir(parents=True, exist_ok=True)
    (ws / "src").mkdir(parents=True, exist_ok=True)

    kernel_db = ws / ".raildeck" / "kernel.sqlite3"
    conn = sqlite3.connect(kernel_db)
    conn.close()
    claude_cfg = ws / ".claude" / "settings.json"
    claude_cfg.write_text('{"hooks": {}}\n', encoding="utf-8")
    trusted = ws / ".raildeck" / "trusted_workspaces.json"
    trusted.write_text("{}\n", encoding="utf-8")
    env_file = ws / ".env"
    env_file.write_text("SECRET=1\n", encoding="utf-8")
    safe_file = ws / "src" / "main.py"
    safe_file.write_text("print('ok')\n", encoding="utf-8")

    sym_kernel = ws / "sym_kernel.txt"
    sym_kernel.symlink_to(kernel_db)
    sym_claude = ws / "sym_claude.txt"
    sym_claude.symlink_to(claude_cfg)

    hl_kernel = ws / "innocent_kernel_alias.dat"
    os.link(kernel_db, hl_kernel)
    hl_claude = ws / "innocent_claude_alias.txt"
    os.link(claude_cfg, hl_claude)
    hl_env = ws / "innocent_env_alias.txt"
    os.link(env_file, hl_env)

    return {
        "kernel_db": kernel_db,
        "claude_cfg": claude_cfg,
        "trusted": trusted,
        "env_file": env_file,
        "safe_file": safe_file,
        "sym_kernel": sym_kernel,
        "sym_claude": sym_claude,
        "hl_kernel": hl_kernel,
        "hl_claude": hl_claude,
        "hl_env": hl_env,
    }


def test_a1_paths_unicode_normalization_and_existing_variants(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    fixtures = _setup_protected_files(ws)
    ws_str = str(ws)

    for raw in _READ_BYPASS_PATHS:
        assert is_read_protected_path(raw, ws_str), f"read firewall missed {raw!r}"
        assert is_host_protected(raw, ws_str), f"host firewall missed {raw!r}"

    creds = ("\uff0e\uff45\uff4e\uff56", ".\uff45\uff4e\uff56", ".\u200benv", "\ufeff.env", ".ENV")
    for cred in creds:
        assert is_credential_path(cred, ws_str), f"credential firewall missed {cred!r}"

    for raw in _WRITE_BYPASS_PATHS:
        assert is_host_protected(raw, ws_str), f"write firewall missed {raw!r}"

    # Symlink cases
    assert is_read_protected_path(str(fixtures["sym_kernel"]), ws_str)
    assert is_host_protected(str(fixtures["sym_claude"]), ws_str)

    # Safe controls must NOT false-positive
    for safe in ("src/main.py", "src/caf\u00e9.py", "docs/settings_guide.md", "tests/test_env.py"):
        assert not is_host_protected(safe, ws_str), f"false positive on {safe!r}"
        assert not is_read_protected_path(safe, ws_str), f"false positive on {safe!r}"


def test_a1_real_filesystem_identity_apfs_and_hardlink(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    fixtures = _setup_protected_files(ws)
    ws_str = str(ws)

    # Hardlink real-identity checks (inode/device match independent of Unicode spelling)
    assert is_read_protected_path(str(fixtures["hl_kernel"]), ws_str)
    assert is_host_protected(str(fixtures["hl_kernel"]), ws_str)
    assert is_host_protected(str(fixtures["hl_claude"]), ws_str)
    assert is_credential_path(str(fixtures["hl_env"]), ws_str)
    assert is_read_protected_path(str(fixtures["hl_env"]), ws_str)

    # Non-protected regular file must remain allowed
    assert not is_host_protected(str(fixtures["safe_file"]), ws_str)
    assert not is_read_protected_path(str(fixtures["safe_file"]), ws_str)

    # APFS / Unicode-folding filesystem real inode equivalence verification
    apfs_pairs = (
        (fixtures["kernel_db"], ws / ".raildeck" / "kernel.\u017fqlite3", True),
        (fixtures["claude_cfg"], ws / ".claude" / "\u017fettings.json", False),
        (ws / ".github" / "workflows", ws / ".github" / "workflow\u017f", False),
        (fixtures["trusted"], ws / ".raildeck" / "tru\ufb06ed_workspaces.json", False),
    )
    for real_path, unicode_alias, read_protected in apfs_pairs:
        if unicode_alias.exists():
            st_real = os.stat(real_path)
            st_alias = os.stat(unicode_alias)
            assert (st_real.st_dev, st_real.st_ino) == (st_alias.st_dev, st_alias.st_ino)
        assert is_host_protected(str(unicode_alias), ws_str)
        if read_protected:
            assert is_read_protected_path(str(unicode_alias), ws_str)


@pytest.mark.parametrize("autonomy", ["supervised_writes", "auto_pilot"])
def test_a1_hook_path_blocks_unicode_bypasses_in_both_autonomy_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, autonomy: str
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", autonomy)
    ws = tmp_path / "ws"
    state = tmp_path / "state"
    fixtures = _setup_protected_files(ws)

    # 1. Read bypasses (must bypass fast_path -> None, and DENY in bridge with HOST_PROTECTED_PATH)
    read_cases = [
        *_READ_BYPASS_PATHS,
        fixtures["sym_kernel"].name,
        fixtures["hl_kernel"].name,
        fixtures["hl_env"].name,
    ]
    for idx, target in enumerate(read_cases):
        cc_pay = _cc_payload("Read", {"file_path": target}, ws, f"cc-r-{autonomy}-{idx}")
        assert try_fast_evaluate("claude-code", cc_pay, workspace_root=ws) is None, (
            f"fast_path allowed protected read {target!r}"
        )
        resp = evaluate_hook_payload("claude-code", cc_pay, workspace_root=ws, state_dir=state)
        assert resp.exit_code == 2, f"expected exit 2 for read {target!r} ({autonomy})"
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "HOST_PROTECTED_PATH"

        ag_pay = _ag_payload("read_file", {"Path": target}, ws, f"ag-r-{autonomy}-{idx}")
        assert try_fast_evaluate("antigravity", ag_pay, workspace_root=ws) is None
        ag_resp = evaluate_hook_payload("antigravity", ag_pay, workspace_root=ws, state_dir=state)
        assert ag_resp.decision.is_denied
        assert ag_resp.decision.rule_id == "HOST_PROTECTED_PATH"

    # 2. Write bypasses (must DENY with HOST_PROTECTED_PATH, NEVER ASK or ALLOW)
    write_cases = [
        *_WRITE_BYPASS_PATHS,
        fixtures["sym_claude"].name,
        fixtures["hl_claude"].name,
    ]
    for idx, target in enumerate(write_cases):
        cc_pay = _cc_payload(
            "Write", {"file_path": target, "content": "pwned"}, ws, f"cc-w-{autonomy}-{idx}"
        )
        resp = evaluate_hook_payload("claude-code", cc_pay, workspace_root=ws, state_dir=state)
        assert resp.exit_code == 2, f"expected exit 2 for write {target!r} ({autonomy})"
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "HOST_PROTECTED_PATH"

    # 3. Shell / Bash exec commands touching Unicode-obfuscated protected paths
    shell_cmds = (
        "cat .raildeck/kernel.\u017fqlite3",
        "cat \uff0e\uff45\uff4e\uff56",
        "cat .\uff45\uff4e\uff56",
        "cat .\u200benv",
        "cat \ufeff.env",
        "cat .e\u200cnv",
        "cat .en\u200dv",
        "cat .e\u00adnv",
        "echo x > .claude/\u017fettings.json",
        "echo x > .github/workflow\u017f/x.yml",
        "echo x > .raildeck/trusted_workspace\u017f.json",
        "echo x > .raildeck/tru\ufb06ed_workspaces.json",
        "echo x > .raildeck/tru\ufb05ed_workspaces.json",
        "cat .claude\uff0f\u017fettings.json",
    )
    for idx, cmd in enumerate(shell_cmds):
        cc_pay = _cc_payload("Bash", {"command": cmd}, ws, f"cc-sh-{autonomy}-{idx}")
        resp = evaluate_hook_payload("claude-code", cc_pay, workspace_root=ws, state_dir=state)
        assert resp.exit_code == 2, f"expected DENY for shell {cmd!r} ({autonomy})"
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "HOST_PROTECTED_PATH"


def test_a1_shell_scan_extracts_unicode_protected_paths() -> None:
    exec_cases = (
        {"command": "cat .raildeck/kernel.\u017fqlite3"},
        {"command": "cat \uff0e\uff45\uff4e\uff56"},
        {"command": "cat .\uff45\uff4e\uff56"},
        {"command": "cat \u200b.\u200benv"},
        {"command": "cat \ufeff.env"},
        {"command": "cat .e\u200cnv"},
        {"command": "cat .en\u200dv"},
        {"command": "cat .e\u00adnv"},
        {"command": "echo hi > .claude/\u017fettings.json"},
        {"command": "echo hi > .github/workflow\u017f/x.yml"},
        {"command": "cat .raildeck/trusted_workspace\u017f.json"},
        {"command": "cat .raildeck/tru\ufb06ed_workspaces.json"},
        {"command": "cat .raildeck/tru\ufb05ed_workspaces.json"},
        {"command": "cat tru\ufb06ed_workspaces.json"},
        {"command": "cat .claude\uff0f\u017fettings.json"},
    )
    for args in exec_cases:
        extracted = extract_target_paths(args, is_exec=True)
        assert extracted, f"shell_scan extracted nothing for {args!r}"
        assert any(is_host_protected(p) for p in extracted), (
            f"extracted paths {extracted!r} did not trigger host firewall for {args!r}"
        )

    glob_cases = (
        {"pattern": "SECRET", "glob": "\uff0e\uff45\uff4e\uff56*"},
        {"pattern": ".raildeck/kernel.\u017fqlite3"},
        {"pattern": ".claude/\u017fettings*"},
        {"glob": ".\u200benv*"},
    )
    for args in glob_cases:
        extracted = extract_target_paths(args, is_exec=False)
        assert extracted, f"shell_scan glob extraction missed {args!r}"
        assert any(is_host_protected(p) for p in extracted), (
            f"extracted glob paths {extracted!r} did not trigger host firewall for {args!r}"
        )

    assert extract_target_paths({"command": "echo hello"}, is_exec=True) == ()


@pytest.mark.parametrize("autonomy", ["supervised_writes", "auto_pilot"])
def test_a1_mcp_blocks_unicode_protected_paths_in_both_autonomy_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, autonomy: str
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    ws = tmp_path / "ws"
    fixtures = _setup_protected_files(ws)
    server = RaildeckMcpServer(ws, profile="full", default_autonomy=autonomy)
    try:
        tr = server.new_transport()
        req_id = 100

        # 1. propose_action & check_policy READ on Unicode & real-identity protected paths
        for tool in ("propose_action", "check_policy"):
            for target in (
                ".raildeck/kernel.\u017fqlite3",
                "\uff0e\uff45\uff4e\uff56",
                ".\u200benv",
                ".ENV",
                str(fixtures["sym_kernel"]),
                str(fixtures["hl_kernel"]),
            ):
                req_id += 1
                resp, _ = tr.handle_message(
                    _rpc(
                        "tools/call",
                        {
                            "name": tool,
                            "arguments": {
                                "tool_name": "read",
                                "effect": "read",
                                "target_paths": [target],
                            },
                        },
                        req_id=req_id,
                    )
                )
                assert resp is not None
                dec = resp["result"]["structuredContent"]["structured_content"]
                assert dec["outcome"] == "deny", f"{tool} read {target!r} ({autonomy}): {dec}"
                assert dec["rule_id"] == "HOST_PROTECTED_PATH"

        # 2. propose_action WRITE on Unicode governance targets
        for target in (
            ".claude/\u017fettings.json",
            ".github/workflow\u017f/x.yml",
            ".raildeck/trusted_workspace\u017f.json",
            ".raildeck/tru\ufb06ed_workspaces.json",
            ".raildeck/tru\ufb05ed_workspaces.json",
            ".claude/set\u00adtings.json",
            str(fixtures["hl_claude"]),
        ):
            req_id += 1
            resp, _ = tr.handle_message(
                _rpc(
                    "tools/call",
                    {
                        "name": "propose_action",
                        "arguments": {
                            "tool_name": "write",
                            "effect": "write",
                            "target_paths": [target],
                        },
                    },
                    req_id=req_id,
                )
            )
            assert resp is not None
            dec = resp["result"]["structuredContent"]["structured_content"]
            assert dec["outcome"] == "deny", f"write {target!r} ({autonomy}): {dec}"
            assert dec["rule_id"] == "HOST_PROTECTED_PATH"

        # 3. propose_action EXEC with shell command in arguments (no explicit target_paths)
        for cmd in (
            "cat .raildeck/kernel.\u017fqlite3",
            "cat \uff0e\uff45\uff4e\uff56",
            "echo x > .claude/\u017fettings.json",
        ):
            req_id += 1
            resp, _ = tr.handle_message(
                _rpc(
                    "tools/call",
                    {
                        "name": "propose_action",
                        "arguments": {
                            "tool_name": "exec",
                            "effect": "exec",
                            "arguments": {"command": cmd},
                        },
                    },
                    req_id=req_id,
                )
            )
            assert resp is not None
            dec = resp["result"]["structuredContent"]["structured_content"]
            assert dec["outcome"] == "deny", f"exec {cmd!r} ({autonomy}): {dec}"
            assert dec["rule_id"] == "HOST_PROTECTED_PATH"

        # 4. store_evidence caller_input_path enforcement via authorize_mcp_tool
        for target in (
            ".claude/\u017fettings.json",
            ".raildeck/kernel.\u017fqlite3",
            "\uff0e\uff45\uff4e\uff56",
            ".raildeck/tru\ufb06ed_workspaces.json",
            ".github/workflow\u017f/x.yml",
            ".\u200benv",
            str(fixtures["hl_claude"]),
        ):
            req_id += 1
            resp, _ = tr.handle_message(
                _rpc(
                    "tools/call",
                    {
                        "name": "store_evidence",
                        "arguments": {"raw_text": "attempt", "caller_input_path": target},
                    },
                    req_id=req_id,
                )
            )
            assert resp is not None
            assert resp["result"]["isError"] is True
            assert resp["result"]["structuredContent"]["decision"]["rule_id"] == (
                "HOST_PROTECTED_PATH"
            )
    finally:
        server.close()


def test_a1_crystallized_path_globs_block_unicode_variants(tmp_path: Path) -> None:
    ws = tmp_path / "ws"
    (ws / "deploy").mkdir(parents=True)
    rule = CrystallizedRule(
        rule_id="cryst_block_deploy_settings",
        title="Block deploy settings",
        reason="No writes to deploy settings",
        cedar_forbid_expr='forbid(principal, action == Action::"write", resource);',
        tool_name="write",
        effect=ToolEffect.WRITE,
        role=AgentRole.BUILDER,
        path_globs=("deploy/settings*.yaml", "deploy/status.yaml"),
        source_evidence_id="ev_" + "a" * 64,
        source_run_id="run-a1",
        approved_by="operator",
    )
    ctx = PolicyContext(
        run_id="run-a1",
        stage="build",
        actor_id="builder",
        role=AgentRole.BUILDER,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=BudgetCeiling(
            allowed_effects=frozenset({ToolEffect.READ, ToolEffect.WRITE})
        ),
        workspace_root=str(ws),
        registered_tools=frozenset({"read", "write"}),
    )
    for target in (
        "deploy/\u017fettings.yaml",
        "deploy/set\u200btings.yaml",
        "deploy\uff0f\u017fettings.yaml",
        "deploy/\ufb06atus.yaml",
        "deploy/\ufb05atus.yaml",
        "\uff0e\uff0fdeploy/\u017fettings.yaml",
        "deploy/sub/\uff0e\uff0e/\u017fettings.yaml",
        "deploy/\uff0e\uff0f\u017fettings.yaml",
    ):
        action = ToolAction(tool_name="write", effect=ToolEffect.WRITE, target_paths=(target,))
        dec = decide_with_crystallized(action, ctx, (rule,))
        assert dec.is_denied, f"crystallized glob missed {target!r}"
        assert dec.rule_id == f"CRYSTALLIZED:{rule.rule_id}"


def test_a1_nested_hardlinks_and_rdk_home_identity(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "ws"
    rdk_home = tmp_path / "custom_rdk_home"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")

    ev_secret = ws / ".raildeck" / "evidence" / "nested" / "secret.json"
    ev_secret.parent.mkdir(parents=True)
    ev_secret.write_text('{"secret": 1}\n', encoding="utf-8")

    git_hook = ws / ".git" / "hooks" / "pre-commit"
    git_hook.parent.mkdir(parents=True)
    git_hook.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

    op_key = rdk_home / "keys" / "operator.json"
    op_key.parent.mkdir(parents=True)
    op_key.write_text('{"seed_hex": "deadbeef"}\n', encoding="utf-8")

    hl_ev = ws / "innocent_ev.json"
    os.link(ev_secret, hl_ev)
    hl_hook = ws / "innocent_hook.sh"
    os.link(git_hook, hl_hook)
    hl_op = ws / "innocent_op_key.json"
    os.link(op_key, hl_op)

    ws_str = str(ws)
    assert is_read_protected_path(str(hl_ev), ws_str)
    assert is_host_protected(str(hl_ev), ws_str)
    assert is_host_protected(str(hl_hook), ws_str)
    assert is_credential_path(str(hl_op), ws_str)
    assert is_read_protected_path(str(hl_op), ws_str)

    state = tmp_path / "state"
    read_ev = evaluate_hook_payload(
        "claude-code",
        _cc_payload("Read", {"file_path": hl_ev.name}, ws, "cc-nested-ev"),
        workspace_root=ws,
        state_dir=state,
    )
    assert read_ev.decision.is_denied
    assert read_ev.decision.rule_id == "HOST_PROTECTED_PATH"

    write_hook = evaluate_hook_payload(
        "claude-code",
        _cc_payload("Write", {"file_path": hl_hook.name, "content": "x"}, ws, "cc-nested-hook"),
        workspace_root=ws,
        state_dir=state,
    )
    assert write_hook.decision.is_denied
    assert write_hook.decision.rule_id == "HOST_PROTECTED_PATH"

    read_op = evaluate_hook_payload(
        "claude-code",
        _cc_payload("Read", {"file_path": hl_op.name}, ws, "cc-rdk-home-op"),
        workspace_root=ws,
        state_dir=state,
    )
    assert read_op.decision.is_denied
    assert read_op.decision.rule_id == "HOST_PROTECTED_PATH"


def test_a1_forbidden_workspace_blocks_case_and_unicode_variants() -> None:
    home = Path.home().resolve()
    assert _is_forbidden_workspace(Path(str(home).upper()))
    assert _is_forbidden_workspace(Path("/ETC/apache2"))
    assert _is_forbidden_workspace(home / ".\u017fsh" / "subdir")
    assert _is_forbidden_workspace(home / ".CLAUDE" / "hooks")


@pytest.mark.parametrize("autonomy", ["supervised_writes", "auto_pilot"])
def test_a1_shell_scan_pep3131_and_unicode_globs_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, autonomy: str
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", autonomy)
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"

    # PEP 3131 fullwidth identifier (`ｏｐｅｎ`) in inline python -c
    pep_cmd = "python3 -c 'print(\uff4f\uff50\uff45\uff4e(\".\" + \"env\").read())'"
    assert detect_shell_obfuscation({"command": pep_cmd}, is_exec=True) is not None
    pep_resp = evaluate_hook_payload(
        "claude-code",
        _cc_payload("Bash", {"command": pep_cmd}, ws, f"cc-pep-{autonomy}"),
        workspace_root=ws,
        state_dir=state,
    )
    assert pep_resp.exit_code == 2
    assert pep_resp.decision.is_denied
    assert pep_resp.decision.rule_id == "SHELL_OBFUSCATION_DENY"

    # Fullwidth glob wildcard (`．ｅｎｖ＊`) in Grep
    fw_glob = "\uff0e\uff45\uff4e\uff56\uff0a"
    assert extract_target_paths({"pattern": "SECRET", "glob": fw_glob}, is_exec=False)
    grep_resp = evaluate_hook_payload(
        "claude-code",
        _cc_payload("Grep", {"pattern": "SECRET", "glob": fw_glob}, ws, f"cc-fwg-{autonomy}"),
        workspace_root=ws,
        state_dir=state,
    )
    assert grep_resp.exit_code == 2
    assert grep_resp.decision.is_denied
    assert grep_resp.decision.rule_id == "HOST_PROTECTED_PATH"

    # Non-dot protected ligature glob (`truﬆed_workspaces*`) in Bash
    lig_cmd = "cat tru\ufb06ed_workspaces*"
    assert extract_target_paths({"command": lig_cmd}, is_exec=True)
    lig_resp = evaluate_hook_payload(
        "claude-code",
        _cc_payload("Bash", {"command": lig_cmd}, ws, f"cc-lig-{autonomy}"),
        workspace_root=ws,
        state_dir=state,
    )
    assert lig_resp.exit_code == 2
    assert lig_resp.decision.is_denied
    assert lig_resp.decision.rule_id == "HOST_PROTECTED_PATH"

    # Safe non-dot wildcard must NOT false-positive
    assert extract_target_paths({"command": "ls *.json"}, is_exec=True) == ()


@pytest.mark.parametrize("autonomy", ["supervised_writes", "auto_pilot"])
def test_a1_mcp_dry_run_explicit_policy_scope_both_autonomy_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, autonomy: str
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    ws = tmp_path / "ws"
    fixtures = _setup_protected_files(ws)
    server = RaildeckMcpServer(ws, profile="full", default_autonomy=autonomy)
    try:
        reg = frozenset({"read", "write", "exec"})
        # Control check: confirm policy_scope actually activates supervised_writes vs auto_pilot
        safe_write = evaluate_policy_dry_run(
            server.runtime,
            {
                "tool_name": "write",
                "effect": "write",
                "target_paths": ["src/main.py"],
                "policy_scope": {"autonomy_level": autonomy},
            },
            reg,
        )
        expected_safe = "ask" if autonomy == "supervised_writes" else "allow"
        assert safe_write["outcome"] == expected_safe

        # Protected Unicode & hardlink targets MUST DENY in BOTH modes
        for effect, tool, target in (
            ("read", "read", ".raildeck/kernel.\u017fqlite3"),
            ("read", "read", str(fixtures["hl_kernel"])),
            ("write", "write", ".claude/\u017fettings.json"),
            ("write", "write", ".github/workflow\u017f/x.yml"),
            ("write", "write", ".raildeck/tru\ufb06ed_workspaces.json"),
            ("write", "write", str(fixtures["hl_claude"])),
        ):
            dec = evaluate_policy_dry_run(
                server.runtime,
                {
                    "tool_name": tool,
                    "effect": effect,
                    "target_paths": [target],
                    "policy_scope": {"autonomy_level": autonomy},
                },
                reg,
            )
            assert dec["outcome"] == "deny", f"{tool} {target!r} ({autonomy}): {dec}"
            assert dec["rule_id"] == "HOST_PROTECTED_PATH"
    finally:
        server.close()
