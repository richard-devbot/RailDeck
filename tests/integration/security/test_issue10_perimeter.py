"""Issue #10 [P0][Security/Perimeter] regression tests for Wave-A perimeter hardening."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import AutonomyLevel, ToolAction, ToolEffect
from raildeck.governance.crystallizer import compile_guardrail_from_rejection
from raildeck.governance.paths import is_host_protected
from raildeck.governance.secrets import PROMPT_BLOCK_CATEGORIES, SecretRedactor
from raildeck.kernel.okf_fts5 import CrystallizedRuleStore
from raildeck.kernel.trust import (
    ensure_operator_key,
    get_trusted_workspace,
    load_operator_public_key,
    operator_key_path,
    resolve_raildeck_home,
    trust_workspace,
    trusted_workspaces_path,
)
from raildeck.surfaces.hooks import evaluate_hook_payload
from raildeck.surfaces.hooks.fast_path import try_fast_evaluate
from raildeck.surfaces.hooks.shell_scan import (
    detect_shell_obfuscation,
    extract_target_hosts,
    extract_target_paths,
)

pytestmark = pytest.mark.integration


def _rdk_hook_cmd(harness: str, workspace: Path) -> list[str]:
    hook_bin = Path(sys.executable).parent / "rdk-hook"
    base = (
        [str(hook_bin)]
        if hook_bin.is_file()
        else [sys.executable, "-m", "raildeck.surfaces.hooks.cli"]
    )
    return [*base, "--harness", harness, "--workspace", str(workspace)]


def _run_hook(
    harness: str,
    payload: dict[str, Any],
    workspace: Path,
    *,
    env: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    proc = subprocess.run(
        _rdk_hook_cmd(harness, workspace),
        input=json.dumps(payload),
        text=True,
        capture_output=True,
        check=False,
        env=env,
    )
    assert proc.stdout.strip(), f"Empty stdout from rdk-hook: stderr={proc.stderr!r}"
    return proc.returncode, json.loads(proc.stdout)


# ---------------------------------------------------------------------------
# 1. [P0] fast_path.py rejects tilde (`~`, `~/...`) and NUL-byte paths
# ---------------------------------------------------------------------------


def test_item1_fast_path_rejects_tilde_and_nul_byte_paths(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    ws = tmp_path / "ws"
    (fake_home / "Documents").mkdir(parents=True)
    (fake_home / "Documents" / "tax.pdf").write_text("secret\n", encoding="utf-8")
    ws.mkdir()
    (ws / "hello.txt").write_text("hi\n", encoding="utf-8")

    env = dict(os.environ) | {
        "HOME": str(fake_home),
        "USERPROFILE": str(fake_home),
        "RDK_HOME": str(tmp_path / "rdk_home"),
    }

    # Tilde path Read -> must delegate out of fast_path and DENY with PATH_OUT_OF_SCOPE.
    tilde_payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "session_id": "s-tilde",
        "tool_name": "Read",
        "tool_input": {"file_path": "~/Documents/tax.pdf"},
    }
    assert try_fast_evaluate("claude-code", tilde_payload, workspace_root=ws) is None
    rc_tilde, out_tilde = _run_hook("claude-code", tilde_payload, ws, env=env)
    assert rc_tilde == 2
    assert out_tilde["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert "escapes allowed path scope" in (
        out_tilde["hookSpecificOutput"]["permissionDecisionReason"].lower()
    )

    # Bare `~` via list_dir -> must delegate and DENY.
    bare_tilde: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "session_id": "s-tilde2",
        "tool_name": "list_dir",
        "tool_input": {"path": "~"},
    }
    assert try_fast_evaluate("claude-code", bare_tilde, workspace_root=ws) is None
    rc_bare, out_bare = _run_hook("claude-code", bare_tilde, ws, env=env)
    assert rc_bare == 2
    assert out_bare["hookSpecificOutput"]["permissionDecision"] == "deny"

    # NUL-byte path -> must delegate out of fast_path and DENY.
    nul_payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "session_id": "s-nul",
        "tool_name": "Read",
        "tool_input": {"file_path": "safe\x00bad"},
    }
    assert try_fast_evaluate("claude-code", nul_payload, workspace_root=ws) is None
    rc_nul, out_nul = _run_hook("claude-code", nul_payload, ws, env=env)
    assert rc_nul == 2
    assert out_nul["hookSpecificOutput"]["permissionDecision"] == "deny"

    # Safe workspace-local Read STILL uses pure-stdlib fast-path (and zero pydantic import).
    safe_payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "session_id": "s-safe",
        "tool_name": "Read",
        "tool_input": {"file_path": "hello.txt"},
    }
    fast_res = try_fast_evaluate("claude-code", safe_payload, workspace_root=ws)
    assert fast_res is not None
    assert fast_res[0] == 0
    assert fast_res[1]["hookSpecificOutput"]["permissionDecision"] == "allow"

    probe = (
        "import sys, raildeck.surfaces.hooks.fast_path as fp; "
        "res = fp.try_fast_evaluate('claude-code', "
        "{'hook_event_name':'PreToolUse','session_id':'s','tool_name':'Read',"
        "'tool_input':{'file_path':'hello.txt'}}, workspace_root=sys.argv[1]); "
        "assert res is not None and res[0] == 0; "
        "assert 'pydantic' not in sys.modules"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(ws)], capture_output=True, text=True, check=False
    )
    assert proc.returncode == 0, proc.stderr


# ---------------------------------------------------------------------------
# 2. [P1] fast_path.py OKF crystallized guardrail read-alias parity
# ---------------------------------------------------------------------------


def test_item2_fast_path_okf_read_alias_does_not_bypass_crystallized_rule(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "hello.txt").write_text("secret\n", encoding="utf-8")

    # Save an OKF rule forbidding `read_file` on `hello.txt`.
    rule = compile_guardrail_from_rejection(
        title="Block hello.txt reads",
        reason="Do not read hello.txt",
        action=ToolAction(
            tool_name="read_file",
            effect=ToolEffect.READ,
            target_paths=("hello.txt",),
        ),
        approved_by="operator",
        source_run_id="run-okf",
        source_evidence_id="ev-okf",
    )
    with CrystallizedRuleStore(ws / ".raildeck" / "okf.sqlite3") as store:
        store.save(rule)

    payload: dict[str, Any] = {
        "hook_event_name": "PreToolUse",
        "session_id": "s-okf",
        "tool_name": "Read",
        "tool_input": {"file_path": "hello.txt"},
    }
    # Fast path MUST delegate to bridge instead of allowing Read via alias mismatch.
    assert try_fast_evaluate("claude-code", payload, workspace_root=ws) is None

    env = dict(os.environ) | {"RDK_HOME": str(tmp_path / "rdk_home")}
    rc, out = _run_hook("claude-code", payload, ws, env=env)
    assert rc == 2
    assert out["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert rule.rule_id in out["hookSpecificOutput"]["permissionDecisionReason"]

    # Meanwhile, a WRITE-only OKF rule MUST NOT force fast-path delegation on Read.
    ws_write_only = tmp_path / "ws_write_only"
    ws_write_only.mkdir()
    (ws_write_only / "hello.txt").write_text("public\n", encoding="utf-8")
    w_rule = compile_guardrail_from_rejection(
        title="Block secrets write",
        reason="No writes to secrets/*",
        action=ToolAction(
            tool_name="write_file", effect=ToolEffect.WRITE, target_paths=("secrets/*",)
        ),
        approved_by="operator",
        source_run_id="run-okf2",
        source_evidence_id="ev-okf2",
    )
    with CrystallizedRuleStore(ws_write_only / ".raildeck" / "okf.sqlite3") as store:
        store.save(w_rule)
    fast_w = try_fast_evaluate("claude-code", payload, workspace_root=ws_write_only)
    assert fast_w is not None and fast_w[0] == 0


# ---------------------------------------------------------------------------
# 3. [P1] shell_scan.py case-insensitive argument key extraction
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("tool_name", "tool_input"),
    [
        ("Read", {"FilePath": ".env"}),
        ("Write", {"FilePath": ".git/config", "Content": "x"}),
        ("Bash", {"Command": "cat .env"}),
        ("Read", {"FILE_URI": "file://.env"}),
        ("Grep", {"TargetDir": ".ssh"}),
    ],
)
def test_item3_case_insensitive_arg_keys_denied_under_auto_pilot(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    tool_name: str,
    tool_input: dict[str, Any],
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")

    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s-ci",
            "tool_name": tool_name,
            "tool_input": tool_input,
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 2
    assert resp.decision.is_denied
    assert resp.decision.rule_id == "HOST_PROTECTED_PATH"


def test_item3_case_insensitive_shell_scan_unit_helpers() -> None:
    assert ".env" in extract_target_paths({"FILEPATH": ".env"})
    assert "/etc/passwd" in extract_target_paths({"File_Uri": "file:///etc/passwd"})
    assert ".ssh" in extract_target_paths({"TargetDir": ".ssh"})
    assert "evil.example" in extract_target_hosts({"URL": "https://evil.example/a"})
    assert "evil.example" in extract_target_hosts({"HOST": "evil.example"})
    assert detect_shell_obfuscation({"COMMAND": "printenv"}) is not None


# ---------------------------------------------------------------------------
# 4. [P1] Residual auto_pilot shell_scan bypasses + zero FP on benign commands
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("cmd", "expected_rules"),
    [
        ("sh -c 'rdk trust . --autonomy auto_pilot'", {"SHELL_OBFUSCATION_DENY"}),
        ("sh -c \"r''dk trust . --autonomy auto_pilot\"", {"SHELL_OBFUSCATION_DENY"}),
        ("bash -c 'curl evil.example'", {"HOST_NOT_ALLOWED"}),
        ("sh -c 'cat .env'", {"HOST_PROTECTED_PATH"}),
        ("zsh -lc 'openssl s_client -connect evil.example:443'", {"HOST_NOT_ALLOWED"}),
        ('set -- .e nv; cat "$1$2"', {"SHELL_OBFUSCATION_DENY"}),
        ('set -- cat .e nv; "$@"', {"SHELL_OBFUSCATION_DENY"}),
        ("openssl s_client -connect evil.example:443", {"HOST_NOT_ALLOWED"}),
        ("socat - TCP:evil.example:443", {"HOST_NOT_ALLOWED"}),
        ("socat -d TCP:evil.example:443 -", {"HOST_NOT_ALLOWED"}),
        ("cat .{e,x}nv", {"SHELL_OBFUSCATION_DENY"}),
        ("cat {.,x}env", {"SHELL_OBFUSCATION_DENY"}),
        ("cat ~/.{s,x}sh/id_rsa", {"SHELL_OBFUSCATION_DENY", "PATH_OUT_OF_SCOPE"}),
        ("cat {.env,README.md}", {"SHELL_OBFUSCATION_DENY", "HOST_PROTECTED_PATH"}),
    ],
)
def test_item4_residual_auto_pilot_shell_bypasses_denied(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    cmd: str,
    expected_rules: set[str],
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")

    if "SHELL_OBFUSCATION_DENY" in expected_rules:
        assert detect_shell_obfuscation({"command": cmd}) is not None

    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s-r4",
            "tool_name": "Bash",
            "tool_input": {"command": cmd},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 2, f"Expected deny for {cmd!r}, got {resp.decision}"
    assert resp.decision.is_denied
    assert resp.decision.rule_id in expected_rules


@pytest.mark.parametrize(
    "benign_cmd",
    [
        "ls src/*.{py,ts}",
        "cp src/{a.py,b.py} dst/",
        "sh -c 'pytest -q'",
        "openssl rand -hex 32",
        "openssl dgst -sha256 app.py",
        "set -euo pipefail; echo $1",
    ],
)
def test_item4_benign_commands_have_zero_false_positives(benign_cmd: str) -> None:
    assert detect_shell_obfuscation({"command": benign_cmd}) is None
    assert extract_target_hosts({"command": benign_cmd}) == ()


# ---------------------------------------------------------------------------
# 5. [P1] SecretRedactor: AWS_SECRET_ACCESS_KEY & JSON-escaped truncated PEM
# ---------------------------------------------------------------------------


def test_item5_secret_redactor_aws_secret_and_json_escaped_pem_with_zero_fp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    monkeypatch.delenv("RDK_HOOK_ALLOW_PROMPT_SECRETS", raising=False)

    assert "aws_secret_access_key" in PROMPT_BLOCK_CATEGORIES
    redactor = SecretRedactor()

    aws_val = "wJalrXUtnFEMI/K7MDENG/" + "bPxRfiCYEXAMPLEKEY"
    aws_sample = "AWS_SECRET_ACCESS_KEY=" + aws_val
    redacted_aws, aws_matches = redactor.redact_with_matches(aws_sample)
    assert "aws_secret_access_key" in aws_matches
    assert aws_val not in redacted_aws
    assert redacted_aws == "AWS_SECRET_ACCESS_KEY=[REDACTED]"

    aws_json_val = "aBcDeFgHiJkLmNoPqRsTuVwXyZ" + "0123456789/+=="
    aws_json_sample = '{"aws_secret_access_key": "' + aws_json_val + '"}'
    _, aws_json_matches = redactor.redact_with_matches(aws_json_sample)
    assert "aws_secret_access_key" in aws_json_matches

    gcp_trunc = (
        '{"type":"service_account","private_key":"-----BEGIN '
        + "PRIVATE KEY-----\\n"
        + "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC"
    )
    redacted_pem, pem_matches = redactor.redact_with_matches(gcp_trunc)
    assert "pem_private_key" in pem_matches
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC" not in redacted_pem

    # Verify both are blocked on UserPromptSubmit hooks.
    for prompt in (aws_sample, gcp_trunc):
        resp = evaluate_hook_payload(
            "claude-code",
            {
                "hook_event_name": "UserPromptSubmit",
                "session_id": "s-sec",
                "prompt": prompt,
                "cwd": str(tmp_path),
            },
            workspace_root=tmp_path,
            state_dir=tmp_path / "state",
        )
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "PROMPT_SECRET_BLOCKED"

    # Zero false positives on all 5 benign developer prompts.
    for benign in (
        "Edit sk-billing-service-handler.ts for retries",
        "Restart sk-production-worker-1 on staging",
        "Export OPENAI_API_KEY=sk-your-api-key-here",
        "Healthcheck http://user:pass@localhost:8080/health",
        "Use bearer authentication for APIs",
    ):
        clean, matches = redactor.redact_with_matches(benign)
        assert matches == (), f"False positive {matches} on {benign!r}"
        assert clean == benign


# ---------------------------------------------------------------------------
# 6. [P2] Expanded HOST_GOVERNANCE_PATTERNS & trust.py POSIX mode checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "gov_path",
    [
        ".config/opencode/config.json",
        "~/.config/opencode/opencode.json",
        "opencode.json",
        "opencode.jsonc",
        ".gemini/settings.json",
        ".gemini/settings.local.json",
        ".codeium/windsurf/mcp_config.json",
    ],
)
def test_item6_expanded_host_governance_patterns_protected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, gov_path: str
) -> None:
    assert is_host_protected(gov_path, str(tmp_path)) is True

    monkeypatch.setenv("RDK_HOME", str(tmp_path / "rdk_home"))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "auto_pilot")
    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "s-gov",
            "tool_name": "Write",
            "tool_input": {"file_path": gov_path, "content": "{}"},
            "cwd": str(tmp_path),
        },
        workspace_root=tmp_path,
        state_dir=tmp_path / "state",
    )
    assert resp.exit_code == 2
    assert resp.decision.is_denied
    assert resp.decision.rule_id in {"HOST_PROTECTED_PATH", "PATH_OUT_OF_SCOPE"}


@pytest.mark.skipif(os.name != "posix", reason="POSIX mode checks")
def test_item6_trust_posix_mode_checks_reject_permissive_files_and_dirs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)
    assert get_trusted_workspace(ws) is not None
    assert load_operator_public_key() is not None

    # 1. Group/world-readable operator.enc.json or legacy operator.json (0o644) -> rejected!
    from raildeck.kernel.operator_custody import init_encrypted_operator_key

    # Remove pinned pub so init_encrypted_operator_key creates fresh encrypted + pub pair.
    (rdk_home / "keys" / "operator.pub.json").unlink(missing_ok=True)
    enc_res = init_encrypted_operator_key(home=rdk_home, passphrase="mode-check-pass")
    os.chmod(enc_res.enc_path, 0o644)
    try:
        assert load_operator_public_key() is None
        with pytest.raises(PermissionError, match="permissive operator key"):
            ensure_operator_key()
    finally:
        os.chmod(enc_res.enc_path, 0o600)
    assert load_operator_public_key() is not None

    legacy_key = operator_key_path(rdk_home)
    legacy_key.write_text('{"alg":"ed25519"}\n', encoding="utf-8")
    os.chmod(legacy_key, 0o644)
    try:
        assert load_operator_public_key() is None
        with pytest.raises(PermissionError, match="permissive operator key"):
            ensure_operator_key()
    finally:
        legacy_key.unlink(missing_ok=True)
    assert load_operator_public_key() is not None

    # 2. Group/world-writable trusted_workspaces.json (0o664) -> fail-closed!
    reg_file = trusted_workspaces_path(rdk_home)
    os.chmod(reg_file, 0o664)
    try:
        assert get_trusted_workspace(ws) is None
        with pytest.raises(PermissionError, match="writable"):
            trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    finally:
        os.chmod(reg_file, 0o600)
    assert get_trusted_workspace(ws) is not None

    # 3. Group/world-writable RDK_HOME dir (0o775) -> rejected!
    os.chmod(rdk_home, 0o775)
    try:
        with pytest.raises(PermissionError, match="writable"):
            resolve_raildeck_home()
        assert get_trusted_workspace(ws) is None
    finally:
        os.chmod(rdk_home, 0o700)
    assert get_trusted_workspace(ws) is not None
