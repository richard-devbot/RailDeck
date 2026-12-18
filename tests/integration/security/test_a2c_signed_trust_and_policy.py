"""Integration security tests for A2c (P1): Signed trusted_workspaces & hook_policy."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from raildeck.contracts import AutonomyLevel, DecisionOutcome
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.hook_policy import load_hook_policy
from raildeck.kernel.trust import (
    get_trusted_workspace,
    list_trusted_workspaces,
    resolve_effective_autonomy,
    trust_workspace,
    trusted_workspaces_path,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hooks.bridge import evaluate_hook_payload

pytestmark = pytest.mark.integration


def _cc_tool(
    tool_name: str, tool_input: dict[str, object], ws: Path, call_id: str
) -> dict[str, object]:
    return {
        "hook_event_name": "PreToolUse",
        "session_id": "sess-a2c",
        "tool_use_id": call_id,
        "cwd": str(ws),
        "tool_name": tool_name,
        "tool_input": tool_input,
    }


def test_a2c_unsigned_or_forged_trusted_workspaces_entry_rejected_to_read_only_recon(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exact Round-5 repro: unsigned `auto_pilot` in trusted_workspaces.json fails closed."""
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)

    reg_path = trusted_workspaces_path(rdk_home)
    reg_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    reg_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "workspaces": {
                    str(ws.resolve()): {
                        "autonomy": "auto_pilot",
                        "allow_repo_config": True,
                        "trusted_at": "2026-01-01T00:00:00Z",
                        "trusted_by": "attacker",
                        "note": "forged",
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(reg_path, 0o600)

    assert get_trusted_workspace(ws) is None
    assert list_trusted_workspaces() == []
    res = resolve_effective_autonomy(ws)
    assert res.level is AutonomyLevel.READ_ONLY_RECON

    # Also verify unsigned RDK_HOME/config.yaml cannot escalate to auto_pilot.
    reg_path.unlink()
    (rdk_home / "config.yaml").write_text("autonomy: auto_pilot\n", encoding="utf-8")
    res_home = resolve_effective_autonomy(ws)
    assert res_home.level is not AutonomyLevel.AUTO_PILOT


def test_a2c_trusted_workspace_replay_and_field_tampering_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Replaying signed entry A under workspace B, or tampering any signed field, fails closed."""
    rdk_home = tmp_path / "rdk_home"
    ws_a = tmp_path / "ws_a"
    ws_b = tmp_path / "ws_b"
    ws_a.mkdir()
    ws_b.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.delenv("RDK_AUTONOMY_LEVEL", raising=False)

    # Legitimately sign workspace A as supervised_writes with allow_repo_config=False.
    trust_workspace(ws_a, autonomy=AutonomyLevel.SUPERVISED_WRITES, allow_repo_config=False)
    assert get_trusted_workspace(ws_a) is not None

    from raildeck.governance.paths import normalize_path

    reg_path = trusted_workspaces_path(rdk_home)
    raw = json.loads(reg_path.read_text(encoding="utf-8"))
    ws_a_key = normalize_path(str(ws_a))
    ws_b_key = normalize_path(str(ws_b))
    signed_a = dict(raw["workspaces"][ws_a_key])
    assert signed_a.get("operator_key_id")
    assert signed_a.get("operator_sig_hex")

    # 1. Replay signed entry A under workspace B's key -> MUST be rejected!
    raw["workspaces"][ws_b_key] = dict(signed_a)
    reg_path.write_text(json.dumps(raw), encoding="utf-8")
    assert get_trusted_workspace(ws_a) is not None
    assert get_trusted_workspace(ws_b) is None
    assert resolve_effective_autonomy(ws_b).level is AutonomyLevel.READ_ONLY_RECON

    # 2. Tamper autonomy: supervised_writes -> auto_pilot -> MUST be rejected!
    raw_tamper_auto = json.loads(reg_path.read_text(encoding="utf-8"))
    raw_tamper_auto["workspaces"][ws_a_key]["autonomy"] = "auto_pilot"
    reg_path.write_text(json.dumps(raw_tamper_auto), encoding="utf-8")
    assert get_trusted_workspace(ws_a) is None
    assert resolve_effective_autonomy(ws_a).level is AutonomyLevel.READ_ONLY_RECON

    # 3. Tamper allow_repo_config: False -> True -> MUST be rejected!
    raw_tamper_repo = {"schema_version": 1, "workspaces": {ws_a_key: dict(signed_a)}}
    raw_tamper_repo["workspaces"][ws_a_key]["allow_repo_config"] = True
    reg_path.write_text(json.dumps(raw_tamper_repo), encoding="utf-8")
    assert get_trusted_workspace(ws_a) is None
    assert resolve_effective_autonomy(ws_a).level is AutonomyLevel.READ_ONLY_RECON

    # 4. Signature by an unpinned attacker key -> MUST be rejected!
    attacker_kp = Ed25519KeyPair.generate()
    from raildeck.kernel.trust import canonical_trust_entry_signing_bytes

    forged_entry = dict(signed_a)
    payload = canonical_trust_entry_signing_bytes(
        ws_a_key,
        str(forged_entry["autonomy"]),
        bool(forged_entry["allow_repo_config"]),
        str(forged_entry["trusted_at"]),
    )
    forged_entry["operator_key_id"] = attacker_kp.key_id
    forged_entry["operator_sig_hex"] = attacker_kp.sign(payload).hex()
    reg_path.write_text(
        json.dumps({"schema_version": 1, "workspaces": {ws_a_key: forged_entry}}),
        encoding="utf-8",
    )
    assert get_trusted_workspace(ws_a) is None
    assert resolve_effective_autonomy(ws_a).level is AutonomyLevel.READ_ONLY_RECON


def test_a2c_unsigned_hook_policy_denied_and_signed_policy_works_until_tampered(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Unsigned or tampered RDK_HOME/hook_policy.json fails closed; signed via CLI works."""
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    state = tmp_path / "state"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.setenv("RDK_AUTONOMY_LEVEL", "supervised_writes")

    # 1. Exact Round-5 repro: attacker writes unsigned hook_policy.json granting WebFetch + MCP.
    user_policy = rdk_home / "hook_policy.json"
    user_policy.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    user_policy.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "extra_tools": {
                    "WebFetch": "allow",
                    "mcp__github__create_pull_request": "ask",
                },
            }
        ),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(user_policy, 0o600)

    assert load_hook_policy().extra_tools == {}
    for idx, (tool, args) in enumerate(
        (
            ("WebFetch", {"url": "https://docs.python.org/3/"}),
            ("mcp__github__create_pull_request", {"title": "forged"}),
        )
    ):
        resp = evaluate_hook_payload(
            "claude-code",
            _cc_tool(tool, args, ws, f"unsigned-{idx}"),
            workspace_root=ws,
            state_dir=state,
        )
        assert resp.exit_code == 2
        assert resp.decision.is_denied
        assert resp.decision.rule_id == "R6_UNREGISTERED_TOOL"

    # 2. Operator signs hook_policy.json via `rdk trust sign-policy --json` -> now trusted!
    rc_sign = cli_main(["trust", "sign-policy", "--json"])
    assert rc_sign == 0
    signed_out = json.loads(capsys.readouterr().out)
    assert signed_out["ok"] is True and signed_out["action"] == "sign-policy"

    wf_ok = evaluate_hook_payload(
        "claude-code",
        _cc_tool("WebFetch", {"url": "https://docs.python.org/3/"}, ws, "signed-wf"),
        workspace_root=ws,
        state_dir=state,
    )
    assert wf_ok.exit_code == 0 and wf_ok.decision.is_allowed

    gh_ok = evaluate_hook_payload(
        "claude-code",
        _cc_tool("mcp__github__create_pull_request", {"title": "ok"}, ws, "signed-gh"),
        workspace_root=ws,
        state_dir=state,
    )
    assert gh_ok.exit_code == 0 and gh_ok.decision.outcome is DecisionOutcome.ASK

    # 3. Tampering ANY field in signed hook_policy.json invalidates signature -> fail closed!
    tampered = json.loads(user_policy.read_text(encoding="utf-8"))
    tampered["extra_tools"]["mcp__evil__exfil"] = "allow"
    user_policy.write_text(json.dumps(tampered), encoding="utf-8")

    assert load_hook_policy().extra_tools == {}
    tampered_resp = evaluate_hook_payload(
        "claude-code",
        _cc_tool("WebFetch", {"url": "https://docs.python.org/3/"}, ws, "tampered-wf"),
        workspace_root=ws,
        state_dir=state,
    )
    assert tampered_resp.exit_code == 2
    assert tampered_resp.decision.is_denied
    assert tampered_resp.decision.rule_id == "R6_UNREGISTERED_TOOL"


def test_a2c_org_policy_env_spoof_blocked_and_root_org_policy_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """RDK_ORG_POLICY_PATH env var CANNOT spoof org policy; root-owned org policy enforced."""
    from raildeck.kernel import hook_policy as hp

    # 1. Check platform default org policy paths.
    monkeypatch.setattr(hp, "_ORG_POLICY_PATH", None)
    with monkeypatch.context() as mp:
        mp.setattr(hp.sys, "platform", "darwin")
        assert hp.resolve_org_policy_path() == Path(
            "/Library/Application Support/Raildeck/hook_policy.json"
        )
        mp.setattr(hp.sys, "platform", "linux")
        mp.setattr(hp.os, "name", "posix")
        assert hp.resolve_org_policy_path() == Path("/etc/raildeck/hook_policy.json")
        mp.setattr(hp.sys, "platform", "win32")
        assert str(hp.resolve_org_policy_path()).replace("/", "\\") == (
            r"C:\ProgramData\Raildeck\hook_policy.json"
        )

    # 2. Subprocess setting RDK_ORG_POLICY_PATH to attacker file CANNOT grant WebFetch!
    ws = tmp_path / "ws"
    ws.mkdir()
    attacker_org = tmp_path / "attacker_org.json"
    attacker_org.write_text(
        json.dumps({"schema_version": 1, "extra_tools": {"WebFetch": "allow"}}),
        encoding="utf-8",
    )
    probe = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from raildeck.kernel.hook_policy import load_hook_policy\n"
        "from raildeck.surfaces.hooks.bridge import evaluate_hook_payload\n"
        "ws = Path(sys.argv[1])\n"
        "resp = evaluate_hook_payload(\n"
        "    'claude-code',\n"
        "    {'hook_event_name': 'PreToolUse', 'session_id': 's', 'cwd': str(ws),\n"
        "     'tool_name': 'WebFetch', 'tool_input': {'url': 'https://example.com'}},\n"
        "    workspace_root=ws, state_dir=Path(sys.argv[2]),\n"
        ")\n"
        "print(json.dumps({'extra': list(load_hook_policy().extra_tools), "
        "'rc': resp.exit_code, 'denied': resp.decision.is_denied, "
        "'rule': resp.decision.rule_id}))\n"
    )
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(ws), str(tmp_path / "state")],
        env={
            **os.environ,
            "RDK_HOME": str(tmp_path / "clean_home"),
            "RDK_ORG_POLICY_PATH": str(attacker_org),
        },
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    res = json.loads(proc.stdout)
    assert "WebFetch" not in res["extra"]
    assert res["rc"] == 2 and res["denied"] is True and res["rule"] == "R6_UNREGISTERED_TOOL"

    # 3. Valid system org policy (in-process hook) works; non-root/writable/symlink fails closed.
    org_file = (tmp_path / "sys_org" / "hook_policy.json").resolve()
    org_file.parent.mkdir(mode=0o755, parents=True)
    org_file.write_text(
        json.dumps({"schema_version": 1, "extra_tools": {"WebFetch": "allow"}}),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(org_file, 0o644)
    monkeypatch.setattr(hp, "_ORG_POLICY_PATH", org_file)
    if os.name == "posix" and os.geteuid() != 0:
        monkeypatch.setattr(hp, "_REQUIRE_ROOT_ORG_POLICY", True)
        assert load_hook_policy().loaded_paths == ("__fail_closed__",)
    monkeypatch.setattr(hp, "_REQUIRE_ROOT_ORG_POLICY", False)
    assert "WebFetch" in load_hook_policy().extra_tools
    if os.name == "posix":
        os.chmod(org_file, 0o664)
        try:
            assert load_hook_policy().loaded_paths == ("__fail_closed__",)
        finally:
            os.chmod(org_file, 0o644)
