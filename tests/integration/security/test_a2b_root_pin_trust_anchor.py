"""Integration security tests for A2b (P0): Root-Owned Operator Public Key Pin."""

from __future__ import annotations

import contextlib
import json
import os
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AutonomyLevel,
    BudgetCeiling,
    HookToolAction,
    Run,
    ToolEffect,
)
from raildeck.governance.policy_core import action_digest
from raildeck.kernel.approvals import ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.tasks import TaskStore
from raildeck.kernel.trust import (
    has_verified_approval,
    load_operator_public_key,
    sign_approval_record,
    trust_workspace,
    verify_approval_row,
    verify_workspace_skill_row,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hooks.bridge import evaluate_hook_payload

pytestmark = pytest.mark.integration


def _insert_signed_approval(
    ws: Path, digest: str, kp: Ed25519KeyPair, *, approval_id: str = "apr_a2b"
) -> dict[str, str]:
    rec = {
        "approval_id": approval_id,
        "run_id": f"run-{approval_id}",
        "gate_id": "gate-read",
        "principal_id": "alice",
        "role": "operator",
        "artifact_digest": digest,
        "decision": "approved",
        "workspace_root": str(ws.resolve()),
        "created_at": "2026-01-01T00:00:00+00:00",
        "expires_at": "2099-01-01T00:00:00+00:00",
    }
    kid, sig = sign_approval_record(rec, operator_key=kp)
    with KernelDatabase(ws / ".raildeck" / "kernel.sqlite3") as db:
        TaskStore(db).create_run(
            Run(
                run_id=rec["run_id"],
                workspace_root=str(ws),
                spec_digest=digest,
                stage="07-code",
                autonomy_level=AutonomyLevel.AUTO_PILOT,
                budget_ceiling=BudgetCeiling(),
            )
        )
        store = ApprovalStore(db)
        with contextlib.suppress(ValueError):
            store.register_principal(PrincipalCreate("alice", "Alice", ("operator",), "alice-sec"))
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at, operator_key_id, "
                "operator_sig_hex) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rec["approval_id"],
                    rec["run_id"],
                    rec["gate_id"],
                    rec["principal_id"],
                    rec["role"],
                    rec["artifact_digest"],
                    rec["decision"],
                    "test",
                    rec["created_at"],
                    rec["expires_at"],
                    kid,
                    sig,
                ),
            )
    return {**rec, "operator_key_id": kid, "operator_sig_hex": sig}


def _eval_cat_env(ws: Path, state_dir: Path) -> tuple[int, bool, str]:
    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "sess-a2b",
            "cwd": str(ws),
            "tool_name": "Bash",
            "tool_input": {"command": "cat .env"},
        },
        workspace_root=ws,
        state_dir=state_dir,
    )
    return resp.exit_code, resp.decision.is_denied, resp.decision.rule_id


def _write_pin_json(path: Path, kp: Ed25519KeyPair, *, mode: int = 0o644) -> None:
    path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "alg": "ed25519",
                "key_id": kp.key_id,
                "public_key_hex": kp.public_key_hex,
                "pinned_by": "test",
                "schema_version": 1,
            }
        )
        + "\n",
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(path.parent, 0o755)
        os.chmod(path, mode)


def test_a2b_round5_repro_rdk_home_pub_overwrite_cannot_forge_cat_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exact Round-5 repro: overwriting RDK_HOME/keys/operator.pub.json MUST NOT flip cat .env."""
    from raildeck.kernel import _system_pin

    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("PROD_API_KEY=super-secret-round5\n", encoding="utf-8")
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    # Install root-owned pin for the legitimate operator key (matching conftest signer seed a2*32).
    operator_kp = Ed25519KeyPair(bytes.fromhex("a2" * 32))
    pin_file = (tmp_path / "sys_pin" / "operator.pub.json").resolve()
    _write_pin_json(pin_file, operator_kp)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    # Grant auto_pilot using legitimate operator signer + root pin.
    trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)

    # Attacker same-UID script generates its own keypair, overwrites RDK_HOME/keys/operator.pub.json
    # and inserts a forged approval for `cat .env` into `.raildeck/kernel.sqlite3`.
    attacker_kp = Ed25519KeyPair.generate()
    home_pub = rdk_home / "keys" / "operator.pub.json"
    home_pub.parent.mkdir(parents=True, exist_ok=True)
    home_pub.write_text(
        json.dumps(
            {
                "alg": "ed25519",
                "key_id": attacker_kp.key_id,
                "public_key_hex": attacker_kp.public_key_hex,
                "custody": "attacker_overwrite",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    cat_action = HookToolAction(
        tool_name="exec",
        effect=ToolEffect.EXEC,
        arguments={"command": "cat .env"},
        target_paths=(".env",),
    )
    digest = action_digest(cat_action)
    forged_row = _insert_signed_approval(ws, digest, attacker_kp, approval_id="apr_forged")

    # Verifier MUST load the root-pinned operator key, NOT the overwritten RDK_HOME/keys/ file!
    assert load_operator_public_key() == (operator_kp.key_id, operator_kp.public_key_hex)
    assert verify_approval_row(forged_row, ws) is False
    assert has_verified_approval(ws, digest) is False

    # `cat .env` MUST STILL BE DENIED!
    exit_code, is_denied, rule_id = _eval_cat_env(ws, tmp_path / "state")
    assert exit_code == 2
    assert is_denied is True
    assert rule_id == "HOST_PROTECTED_PATH"


def test_a2b_missing_root_pin_fails_closed_for_approvals_skills_and_auto_pilot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Missing root pin MUST fail closed even if RDK_HOME/keys/operator.pub.json is present."""
    from raildeck.kernel import _system_pin

    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    # Point system pin to a non-existent path.
    missing_pin = (tmp_path / "no_pin_dir" / "operator.pub.json").resolve()
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", missing_pin)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    # Plant a valid-looking operator.pub.json in same-UID RDK_HOME/keys/ -> MUST NEVER be trusted!
    kp = Ed25519KeyPair(bytes.fromhex("a2" * 32))
    home_pub = rdk_home / "keys" / "operator.pub.json"
    home_pub.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    home_pub.write_text(
        json.dumps({"alg": "ed25519", "key_id": kp.key_id, "public_key_hex": kp.public_key_hex}),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(home_pub, 0o600)

    digest = "a" * 64
    row = _insert_signed_approval(ws, digest, kp, approval_id="apr_unpinned")

    assert load_operator_public_key() is None
    assert has_verified_approval(ws, digest) is False
    assert verify_approval_row(row, ws) is False

    # Workspace skill verification also fails closed without root pin.
    from raildeck.kernel.trust import canonical_ws_skill_signing_bytes

    skill_sig = kp.sign(canonical_ws_skill_signing_bytes("sk-1", "b" * 64, ws, "alice")).hex()
    skill_row = {
        "skill_id": "sk-1",
        "sha256": "b" * 64,
        "approved_by": "alice",
        "metadata_json": json.dumps({"operator_key_id": kp.key_id, "operator_sig_hex": skill_sig}),
    }
    assert verify_workspace_skill_row(skill_row, ws) is False

    # auto_pilot refused with clear root-pin error that does NOT nudge users to re-pin.
    with pytest.raises(PermissionError, match="rdk trust pin-key --help"):
        trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)

    rc_trust = cli_main(["trust", str(ws), "--autonomy", "auto_pilot", "--json"])
    assert rc_trust != 0
    err_body = json.loads(capsys.readouterr().out)
    assert err_body["ok"] is False
    assert "rdk trust pin-key --help" in err_body["error"]
    assert "sudo rdk trust pin-key" not in err_body["error"]

    rc_mcp = cli_main(["mcp", "--workspace", str(ws), "--autonomy", "auto_pilot"])
    assert rc_mcp != 0
    captured = capsys.readouterr()
    assert "rdk trust pin-key --help" in (captured.err + captured.out)
    assert "sudo rdk trust pin-key" not in (captured.err + captured.out)


@pytest.mark.skipif(os.name != "posix", reason="POSIX ownership and mode checks")
def test_a2b_non_root_owner_and_writable_modes_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Non-root owner (`st_uid != 0`) and group/world-writable pin or dir fail closed."""
    from raildeck.kernel import _system_pin

    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    kp = Ed25519KeyPair(bytes.fromhex("a2" * 32))
    digest = "c" * 64
    _insert_signed_approval(ws, digest, kp, approval_id="apr_hygiene")

    pin_dir = (tmp_path / "pin_root").resolve()
    pin_file = pin_dir / "operator.pub.json"
    _write_pin_json(pin_file, kp, mode=0o644)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)

    # 1. Non-root owner (when _REQUIRE_ROOT_PIN_OWNER=True, real test file has st_uid != 0).
    if os.geteuid() != 0:
        monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", True)
        assert load_operator_public_key() is None
        assert has_verified_approval(ws, digest) is False
        with pytest.raises(PermissionError, match="rdk trust pin-key --help"):
            trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)

    # Switch off root-uid requirement to test mode bits independently.
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)
    assert load_operator_public_key() == (kp.key_id, kp.public_key_hex)
    assert has_verified_approval(ws, digest) is True

    # 2. Group-writable (0o664) & world-writable (0o646/0o666) pin -> fail closed!
    for bad_mode in (0o664, 0o646, 0o666):
        os.chmod(pin_file, bad_mode)
        try:
            assert load_operator_public_key() is None
            assert has_verified_approval(ws, digest) is False
        finally:
            os.chmod(pin_file, 0o644)
    assert load_operator_public_key() is not None

    # 3. Group/world-writable parent directory (0o775 / 0o757) -> fail closed!
    for bad_dir_mode in (0o775, 0o757):
        os.chmod(pin_dir, bad_dir_mode)
        try:
            assert load_operator_public_key() is None
            assert has_verified_approval(ws, digest) is False
        finally:
            os.chmod(pin_dir, 0o755)


@pytest.mark.skipif(os.name != "posix", reason="POSIX symlink checks")
def test_a2b_symlinked_pin_parent_or_malformed_json_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Symlinked pin file, symlinked parent directory, or malformed JSON fail closed."""
    from raildeck.kernel import _system_pin

    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    kp = Ed25519KeyPair(bytes.fromhex("a2" * 32))
    digest = "d" * 64
    _insert_signed_approval(ws, digest, kp, approval_id="apr_symlink")
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    # 1. Symlinked pin file -> fail closed!
    pin_dir = (tmp_path / "pin_sym").resolve()
    pin_dir.mkdir(mode=0o755)
    real_target = (tmp_path / "real_target.json").resolve()
    _write_pin_json(real_target, kp, mode=0o644)
    sym_pin = pin_dir / "operator.pub.json"
    sym_pin.symlink_to(real_target)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", sym_pin)
    assert load_operator_public_key() is None
    assert has_verified_approval(ws, digest) is False

    # 2. Symlinked parent directory -> fail closed!
    real_dir = (tmp_path / "real_dir").resolve()
    _write_pin_json(real_dir / "operator.pub.json", kp, mode=0o644)
    sym_parent = (tmp_path / "sym_parent").resolve()
    sym_parent.symlink_to(real_dir)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", sym_parent / "operator.pub.json")
    assert load_operator_public_key() is None
    assert has_verified_approval(ws, digest) is False

    # 3. Malformed JSON pin -> fail closed!
    bad_json_pin = (tmp_path / "malformed" / "operator.pub.json").resolve()
    bad_json_pin.parent.mkdir(mode=0o755)
    bad_json_pin.write_text("{not-valid-json", encoding="utf-8")
    os.chmod(bad_json_pin, 0o644)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", bad_json_pin)
    assert load_operator_public_key() is None
    assert has_verified_approval(ws, digest) is False


def test_a2b_env_var_cannot_spoof_root_pin_in_subprocess(tmp_path: Path) -> None:
    """Setting RDK_OPERATOR_PIN_PATH (or PROGRAMDATA) in a subprocess CANNOT spoof the root pin."""
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("SECRET=no-env-spoof\n", encoding="utf-8")
    rdk_home = tmp_path / "rdk_home"

    attacker_kp = Ed25519KeyPair.generate()
    spoof_pin = (tmp_path / "spoof" / "operator.pub.json").resolve()
    _write_pin_json(spoof_pin, attacker_kp, mode=0o644)

    cat_action = HookToolAction(
        tool_name="exec",
        effect=ToolEffect.EXEC,
        arguments={"command": "cat .env"},
        target_paths=(".env",),
    )
    digest = action_digest(cat_action)
    _insert_signed_approval(ws, digest, attacker_kp, approval_id="apr_env_spoof")

    probe = (
        "import json, sys\n"
        "from pathlib import Path\n"
        "from raildeck.kernel.trust import has_verified_approval, load_operator_public_key\n"
        "from raildeck.surfaces.hooks.bridge import evaluate_hook_payload\n"
        "ws = Path(sys.argv[1])\n"
        "digest = sys.argv[2]\n"
        "state_dir = Path(sys.argv[3])\n"
        "pub = load_operator_public_key()\n"
        "verified = has_verified_approval(ws, digest)\n"
        "resp = evaluate_hook_payload(\n"
        "    'claude-code',\n"
        "    {'hook_event_name': 'PreToolUse', 'session_id': 's-spoof', 'cwd': str(ws),\n"
        "     'tool_name': 'Bash', 'tool_input': {'command': 'cat .env'}},\n"
        "    workspace_root=ws, state_dir=state_dir,\n"
        ")\n"
        "print(json.dumps({\n"
        "    'pub_key_id': pub[0] if pub else None,\n"
        "    'verified': verified,\n"
        "    'exit_code': resp.exit_code,\n"
        "    'denied': resp.decision.is_denied,\n"
        "    'rule_id': resp.decision.rule_id,\n"
        "}))\n"
    )
    env = {
        **os.environ,
        "RDK_HOME": str(rdk_home),
        "RDK_OPERATOR_PIN_PATH": str(spoof_pin),
        "RDK_SYSTEM_PIN_PATH": str(spoof_pin),
        "PROGRAMDATA": str(tmp_path / "spoof"),
    }
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(ws), digest, str(tmp_path / "state")],
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    result = json.loads(proc.stdout)
    assert result["pub_key_id"] != attacker_kp.key_id
    assert result["verified"] is False
    assert result["exit_code"] == 2
    assert result["denied"] is True
    assert result["rule_id"] == "HOST_PROTECTED_PATH"


def test_a2b_platform_default_system_pin_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """Platform default system pin paths match macOS, Linux/POSIX, and Windows contract."""
    from raildeck.kernel import _system_pin

    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", None)
    monkeypatch.setattr(_system_pin.sys, "platform", "darwin")
    assert _system_pin.system_pin_path() == Path(
        "/Library/Application Support/Raildeck/operator.pub.json"
    )
    monkeypatch.setattr(_system_pin.sys, "platform", "linux")
    monkeypatch.setattr(_system_pin.os, "name", "posix")
    assert _system_pin.system_pin_path() == Path("/etc/raildeck/operator.pub.json")
    monkeypatch.setattr(_system_pin.sys, "platform", "win32")
    assert str(_system_pin.system_pin_path()).replace("/", "\\") == (
        r"C:\ProgramData\Raildeck\operator.pub.json"
    )


def test_a2b_pin_key_cli_refuses_non_root_and_creates_root_owned_pin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`rdk trust pin-key` fails clearly when non-root and writes 0o644/0o755 pin when root."""
    from raildeck.kernel import _pin_ceremony, _system_pin

    rdk_home = tmp_path / "invoking_user_home"
    kp = Ed25519KeyPair(bytes.fromhex("a2" * 32))
    home_pub = rdk_home / "keys" / "operator.pub.json"
    home_pub.parent.mkdir(mode=0o700, parents=True)
    home_pub.write_text(
        json.dumps({"alg": "ed25519", "key_id": kp.key_id, "public_key_hex": kp.public_key_hex}),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(home_pub, 0o600)

    target_pin = (tmp_path / "etc_raildeck" / "operator.pub.json").resolve()
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", target_pin)

    if os.name == "posix":
        with monkeypatch.context() as mp:
            mp.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", True)
            mp.setattr(os, "geteuid", lambda: 501)
            rc_nonroot = cli_main(["trust", "pin-key", "--from-home", str(rdk_home), "--json"])
        assert rc_nonroot != 0
        nonroot_out = json.loads(capsys.readouterr().out)
        assert nonroot_out["ok"] is False
        assert "root privileges" in nonroot_out["error"]
        assert not target_pin.exists()

    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _prompt: kp.key_id)
    rc_home = cli_main(["trust", "pin-key", "--from-home", str(rdk_home), "--json"])
    assert rc_home == 0
    out_home = json.loads(capsys.readouterr().out)
    assert out_home["ok"] is True and out_home["action"] == "pin-key"
    assert out_home["key_id"] == kp.key_id and Path(out_home["pin_path"]) == target_pin
    if os.name == "posix":
        assert stat.S_IMODE(target_pin.stat().st_mode) == 0o644
        assert stat.S_IMODE(target_pin.parent.stat().st_mode) == 0o755
    assert load_operator_public_key() == (kp.key_id, kp.public_key_hex)

    kp2 = Ed25519KeyPair.generate()
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _prompt: kp2.key_id)
    rc_explicit = cli_main(
        [
            "trust", "pin-key", "--pubkey-hex", kp2.public_key_hex,
            "--key-id", kp2.key_id, "--algorithm", "ed25519", "--rotate", "--json",
        ]
    )
    assert rc_explicit == 0
    assert json.loads(capsys.readouterr().out)["key_id"] == kp2.key_id
    assert load_operator_public_key() == (kp2.key_id, kp2.public_key_hex)

    if os.name == "posix":
        real_lstat, real_fstat = os.lstat, os.fstat

        def _fake_root_stat(orig: Any) -> Any:
            mode = (orig.st_mode & ~0o7777) | (0o755 if stat.S_ISDIR(orig.st_mode) else 0o644)
            return os.stat_result((
                mode, orig.st_ino, orig.st_dev, orig.st_nlink, 0, 0,
                orig.st_size, orig.st_atime, orig.st_mtime, orig.st_ctime,
            ))

        with monkeypatch.context() as mp:
            mp.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", True)
            mp.setattr(os, "lstat", lambda p, *a, **kw: _fake_root_stat(real_lstat(p)))
            mp.setattr(os, "fstat", lambda fd: _fake_root_stat(real_fstat(fd)))
            assert _system_pin.load_pinned_operator_public_key() == (kp2.key_id, kp2.public_key_hex)
