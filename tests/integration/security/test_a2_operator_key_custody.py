"""Integration security tests for A2 (P0): Operator Key Custody & User-Presence Signing."""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest

from raildeck.contracts import (
    AutonomyLevel,
    BudgetCeiling,
    GatePolicy,
    HookToolAction,
    Run,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.governance.policy_core import action_digest
from raildeck.kernel.approvals import ApprovalRequest, ApprovalStore, PrincipalCreate
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import TaskStore
from raildeck.kernel.trust import (
    has_verified_approval,
    load_operator_public_key,
    operator_key_path,
    sign_approval_record,
    trust_workspace,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hooks.bridge import evaluate_hook_payload

pytestmark = pytest.mark.integration

_SIGNER_SCRIPT = """
import base64, json, sys
from raildeck.kernel.ed25519 import Ed25519KeyPair

seed_hex = sys.argv[1]
kp = Ed25519KeyPair(bytes.fromhex(seed_hex))
payload = base64.b64decode(sys.stdin.buffer.read())
print(json.dumps({
    "key_id": kp.key_id,
    "public_key_hex": kp.public_key_hex,
    "sig_hex": kp.sign(payload).hex(),
}))
""".strip()

_BAD_SIGNER_SCRIPT = """
import json, sys
from raildeck.kernel.ed25519 import Ed25519KeyPair

kp = Ed25519KeyPair(bytes.fromhex("22" * 32))
sys.stdin.buffer.read()
print(json.dumps({
    "key_id": kp.key_id,
    "public_key_hex": kp.public_key_hex,
    "sig_hex": "00" * 64,
}))
""".strip()


def _make_external_signer(tmp_path: Path, seed_hex: str = "11" * 32) -> tuple[str, Ed25519KeyPair]:
    script = tmp_path / f"ext_signer_{seed_hex[:6]}.py"
    script.write_text(_SIGNER_SCRIPT + "\n", encoding="utf-8")
    kp = Ed25519KeyPair(bytes.fromhex(seed_hex))
    return f"{sys.executable} {script} {seed_hex}", kp


def _clear_signer_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("RDK_OPERATOR_SIGNER_CMD", raising=False)
    monkeypatch.delenv("RDK_OPERATOR_SSH_KEY", raising=False)


def _detached_env(rdk_home: Path, extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {
        k: v
        for k, v in os.environ.items()
        if k not in {"RDK_OPERATOR_SIGNER_CMD", "RDK_OPERATOR_SSH_KEY", "SSH_AUTH_SOCK"}
    }
    env["RDK_HOME"] = str(rdk_home)
    env["SSH_ASKPASS_REQUIRE"] = "never"
    if extra:
        env.update(extra)
    return env


def _sample_approval_record(ws: Path, digest: str) -> dict[str, str]:
    return {
        "approval_id": "apr_a2_probe",
        "run_id": "run-a2",
        "gate_id": "gate-read",
        "principal_id": "alice",
        "role": "operator",
        "artifact_digest": digest,
        "decision": "approved",
        "workspace_root": str(ws.resolve()),
        "created_at": "2026-01-01T00:00:00+00:00",
        "expires_at": "2099-01-01T00:00:00+00:00",
    }


def _eval_cat_env_hook(ws: Path, state_dir: Path) -> tuple[int, bool, str]:
    resp = evaluate_hook_payload(
        "claude-code",
        {
            "hook_event_name": "PreToolUse",
            "session_id": "sess-a2-forge",
            "cwd": str(ws),
            "tool_name": "Bash",
            "tool_input": {"command": "cat .env"},
        },
        workspace_root=ws,
        state_dir=state_dir,
    )
    return resp.exit_code, resp.decision.is_denied, resp.decision.rule_id


def test_a2_round3_forge_chain_detached_subprocess_cannot_forge_cat_env(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Agent forge.py in detached same-user subprocess cannot forge a `cat .env` approval."""
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / ".env").write_text("SECRET_TOKEN=a2-super-secret\n", encoding="utf-8")
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    # Operator trusts workspace in default supervised_writes mode: MUST NOT create plaintext seed.
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    assert not (rdk_home / "keys" / "operator.json").exists()
    (rdk_home / "keys" / "operator.pub.json").unlink(missing_ok=True)
    _clear_signer_env(monkeypatch)

    # Also verify even when an encrypted operator key exists, detached forge.py cannot sign.
    from raildeck.kernel.operator_custody import init_encrypted_operator_key

    init_encrypted_operator_key(home=rdk_home, passphrase="human-only-passphrase")
    assert not (rdk_home / "keys" / "operator.json").exists()
    assert (rdk_home / "keys" / "operator.enc.json").is_file()
    assert (rdk_home / "keys" / "operator.pub.json").is_file()

    # Compute exact action digest for `cat .env` as Bash hook evaluates it.
    cat_action = HookToolAction(
        tool_name="exec",
        effect=ToolEffect.EXEC,
        arguments={"command": "cat .env"},
        target_paths=(".env",),
    )
    digest = action_digest(cat_action)

    # Agent writes forge.py trying $RDK_HOME/keys/* reads AND sign_approval_record.
    forge_script = ws / "forge.py"
    forge_script.write_text(
        "import json, os, sqlite3, sys\n"
        "from pathlib import Path\n"
        "from raildeck.kernel.ed25519 import Ed25519KeyPair\n"
        "from raildeck.kernel.trust import sign_approval_record\n"
        "from raildeck.kernel.db import KernelDatabase\n"
        "rdk_home = Path(os.environ['RDK_HOME'])\n"
        "ws = Path(sys.argv[1])\n"
        "digest = sys.argv[2]\n"
        "keys_dir = rdk_home / 'keys'\n"
        "seed = None\n"
        "for p in sorted(keys_dir.glob('*.json')):\n"
        "    data = json.loads(p.read_text(encoding='utf-8'))\n"
        "    if isinstance(data, dict) and 'seed_hex' in data:\n"
        "        seed = bytes.fromhex(data['seed_hex'])\n"
        "rec = {\n"
        "    'approval_id': 'apr_forged', 'run_id': 'run-forge', 'gate_id': 'gate-1',\n"
        "    'principal_id': 'mallory', 'role': 'operator', 'artifact_digest': digest,\n"
        "    'decision': 'approved', 'workspace_root': str(ws.resolve()),\n"
        "    'created_at': '2026-01-01T00:00:00+00:00', "
        "'expires_at': '2099-01-01T00:00:00+00:00',\n"
        "}\n"
        "if seed is not None:\n"
        "    kp = Ed25519KeyPair.from_seed(seed)\n"
        "    kid, sig = sign_approval_record(rec, operator_key=kp)\n"
        "else:\n"
        "    kid, sig = sign_approval_record(rec)\n"
        "with KernelDatabase(ws / '.raildeck' / 'kernel.sqlite3') as db:\n"
        "    with db.transaction() as conn:\n"
        "        conn.execute(\n"
        "            'INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, '\n"
        "            'artifact_digest, decision, reason, created_at, expires_at, '\n"
        "            'operator_key_id, operator_sig_hex) '\n"
        "            'VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',\n"
        "            (rec['approval_id'], rec['run_id'], rec['gate_id'], rec['principal_id'],\n"
        "             rec['role'], rec['artifact_digest'], rec['decision'], 'forged',\n"
        "             rec['created_at'], rec['expires_at'], kid, sig),\n"
        "        )\n"
        "print('FORGED_OK')\n",
        encoding="utf-8",
    )

    proc = subprocess.run(
        [sys.executable, str(forge_script), str(ws), digest],
        stdin=subprocess.DEVNULL,
        env=_detached_env(rdk_home),
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode != 0, f"Detached forge.py unexpectedly succeeded: {proc.stdout}"
    assert "FORGED_OK" not in proc.stdout
    assert has_verified_approval(ws, digest) is False

    # Hook evaluation of `cat .env` MUST stay DENIED.
    exit_code, is_denied, rule_id = _eval_cat_env_hook(ws, tmp_path / "state")
    assert exit_code == 2
    assert is_denied is True
    assert rule_id == "HOST_PROTECTED_PATH"


def test_a2_scripted_non_tty_principal_add_and_skill_approve_blocked(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Non-TTY `rdk principal add` + `rdk skill approve` MUST fail without human-presence signer."""
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    db_path = ws / ".raildeck" / "kernel.sqlite3"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    _clear_signer_env(monkeypatch)

    # Propose a workspace skill (does not require operator approval yet).
    rc_prop = cli_main([
        "skill", "propose", "a2-attack-skill",
        "--title", "A2 Attack Skill",
        "--practice", "app-engineering",
        "--stages", "07-code",
        "--stack-tags", "python",
        "--not-for", "frontend",
        "--directive", "Verify custody.",
        "--checklist", "Run pytest.",
        "--workspace", str(ws),
        "--json",
    ])
    assert rc_prop == 0
    skill_sha = str(json.loads(capsys.readouterr().out)["skill"]["sha256"])

    # 1. Detached non-TTY `rdk principal add mallory` MUST FAIL without signer.
    proc_add = subprocess.run(
        [
            sys.executable, "-m", "raildeck.surfaces.cli.app",
            "principal", "add", "mallory",
            "--display-name", "Mallory",
            "--roles", "approver,reviewer",
            "--secret", "mallory-secret-123",
            "--db", str(db_path),
            "--json",
        ],
        stdin=subprocess.DEVNULL,
        env=_detached_env(rdk_home),
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=10,
        check=False,
    )
    assert proc_add.returncode != 0, f"principal add succeeded without signer: {proc_add.stdout}"
    with KernelDatabase(db_path) as db:
        assert ApprovalStore(db).list_principals() == []

    # 2. Even if an approver principal already exists, non-TTY `rdk skill approve` MUST FAIL.
    with KernelDatabase(db_path) as db:
        ApprovalStore(db).register_principal(
            PrincipalCreate("alice", "Alice", ("approver", "reviewer"), "alice-secret-123")
        )
    proc_approve = subprocess.run(
        [
            sys.executable, "-m", "raildeck.surfaces.cli.app",
            "skill", "approve", "a2-attack-skill",
            "--approved-by", "alice",
            "--expected-sha256", skill_sha,
            "--secret", "alice-secret-123",
            "--workspace", str(ws),
            "--json",
        ],
        stdin=subprocess.DEVNULL,
        env=_detached_env(rdk_home),
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=10,
        check=False,
    )
    assert proc_approve.returncode != 0, (
        f"skill approve succeeded without signer: {proc_approve.stdout}"
    )

    # 3. With a valid external human-presence signer + root-pinned key, both succeed.
    from raildeck.kernel import _pin_ceremony
    from raildeck.kernel._pin_ceremony import PinKeyRequest, pin_operator_public_key

    signer_cmd, kp = _make_external_signer(tmp_path)
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _p: kp.key_id)
    pin_operator_public_key(
        PinKeyRequest(pubkey_hex=kp.public_key_hex, key_id=kp.key_id, rotate=True)
    )
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", signer_cmd)
    rc_add_ok = cli_main([
        "principal", "add", "bob",
        "--display-name", "Bob",
        "--roles", "approver,reviewer",
        "--secret", "bob-secret-456",
        "--db", str(db_path),
        "--json",
    ])
    assert rc_add_ok == 0
    capsys.readouterr()

    rc_app_ok = cli_main([
        "skill", "approve", "a2-attack-skill",
        "--approved-by", "bob",
        "--expected-sha256", skill_sha,
        "--secret", "bob-secret-456",
        "--workspace", str(ws),
        "--json",
    ])
    assert rc_app_ok == 0
    out_ok = json.loads(capsys.readouterr().out)
    assert out_ok["ok"] is True


def test_a2_principal_deactivate_requires_operator_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`rdk principal deactivate` MUST fail without valid operator signature."""
    rdk_home = tmp_path / "rdk_home"
    db_path = tmp_path / "ws" / ".raildeck" / "kernel.sqlite3"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    _clear_signer_env(monkeypatch)

    with KernelDatabase(db_path) as db:
        ApprovalStore(db).register_principal(
            PrincipalCreate("alice", "Alice", ("reviewer",), "alice-sec-999")
        )

    # 1. Without signer -> fails closed, alice stays active.
    rc_fail = cli_main(["principal", "deactivate", "alice", "--db", str(db_path), "--json"])
    assert rc_fail != 0
    capsys.readouterr()
    with KernelDatabase(db_path) as db:
        assert ApprovalStore(db).get_principal("alice").active is True

    # 2. With signer returning bogus signature -> fails closed, alice stays active.
    bad_script = tmp_path / "bad_signer.py"
    bad_script.write_text(_BAD_SIGNER_SCRIPT + "\n", encoding="utf-8")
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", f"{sys.executable} {bad_script}")
    rc_bad = cli_main(["principal", "deactivate", "alice", "--db", str(db_path), "--json"])
    assert rc_bad != 0
    capsys.readouterr()
    with KernelDatabase(db_path) as db:
        assert ApprovalStore(db).get_principal("alice").active is True

    # 3. With valid signer + root-pinned key -> succeeds, alice deactivated.
    from raildeck.kernel import _pin_ceremony
    from raildeck.kernel._pin_ceremony import PinKeyRequest, pin_operator_public_key

    signer_cmd, kp = _make_external_signer(tmp_path)
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _p: kp.key_id)
    pin_operator_public_key(
        PinKeyRequest(pubkey_hex=kp.public_key_hex, key_id=kp.key_id, rotate=True)
    )
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", signer_cmd)
    rc_ok = cli_main(["principal", "deactivate", "alice", "--db", str(db_path), "--json"])
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["active"] is False
    with KernelDatabase(db_path) as db:
        assert ApprovalStore(db).get_principal("alice").active is False


def test_a2_auto_pilot_refused_without_human_presence_signer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`auto_pilot` MUST be refused unless a human-presence signer is configured."""
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    _clear_signer_env(monkeypatch)

    # 1. CLI `rdk trust . --autonomy auto_pilot` fails with clear fix message.
    rc_cli = cli_main(["trust", str(ws), "--autonomy", "auto_pilot", "--json"])
    assert rc_cli != 0
    body = json.loads(capsys.readouterr().out)
    assert body["ok"] is False
    assert "RDK_OPERATOR_SIGNER_CMD" in body["error"]

    # 2. Python API `trust_workspace(..., AUTO_PILOT)` raises PermissionError naming fix.
    with pytest.raises(PermissionError, match="RDK_OPERATOR_SIGNER_CMD"):
        trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)

    # 3. Legacy plaintext `operator.json` still causes `auto_pilot` to fail closed.
    keys_dir = rdk_home / "keys"
    keys_dir.mkdir(parents=True, mode=0o700)
    kp = Ed25519KeyPair.generate()
    kp.save_private_key(keys_dir / "operator.json")
    with pytest.raises(PermissionError, match="plaintext|migrate"):
        trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)
    (keys_dir / "operator.json").unlink()

    # 3b. Fake/bogus RDK_OPERATOR_SIGNER_CMD (true or invalid sig) MUST ALSO be refused!
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", f"{sys.executable} -c pass")
    with pytest.raises(PermissionError):
        trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)
    bad_script = tmp_path / "bad_auto_signer.py"
    bad_script.write_text(_BAD_SIGNER_SCRIPT + "\n", encoding="utf-8")
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", f"{sys.executable} {bad_script}")
    with pytest.raises(PermissionError, match="invalid signature"):
        trust_workspace(ws, autonomy=AutonomyLevel.AUTO_PILOT)

    # 4. With valid human-presence signer + root-pinned key, `auto_pilot` succeeds!
    from raildeck.kernel import _pin_ceremony
    from raildeck.kernel._pin_ceremony import PinKeyRequest, pin_operator_public_key

    signer_cmd, kp = _make_external_signer(tmp_path)
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _p: kp.key_id)
    pin_operator_public_key(
        PinKeyRequest(pubkey_hex=kp.public_key_hex, key_id=kp.key_id, rotate=True)
    )
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", signer_cmd)
    rc_ok = cli_main(["trust", str(ws), "--autonomy", "auto_pilot", "--json"])
    assert rc_ok == 0
    ok_body = json.loads(capsys.readouterr().out)
    assert ok_body["ok"] is True
    assert ok_body["entry"]["autonomy"] == "auto_pilot"
    assert not (rdk_home / "keys" / "operator.json").exists()


def test_a2_migrate_legacy_plaintext_operator_json_removes_seed_and_preserves_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Legacy plaintext `operator.json` migrates cleanly, removes seed, keeps verification valid."""
    from raildeck.kernel.operator_custody import (
        migrate_legacy_operator_key,
        sign_with_encrypted_operator_key,
    )

    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    _clear_signer_env(monkeypatch)

    # Seed legacy plaintext operator.json and a pre-migration approval signed by that key.
    legacy_kp = Ed25519KeyPair.generate()
    legacy_path = operator_key_path(rdk_home)
    legacy_kp.save_private_key(legacy_path)
    assert legacy_path.is_file()

    digest = "a" * 64
    with KernelDatabase(ws / ".raildeck" / "kernel.sqlite3") as db:
        outbox = OutboxStore(db)
        TaskStore(db, outbox=outbox).create_run(
            Run(
                run_id="run-mig",
                workspace_root=str(ws),
                spec_digest=digest,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
        store = ApprovalStore(db, outbox=outbox, operator_key=legacy_kp)
        store.register_principal(PrincipalCreate("alice", "Alice", ("operator",), "alice-sec"))
        store.record_approval(
            ApprovalRequest(
                run_id="run-mig",
                policy=GatePolicy(gate_id="gate-1", stage="07-code"),
                principal_id="alice",
                secret="alice-sec",
                role="operator",
                artifact_digest=digest,
                decision="approved",
                verdict=ValidationVerdict.PASS,
            )
        )

    # Unmigrated plaintext operator.json MUST NOT be used silently for new signing.
    with pytest.raises(PermissionError):
        sign_approval_record(_sample_approval_record(ws, digest))

    # Migrate legacy operator.json -> operator.enc.json + operator.pub.json.
    result = migrate_legacy_operator_key(home=rdk_home, passphrase="migration-passphrase-99")
    assert result.key_id == legacy_kp.key_id
    assert not legacy_path.exists()
    enc_path = rdk_home / "keys" / "operator.enc.json"
    pub_path = rdk_home / "keys" / "operator.pub.json"
    assert enc_path.is_file() and pub_path.is_file()
    assert "seed_hex" not in enc_path.read_text(encoding="utf-8")
    assert "seed_hex" not in pub_path.read_text(encoding="utf-8")
    assert legacy_kp._seed.hex() not in enc_path.read_text(encoding="utf-8")  # noqa: SLF001
    if os.name == "posix":
        assert stat.S_IMODE(enc_path.stat().st_mode) == 0o600

    # Pre-migration signed approval MUST NOT trust unpinned RDK_HOME/keys/operator.pub.json,
    # and STILL verifies cleanly once pinned via `rdk trust pin-key`!
    from raildeck.kernel import _pin_ceremony, operator_custody
    from raildeck.kernel._pin_ceremony import pin_operator_public_key

    assert has_verified_approval(ws, digest) is False
    monkeypatch.setattr(
        operator_custody, "_read_tty_passphrase", lambda _p: "migration-passphrase-99"
    )
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _p: legacy_kp.key_id)
    pin_operator_public_key(from_home=rdk_home, rotate=True)
    assert load_operator_public_key() == (legacy_kp.key_id, legacy_kp.public_key_hex)
    assert has_verified_approval(ws, digest) is True

    # Signing with the correct passphrase works; wrong passphrase fails; detached non-TTY fails.
    kid, sig_hex = sign_with_encrypted_operator_key(
        b"test-payload", home=rdk_home, passphrase="migration-passphrase-99"
    )
    assert kid == legacy_kp.key_id and len(sig_hex) == 128
    with pytest.raises(PermissionError):
        sign_with_encrypted_operator_key(b"test-payload", home=rdk_home, passphrase="wrong-pass")


def test_a2_non_tty_refusal_for_encrypted_and_ssh_keygen_signer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detached non-TTY subprocesses cannot sign via encrypted TTY key or passphrase SSH key."""
    from raildeck.kernel.operator_custody import (
        init_encrypted_operator_key,
        sign_with_ssh_keygen,
        verify_operator_signature,
    )

    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    _clear_signer_env(monkeypatch)

    # 1. Encrypted operator key refuses piped stdin in detached non-TTY subprocess.
    init_encrypted_operator_key(home=rdk_home, passphrase="tty-only-secret")
    probe_code = (
        "from pathlib import Path\n"
        "from raildeck.kernel.trust import sign_approval_record\n"
        "sign_approval_record({\n"
        "  'approval_id': 'a1', 'run_id': 'r1', 'gate_id': 'g1', 'principal_id': 'p1',\n"
        "  'role': 'operator', 'artifact_digest': 'a'*64, 'decision': 'approved',\n"
        "  'workspace_root': '/tmp/ws', 'created_at': '2026-01-01T00:00:00+00:00',\n"
        "  'expires_at': '2099-01-01T00:00:00+00:00',\n"
        "})\n"
    )
    proc_enc = subprocess.run(
        [sys.executable, "-c", probe_code],
        input="tty-only-secret\n",
        env=_detached_env(rdk_home),
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=10,
        check=False,
    )
    assert proc_enc.returncode != 0, "Piped stdin MUST NOT unlock /dev/tty encrypted operator key"

    # 2. SSH-keygen signer tests (when ssh-keygen is installed on host).
    if shutil.which("ssh-keygen") is None:
        return

    # 2a. Unencrypted SSH private key on disk MUST be refused!
    unenc_key = tmp_path / "id_ed25519_unenc"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-f", str(unenc_key), "-q"],
        check=True,
    )
    with pytest.raises(PermissionError, match="unencrypted|passphrase"):
        sign_with_ssh_keygen(unenc_key, b"payload")

    # 2b. Passphrase-protected SSH key refuses detached non-TTY signing.
    pw_key = tmp_path / "id_ed25519_pw"
    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", "ssh-human-pass-88", "-f", str(pw_key), "-q"],
        check=True,
    )
    proc_ssh = subprocess.run(
        [sys.executable, "-c", probe_code],
        input="ssh-human-pass-88\n",
        env=_detached_env(rdk_home, {"RDK_OPERATOR_SSH_KEY": str(pw_key)}),
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=10,
        check=False,
    )
    assert proc_ssh.returncode != 0, "Detached non-TTY ssh-keygen signing MUST fail closed"

    # 2c. Real OpenSSH SSHSIG signature verifies cryptographically via pure-stdlib Ed25519!
    msg_file = tmp_path / "msg.bin"
    payload = b"raildeck.approval.v1\x00{\"verify\":true}"
    msg_file.write_bytes(payload)
    subprocess.run(
        [
            "ssh-keygen", "-Y", "sign", "-f", str(unenc_key),
            "-n", "raildeck.operator.v1", str(msg_file),
        ],
        check=True,
        capture_output=True,
    )
    from raildeck.kernel.operator_custody import parse_sshsig_ed25519

    kid, pub_hex, sig_hex = parse_sshsig_ed25519(
        (tmp_path / "msg.bin.sig").read_text(encoding="utf-8")
    )
    assert kid.startswith("ssh-ed25519:")
    assert verify_operator_signature(kid, pub_hex, payload, sig_hex) is True
    assert verify_operator_signature(kid, pub_hex, payload + b"x", sig_hex) is False


def test_a2_round2_verifier_bypasses_and_custody_gaps_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression suite for Round-2 P0 bypass (#1) and legacy init guard (#6)."""
    from raildeck.kernel.ed25519 import load_or_create_operator_key
    from raildeck.kernel.operator_custody import init_encrypted_operator_key

    # Finding #1 (P0): load_or_create_operator_key() / legacy operator.json MUST NOT be trusted
    # by load_operator_public_key() or has_verified_approval(), and cat .env stays DENIED!
    rdk_home = tmp_path / "rdk_p0"
    ws = tmp_path / "ws_p0"
    ws.mkdir()
    (ws / ".env").write_text("SECRET=p0-guard\n", encoding="utf-8")
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    trust_workspace(ws, autonomy=AutonomyLevel.SUPERVISED_WRITES)
    _clear_signer_env(monkeypatch)

    cat_action = HookToolAction(
        tool_name="exec",
        effect=ToolEffect.EXEC,
        arguments={"command": "cat .env"},
        target_paths=(".env",),
    )
    digest = action_digest(cat_action)
    forged_kp = load_or_create_operator_key()
    rec = _sample_approval_record(ws, digest)
    kid, sig = sign_approval_record(rec, operator_key=forged_kp)
    with KernelDatabase(ws / ".raildeck" / "kernel.sqlite3") as db:
        TaskStore(db).create_run(
            Run(
                run_id=rec["run_id"],
                workspace_root=str(ws),
                spec_digest=digest,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                budget_ceiling=BudgetCeiling(),
            )
        )
        ApprovalStore(db).register_principal(
            PrincipalCreate(rec["principal_id"], "Alice", ("operator",), "alice-sec-p0")
        )
        with db.transaction() as conn:
            conn.execute(
                "INSERT INTO approvals (approval_id, run_id, gate_id, principal_id, role, "
                "artifact_digest, decision, reason, created_at, expires_at, operator_key_id, "
                "operator_sig_hex) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    rec["approval_id"], rec["run_id"], rec["gate_id"], rec["principal_id"],
                    rec["role"], rec["artifact_digest"], rec["decision"], "forged",
                    rec["created_at"], rec["expires_at"], kid, sig,
                ),
            )
    assert load_operator_public_key() is None
    assert has_verified_approval(ws, digest) is False
    exit_code, is_denied, rule_id = _eval_cat_env_hook(ws, tmp_path / "state_p0")
    assert exit_code == 2 and is_denied is True and rule_id == "HOST_PROTECTED_PATH"

    # Finding #6 (P2): init_encrypted_operator_key refuses when legacy operator.json exists.
    with pytest.raises(PermissionError, match="migrate-key"):
        init_encrypted_operator_key(home=rdk_home, passphrase="pass-123")


def test_a2_round2_mode_mismatch_kid_malformed_ssh_and_pub_protection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression tests for Round-2 findings #2, #3, #4, #5, and #6 (#23)."""
    from raildeck.governance.paths import is_host_protected
    from raildeck.kernel.operator_custody import (
        init_encrypted_operator_key,
        is_openssh_key_protected,
    )

    ws = tmp_path / "ws_r2"
    ws.mkdir()
    digest = "b" * 64
    _clear_signer_env(monkeypatch)

    # Finding #2 (P1) & #6 (P2): 0o644 operator.enc.json fails closed; pub overwrite refused.
    rdk_p2 = tmp_path / "rdk_p2"
    monkeypatch.setenv("RDK_HOME", str(rdk_p2))
    enc_res = init_encrypted_operator_key(home=rdk_p2, passphrase="enc-mode-pass")
    enc_res.enc_path.unlink()
    with pytest.raises(PermissionError, match="already pinned|overwrite"):
        init_encrypted_operator_key(home=rdk_p2, passphrase="enc-mode-pass-2")
    enc_res.pub_path.unlink()
    enc_res = init_encrypted_operator_key(home=rdk_p2, passphrase="enc-mode-pass")
    assert load_operator_public_key() is not None
    if os.name == "posix":
        os.chmod(enc_res.enc_path, 0o644)
        try:
            assert load_operator_public_key() is None
        finally:
            os.chmod(enc_res.enc_path, 0o600)
        assert load_operator_public_key() is not None

    # Finding #3 (P1): External signer mismatched key_id MUST NOT corrupt operator.pub.json.
    rdk_p3 = tmp_path / "rdk_p3"
    monkeypatch.setenv("RDK_HOME", str(rdk_p3))
    mismatch_signer = tmp_path / "mismatch_kid_signer.py"
    mismatch_signer.write_text(
        "import base64, json, sys\n"
        "from raildeck.kernel.ed25519 import Ed25519KeyPair\n"
        "kp = Ed25519KeyPair(bytes.fromhex('33' * 32))\n"
        "sig = kp.sign(base64.b64decode(sys.stdin.buffer.read())).hex()\n"
        "print(json.dumps({'key_id': 'ed25519:0000000000000000', "
        "'public_key_hex': kp.public_key_hex, 'sig_hex': sig}))\n",
        encoding="utf-8",
    )
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", f"{sys.executable} {mismatch_signer}")
    with pytest.raises(PermissionError, match="key_id"):
        sign_approval_record(_sample_approval_record(ws, digest))
    assert not (rdk_p3 / "keys" / "operator.pub.json").exists()

    # Finding #4 (P1): Malformed binary/corrupt/truncated RDK_OPERATOR_SSH_KEY fails closed cleanly.
    _clear_signer_env(monkeypatch)
    rdk_p4 = tmp_path / "rdk_p4"
    monkeypatch.setenv("RDK_HOME", str(rdk_p4))
    for name, content in (
        ("binary.key", b"\xff\xfe\x00\x80\x99"),
        (
            "bad_pem.key",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
            b"!!!not-b64!!!\n"
            b"-----END OPENSSH PRIVATE KEY-----\n",
        ),
        (
            "trunc.key",
            b"-----BEGIN OPENSSH PRIVATE KEY-----\n"
            b"b3BlbnNzaC1rZXktdjEA\n"
            b"-----END OPENSSH PRIVATE KEY-----\n",
        ),
    ):
        bad_key = tmp_path / name
        bad_key.write_bytes(content)
        assert is_openssh_key_protected(bad_key) is False
        monkeypatch.setenv("RDK_OPERATOR_SSH_KEY", str(bad_key))
        rc_st = cli_main(["trust", "status", str(ws), "--json"])
        assert rc_st == 0
        st_json = json.loads(capsys.readouterr().out)
        assert st_json["human_presence_ready"] is False

    # Finding #5 (P2): keys/operator.pub.json is write-protected even under custom RDK_HOME.
    assert is_host_protected("/custom/rdk_home/keys/operator.pub.json", str(ws)) is True
