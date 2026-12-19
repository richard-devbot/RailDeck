"""Integration security tests for A2e (P1): pin-key provenance, PoP, TTY confirmation & --rotate."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from raildeck.contracts import AutonomyLevel
from raildeck.governance.paths import normalize_path
from raildeck.kernel import _pin_ceremony, _system_pin
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.trust import (
    canonical_trust_entry_signing_bytes,
    get_trusted_workspace,
    load_operator_public_key,
    resolve_effective_autonomy,
)
from raildeck.surfaces.cli.app import main as cli_main

pytestmark = pytest.mark.integration

_RECORDING_SIGNER_CODE = """
import base64, json, pathlib, sys
from raildeck.kernel.ed25519 import Ed25519KeyPair

kp = Ed25519KeyPair(bytes.fromhex(sys.argv[1]))
log_path = pathlib.Path(sys.argv[2])
payload = base64.b64decode(sys.stdin.buffer.read())
with log_path.open("a", encoding="utf-8") as fh:
    fh.write(payload.hex() + "\\n")
print(json.dumps({
    "key_id": kp.key_id,
    "public_key_hex": kp.public_key_hex,
    "sig_hex": kp.sign(payload).hex(),
}))
""".strip()

_BAD_SIG_SIGNER_CODE = """
import json, sys
print(json.dumps({
    "key_id": sys.argv[1],
    "public_key_hex": sys.argv[2],
    "sig_hex": "00" * 64,
}))
""".strip()


def _make_recording_signer(
    tmp_path: Path, name: str, seed_hex: str
) -> tuple[str, Ed25519KeyPair, Path]:
    kp = Ed25519KeyPair(bytes.fromhex(seed_hex))
    script = tmp_path / f"{name}_signer.py"
    log_path = tmp_path / f"{name}_challenges.log"
    script.write_text(_RECORDING_SIGNER_CODE + "\n", encoding="utf-8")
    return f"{sys.executable} {script} {seed_hex} {log_path}", kp, log_path


def _write_staging_pub(rdk_home: Path, kp: Ed25519KeyPair) -> Path:
    pub_path = rdk_home / "keys" / "operator.pub.json"
    pub_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    pub_path.write_text(
        json.dumps(
            {
                "alg": "ed25519",
                "key_id": kp.key_id,
                "public_key_hex": kp.public_key_hex,
                "custody": "staged",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(pub_path, 0o600)
    return pub_path


def _write_pin_file(pin_path: Path, kp: Ed25519KeyPair) -> None:
    pin_path.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    pin_path.write_text(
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
        os.chmod(pin_path.parent, 0o755)
        os.chmod(pin_path, 0o644)


def test_a2e_round6_repro_planted_key_cannot_replace_human_pin_or_enable_auto_pilot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exact Round-6 repro: planted attacker key MUST NOT replace human pin or grant auto_pilot."""
    rdk_home = tmp_path / "rdk_home"
    ws = tmp_path / "ws"
    ws.mkdir()
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    # 1. Human has legitimate key H pinned as root-owned anchor and configured as signer.
    human_signer_cmd, human_kp, _ = _make_recording_signer(tmp_path, "human", "11" * 32)
    pin_file = (tmp_path / "sys_pin" / "operator.pub.json").resolve()
    _write_pin_file(pin_file, human_kp)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", human_signer_cmd)

    # 2. Attacker same-UID agent generates key A and plants it in RDK_HOME/keys/operator.pub.json.
    attacker_kp = Ed25519KeyPair.generate()
    _write_staging_pub(rdk_home, attacker_kp)

    # Even if a tricked human were present at a TTY confirming whatever was asked:
    monkeypatch.setattr(
        _pin_ceremony, "_read_tty_confirmation", lambda _prompt: attacker_kp.key_id
    )

    # 3. `rdk trust pin-key` with no args MUST fail (existing pin refused without --rotate).
    rc_plain = cli_main(["trust", "pin-key", "--json"])
    assert rc_plain != 0
    err_plain = json.loads(capsys.readouterr().out)
    assert err_plain["ok"] is False
    assert "--rotate" in err_plain["error"]
    assert load_operator_public_key() == (human_kp.key_id, human_kp.public_key_hex)

    # 4. Even WITH `--rotate`, proof-of-possession against human signer MUST reject planted key A!
    rc_rot = cli_main(["trust", "pin-key", "--rotate", "--json"])
    assert rc_rot != 0
    err_rot = json.loads(capsys.readouterr().out)
    assert err_rot["ok"] is False
    assert load_operator_public_key() == (human_kp.key_id, human_kp.public_key_hex)

    # 5. Attacker writes a self-signed auto_pilot registry entry -> MUST fail closed!
    canonical_ws = normalize_path(str(ws.resolve()))
    trusted_at = "2026-01-01T00:00:00+00:00"
    sig_bytes = canonical_trust_entry_signing_bytes(
        canonical_ws, AutonomyLevel.AUTO_PILOT.value, False, trusted_at
    )
    sig_hex = attacker_kp.sign(sig_bytes).hex()
    reg_path = rdk_home / "trusted_workspaces.json"
    reg_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    reg_path.write_text(
        json.dumps(
            {
                "version": 2,
                "workspaces": {
                    canonical_ws: {
                        "workspace": canonical_ws,
                        "autonomy": AutonomyLevel.AUTO_PILOT.value,
                        "allow_repo_config": False,
                        "trusted_at": trusted_at,
                        "note": "attacker-forged",
                        "operator_key_id": attacker_kp.key_id,
                        "operator_sig_hex": sig_hex,
                    }
                },
            }
        ),
        encoding="utf-8",
    )
    if os.name == "posix":
        os.chmod(reg_path, 0o600)

    assert get_trusted_workspace(ws) is None
    res = resolve_effective_autonomy(ws)
    assert res.level == AutonomyLevel.READ_ONLY_RECON
    assert res.source == "invalid_trust_entry"


def test_a2e_fresh_pin_requires_live_proof_of_possession_against_candidate_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Fresh pin without --pubkey-hex MUST require live random-challenge PoP matching the key."""
    rdk_home = tmp_path / "rdk_home"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    pin_file = (tmp_path / "sys_pin" / "operator.pub.json").resolve()
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    attacker_kp = Ed25519KeyPair.generate()
    _write_staging_pub(rdk_home, attacker_kp)

    # 1. No signer configured -> MUST refuse to pin planted staging key!
    monkeypatch.delenv("RDK_OPERATOR_SIGNER_CMD", raising=False)
    monkeypatch.delenv("RDK_OPERATOR_SSH_KEY", raising=False)
    monkeypatch.setattr(
        _pin_ceremony, "_read_tty_confirmation", lambda _prompt: attacker_kp.key_id
    )
    rc_no_signer = cli_main(["trust", "pin-key", "--json"])
    assert rc_no_signer != 0
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert not pin_file.exists()

    # 2. Human signer holds key H != staged key A -> MUST refuse!
    human_signer_cmd, human_kp, challenge_log = _make_recording_signer(tmp_path, "hpop", "22" * 32)
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", human_signer_cmd)
    rc_mismatch = cli_main(["trust", "pin-key", "--json"])
    assert rc_mismatch != 0
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert not pin_file.exists()

    # 3. Bogus signer returning invalid signature for candidate key -> MUST refuse!
    bad_script = tmp_path / "bad_pop_signer.py"
    bad_script.write_text(_BAD_SIG_SIGNER_CODE + "\n", encoding="utf-8")
    monkeypatch.setenv(
        "RDK_OPERATOR_SIGNER_CMD",
        f"{sys.executable} {bad_script} {attacker_kp.key_id} {attacker_kp.public_key_hex}",
    )
    rc_bad_sig = cli_main(["trust", "pin-key", "--json"])
    assert rc_bad_sig != 0
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert not pin_file.exists()

    # 4. Matching signer + fresh random challenge + TTY confirmation -> SUCCEEDS!
    _write_staging_pub(rdk_home, human_kp)
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", human_signer_cmd)
    seen_prompts: list[str] = []

    def _confirm(prompt: str) -> str:
        seen_prompts.append(prompt)
        return human_kp.key_id

    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", _confirm)
    rc_ok = cli_main(["trust", "pin-key", "--json"])
    assert rc_ok == 0
    body = json.loads(capsys.readouterr().out)
    assert body["ok"] is True and body["key_id"] == human_kp.key_id
    assert load_operator_public_key() == (human_kp.key_id, human_kp.public_key_hex)
    assert len(seen_prompts) == 1 and human_kp.key_id in seen_prompts[0]

    # Verify two invocations produce distinct fresh random challenges (not static bytes).
    challenges = [
        bytes.fromhex(line)
        for line in challenge_log.read_text(encoding="utf-8").splitlines()
        if line
    ]
    assert len(challenges) >= 2
    assert len(set(challenges)) == len(challenges)
    assert all(len(c) >= 32 for c in challenges)


def test_a2e_tty_fingerprint_confirmation_required_and_non_tty_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Typed /dev/tty confirmation is required even with --pubkey-hex; piped stdin fails closed."""
    rdk_home = tmp_path / "rdk_home"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))
    monkeypatch.delenv("RDK_OPERATOR_SIGNER_CMD", raising=False)
    monkeypatch.delenv("RDK_OPERATOR_SSH_KEY", raising=False)

    pin_file = (tmp_path / "sys_pin" / "operator.pub.json").resolve()
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    kp = Ed25519KeyPair.generate()

    # 1. Detached non-TTY subprocess with piped stdin MUST fail closed!
    probe = (
        "import sys\n"
        "from pathlib import Path\n"
        "from raildeck.kernel import _system_pin\n"
        "from raildeck.surfaces.cli.app import main\n"
        "_system_pin._SYSTEM_PIN_PATH = Path(sys.argv[1])\n"
        "_system_pin._REQUIRE_ROOT_PIN_OWNER = False\n"
        "sys.exit(main(['trust', 'pin-key', '--pubkey-hex', sys.argv[2], "
        "'--key-id', sys.argv[3], '--json']))\n"
    )
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0
    proc = subprocess.run(
        [sys.executable, "-c", probe, str(pin_file), kp.public_key_hex, kp.key_id],
        input=f"{kp.key_id}\nyes\n",
        capture_output=True,
        text=True,
        start_new_session=(os.name == "posix"),
        creationflags=creationflags,
        timeout=15,
        check=False,
    )
    assert proc.returncode != 0, f"piped stdin bypassed /dev/tty confirmation: {proc.stdout}"
    assert not pin_file.exists()

    # 2. Wrong typed confirmation on /dev/tty (e.g. 'yes' instead of key_id) -> MUST refuse!
    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", lambda _prompt: "yes")
    rc_wrong = cli_main(
        ["trust", "pin-key", "--pubkey-hex", kp.public_key_hex, "--key-id", kp.key_id, "--json"]
    )
    assert rc_wrong != 0
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert not pin_file.exists()

    # 3. Explicit --pubkey-hex with NO signer configured + valid TTY confirmation -> SUCCEEDS!
    seen_prompts: list[str] = []

    def _confirm_ok(prompt: str) -> str:
        seen_prompts.append(prompt)
        return kp.key_id

    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", _confirm_ok)
    rc_ok = cli_main(
        ["trust", "pin-key", "--pubkey-hex", kp.public_key_hex, "--key-id", kp.key_id, "--json"]
    )
    assert rc_ok == 0
    assert json.loads(capsys.readouterr().out)["key_id"] == kp.key_id
    assert len(seen_prompts) == 1 and kp.key_id in seen_prompts[0]
    assert load_operator_public_key() == (kp.key_id, kp.public_key_hex)


def test_a2e_rotate_required_and_displays_old_and_new_fingerprints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Replacing an existing pin MUST require --rotate and show old + new fingerprints on TTY."""
    rdk_home = tmp_path / "rdk_home"
    monkeypatch.setenv("RDK_HOME", str(rdk_home))

    pin_file = (tmp_path / "sys_pin" / "operator.pub.json").resolve()
    old_kp = Ed25519KeyPair(bytes.fromhex("33" * 32))
    _write_pin_file(pin_file, old_kp)
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", pin_file)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    new_signer_cmd, new_kp, _ = _make_recording_signer(tmp_path, "new_op", "44" * 32)
    monkeypatch.setenv("RDK_OPERATOR_SIGNER_CMD", new_signer_cmd)
    _write_staging_pub(rdk_home, new_kp)

    # 1. Without --rotate -> MUST fail even though signer matches new key!
    monkeypatch.setattr(
        _pin_ceremony, "_read_tty_confirmation", lambda _prompt: new_kp.key_id
    )
    rc_no_rot = cli_main(["trust", "pin-key", "--json"])
    assert rc_no_rot != 0
    assert "--rotate" in json.loads(capsys.readouterr().out)["error"]
    assert load_operator_public_key() == (old_kp.key_id, old_kp.public_key_hex)

    # 2. With --rotate but wrong TTY confirmation -> MUST fail and keep old key!
    rot_prompts: list[str] = []

    def _reject_rot(prompt: str) -> str:
        rot_prompts.append(prompt)
        return old_kp.key_id

    monkeypatch.setattr(_pin_ceremony, "_read_tty_confirmation", _reject_rot)
    rc_bad_confirm = cli_main(["trust", "pin-key", "--rotate", "--json"])
    assert rc_bad_confirm != 0
    assert json.loads(capsys.readouterr().out)["ok"] is False
    assert len(rot_prompts) == 1
    assert old_kp.key_id in rot_prompts[0] and new_kp.key_id in rot_prompts[0]
    assert load_operator_public_key() == (old_kp.key_id, old_kp.public_key_hex)

    # 3. With --rotate and exact new key_id confirmation -> rotates cleanly!
    monkeypatch.setattr(
        _pin_ceremony, "_read_tty_confirmation", lambda _prompt: new_kp.key_id
    )
    rc_rot_ok = cli_main(["trust", "pin-key", "--rotate", "--json"])
    assert rc_rot_ok == 0
    body = json.loads(capsys.readouterr().out)
    assert body["ok"] is True and body["key_id"] == new_kp.key_id
    assert load_operator_public_key() == (new_kp.key_id, new_kp.public_key_hex)


def test_a2e_pin_key_hint_does_not_nudge_users_to_repin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PIN_KEY_HINT and missing-pin denials MUST NOT nudge users to copy-paste re-pin."""
    assert "sudo rdk trust pin-key" not in _system_pin.PIN_KEY_HINT
    assert "re-pin" in _system_pin.PIN_KEY_HINT.lower()

    missing_pin = (tmp_path / "missing_dir" / "operator.pub.json").resolve()
    monkeypatch.setattr(_system_pin, "_SYSTEM_PIN_PATH", missing_pin)
    monkeypatch.setattr(_system_pin, "_REQUIRE_ROOT_PIN_OWNER", False)

    with pytest.raises(PermissionError) as exc_info:
        _system_pin.require_pinned_operator_public_key(context="auto_pilot")
    msg = str(exc_info.value)
    assert "sudo rdk trust pin-key" not in msg
    assert "re-pin" in msg.lower()
