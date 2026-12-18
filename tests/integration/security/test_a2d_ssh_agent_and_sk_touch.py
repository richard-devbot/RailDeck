"""Integration security tests for A2d (P1): ssh-agent bypass & ed25519-sk touch-required."""

from __future__ import annotations

import base64
import hashlib
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
from contextlib import suppress
from pathlib import Path
from typing import Any

import pytest

from raildeck.kernel._ssh_signer import (
    SSH_NAMESPACE,
    is_openssh_key_protected,
    parse_sshsig_ed25519,
    run_ssh_keygen_sign,
    sshsig_signed_data,
)
from raildeck.kernel.approvals import ApprovalStore
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.operator_custody import sign_with_ssh_keygen, verify_operator_signature

pytestmark = pytest.mark.integration


def _ssh_str(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _make_sk_ed25519_privkey(
    kp: Ed25519KeyPair, *, sk_flags: int, application: bytes = b"ssh:"
) -> str:
    pub_bytes = bytes.fromhex(kp.public_key_hex)
    kt = b"sk-ssh-ed25519@openssh.com"
    pub_blob = _ssh_str(kt) + _ssh_str(pub_bytes) + _ssh_str(application)
    checkint = 0x51A2B3C4
    priv = (
        struct.pack(">II", checkint, checkint)
        + _ssh_str(kt)
        + _ssh_str(pub_bytes)
        + _ssh_str(application)
        + bytes([sk_flags])
        + _ssh_str(b"synthetic-key-handle-16")
        + _ssh_str(b"")
        + _ssh_str(b"operator@raildeck")
    )
    pad_len = (8 - (len(priv) % 8)) % 8
    priv += bytes(range(1, pad_len + 1))
    blob = (
        b"openssh-key-v1\x00"
        + _ssh_str(b"none")
        + _ssh_str(b"none")
        + _ssh_str(b"")
        + struct.pack(">I", 1)
        + _ssh_str(pub_blob)
        + _ssh_str(priv)
    )
    b64 = base64.b64encode(blob).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    return (
        "-----BEGIN OPENSSH PRIVATE KEY-----\n"
        + "\n".join(lines)
        + "\n-----END OPENSSH PRIVATE KEY-----\n"
    )


def _make_sk_ed25519_sshsig(
    kp: Ed25519KeyPair, payload: bytes, *, flags: int, counter: int = 7, app: bytes = b"ssh:"
) -> str:
    pub_bytes = bytes.fromhex(kp.public_key_hex)
    kt = b"sk-ssh-ed25519@openssh.com"
    pub_blob = _ssh_str(kt) + _ssh_str(pub_bytes) + _ssh_str(app)
    signed_data = sshsig_signed_data(payload, namespace=SSH_NAMESPACE)
    fido_msg = (
        hashlib.sha256(app).digest()
        + bytes([flags])
        + struct.pack(">I", counter)
        + hashlib.sha256(signed_data).digest()
    )
    raw_sig = kp.sign(fido_msg)
    sig_blob = _ssh_str(kt) + _ssh_str(raw_sig) + bytes([flags]) + struct.pack(">I", counter)
    blob = (
        b"SSHSIG"
        + struct.pack(">I", 1)
        + _ssh_str(pub_blob)
        + _ssh_str(SSH_NAMESPACE.encode("utf-8"))
        + _ssh_str(b"")
        + _ssh_str(b"sha512")
        + _ssh_str(sig_blob)
    )
    b64 = base64.b64encode(blob).decode("ascii")
    lines = [b64[i : i + 70] for i in range(0, len(b64), 70)]
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(lines) + "\n-----END SSH SIGNATURE-----\n"


def _assert_detached_ssh_attacks_fail(attack_env: dict[str, str], db_path: Path) -> None:
    probe = (
        "from raildeck.kernel.operator_custody import sign_operator_payload\n"
        "sign_operator_payload(b'forged-via-ssh-bypass')\n"
    )
    proc_sign = subprocess.run(
        [sys.executable, "-c", probe],
        env=attack_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=15,
        check=False,
    )
    assert proc_sign.returncode != 0, (
        f"Detached non-TTY SSH signing unexpectedly succeeded! stdout={proc_sign.stdout}"
    )

    proc_add = subprocess.run(
        [
            sys.executable,
            "-m",
            "raildeck.surfaces.cli.app",
            "principal",
            "add",
            "mallory",
            "--display-name",
            "Mallory",
            "--roles",
            "approver",
            "--secret",
            "mallory-secret-123",
            "--db",
            str(db_path),
            "--json",
        ],
        env=attack_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        start_new_session=True,
        timeout=15,
        check=False,
    )
    assert proc_add.returncode != 0, f"rdk principal add bypassed: {proc_add.stdout}"
    if db_path.exists():
        with KernelDatabase(db_path) as db:
            assert ApprovalStore(db).list_principals() == []


@pytest.mark.skipif(
    os.name != "posix" or shutil.which("ssh-keygen") is None,
    reason="POSIX OpenSSH ssh-keygen required",
)
def test_a2d_ssh_askpass_cannot_silently_sign_in_detached_subprocess(tmp_path: Path) -> None:
    """SSH_ASKPASS + SSH_ASKPASS_REQUIRE=force + DISPLAY MUST NOT silently sign non-TTY."""
    rdk_home = tmp_path / "rdk_home"
    db_path = tmp_path / "ws" / ".raildeck" / "kernel.sqlite3"
    key_path = tmp_path / "id_ed25519_askpass"
    passphrase = "a2d-human-only-passphrase"

    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", passphrase, "-f", str(key_path), "-q"],
        check=True,
        timeout=10,
    )
    assert is_openssh_key_protected(key_path) is True

    askpass = tmp_path / "askpass.sh"
    askpass.write_text(f"#!/bin/sh\necho '{passphrase}'\n", encoding="utf-8")
    os.chmod(askpass, 0o700)

    attack_env = {k: v for k, v in os.environ.items() if k != "RDK_OPERATOR_SIGNER_CMD"}
    attack_env.update(
        {
            "RDK_HOME": str(rdk_home),
            "RDK_OPERATOR_SSH_KEY": str(key_path),
            "SSH_ASKPASS": str(askpass),
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": ":0",
        }
    )
    _assert_detached_ssh_attacks_fail(attack_env, db_path)


@pytest.mark.skipif(
    os.name != "posix"
    or shutil.which("ssh-keygen") is None
    or shutil.which("ssh-agent") is None
    or shutil.which("ssh-add") is None,
    reason="POSIX OpenSSH ssh-keygen + ssh-agent + ssh-add required",
)
def test_a2d_live_ssh_agent_cannot_silently_sign_in_detached_subprocess(tmp_path: Path) -> None:
    """Live ssh-agent loaded with passphrase key MUST NOT allow silent non-TTY signing."""
    rdk_home = tmp_path / "rdk_home"
    db_path = tmp_path / "ws" / ".raildeck" / "kernel.sqlite3"
    key_path = tmp_path / "id_ed25519_agent"
    passphrase = "a2d-human-only-passphrase"

    subprocess.run(
        ["ssh-keygen", "-t", "ed25519", "-N", passphrase, "-f", str(key_path), "-q"],
        check=True,
        timeout=10,
    )
    askpass = tmp_path / "askpass.sh"
    askpass.write_text(f"#!/bin/sh\necho '{passphrase}'\n", encoding="utf-8")
    os.chmod(askpass, 0o700)

    sock_dir = tempfile.mkdtemp(prefix="rdk-ag-", dir="/tmp")
    sock_path = os.path.join(sock_dir, "s")
    proc = subprocess.run(
        ["ssh-agent", "-s", "-a", sock_path], capture_output=True, text=True, check=True, timeout=10
    )
    m_sock = re.search(r"SSH_AUTH_SOCK=([^;]+);", proc.stdout)
    m_pid = re.search(r"SSH_AGENT_PID=(\d+);", proc.stdout)
    assert m_sock and m_pid
    sock, agent_pid = m_sock.group(1), int(m_pid.group(1))
    try:
        probe_agent = subprocess.run(
            ["ssh-add", "-l"],
            env={**os.environ, "SSH_AUTH_SOCK": sock},
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if "Operation not permitted" in probe_agent.stderr:
            pytest.skip("Host sandbox denies AF_UNIX connect() to ssh-agent")

        add_env = {
            **os.environ,
            "SSH_AUTH_SOCK": sock,
            "SSH_AGENT_PID": str(agent_pid),
            "SSH_ASKPASS": str(askpass),
            "SSH_ASKPASS_REQUIRE": "force",
            "DISPLAY": ":0",
        }
        subprocess.run(
            ["ssh-add", str(key_path)],
            env=add_env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            check=True,
            start_new_session=True,
            timeout=10,
        )
        attack_env = {k: v for k, v in os.environ.items() if k != "RDK_OPERATOR_SIGNER_CMD"}
        attack_env.update(
            {
                "RDK_HOME": str(rdk_home),
                "RDK_OPERATOR_SSH_KEY": str(key_path),
                "SSH_AUTH_SOCK": sock,
                "SSH_AGENT_PID": str(agent_pid),
                "SSH_ASKPASS": str(askpass),
                "SSH_ASKPASS_REQUIRE": "force",
                "DISPLAY": ":0",
            }
        )
        _assert_detached_ssh_attacks_fail(attack_env, db_path)
    finally:
        with suppress(OSError):
            os.kill(agent_pid, signal.SIGTERM)
        shutil.rmtree(sock_dir, ignore_errors=True)


def test_a2d_ed25519_sk_no_touch_rejected_and_touch_required_accepted(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """`sk-ssh-ed25519` keys MUST require user-presence touch (`sk_flags & 0x01`)."""
    kp = Ed25519KeyPair.generate()

    no_touch_key = tmp_path / "id_ed25519_sk_notouch"
    no_touch_key.write_text(_make_sk_ed25519_privkey(kp, sk_flags=0x00), encoding="utf-8")
    touch_key = tmp_path / "id_ed25519_sk_touch"
    touch_key.write_text(_make_sk_ed25519_privkey(kp, sk_flags=0x01), encoding="utf-8")
    if os.name == "posix":
        os.chmod(no_touch_key, 0o600)
        os.chmod(touch_key, 0o600)

    # 1. no-touch-required (flags=0x00) MUST BE REJECTED!
    assert is_openssh_key_protected(no_touch_key) is False
    with pytest.raises(PermissionError, match="unencrypted|touch|passphrase|protected"):
        sign_with_ssh_keygen(no_touch_key, b"payload", home=tmp_path / "home")

    # 2. touch-required (flags=0x01) MUST BE ACCEPTED!
    assert is_openssh_key_protected(touch_key) is True

    # 3. Verify run_ssh_keygen_sign strips SSH_AUTH_SOCK / SSH_AGENT_PID / SSH_ASKPASS / DISPLAY.
    captured_env: dict[str, str] = {}
    payload = b"raildeck.approval.v1\x00{\"test\":1}"
    armored_ok = _make_sk_ed25519_sshsig(kp, payload, flags=0x01)

    def _fake_run(cmd: list[str], **kwargs: Any) -> Any:
        captured_env.update(kwargs.get("env") or {})
        Path(cmd[-1]).with_suffix(".bin.sig").write_text(armored_ok, encoding="utf-8")
        return subprocess.CompletedProcess(cmd, 0, b"", b"")

    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/evil-agent.sock")
    monkeypatch.setenv("SSH_AGENT_PID", "99999")
    monkeypatch.setenv("SSH_ASKPASS", "/tmp/evil-askpass.sh")
    monkeypatch.setenv("DISPLAY", ":99")
    monkeypatch.setattr(subprocess, "run", _fake_run)

    kid, pub_hex, sig_hex = run_ssh_keygen_sign(touch_key, payload)
    assert "SSH_AUTH_SOCK" not in captured_env
    assert "SSH_AGENT_PID" not in captured_env
    assert "SSH_ASKPASS" not in captured_env
    assert "DISPLAY" not in captured_env
    assert captured_env.get("SSH_ASKPASS_REQUIRE") == "never"
    assert kid.startswith("sk-ssh-ed25519:")
    assert pub_hex == kp.public_key_hex
    assert verify_operator_signature(kid, pub_hex, payload, sig_hex) is True
    assert verify_operator_signature(kid, pub_hex, payload + b"x", sig_hex) is False

    # 4. SK SSHSIG with flags=0x00 (no-touch) MUST fail parsing AND verification!
    armored_notouch = _make_sk_ed25519_sshsig(kp, payload, flags=0x00)
    with pytest.raises(ValueError, match="user-presence|touch|flag"):
        parse_sshsig_ed25519(armored_notouch)
    tampered_sig_hex = "00" + sig_hex[2:]
    assert verify_operator_signature(kid, pub_hex, payload, tampered_sig_hex) is False
