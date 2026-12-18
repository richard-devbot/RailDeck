"""Pure-stdlib OpenSSH `SSHSIG` Ed25519 / Ed25519-SK signing and verification helpers (L3)."""

from __future__ import annotations

import base64
import binascii
import hashlib
import os
import struct
import subprocess
import tempfile
from pathlib import Path

SSH_NAMESPACE = "raildeck.operator.v1"
_SK_ED25519 = b"sk-ssh-ed25519@openssh.com"
_SK_UP_FLAG = 0x01
_STRIP_SSH_ENV = frozenset({"SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_ASKPASS", "DISPLAY"})


def _ssh_str(data: bytes) -> bytes:
    return struct.pack(">I", len(data)) + data


def _read_ssh_str(blob: bytes, offset: int) -> tuple[bytes, int]:
    if offset + 4 > len(blob):
        raise ValueError("Truncated SSH wire string")
    length = struct.unpack(">I", blob[offset : offset + 4])[0]
    end = offset + 4 + length
    if end > len(blob):
        raise ValueError("Truncated SSH wire string body")
    return blob[offset + 4 : end], end


def _decode_pem_body(text: str) -> bytes:
    lines = [
        ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("-----")
    ]
    return base64.b64decode("".join(lines))


def sshsig_signed_data(payload: bytes, namespace: str = SSH_NAMESPACE) -> bytes:
    """Construct the exact OpenSSH `PROTOCOL.sshsig` signed-data byte string."""
    digest = hashlib.sha512(payload).digest()
    return (
        b"SSHSIG" + _ssh_str(namespace.encode("utf-8")) + _ssh_str(b"")
        + _ssh_str(b"sha512") + _ssh_str(digest)
    )


def parse_sshsig_ed25519(armored_sig: str) -> tuple[str, str, str]:
    """Parse an OpenSSH `SSHSIG` Ed25519 or Ed25519-SK signature into `(key_id, pub_hex, sig)`."""
    blob = _decode_pem_body(armored_sig)
    if len(blob) < 10 or blob[:6] != b"SSHSIG" or struct.unpack(">I", blob[6:10])[0] != 1:
        raise ValueError("Invalid SSHSIG header or version")
    pub_blob, pos = _read_ssh_str(blob, 10)
    ns_bytes, pos = _read_ssh_str(blob, pos)
    if ns_bytes.decode("utf-8") != SSH_NAMESPACE:
        raise ValueError(f"Unexpected SSHSIG namespace: {ns_bytes!r}")
    _, pos = _read_ssh_str(blob, pos)
    hash_alg, pos = _read_ssh_str(blob, pos)
    if hash_alg != b"sha512":
        raise ValueError(f"Unsupported SSHSIG hash algorithm: {hash_alg!r}")
    sig_blob, _ = _read_ssh_str(blob, pos)
    pk_type, ppos = _read_ssh_str(pub_blob, 0)
    raw_pub, ppos = _read_ssh_str(pub_blob, ppos)
    sig_type, spos = _read_ssh_str(sig_blob, 0)
    raw_sig, spos = _read_ssh_str(sig_blob, spos)
    if len(raw_pub) != 32 or len(raw_sig) != 64:
        raise ValueError("Invalid Ed25519 key or signature length in SSHSIG")
    fp = hashlib.sha256(raw_pub).hexdigest()[:16]
    if pk_type == b"ssh-ed25519" and sig_type == b"ssh-ed25519":
        return f"ssh-ed25519:{fp}", raw_pub.hex(), raw_sig.hex()
    if pk_type == _SK_ED25519 and sig_type == _SK_ED25519:
        app, _ = _read_ssh_str(pub_blob, ppos)
        if spos + 5 > len(sig_blob):
            raise ValueError("Truncated SK SSHSIG flags/counter")
        flags = sig_blob[spos]
        if (flags & _SK_UP_FLAG) == 0:
            raise ValueError("Refusing SK SSHSIG without user-presence touch flag")
        envelope = sig_blob[spos : spos + 5] + raw_sig + app
        return f"sk-ssh-ed25519:{fp}", raw_pub.hex(), envelope.hex()
    raise ValueError("Unsupported non-Ed25519 SSHSIG algorithm")


def verify_ssh_signature(
    key_id: str, public_key_hex: str, payload: bytes, sig_bytes: bytes
) -> bool:
    """Verify an `ssh-ed25519:` or `sk-ssh-ed25519:` signature against `payload`."""
    from raildeck.kernel.ed25519 import verify_signature

    signed_data = sshsig_signed_data(payload)
    if key_id.startswith("sk-ssh-ed25519:"):
        if len(sig_bytes) < 69 or (sig_bytes[0] & _SK_UP_FLAG) == 0:
            return False
        app = sig_bytes[69:]
        msg = (
            hashlib.sha256(app).digest()
            + sig_bytes[:5]
            + hashlib.sha256(signed_data).digest()
        )
        return verify_signature(public_key_hex, msg, sig_bytes[5:69])
    return verify_signature(public_key_hex, signed_data, sig_bytes)


def _is_sk_ed25519_touch_required(pub_blob: bytes, priv_blob: bytes) -> bool:
    pk_type, ppos = _read_ssh_str(pub_blob, 0)
    if pk_type != _SK_ED25519:
        return False
    pub_pk, ppos = _read_ssh_str(pub_blob, ppos)
    pub_app, _ = _read_ssh_str(pub_blob, ppos)
    if len(pub_pk) != 32 or len(priv_blob) < 8:
        return False
    c1, c2 = struct.unpack(">II", priv_blob[:8])
    if c1 != c2:
        return False
    priv_type, pos = _read_ssh_str(priv_blob, 8)
    priv_pk, pos = _read_ssh_str(priv_blob, pos)
    priv_app, pos = _read_ssh_str(priv_blob, pos)
    if (
        priv_type != _SK_ED25519
        or priv_pk != pub_pk
        or priv_app != pub_app
        or pos >= len(priv_blob)
    ):
        return False
    sk_flags = priv_blob[pos]
    pos += 1
    _, pos = _read_ssh_str(priv_blob, pos)  # key_handle
    _, _ = _read_ssh_str(priv_blob, pos)  # reserved
    return (sk_flags & _SK_UP_FLAG) != 0


def is_openssh_key_protected(key_path: Path) -> bool:
    """Return True iff `key_path` is passphrase-encrypted or touch-required `sk-ssh-ed25519`."""
    try:
        text = key_path.read_text(encoding="utf-8")
        if "BEGIN OPENSSH PRIVATE KEY" not in text:
            return False
        blob = _decode_pem_body(text)
        magic = b"openssh-key-v1\x00"
        if not blob.startswith(magic):
            return False
        cipher, pos = _read_ssh_str(blob, len(magic))
        kdf, pos = _read_ssh_str(blob, pos)
        if cipher != b"none" and kdf != b"none":
            return True
        _, pos = _read_ssh_str(blob, pos)
        if pos + 4 > len(blob) or struct.unpack(">I", blob[pos : pos + 4])[0] != 1:
            return False
        pub_blob, pos = _read_ssh_str(blob, pos + 4)
        priv_blob, _ = _read_ssh_str(blob, pos)
        return _is_sk_ed25519_touch_required(pub_blob, priv_blob)
    except (OSError, UnicodeDecodeError, ValueError, binascii.Error):
        return False


def run_ssh_keygen_sign(resolved_key: Path, payload: bytes) -> tuple[str, str, str]:
    """Run `ssh-keygen -Y sign` with ssh-agent/askpass stripped so `/dev/tty` or touch is forced."""
    env = {k: v for k, v in os.environ.items() if k not in _STRIP_SSH_ENV}
    env["SSH_ASKPASS_REQUIRE"] = "never"
    creationflags = 0
    if os.name == "nt":
        import sys

        if sys.stdin is None or not sys.stdin.isatty():
            creationflags = (
                getattr(subprocess, "CREATE_NO_WINDOW", 0)
                | getattr(subprocess, "DETACHED_PROCESS", 0)
            )
    with tempfile.TemporaryDirectory(prefix="rdk-sshsig-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        msg_path = Path(tmp_dir) / "payload.bin"
        msg_path.write_bytes(payload)
        proc = subprocess.run(
            [
                "ssh-keygen", "-Y", "sign", "-f", str(resolved_key),
                "-n", SSH_NAMESPACE, str(msg_path),
            ],
            env=env, stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=30,
            creationflags=creationflags,
        )
        if proc.returncode != 0:
            raise PermissionError(f"ssh-keygen signing failed (rc={proc.returncode})")
        armored = msg_path.with_suffix(".bin.sig").read_text(encoding="utf-8")
    return parse_sshsig_ed25519(armored)
