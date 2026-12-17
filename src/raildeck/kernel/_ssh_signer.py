"""Pure-stdlib OpenSSH `SSHSIG` Ed25519 signing and verification helpers (L3)."""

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
    """Parse an OpenSSH `SSHSIG` Ed25519 signature into `(key_id, public_key_hex, sig_hex)`."""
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
    raw_pub, _ = _read_ssh_str(pub_blob, ppos)
    sig_type, spos = _read_ssh_str(sig_blob, 0)
    raw_sig, _ = _read_ssh_str(sig_blob, spos)
    if pk_type != b"ssh-ed25519" or sig_type != b"ssh-ed25519":
        raise ValueError("Unsupported non-Ed25519 SSHSIG algorithm")
    if len(raw_pub) != 32 or len(raw_sig) != 64:
        raise ValueError("Invalid Ed25519 key or signature length in SSHSIG")
    return f"ssh-ed25519:{hashlib.sha256(raw_pub).hexdigest()[:16]}", raw_pub.hex(), raw_sig.hex()


def is_openssh_key_protected(key_path: Path) -> bool:
    """Return True iff `key_path` is a passphrase-encrypted or FIDO2 `-sk` OpenSSH private key."""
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
        if pos + 4 > len(blob) or struct.unpack(">I", blob[pos : pos + 4])[0] < 1:
            return False
        pub_blob, _ = _read_ssh_str(blob, pos + 4)
        key_type, _ = _read_ssh_str(pub_blob, 0)
        return key_type.startswith(b"sk-")
    except (OSError, UnicodeDecodeError, ValueError, binascii.Error):
        return False


def run_ssh_keygen_sign(resolved_key: Path, payload: bytes) -> tuple[str, str, str]:
    """Run `ssh-keygen -Y sign` with `stdin=DEVNULL` and return `(key_id, pub_hex, sig_hex)`."""
    with tempfile.TemporaryDirectory(prefix="rdk-sshsig-") as tmp_dir:
        os.chmod(tmp_dir, 0o700)
        msg_path = Path(tmp_dir) / "payload.bin"
        msg_path.write_bytes(payload)
        proc = subprocess.run(
            [
                "ssh-keygen", "-Y", "sign", "-f", str(resolved_key),
                "-n", SSH_NAMESPACE, str(msg_path),
            ],
            stdin=subprocess.DEVNULL, capture_output=True, check=False, timeout=30,
        )
        if proc.returncode != 0:
            raise PermissionError(f"ssh-keygen signing failed (rc={proc.returncode})")
        armored = msg_path.with_suffix(".bin.sig").read_text(encoding="utf-8")
    return parse_sshsig_ed25519(armored)
