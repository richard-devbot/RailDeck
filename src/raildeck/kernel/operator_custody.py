"""Human-presence operator key custody: external signer, SSHSIG, & scrypt-TTY keys (L3)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import shlex
import stat
import subprocess
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, NamedTuple

from raildeck.contracts._canonical import canonical_json_bytes
from raildeck.governance.paths import normalize_path
from raildeck.kernel._ssh_signer import (
    is_openssh_key_protected,
    parse_sshsig_ed25519,
    run_ssh_keygen_sign,
    verify_ssh_signature,
)
from raildeck.kernel._system_pin import OperatorCustodyError, require_pinned_operator_public_key

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 16_384, 8, 1
_ENC_ALG = "ed25519-scrypt-v1"
_ENC_DOMAIN = b"raildeck.opkey.enc.v1\x00"
_MAC_DOMAIN = b"raildeck.opkey.mac.v1\x00"
_PRINCIPAL_SIG_DOMAIN = b"raildeck.principal_mutation.v1\x00"
_TRUST_GRANT_SIG_DOMAIN = b"raildeck.trust_workspace.v1\x00"
_PRIVATE_KEY_NAMES = frozenset({"operator.json", "operator.enc.json"})
_CUSTODY_FIX_HINT = (
    "Configure a human-presence operator signer: set RDK_OPERATOR_SIGNER_CMD, "
    "set RDK_OPERATOR_SSH_KEY (passphrase-protected or -sk SSH key), "
    "or run 'rdk trust init-key' / 'rdk trust migrate-key'."
)


class OperatorKeyStatus(NamedTuple):
    mode: str
    key_id: str | None
    public_key_hex: str | None
    legacy_plaintext_present: bool
    human_presence_ready: bool


class MigrationResult(NamedTuple):
    key_id: str
    public_key_hex: str
    enc_path: Path
    pub_path: Path
    removed_legacy: bool


def reject_symlink_or_foreign_owner_fast(path: Path) -> None:
    if os.path.islink(path):
        raise PermissionError(f"Refusing symlinked trust path: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlinked trust path: {path}")
    if os.name != "posix":
        return
    if st.st_uid != os.geteuid():
        raise PermissionError(f"Refusing foreign-owned trust path {path} (uid={st.st_uid})")
    is_reg, is_dir = stat.S_ISREG(st.st_mode), stat.S_ISDIR(st.st_mode)
    if is_reg and path.name in _PRIVATE_KEY_NAMES and path.parent.name == "keys":
        if st.st_mode & 0o077:
            raise PermissionError(
                f"Refusing overly permissive operator key {path} "
                f"(mode={stat.S_IMODE(st.st_mode):04o})"
            )
    elif (is_reg or is_dir) and (st.st_mode & 0o022):
        raise PermissionError(
            f"Refusing group/world-writable trust path {path} "
            f"(mode={stat.S_IMODE(st.st_mode):04o})"
        )


def check_home_chain(home: Path, target: Path) -> None:
    reject_symlink_or_foreign_owner_fast(home)
    try:
        rel_parts = target.relative_to(home).parts
    except ValueError:
        reject_symlink_or_foreign_owner_fast(target)
        return
    cursor = home
    for part in rel_parts:
        cursor = cursor / part
        reject_symlink_or_foreign_owner_fast(cursor)


def resolve_home_dir(home: Path | None = None) -> Path:
    if home is not None:
        reject_symlink_or_foreign_owner_fast(home)
        return home
    env_home = os.environ.get("RDK_HOME", "").strip()
    raw = Path(env_home).expanduser() if env_home else (Path.home() / ".raildeck")
    reject_symlink_or_foreign_owner_fast(raw)
    return raw.resolve() if env_home else raw


def ensure_private_dir_fast(path: Path) -> None:
    reject_symlink_or_foreign_owner_fast(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    reject_symlink_or_foreign_owner_fast(path)
    if os.name == "posix":
        os.chmod(path, 0o700)


def atomic_write_json_fast(home: Path, target: Path, payload: Mapping[str, Any]) -> None:
    ensure_private_dir_fast(home)
    if target.parent != home:
        ensure_private_dir_fast(target.parent)
    check_home_chain(home, target)
    raw = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        if os.name == "posix":
            os.chmod(target, 0o600)
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def read_checked_json_dict(home: Path, target: Path) -> dict[str, Any] | None:
    check_home_chain(home, target)
    if not target.is_file():
        return None
    loaded = json.loads(target.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else None


def operator_pub_path(home: Path) -> Path:
    return home / "keys" / "operator.pub.json"


def operator_enc_path(home: Path) -> Path:
    return home / "keys" / "operator.enc.json"


def legacy_operator_key_path(home: Path) -> Path:
    return home / "keys" / "operator.json"


def _expected_key_id(alg: str, pub_bytes: bytes) -> str:
    prefix = alg if alg in {"ssh-ed25519", "sk-ssh-ed25519"} else "ed25519"
    return f"{prefix}:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"


def _parse_pub_entry(loaded: Mapping[str, Any]) -> tuple[str, str] | None:
    alg = str(loaded.get("alg", ""))
    pub_hex, key_id = loaded.get("public_key_hex"), loaded.get("key_id")
    if (
        alg not in {"ed25519", "ssh-ed25519", "sk-ssh-ed25519", _ENC_ALG}
        or not isinstance(pub_hex, str)
        or not isinstance(key_id, str)
    ):
        return None
    try:
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return None
    if len(pub_bytes) != 32 or not hmac.compare_digest(key_id, _expected_key_id(alg, pub_bytes)):
        return None
    return key_id, pub_hex.lower()


def load_public_key_from_home(home: Path) -> tuple[str, str] | None:
    """Pure-stdlib read of `(key_id, public_key_hex)` from pub or enc key file (never legacy)."""
    try:
        enc_path, legacy_path = operator_enc_path(home), legacy_operator_key_path(home)
        check_home_chain(home, enc_path)
        check_home_chain(home, legacy_path)
    except (OSError, PermissionError, ValueError):
        return None
    if legacy_path.exists():
        return None
    for path in (operator_pub_path(home), enc_path):
        try:
            loaded = read_checked_json_dict(home, path)
        except (OSError, PermissionError, ValueError):
            return None
        if loaded is not None:
            return _parse_pub_entry(loaded)
    return None


def verify_operator_signature(
    key_id: str, public_key_hex: str, payload: bytes, sig_hex: str
) -> bool:
    """Verify an Ed25519 or OpenSSH `SSHSIG` Ed25519/SK operator signature (pure stdlib)."""
    from raildeck.kernel.ed25519 import verify_signature

    try:
        sig_bytes = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    if key_id.startswith(("ssh-ed25519:", "sk-ssh-ed25519:")):
        return verify_ssh_signature(key_id, public_key_hex, payload, sig_bytes)
    return verify_signature(public_key_hex, payload, sig_bytes)


def _pin_or_match_public_key(home: Path, key_id: str, pub_hex: str, custody: str) -> None:
    pub_path = operator_pub_path(home)
    existing = load_public_key_from_home(home)
    if existing is not None and not (
        hmac.compare_digest(existing[0], key_id)
        and hmac.compare_digest(existing[1], pub_hex.lower())
    ):
        raise OperatorCustodyError(
            f"Operator signer key_id {key_id!r} does not match pinned key {existing[0]!r}"
        )
    if not pub_path.exists():
        prefix = key_id.partition(":")[0]
        alg = prefix if prefix in {"ssh-ed25519", "sk-ssh-ed25519"} else "ed25519"
        atomic_write_json_fast(
            home,
            pub_path,
            {"alg": alg, "key_id": key_id, "public_key_hex": pub_hex.lower(), "custody": custody},
        )


def _derive_scrypt_keys(passphrase: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.scrypt(
        passphrase.encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=64
    )
    return dk[:32], dk[32:]


def _encrypt_seed_record(seed: bytes, passphrase: str) -> dict[str, Any]:
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    if not passphrase:
        raise ValueError("Operator key passphrase must be non-empty")
    kp = Ed25519KeyPair.from_seed(seed)
    pub_bytes, salt, nonce = bytes.fromhex(kp.public_key_hex), os.urandom(16), os.urandom(16)
    enc_key, mac_key = _derive_scrypt_keys(passphrase, salt)
    stream = hashlib.sha256(_ENC_DOMAIN + enc_key + nonce).digest()
    ct = bytes(a ^ b for a, b in zip(seed, stream, strict=True))
    mac = hmac.new(mac_key, _MAC_DOMAIN + nonce + pub_bytes + ct, hashlib.sha256).digest()
    return {
        "alg": _ENC_ALG, "key_id": kp.key_id, "public_key_hex": kp.public_key_hex,
        "salt_hex": salt.hex(), "nonce_hex": nonce.hex(), "ciphertext_hex": ct.hex(),
        "mac_hex": mac.hex(), "scrypt": {"n": _SCRYPT_N, "r": _SCRYPT_R, "p": _SCRYPT_P},
    }


def _decrypt_seed_record(record: Mapping[str, Any], passphrase: str) -> bytes:
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    if record.get("alg") != _ENC_ALG:
        raise OperatorCustodyError("Invalid encrypted operator key format")
    try:
        pub_hex = str(record["public_key_hex"]).lower()
        pub_bytes = bytes.fromhex(pub_hex)
        salt = bytes.fromhex(str(record["salt_hex"]))
        nonce = bytes.fromhex(str(record["nonce_hex"]))
        ct = bytes.fromhex(str(record["ciphertext_hex"]))
        expected_mac = bytes.fromhex(str(record["mac_hex"]))
    except (KeyError, ValueError) as exc:
        raise OperatorCustodyError("Malformed encrypted operator key payload") from exc
    if len(ct) != 32 or len(pub_bytes) != 32:
        raise OperatorCustodyError("Invalid encrypted operator key lengths")
    enc_key, mac_key = _derive_scrypt_keys(passphrase, salt)
    actual_mac = hmac.new(mac_key, _MAC_DOMAIN + nonce + pub_bytes + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(actual_mac, expected_mac):
        raise OperatorCustodyError("Incorrect operator key passphrase or tampered key file")
    stream = hashlib.sha256(_ENC_DOMAIN + enc_key + nonce).digest()
    seed = bytes(a ^ b for a, b in zip(ct, stream, strict=True))
    if not hmac.compare_digest(Ed25519KeyPair.from_seed(seed).public_key_hex, pub_hex):
        raise OperatorCustodyError("Decrypted operator seed does not match public_key_hex")
    return seed


def _read_tty_passphrase(prompt: str) -> str:
    """Read a passphrase strictly from `/dev/tty` (never piped stdin, env, or files)."""
    if os.name != "posix":
        raise OperatorCustodyError(f"Interactive /dev/tty unavailable; {_CUSTODY_FIX_HINT}")
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError as exc:
        raise OperatorCustodyError(
            f"Human presence required: /dev/tty unavailable. {_CUSTODY_FIX_HINT}"
        ) from exc
    try:
        if not os.isatty(fd):
            raise OperatorCustodyError("Refusing non-TTY descriptor for operator passphrase")
        import termios

        old, new = termios.tcgetattr(fd), termios.tcgetattr(fd)
        new[3] &= ~termios.ECHO
        os.write(fd, prompt.encode("utf-8"))
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, new)
            buf = bytearray()
            while (ch := os.read(fd, 1)) and ch not in {b"\n", b"\r"}:
                buf.extend(ch)
        finally:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
            os.write(fd, b"\n")
    finally:
        os.close(fd)
    secret = buf.decode("utf-8").strip()
    if not secret:
        raise OperatorCustodyError("Operator key passphrase cannot be empty")
    return secret


def _write_encrypted_pair(root: Path, seed: bytes, passphrase: str) -> tuple[str, str, Path, Path]:
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    kp = Ed25519KeyPair.from_seed(seed)
    enc_path, pub_path = operator_enc_path(root), operator_pub_path(root)
    atomic_write_json_fast(root, enc_path, _encrypt_seed_record(seed, passphrase))
    atomic_write_json_fast(
        root,
        pub_path,
        {
            "alg": "ed25519", "key_id": kp.key_id,
            "public_key_hex": kp.public_key_hex, "custody": "encrypted_tty",
        },
    )
    return kp.key_id, kp.public_key_hex, enc_path, pub_path


def init_encrypted_operator_key(
    *, home: Path | None = None, passphrase: str | None = None
) -> MigrationResult:
    """Generate a scrypt-encrypted `operator.enc.json` + pub-only `operator.pub.json`."""
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    root = resolve_home_dir(home)
    legacy_path = legacy_operator_key_path(root)
    enc_path = operator_enc_path(root)
    pub_path = operator_pub_path(root)
    check_home_chain(root, legacy_path)
    check_home_chain(root, enc_path)
    check_home_chain(root, pub_path)
    if legacy_path.exists():
        raise OperatorCustodyError(
            f"Legacy plaintext operator key exists at {legacy_path}; "
            "run 'rdk trust migrate-key' instead."
        )
    if enc_path.exists():
        raise OperatorCustodyError(f"Encrypted operator key already exists: {enc_path}")
    if pub_path.exists():
        raise OperatorCustodyError(
            f"Operator public key is already pinned at {pub_path}; refusing to overwrite."
        )
    pw = (
        _read_tty_passphrase("New Raildeck operator passphrase: ")
        if passphrase is None
        else passphrase
    )
    kid, pub_hex, enc_p, pub_p = _write_encrypted_pair(root, Ed25519KeyPair.generate()._seed, pw)  # noqa: SLF001
    return MigrationResult(kid, pub_hex, enc_p, pub_p, False)


def _wipe_and_unlink(path: Path) -> None:
    with suppress(OSError):
        size = path.stat().st_size
        if size > 0:
            with path.open("r+b") as handle:
                handle.write(b"\x00" * size)
                handle.flush()
                os.fsync(handle.fileno())
    path.unlink(missing_ok=True)


def migrate_legacy_operator_key(
    *, home: Path | None = None, passphrase: str | None = None
) -> MigrationResult:
    """Migrate legacy plaintext `operator.json` to `operator.enc.json` + `operator.pub.json`."""
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    root = resolve_home_dir(home)
    legacy = legacy_operator_key_path(root)
    loaded = read_checked_json_dict(root, legacy)
    if loaded is None or loaded.get("alg") != "ed25519":
        raise OperatorCustodyError(f"No valid legacy plaintext operator key found at {legacy}")
    seed_hex = loaded.get("seed_hex")
    if not isinstance(seed_hex, str):
        raise OperatorCustodyError("Legacy operator.json is missing seed_hex")
    seed = bytes.fromhex(seed_hex)
    kp = Ed25519KeyPair.from_seed(seed)
    declared = loaded.get("public_key_hex")
    if isinstance(declared, str) and not hmac.compare_digest(declared.lower(), kp.public_key_hex):
        raise OperatorCustodyError("Legacy operator.json public_key_hex does not match seed")
    pw = (
        _read_tty_passphrase("New passphrase to encrypt legacy operator key: ")
        if passphrase is None
        else passphrase
    )
    kid, pub_hex, enc_p, pub_p = _write_encrypted_pair(root, seed, pw)
    _wipe_and_unlink(legacy)
    return MigrationResult(kid, pub_hex, enc_p, pub_p, True)


def sign_with_encrypted_operator_key(
    payload: bytes, *, home: Path | None = None, passphrase: str | None = None
) -> tuple[str, str]:
    """Decrypt `operator.enc.json` using `/dev/tty` passphrase and sign `payload`."""
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    root = resolve_home_dir(home)
    loaded = read_checked_json_dict(root, operator_enc_path(root))
    if loaded is None:
        raise OperatorCustodyError(f"Encrypted operator key not found: {operator_enc_path(root)}")
    pw = (
        _read_tty_passphrase("Raildeck operator passphrase: ")
        if passphrase is None
        else passphrase
    )
    kp = Ed25519KeyPair.from_seed(_decrypt_seed_record(loaded, pw))
    sig_hex = kp.sign(payload).hex()
    _pin_or_match_public_key(root, kp.key_id, kp.public_key_hex, "encrypted_tty")
    return kp.key_id, sig_hex


def sign_with_ssh_keygen(
    key_path: Path, payload: bytes, *, home: Path | None = None
) -> tuple[str, str]:
    """Sign `payload` via `ssh-keygen -Y sign` after enforcing passphrase or `-sk` key custody."""
    resolved = key_path.expanduser()
    if not resolved.is_file():
        raise OperatorCustodyError(f"SSH operator key not found: {resolved}")
    if not is_openssh_key_protected(resolved):
        raise OperatorCustodyError(
            f"Refusing unencrypted SSH private key {resolved}; "
            "use a passphrase-protected Ed25519 key or FIDO2 -sk key."
        )
    try:
        kid, pub_hex, sig_hex = run_ssh_keygen_sign(resolved, payload)
    except (OSError, PermissionError, ValueError) as exc:
        raise OperatorCustodyError(str(exc)) from exc
    if not verify_operator_signature(kid, pub_hex, payload, sig_hex):
        raise OperatorCustodyError("ssh-keygen produced an invalid Ed25519 signature")
    _pin_or_match_public_key(resolve_home_dir(home), kid, pub_hex, "ssh_keygen")
    return kid, sig_hex


def invoke_external_signer(signer_cmd: str, payload: bytes, *, home: Path) -> tuple[str, str]:
    """Invoke `RDK_OPERATOR_SIGNER_CMD` and cryptographically verify its returned signature."""
    argv = shlex.split(signer_cmd, posix=os.name != "nt")
    if not argv:
        raise OperatorCustodyError("RDK_OPERATOR_SIGNER_CMD is empty")
    proc = subprocess.run(
        argv, input=base64.b64encode(payload), capture_output=True, check=False, timeout=15
    )
    if proc.returncode != 0:
        raise OperatorCustodyError(f"External operator signer failed (rc={proc.returncode})")
    try:
        parsed = json.loads(proc.stdout.decode("utf-8"))
    except ValueError as exc:
        raise OperatorCustodyError("External operator signer returned invalid JSON") from exc
    if not isinstance(parsed, dict):
        raise OperatorCustodyError("External operator signer returned non-object JSON")
    kid, sig = parsed.get("key_id"), parsed.get("sig_hex")
    if not isinstance(kid, str) or not isinstance(sig, str) or not kid or not sig:
        raise OperatorCustodyError("External operator signer missing key_id or sig_hex")
    pub_hex = parsed.get("public_key_hex")
    existing = load_public_key_from_home(home)
    verify_pub = (
        pub_hex.lower()
        if isinstance(pub_hex, str) and len(pub_hex) == 64
        else (existing[1] if existing is not None else "")
    )
    try:
        verify_pub_bytes = bytes.fromhex(verify_pub)
    except ValueError as exc:
        raise OperatorCustodyError("External signer returned invalid public_key_hex") from exc
    prefix = kid.partition(":")[0]
    alg = prefix if prefix in {"ssh-ed25519", "sk-ssh-ed25519"} else "ed25519"
    if len(verify_pub_bytes) != 32 or not hmac.compare_digest(
        kid, _expected_key_id(alg, verify_pub_bytes)
    ):
        raise OperatorCustodyError("External operator signer returned mismatched key_id")
    if not verify_operator_signature(kid, verify_pub, payload, sig):
        raise OperatorCustodyError("External operator signer returned an invalid signature")
    _pin_or_match_public_key(home, kid, verify_pub, "external_signer")
    return kid, sig


def get_operator_custody_status(home: Path | None = None) -> OperatorKeyStatus:
    """Inspect active operator key custody without creating or reading secret keys."""
    root = resolve_home_dir(home)
    legacy = legacy_operator_key_path(root).exists()
    pub = load_public_key_from_home(root)
    kid, pub_hex = pub if pub is not None else (None, None)
    if os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip():
        return OperatorKeyStatus("external_signer", kid, pub_hex, legacy, not legacy)
    if ssh_key := os.environ.get("RDK_OPERATOR_SSH_KEY", "").strip():
        sp = Path(ssh_key).expanduser()
        ready = sp.is_file() and is_openssh_key_protected(sp) and not legacy
        return OperatorKeyStatus("ssh_keygen", kid, pub_hex, legacy, ready)
    if operator_enc_path(root).is_file():
        return OperatorKeyStatus("encrypted_tty", kid, pub_hex, legacy, not legacy)
    if legacy:
        return OperatorKeyStatus("legacy_plaintext", kid, pub_hex, True, False)
    return OperatorKeyStatus("unconfigured", kid, pub_hex, False, False)


def require_human_presence_signer(
    home: Path | None = None, *, context: str = "auto_pilot"
) -> OperatorKeyStatus:
    """Fail closed unless a human-presence signer is configured and no plaintext key exists."""
    status = get_operator_custody_status(home)
    if status.legacy_plaintext_present:
        raise OperatorCustodyError(
            f"{context} refused: legacy plaintext operator.json found under RDK_HOME/keys/. "
            "Run 'rdk trust migrate-key' to encrypt and remove plaintext seed_hex first."
        )
    if not status.human_presence_ready:
        raise OperatorCustodyError(
            f"{context} refused: human-presence operator signer required. {_CUSTODY_FIX_HINT}"
        )
    return status


def sign_operator_payload(payload: bytes, *, home: Path | None = None) -> tuple[str, str]:
    """Sign `payload` strictly via a human-presence signer (never plaintext `operator.json`)."""
    root = resolve_home_dir(home)
    if ext_cmd := os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip():
        return invoke_external_signer(ext_cmd, payload, home=root)
    if ssh_key := os.environ.get("RDK_OPERATOR_SSH_KEY", "").strip():
        return sign_with_ssh_keygen(Path(ssh_key), payload, home=root)
    if operator_enc_path(root).is_file():
        return sign_with_encrypted_operator_key(payload, home=root)
    if legacy_operator_key_path(root).exists():
        raise OperatorCustodyError(
            "Refusing to sign with legacy plaintext operator.json. "
            "Run 'rdk trust migrate-key' or configure RDK_OPERATOR_SIGNER_CMD."
        )
    raise OperatorCustodyError(f"Operator signing requires human presence. {_CUSTODY_FIX_HINT}")


def authorize_trust_grant(workspace: str, autonomy: str, *, home: Path) -> tuple[str, str]:
    """Verify live human-presence signing against root-owned pin (auto_pilot) or staging key."""
    pinned = (
        require_pinned_operator_public_key(context="auto_pilot")
        if autonomy == "auto_pilot"
        else None
    )
    payload = _TRUST_GRANT_SIG_DOMAIN + canonical_json_bytes({
        "workspace": workspace, "autonomy": autonomy,
    })
    kid, sig_hex = sign_operator_payload(payload, home=home)
    pub = pinned if pinned is not None else load_public_key_from_home(home)
    if pub is None or not hmac.compare_digest(pub[0], kid):
        raise OperatorCustodyError("Operator public key does not match root-owned system pin")
    if not verify_operator_signature(kid, pub[1], payload, sig_hex):
        raise OperatorCustodyError("Invalid operator signature on workspace trust grant")
    return kid, sig_hex


def authorize_principal_mutation(
    action: str, principal_id: str, db_path: Path, *, roles: tuple[str, ...] = ()
) -> tuple[str, str]:
    """Require and verify a human-presence operator signature against the root-owned pin."""
    root = resolve_home_dir()
    pinned = require_pinned_operator_public_key(context="principal mutation")
    payload = _PRINCIPAL_SIG_DOMAIN + canonical_json_bytes({
        "action": action, "principal_id": principal_id,
        "db_path": normalize_path(str(db_path)), "roles": list(roles),
    })
    kid, sig_hex = sign_operator_payload(payload, home=root)
    if not hmac.compare_digest(pinned[0], kid):
        raise OperatorCustodyError("Operator signer key_id does not match root-owned system pin")
    if not verify_operator_signature(kid, pinned[1], payload, sig_hex):
        raise OperatorCustodyError("Invalid operator signature on principal mutation")
    return kid, sig_hex


__all__ = [
    "MigrationResult", "OperatorCustodyError", "OperatorKeyStatus", "atomic_write_json_fast",
    "authorize_principal_mutation", "authorize_trust_grant", "check_home_chain",
    "ensure_private_dir_fast", "get_operator_custody_status", "init_encrypted_operator_key",
    "invoke_external_signer", "is_openssh_key_protected", "legacy_operator_key_path",
    "load_public_key_from_home", "migrate_legacy_operator_key", "operator_enc_path",
    "operator_pub_path", "parse_sshsig_ed25519", "read_checked_json_dict",
    "reject_symlink_or_foreign_owner_fast", "require_human_presence_signer", "resolve_home_dir",
    "sign_operator_payload", "sign_with_encrypted_operator_key", "sign_with_ssh_keygen",
    "verify_operator_signature",
]
