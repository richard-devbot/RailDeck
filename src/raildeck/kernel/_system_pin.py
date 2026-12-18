"""Root-owned system operator public key pin (L3 trust anchor; never env-overridable)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import stat
import sys
from collections.abc import Mapping
from contextlib import suppress
from pathlib import Path
from typing import Any, NamedTuple

# In-process Python-only test hooks. NEVER read any pin path override from os.environ!
_SYSTEM_PIN_PATH: Path | None = None
_REQUIRE_ROOT_PIN_OWNER: bool = True

_PIN_SCHEMA_VERSION = 1
_PIN_ALGS = frozenset({"ed25519", "ssh-ed25519", "sk-ssh-ed25519"})
_STAGING_ALGS = frozenset({"ed25519", "ssh-ed25519", "sk-ssh-ed25519", "ed25519-scrypt-v1"})
_READ_CAP = 65_536
PIN_KEY_HINT = "Run 'sudo rdk trust pin-key' to install the root-owned operator public key pin."


class OperatorCustodyError(PermissionError):
    """Raised when human-presence operator signing or root pin is unconfigured or invalid."""


class PinKeyResult(NamedTuple):
    """Result returned by `pin_operator_public_key` (`rdk trust pin-key`)."""

    key_id: str
    public_key_hex: str
    algorithm: str
    pin_path: Path


def default_system_pin_path() -> Path:
    """Return the platform-native root/Administrator-owned operator public key pin path."""
    plat = str(sys.platform)
    if plat == "darwin":
        return Path("/Library/Application Support/Raildeck/operator.pub.json")
    if plat == "win32" or os.name == "nt":
        return Path(r"C:\ProgramData\Raildeck\operator.pub.json")
    return Path("/etc/raildeck/operator.pub.json")


def system_pin_path() -> Path:
    """Return the active system pin path (production constant unless patched in-process)."""
    return _SYSTEM_PIN_PATH if _SYSTEM_PIN_PATH is not None else default_system_pin_path()


def _expected_key_id(alg: str, pub_bytes: bytes) -> str:
    prefix = alg if alg in _PIN_ALGS else "ed25519"
    return f"{prefix}:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"


def _parse_key_entry(
    loaded: Mapping[str, Any], allowed_algs: frozenset[str]
) -> tuple[str, str] | None:
    alg = str(loaded.get("alg", ""))
    pub_hex, key_id = loaded.get("public_key_hex"), loaded.get("key_id")
    if alg not in allowed_algs or not isinstance(pub_hex, str) or not isinstance(key_id, str):
        return None
    try:
        pub_bytes = bytes.fromhex(pub_hex)
    except ValueError:
        return None
    if len(pub_bytes) != 32 or not hmac.compare_digest(key_id, _expected_key_id(alg, pub_bytes)):
        return None
    return key_id, pub_hex.lower()


def _iter_path_chain(path: Path) -> list[Path]:
    if not path.is_absolute():
        raise PermissionError(f"Refusing non-absolute system pin path: {path}")
    parts = path.parts
    chain: list[Path] = []
    cur = Path(parts[0])
    chain.append(cur)
    for part in parts[1:]:
        cur = cur / part
        chain.append(cur)
    return chain


def _check_ancestor_dir(
    anc: Path, *, is_direct_parent: bool, require_root: bool, allow_missing: bool = False
) -> None:
    if os.path.islink(anc):
        raise PermissionError(f"Refusing symlinked system pin ancestor: {anc}")
    try:
        st = os.lstat(anc)
    except FileNotFoundError:
        if allow_missing:
            return
        raise
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        raise PermissionError(f"Refusing non-directory or symlinked system pin ancestor: {anc}")
    if os.name != "posix":
        return
    if require_root:
        if st.st_uid != 0:
            raise PermissionError(
                f"Refusing non-root-owned system pin ancestor {anc} (uid={st.st_uid})"
            )
        if st.st_mode & 0o022:
            raise PermissionError(
                f"Refusing group/world-writable system pin ancestor {anc} "
                f"(mode={stat.S_IMODE(st.st_mode):04o})"
            )
    elif is_direct_parent and (st.st_mode & 0o022):
        raise PermissionError(
            f"Refusing group/world-writable system pin directory {anc} "
            f"(mode={stat.S_IMODE(st.st_mode):04o})"
        )


def _check_pin_file_stat(st: os.stat_result, pin_path: Path) -> None:
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise PermissionError(f"Refusing non-regular system pin file: {pin_path}")
    if os.name != "posix":
        return
    if _REQUIRE_ROOT_PIN_OWNER and st.st_uid != 0:
        raise PermissionError(f"Refusing non-root-owned system pin {pin_path} (uid={st.st_uid})")
    if st.st_mode & 0o022:
        raise PermissionError(
            f"Refusing group/world-writable system pin {pin_path} "
            f"(mode={stat.S_IMODE(st.st_mode):04o})"
        )


def _read_verified_pin_bytes(pin_path: Path) -> bytes | None:
    chain = _iter_path_chain(pin_path)
    ancestors = chain[:-1]
    for idx, anc in enumerate(ancestors):
        _check_ancestor_dir(
            anc,
            is_direct_parent=(idx == len(ancestors) - 1),
            require_root=_REQUIRE_ROOT_PIN_OWNER,
        )
    if os.path.islink(pin_path):
        raise PermissionError(f"Refusing symlinked system pin file: {pin_path}")
    try:
        leaf_st = os.lstat(pin_path)
    except FileNotFoundError:
        return None
    _check_pin_file_stat(leaf_st, pin_path)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(str(pin_path), flags)
    try:
        fst = os.fstat(fd)
        _check_pin_file_stat(fst, pin_path)
        if os.name == "posix" and (fst.st_ino, fst.st_dev) != (leaf_st.st_ino, leaf_st.st_dev):
            raise PermissionError(f"System pin changed concurrently during read: {pin_path}")
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            return handle.read(_READ_CAP)
    finally:
        if fd >= 0:
            with suppress(OSError):
                os.close(fd)


def load_pinned_operator_public_key() -> tuple[str, str] | None:
    """Load `(key_id, public_key_hex)` strictly from the root-owned system pin (fail-closed)."""
    try:
        raw = _read_verified_pin_bytes(system_pin_path())
    except (OSError, PermissionError, ValueError):
        return None
    if raw is None:
        return None
    try:
        loaded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return _parse_key_entry(loaded, _PIN_ALGS) if isinstance(loaded, dict) else None


def require_pinned_operator_public_key(*, context: str = "auto_pilot") -> tuple[str, str]:
    """Fail closed with a clear `sudo rdk trust pin-key` error unless a valid root pin exists."""
    pinned = load_pinned_operator_public_key()
    if pinned is None:
        raise OperatorCustodyError(
            f"{context} refused: no valid root-owned operator public key pin at "
            f"{system_pin_path()}. {PIN_KEY_HINT}"
        )
    return pinned


def _require_privileged_writer() -> None:
    if not _REQUIRE_ROOT_PIN_OWNER:
        return
    if os.name == "posix":
        euid = os.geteuid()
        if euid != 0:
            raise PermissionError(
                f"Refusing to write system operator pin without root privileges (euid={euid}). "
                f"{PIN_KEY_HINT}"
            )
        return
    if str(sys.platform) == "win32":
        import ctypes

        is_admin = bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        if not is_admin:
            raise PermissionError(
                "Refusing to write system operator pin without Administrator privileges. "
                "Run 'rdk trust pin-key' from an elevated Administrator shell."
            )


def _check_staging_entry(path: Path) -> None:
    if os.path.islink(path):
        raise PermissionError(f"Refusing symlinked staging path: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlinked staging path: {path}")
    if (
        os.name == "posix"
        and (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode))
        and (st.st_mode & 0o022)
    ):
        raise PermissionError(
            f"Refusing group/world-writable staging path {path} "
            f"(mode={stat.S_IMODE(st.st_mode):04o})"
        )


def _read_staging_pubkey_from_home(home: Path) -> tuple[str, str, str] | None:
    """Read `(alg, key_id, pub_hex)` from a user's `RDK_HOME/keys/` without requiring root uid."""
    _check_staging_entry(home)
    keys_dir = home / "keys"
    _check_staging_entry(keys_dir)
    legacy = keys_dir / "operator.json"
    _check_staging_entry(legacy)
    if legacy.exists():
        raise PermissionError(
            f"Refusing to pin legacy plaintext key at {legacy}; run 'rdk trust migrate-key' first."
        )
    for candidate in (keys_dir / "operator.pub.json", keys_dir / "operator.enc.json"):
        _check_staging_entry(candidate)
        if not candidate.is_file():
            continue
        loaded = json.loads(candidate.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            continue
        parsed = _parse_key_entry(loaded, _STAGING_ALGS)
        if parsed is not None:
            kid, pub_hex = parsed
            prefix = kid.partition(":")[0]
            alg = prefix if prefix in _PIN_ALGS else "ed25519"
            return alg, kid, pub_hex
    return None


def _default_staging_home() -> Path:
    env_home = os.environ.get("RDK_HOME", "").strip()
    if env_home:
        return Path(env_home).expanduser()
    if os.name == "posix":
        sudo_user = os.environ.get("SUDO_USER", "").strip()
        if sudo_user and sudo_user != "root":
            import pwd

            with suppress(KeyError):
                return Path(pwd.getpwnam(sudo_user).pw_dir) / ".raildeck"
    return Path.home() / ".raildeck"


def _parse_explicit_pubkey(
    pubkey_hex: str, key_id: str | None, algorithm: str | None
) -> tuple[str, str, str]:
    clean_hex = pubkey_hex.strip().lower()
    try:
        pub_bytes = bytes.fromhex(clean_hex)
    except ValueError as exc:
        raise ValueError("Invalid --pubkey-hex: expected 64 hex characters.") from exc
    if len(pub_bytes) != 32:
        raise ValueError("Invalid --pubkey-hex: expected 32-byte (64-hex) Ed25519 public key.")
    if algorithm is not None:
        alg = algorithm.strip().lower()
    elif key_id is not None and key_id.strip().partition(":")[0] in _PIN_ALGS:
        alg = key_id.strip().partition(":")[0]
    else:
        alg = "ed25519"
    if alg not in _PIN_ALGS:
        raise ValueError(f"Unsupported --algorithm {alg!r}; expected {sorted(_PIN_ALGS)}")
    expected_kid = _expected_key_id(alg, pub_bytes)
    if key_id is not None and not hmac.compare_digest(key_id.strip(), expected_kid):
        raise ValueError(
            f"--key-id {key_id!r} does not match --pubkey-hex (expected {expected_kid})"
        )
    return alg, expected_kid, clean_hex


def _resolve_pubkey_to_pin(
    *,
    from_home: Path | None,
    pubkey_hex: str | None,
    key_id: str | None,
    algorithm: str | None,
) -> tuple[str, str, str]:
    if pubkey_hex is not None:
        return _parse_explicit_pubkey(pubkey_hex, key_id, algorithm)
    home_dir = from_home.expanduser() if from_home is not None else _default_staging_home()
    found = _read_staging_pubkey_from_home(home_dir)
    if found is not None:
        return found
    raise ValueError(
        f"No valid operator public key found under {home_dir / 'keys'}. "
        "Pass --from-home <RDK_HOME>, pass --pubkey-hex <64-hex>, or initialize a key first."
    )


def _atomic_write_pin(pin_path: Path, payload: Mapping[str, Any]) -> None:
    chain = _iter_path_chain(pin_path)
    parent = pin_path.parent
    ancestors = chain[:-1]
    for idx, anc in enumerate(ancestors):
        _check_ancestor_dir(
            anc,
            is_direct_parent=(idx == len(ancestors) - 1),
            require_root=_REQUIRE_ROOT_PIN_OWNER,
            allow_missing=True,
        )
    parent.mkdir(mode=0o755, parents=True, exist_ok=True)
    if os.path.islink(parent):
        raise PermissionError(f"Refusing symlinked system pin directory: {parent}")
    if os.name == "posix":
        os.chmod(parent, 0o755)
        if _REQUIRE_ROOT_PIN_OWNER:
            os.chown(parent, 0, 0)
    if os.path.islink(pin_path):
        raise PermissionError(f"Refusing to overwrite symlinked system pin: {pin_path}")
    if pin_path.exists() and pin_path.is_dir():
        raise PermissionError(f"Refusing to overwrite directory at system pin path: {pin_path}")

    raw = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = parent / f".{pin_path.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o644)
            if _REQUIRE_ROOT_PIN_OWNER:
                os.chown(tmp_path, 0, 0)
        os.replace(tmp_path, pin_path)
        if os.name == "posix":
            os.chmod(pin_path, 0o644)
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def pin_operator_public_key(
    *,
    from_home: Path | None = None,
    pubkey_hex: str | None = None,
    key_id: str | None = None,
    algorithm: str | None = None,
) -> PinKeyResult:
    """Write the root-owned system operator public key pin (`sudo rdk trust pin-key`)."""
    _require_privileged_writer()
    alg, kid, pub_hex = _resolve_pubkey_to_pin(
        from_home=from_home,
        pubkey_hex=pubkey_hex,
        key_id=key_id,
        algorithm=algorithm,
    )
    pin_path = system_pin_path()
    _atomic_write_pin(
        pin_path,
        {
            "alg": alg,
            "key_id": kid,
            "public_key_hex": pub_hex,
            "pinned_by": "rdk_trust_pin_key",
            "schema_version": _PIN_SCHEMA_VERSION,
        },
    )
    verified = load_pinned_operator_public_key()
    if verified is None or not (
        hmac.compare_digest(verified[0], kid) and hmac.compare_digest(verified[1], pub_hex)
    ):
        raise PermissionError(
            f"System pin written to {pin_path} failed post-write verification."
        )
    return PinKeyResult(kid, pub_hex, alg, pin_path)


__all__ = [
    "PIN_KEY_HINT",
    "OperatorCustodyError",
    "PinKeyResult",
    "default_system_pin_path",
    "load_pinned_operator_public_key",
    "pin_operator_public_key",
    "require_pinned_operator_public_key",
    "system_pin_path",
]
