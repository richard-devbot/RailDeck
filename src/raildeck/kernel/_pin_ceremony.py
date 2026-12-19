"""Root operator pin ceremony: proof-of-possession, /dev/tty confirmation & --rotate (L3)."""

from __future__ import annotations

import hmac
import os
import tempfile
from pathlib import Path
from typing import NamedTuple

from raildeck.kernel._system_pin import (
    _PIN_SCHEMA_VERSION,
    OperatorCustodyError,
    PinKeyResult,
    _atomic_write_pin,
    _default_staging_home,
    _parse_explicit_pubkey,
    _read_staging_pubkey_from_home,
    _require_privileged_writer,
    load_pinned_operator_public_key,
    system_pin_path,
)
from raildeck.kernel.operator_custody import sign_operator_payload, verify_operator_signature

_PIN_CHALLENGE_DOMAIN = b"raildeck.pin_key.challenge.v1\x00"


class PinKeyRequest(NamedTuple):
    """Options for `pin_operator_public_key` (`rdk trust pin-key`)."""

    from_home: Path | None = None
    pubkey_hex: str | None = None
    key_id: str | None = None
    algorithm: str | None = None
    rotate: bool = False


def _existing_pin_label(pin_path: Path) -> str | None:
    if os.path.islink(pin_path):
        raise PermissionError(f"Refusing to overwrite symlinked system pin: {pin_path}")
    if pin_path.exists() and pin_path.is_dir():
        raise PermissionError(f"Refusing to overwrite directory at system pin path: {pin_path}")
    pinned = load_pinned_operator_public_key()
    if pinned is not None:
        return pinned[0]
    return "<unverified-existing-pin>" if pin_path.exists() else None


def _read_tty_confirmation(prompt: str) -> str:
    """Write `prompt` to `/dev/tty` and read one confirmation line (never piped stdin/env)."""
    if os.name != "posix":
        raise OperatorCustodyError(
            "Interactive /dev/tty confirmation unavailable; cannot confirm operator key pin."
        )
    try:
        fd = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY)
    except OSError as exc:
        raise OperatorCustodyError(
            "Interactive /dev/tty confirmation required to pin operator public key."
        ) from exc
    try:
        if not os.isatty(fd):
            raise OperatorCustodyError("Refusing non-TTY descriptor for operator pin confirmation.")
        os.write(fd, prompt.encode("utf-8"))
        buf = bytearray()
        while len(buf) < 256 and (ch := os.read(fd, 1)) and ch not in {b"\n", b"\r"}:
            buf.extend(ch)
    finally:
        os.close(fd)
    return buf.decode("utf-8", errors="replace").strip()


def _confirm_pin_fingerprint(pin_path: Path, new_kid: str, existing_label: str | None) -> None:
    if existing_label is not None:
        prompt = (
            f"Rotate root-owned Raildeck operator public key pin at {pin_path}:\n"
            f"  Old key_id: {existing_label}\n"
            f"  New key_id: {new_kid}\n"
            f"Type new key_id ({new_kid}) to confirm rotation: "
        )
    else:
        prompt = (
            f"Pin root-owned Raildeck operator public key at {pin_path}:\n"
            f"  New key_id: {new_kid}\n"
            f"Type key_id ({new_kid}) to confirm: "
        )
    typed = _read_tty_confirmation(prompt)
    if not hmac.compare_digest(typed, new_kid):
        raise OperatorCustodyError(
            f"Operator key pin confirmation failed: expected {new_kid!r}, got {typed!r}."
        )


def _prove_env_signer(
    home_dir: Path, staged: tuple[str, str, str] | None, challenge: bytes
) -> tuple[str, str, str]:
    with tempfile.TemporaryDirectory(prefix="rdk-pin-pop-") as tmp_dir:
        probe_home = Path(tmp_dir)
        signed_kid, sig_hex = sign_operator_payload(challenge, home=probe_home)
        signer_entry = _read_staging_pubkey_from_home(probe_home)
    if signer_entry is None:
        raise OperatorCustodyError("Configured operator signer did not return a valid public key.")
    s_alg, s_kid, s_pub = signer_entry
    if not hmac.compare_digest(signed_kid, s_kid) or not verify_operator_signature(
        s_kid, s_pub, challenge, sig_hex
    ):
        raise OperatorCustodyError("Proof-of-possession signature verification failed.")
    if staged is None:
        return s_alg, s_kid, s_pub
    if not (
        hmac.compare_digest(s_kid, staged[1])
        and hmac.compare_digest(s_pub, staged[2])
        and verify_operator_signature(staged[1], staged[2], challenge, sig_hex)
    ):
        raise OperatorCustodyError(
            f"Proof-of-possession failed: configured signer key {s_kid!r} does not match "
            f"candidate key {staged[1]!r} under {home_dir / 'keys'}."
        )
    return staged


def _prove_possession(
    home_dir: Path, staged: tuple[str, str, str] | None
) -> tuple[str, str, str]:
    challenge = _PIN_CHALLENGE_DOMAIN + os.urandom(32)
    has_env_signer = bool(
        os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip()
        or os.environ.get("RDK_OPERATOR_SSH_KEY", "").strip()
    )
    if has_env_signer:
        return _prove_env_signer(home_dir, staged, challenge)
    signed_kid, sig_hex = sign_operator_payload(challenge, home=home_dir)
    target = staged if staged is not None else _read_staging_pubkey_from_home(home_dir)
    if target is None:
        raise OperatorCustodyError("No valid operator public key found after signing challenge.")
    if not (
        hmac.compare_digest(signed_kid, target[1])
        and verify_operator_signature(target[1], target[2], challenge, sig_hex)
    ):
        raise OperatorCustodyError(
            f"Proof-of-possession failed: configured signer key {signed_kid!r} does not match "
            f"candidate key {target[1]!r}."
        )
    return target


def _resolve_pubkey_to_pin(req: PinKeyRequest) -> tuple[str, str, str]:
    if req.pubkey_hex is not None:
        return _parse_explicit_pubkey(req.pubkey_hex, req.key_id, req.algorithm)
    home_dir = req.from_home.expanduser() if req.from_home is not None else _default_staging_home()
    staged = _read_staging_pubkey_from_home(home_dir)
    return _prove_possession(home_dir, staged)


def pin_operator_public_key(
    request: PinKeyRequest | None = None,
    *,
    from_home: Path | None = None,
    pubkey_hex: str | None = None,
    rotate: bool = False,
) -> PinKeyResult:
    """Write the root-owned system operator public key pin (`sudo rdk trust pin-key`)."""
    req = (
        request
        if request is not None
        else PinKeyRequest(from_home=from_home, pubkey_hex=pubkey_hex, rotate=rotate)
    )
    _require_privileged_writer()
    pin_path = system_pin_path()
    existing_label = _existing_pin_label(pin_path)
    if existing_label is not None and not req.rotate:
        raise OperatorCustodyError(
            f"Refusing to replace existing system operator pin ({existing_label}) at "
            f"{pin_path} without --rotate."
        )
    alg, kid, pub_hex = _resolve_pubkey_to_pin(req)
    _confirm_pin_fingerprint(pin_path, kid, existing_label)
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
    "PinKeyRequest",
    "PinKeyResult",
    "pin_operator_public_key",
]
