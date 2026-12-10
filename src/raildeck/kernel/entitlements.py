"""Zero-dependency offline RFC 8032 Ed25519 entitlement verification (Layer 3)."""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from pydantic import ValidationError

from raildeck.contracts import (
    EntitlementClaims,
    EntitlementDecision,
    MeteringPolicyMode,
    canonical_json_bytes,
    utc_now,
)
from raildeck.kernel.db import ensure_utc
from raildeck.kernel.ed25519 import Ed25519KeyPair, verify_signature
from raildeck.kernel.os_compat import reject_symlink_or_foreign_owner

ENTITLEMENT_TYP = "rdk.entitlement.v1"
ENTITLEMENT_ALG = "EdDSA"


@dataclass(frozen=True)
class EntitlementVerifyOptions:
    """Verification options for offline Ed25519 entitlement checks."""

    now_utc: datetime | None = None
    revoked_jtis: frozenset[str] = frozenset()
    ledger_high_water_utc: datetime | None = None


@dataclass(frozen=True)
class EntitlementVerifyResult:
    """Structured outcome of offline entitlement verification."""

    valid: bool
    reason: str
    claims: EntitlementClaims | None = None
    in_grace: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize result into a deterministic JSON-compatible dictionary."""
        return {
            "valid": self.valid,
            "reason": self.reason,
            "in_grace": self.in_grace,
            "claims": None if self.claims is None else self.claims.model_dump(mode="json"),
        }


@dataclass(frozen=True)
class AdmissionRequest:
    """Admission evaluation policy settings for `evaluate_admission`."""

    mode: MeteringPolicyMode = "enforce"
    required_feature: str | None = None
    monthly_runs_used: int | None = None
    options: EntitlementVerifyOptions = field(default_factory=EntitlementVerifyOptions)


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(segment: str) -> bytes | None:
    if not segment or not segment.isascii() or "=" in segment:
        return None
    pad = "=" * (-len(segment) % 4)
    try:
        decoded = base64.urlsafe_b64decode((segment + pad).encode("ascii"))
    except (binascii.Error, ValueError):
        return None
    if _b64url_encode(decoded) != segment:
        return None
    return decoded


def _decode_json_object(segment: str) -> dict[str, Any] | None:
    raw = _b64url_decode(segment)
    if raw is None:
        return None
    try:
        loaded = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    return loaded if isinstance(loaded, dict) else None


def _normalize_public_key_hex(public_key: bytes | str) -> str | None:
    if isinstance(public_key, bytes):
        return public_key.hex() if len(public_key) == 32 else None
    cleaned = public_key.strip().lower()
    if len(cleaned) != 64:
        return None
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError:
        return None
    return raw.hex() if len(raw) == 32 else None


def load_public_key_bytes(path: Path | str) -> bytes:
    """Load a 32-byte Ed25519 public key from raw bytes, hex text, or key JSON."""
    target = Path(path)
    reject_symlink_or_foreign_owner(target)
    raw = target.read_bytes()
    if len(raw) == 32:
        return raw
    text = raw.decode("utf-8").strip()
    if text.startswith("{"):
        loaded = json.loads(text)
        if not isinstance(loaded, dict) or not isinstance(loaded.get("public_key_hex"), str):
            raise ValueError("Invalid Ed25519 public key JSON format")
        text = loaded["public_key_hex"].strip()
    pub_hex = _normalize_public_key_hex(text)
    if pub_hex is None:
        raise ValueError(f"Expected 32-byte Ed25519 public key in {target}")
    return bytes.fromhex(pub_hex)


def issue_entitlement_token(claims: EntitlementClaims, signing_key: Ed25519KeyPair) -> str:
    """Issue a compact canonical Ed25519-signed entitlement token."""
    if claims.typ != ENTITLEMENT_TYP or claims.alg != ENTITLEMENT_ALG:
        raise ValueError("Claims header fields must pin rdk.entitlement.v1 and EdDSA")
    header = {"alg": ENTITLEMENT_ALG, "typ": ENTITLEMENT_TYP}
    h_b64 = _b64url_encode(canonical_json_bytes(header))
    p_b64 = _b64url_encode(canonical_json_bytes(claims))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    signature = signing_key.sign(signing_input)
    return f"{h_b64}.{p_b64}.{_b64url_encode(signature)}"


def _validate_header(header: dict[str, Any] | None) -> str | None:
    if header is None:
        return "malformed_header"
    if header.get("alg") != ENTITLEMENT_ALG:
        return "invalid_header_alg"
    if header.get("typ") != ENTITLEMENT_TYP:
        return "invalid_header_typ"
    if set(header.keys()) != {"alg", "typ"}:
        return "unexpected_header_fields"
    return None


def _check_temporal_and_revocation(
    claims: EntitlementClaims,
    opts: EntitlementVerifyOptions,
) -> EntitlementVerifyResult:
    now = ensure_utc(utc_now() if opts.now_utc is None else opts.now_utc)
    if opts.ledger_high_water_utc is not None:
        high_water = ensure_utc(opts.ledger_high_water_utc)
        if now < high_water:
            return EntitlementVerifyResult(
                valid=False,
                reason="clock_rollback_detected",
                claims=claims,
            )
    if claims.jti in opts.revoked_jtis:
        return EntitlementVerifyResult(valid=False, reason="token_revoked", claims=claims)
    nbf = ensure_utc(claims.nbf)
    exp = ensure_utc(claims.exp)
    if now < nbf:
        return EntitlementVerifyResult(valid=False, reason="token_not_yet_valid", claims=claims)
    grace_end = exp + timedelta(seconds=claims.grace_seconds)
    if now > grace_end:
        return EntitlementVerifyResult(valid=False, reason="token_expired", claims=claims)
    if now > exp:
        return EntitlementVerifyResult(
            valid=True,
            reason="ok_in_grace",
            claims=claims,
            in_grace=True,
        )
    return EntitlementVerifyResult(valid=True, reason="ok", claims=claims, in_grace=False)


def verify_entitlement_token(
    token: str,
    public_key: bytes | str,
    options: EntitlementVerifyOptions | None = None,
) -> EntitlementVerifyResult:
    """Offline-verify a compact Ed25519 entitlement token with strict pinning & anti-rollback."""
    pub_hex = _normalize_public_key_hex(public_key)
    if pub_hex is None:
        return EntitlementVerifyResult(valid=False, reason="invalid_public_key")
    cleaned = token.strip()
    parts = cleaned.split(".")
    if len(parts) != 3 or not cleaned.isascii():
        return EntitlementVerifyResult(valid=False, reason="malformed_token")
    h_b64, p_b64, s_b64 = parts
    header_err = _validate_header(_decode_json_object(h_b64))
    if header_err is not None:
        return EntitlementVerifyResult(valid=False, reason=header_err)
    sig_bytes = _b64url_decode(s_b64)
    if sig_bytes is None or len(sig_bytes) != 64:
        return EntitlementVerifyResult(valid=False, reason="invalid_signature")
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")
    if not verify_signature(pub_hex, signing_input, sig_bytes):
        return EntitlementVerifyResult(valid=False, reason="invalid_signature")
    payload = _decode_json_object(p_b64)
    if payload is None:
        return EntitlementVerifyResult(valid=False, reason="malformed_claims")
    try:
        claims = EntitlementClaims.model_validate(payload)
    except ValidationError:
        return EntitlementVerifyResult(valid=False, reason="invalid_claims")
    opts = EntitlementVerifyOptions() if options is None else options
    return _check_temporal_and_revocation(claims, opts)


def _check_policy_limits(claims: EntitlementClaims, req: AdmissionRequest) -> str | None:
    if req.required_feature is not None and req.required_feature not in claims.features:
        return "feature_not_entitled"
    if (
        req.monthly_runs_used is not None
        and claims.max_monthly_runs is not None
        and req.monthly_runs_used >= claims.max_monthly_runs
    ):
        return "monthly_run_quota_exceeded"
    return None


def _decision_for_failure(
    mode: MeteringPolicyMode,
    reason: str,
    claims_jti: str | None,
) -> EntitlementDecision:
    if mode == "enforce":
        return EntitlementDecision(
            allowed=False,
            mode=mode,
            reason=reason,
            in_grace=False,
            claims_jti=claims_jti,
        )
    return EntitlementDecision(
        allowed=True,
        mode=mode,
        reason=f"{mode}:{reason}",
        in_grace=False,
        claims_jti=claims_jti,
    )


def evaluate_admission(
    token: str | None,
    public_key: bytes | str,
    request: AdmissionRequest | None = None,
) -> EntitlementDecision:
    """Evaluate admission under `observe`, `warn`, or fail-closed `enforce` policy mode."""
    req = AdmissionRequest() if request is None else request
    if token is None or not token.strip():
        return _decision_for_failure(req.mode, "missing_token", None)
    result = verify_entitlement_token(token, public_key, req.options)
    claims_jti = None if result.claims is None else result.claims.jti
    if not result.valid or result.claims is None:
        return _decision_for_failure(req.mode, result.reason, claims_jti)
    limit_err = _check_policy_limits(result.claims, req)
    if limit_err is not None:
        return _decision_for_failure(req.mode, limit_err, claims_jti)
    reason = result.reason
    if result.in_grace and req.mode != "enforce":
        reason = f"{req.mode}:{result.reason}"
    return EntitlementDecision(
        allowed=True,
        mode=req.mode,
        reason=reason,
        in_grace=result.in_grace,
        claims_jti=claims_jti,
    )
