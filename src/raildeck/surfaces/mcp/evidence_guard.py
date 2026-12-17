"""Fail-closed L3 ACL & validator/rubric isolation guard for MCP surfaces (#483, Layer 5)."""

from __future__ import annotations

import base64
import binascii
import json
import re
import sqlite3
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from raildeck.contracts import VALID_VISIBILITIES

if TYPE_CHECKING:
    from raildeck.kernel.db import KernelDatabase

RUBRIC_ALLOWED_ROLES: frozenset[str] = frozenset({"validator", "adjudicator", "redteam"})
_CANONICAL_MARKERS: tuple[str, ...] = (
    "rubric", "grading_rubric", "hidden_test", "hidden_tests",
    "validator_rubric", "validator_only", "answer_key",
)
_EVENT_TYPE_MARKERS: tuple[str, ...] = ("rubric", "hidden_test", "validator_only", "answer_key")
_VALIDATOR_PREDICATES: frozenset[str] = frozenset({
    "raildeck.validation.v1", "raildeck.stage_validation.v1",
    "raildeck.rubric.v1", "raildeck.validator_rubric.v1",
    "raildeck.adjudication.v1", "raildeck.redteam.v1",
})
_VALIDATOR_PROVIDER_PREFIXES = (
    "validator.", "raildeck.runtime.validator.", "raildeck.validator.",
    "adjudicator.", "raildeck.runtime.adjudicator.", "raildeck.adjudicator.",
    "redteam.", "raildeck.runtime.redteam.", "raildeck.redteam.",
)
_RAW_PREDICATE_MARKERS = (
    "raildeck.validation.v1", "raildeck.stage_validation.v1",
    "raildeck.runtime.validator.", "raildeck.validator.",
    "raildeck.runtime.adjudicator.", "raildeck.adjudicator.",
    "raildeck.runtime.redteam.", "raildeck.redteam.",
)
_SEP_RE = re.compile(r"[\s_-]+")
_B64_TOKEN_RE = re.compile(
    r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{4,}"
    r"(?:[\r\n]+[A-Za-z0-9+/_-]{4,})*={0,2}(?![A-Za-z0-9+/=_-])"
)
_HEX_ONLY_RE = re.compile(r"^[0-9a-fA-F]+$")
_MAX_SCAN_DEPTH = 12
_B64_MAX_TOKENS = 32
_B64_MAX_DECODED_BYTES = 65_536


@dataclass
class _ScanBudget:
    tokens_left: int = _B64_MAX_TOKENS
    bytes_left: int = _B64_MAX_DECODED_BYTES


def _role_root(identity: str) -> str:
    return identity.strip().lower().split(":", maxsplit=1)[0].split("/", maxsplit=1)[0].strip()


def _is_allowed_role(session_role: str) -> bool:
    return session_role.strip().lower() in RUBRIC_ALLOWED_ROLES


def _contains_markers(text: str, markers: tuple[str, ...] = _CANONICAL_MARKERS) -> bool:
    normed = _SEP_RE.sub("_", text.lower())
    return any(marker in normed for marker in markers)


def _contains_raw_predicate(text: str) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in _RAW_PREDICATE_MARKERS)


def _norm_visibility(raw: Any) -> str:
    return _SEP_RE.sub("_", str(raw or "").strip().lower())


def _is_validator_provider(provider: str) -> bool:
    low = provider.strip().lower()
    return low in RUBRIC_ALLOWED_ROLES or low.startswith(_VALIDATOR_PROVIDER_PREFIXES)


def _is_validator_predicate(predicate: str) -> bool:
    low = predicate.strip().lower()
    return bool(low) and (
        low in _VALIDATOR_PREDICATES
        or any(
            m in low
            for m in ("validator", "validation", "rubric", "adjudicator", "adjudication", "redteam")
        )
    )


def _is_b64_candidate(token: str) -> bool:
    if len(token) < 8 or len(token) % 4 == 1:
        return False
    return not (token.islower() or token.isupper() or _HEX_ONLY_RE.match(token))


def _decode_b64_token(token: str, budget: _ScanBudget) -> tuple[str | None, bool]:
    """Decode one base64/base64url token; return `(decoded_or_none, budget_exhausted)`."""
    if not _is_b64_candidate(token):
        return None, False
    if budget.tokens_left <= 0 or budget.bytes_left <= 0:
        return None, True
    normalized = token.replace("-", "+").replace("_", "/")
    padded = normalized + ("=" * ((-len(normalized)) % 4))
    max_chars = (budget.bytes_left // 3) * 4
    if max_chars < 4 or len(padded) > max_chars:
        budget.bytes_left = 0
        return None, True
    budget.tokens_left -= 1
    try:
        raw = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None, False
    budget.bytes_left -= len(raw)
    return raw.decode("utf-8", errors="ignore"), False


def _token_hits_marker(token: str, budget: _ScanBudget) -> bool:
    decoded, exhausted = _decode_b64_token(token, budget)
    if exhausted:
        return True
    return decoded is not None and (_contains_markers(decoded) or _contains_raw_predicate(decoded))


def _scan_b64_text(text: str, budget: _ScanBudget) -> bool:
    if len(text) < 8:
        return False
    for match in _B64_TOKEN_RE.finditer(text):
        raw_tok = match.group(0)
        collapsed = raw_tok.replace("\r", "").replace("\n", "")
        if _token_hits_marker(collapsed, budget):
            return True
        if ("\n" in raw_tok or "\r" in raw_tok) and any(
            _token_hits_marker(line, budget) for line in raw_tok.splitlines()
        ):
            return True
    return False


def _scan_text(text: str, markers: tuple[str, ...], budget: _ScanBudget) -> bool:
    if _contains_markers(text, markers) or _contains_raw_predicate(text):
        return True
    return _scan_b64_text(text, budget)


def _scan_value(
    value: Any,
    markers: tuple[str, ...],
    depth: int = 0,
    budget: _ScanBudget | None = None,
) -> bool:
    if depth > _MAX_SCAN_DEPTH:
        return True
    active = budget if budget is not None else _ScanBudget()
    if isinstance(value, str):
        return _scan_text(value, markers, active)
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _scan_text(str(key), markers, active) or _scan_value(
                item, markers, depth + 1, active
            ):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_scan_value(item, markers, depth + 1, active) for item in value)
    return False


def _has_restricted_subject(data: Mapping[str, Any]) -> bool:
    subject = data.get("subject")
    if not isinstance(subject, Mapping):
        return False
    role = _role_root(str(subject.get("role") or ""))
    vis = _norm_visibility(subject.get("visibility"))
    return role in RUBRIC_ALLOWED_ROLES or vis in {"validator_only", "human_only"}


def _is_restricted_mapping(data: Mapping[str, Any], budget: _ScanBudget | None = None) -> bool:
    vis = _norm_visibility(data.get("visibility"))
    if vis in {"validator_only", "human_only"}:
        return True
    if _role_root(str(data.get("owner_role") or "")) in RUBRIC_ALLOWED_ROLES:
        return True
    if _is_validator_provider(str(data.get("provider") or "")) or _is_validator_predicate(
        str(data.get("predicate_type") or "")
    ):
        return True
    return _has_restricted_subject(data) or _scan_value(data, _CANONICAL_MARKERS, 0, budget)


def _contains_human_only_visibility(value: Any, depth: int = 0) -> bool:
    if depth > _MAX_SCAN_DEPTH:
        return True
    if isinstance(value, Mapping):
        if _norm_visibility(value.get("visibility")) == "human_only":
            return True
        return any(
            _contains_human_only_visibility(item, depth + 1) for item in value.values()
        )
    if isinstance(value, (list, tuple)):
        return any(_contains_human_only_visibility(item, depth + 1) for item in value)
    return False


def _is_human_only_blob(raw_bytes: bytes) -> bool:
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return False
    return _contains_human_only_visibility(parsed)


def _scan_json_or_text(text: str) -> bool:
    budget = _ScanBudget()
    try:
        parsed = json.loads(text)
    except ValueError:
        return _scan_text(text, _CANONICAL_MARKERS, budget)
    if isinstance(parsed, Mapping):
        return _is_restricted_mapping(parsed, budget)
    return _scan_value(parsed, _CANONICAL_MARKERS, 0, budget)


def _is_restricted_in_index(
    db: KernelDatabase | None, evidence_id: str | None, session_role: str = "builder"
) -> bool:
    if db is None or not evidence_id:
        return False
    try:
        row = db.query_one(
            "SELECT visibility, owner_role, kind, metadata_json "
            "FROM evidence_index WHERE evidence_id = ?",
            (evidence_id,),
        )
    except sqlite3.Error:
        return True
    if row is None:
        return not _is_allowed_role(session_role)
    row_map = dict(row)
    vis = str(row_map.get("visibility") or "public").strip().lower()
    if vis == "human_only" or vis not in VALID_VISIBILITIES:
        return True
    if _is_allowed_role(session_role):
        return False
    owner_root = _role_root(str(row_map.get("owner_role") or ""))
    if vis == "validator_only" or owner_root in RUBRIC_ALLOWED_ROLES:
        return True
    kind = row_map.get("kind")
    if isinstance(kind, str) and _contains_markers(kind):
        return True
    meta_raw = row_map.get("metadata_json")
    return isinstance(meta_raw, str) and bool(meta_raw.strip()) and _scan_json_or_text(meta_raw)


def _is_restricted_raw_bytes(raw_bytes: bytes) -> bool:
    try:
        return _scan_json_or_text(raw_bytes.decode("utf-8"))
    except UnicodeDecodeError:
        text = raw_bytes.decode("utf-8", errors="replace")
        return _scan_text(text, _CANONICAL_MARKERS, _ScanBudget())


def allowed_visibilities_for_role(session_role: str) -> tuple[str, ...]:
    """Return SQL visibility scopes readable by an MCP `session_role` (never `human_only`)."""
    return ("public", "validator_only") if _is_allowed_role(session_role) else ("public",)


def is_rubric_restricted_evidence(
    raw_bytes: bytes,
    *,
    db: KernelDatabase | None = None,
    evidence_id: str | None = None,
) -> bool:
    """Return True if evidence blob or index ACL is restricted or fails closed (#483)."""
    return _is_restricted_in_index(db, evidence_id, "builder") or _is_restricted_raw_bytes(
        raw_bytes
    )


def assert_evidence_accessible(
    session_role: str,
    raw_bytes: bytes,
    *,
    db: KernelDatabase | None = None,
    evidence_id: str | None = None,
) -> None:
    """Enforce fail-closed L3 ACL and #483 validator/rubric evidence isolation."""
    if _is_restricted_in_index(db, evidence_id, session_role) or _is_human_only_blob(raw_bytes):
        raise PermissionError(
            f"Role '{session_role}' is forbidden from reading restricted evidence (#483 isolation)."
        )
    if not _is_allowed_role(session_role) and _is_restricted_raw_bytes(raw_bytes):
        raise PermissionError(
            f"Role '{session_role}' is forbidden from reading validator/rubric evidence "
            "(#483 isolation)."
        )


def is_rubric_restricted_event(event: Mapping[str, Any]) -> bool:
    """Return True if an outbox event carries restricted visibility or validator/rubric data."""
    if str(event.get("visibility") or "public").strip().lower() != "public":
        return True
    if _role_root(str(event.get("owner_role") or "")) in RUBRIC_ALLOWED_ROLES:
        return True
    if _role_root(str(event.get("actor") or "")) in RUBRIC_ALLOWED_ROLES:
        return True
    if _contains_markers(str(event.get("event_type") or ""), _EVENT_TYPE_MARKERS):
        return True
    payload, budget = event.get("payload"), _ScanBudget()
    if isinstance(payload, Mapping):
        return _is_restricted_mapping(payload, budget)
    return payload is not None and _scan_value(payload, _CANONICAL_MARKERS, 0, budget)


def _strip_human_only(items: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return [item for item in items if not _contains_human_only_visibility(item)]


def filter_outbox_events_for_role(
    session_role: str,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Strip `human_only` events for all roles and validator/rubric events for non-privileged."""
    if _is_allowed_role(session_role):
        return _strip_human_only(events)
    return [evt for evt in events if not is_rubric_restricted_event(evt)]


def _is_restricted_inbox_message(message: Mapping[str, Any]) -> bool:
    if str(message.get("visibility") or "public").strip().lower() != "public":
        return True
    if any(
        _role_root(str(message.get(f) or "")) in RUBRIC_ALLOWED_ROLES
        for f in ("owner_role", "sender", "recipient")
    ):
        return True
    budget, body = _ScanBudget(), str(message.get("body") or "")
    if body and _scan_text(body, _CANONICAL_MARKERS, budget):
        return True
    payload = message.get("payload")
    if isinstance(payload, Mapping):
        return _is_restricted_mapping(payload, budget)
    return payload is not None and _scan_value(payload, _CANONICAL_MARKERS, 0, budget)


def filter_inbox_messages_for_role(
    session_role: str,
    messages: Sequence[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Filter inbox messages by L3 visibility, role roots, and content markers."""
    if _is_allowed_role(session_role):
        return _strip_human_only(messages)
    return [msg for msg in messages if not _is_restricted_inbox_message(msg)]
