"""Role-based validator/rubric isolation guard for MCP evidence & outbox (#483, Layer 5)."""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from raildeck.kernel.db import KernelDatabase

RUBRIC_ALLOWED_ROLES: frozenset[str] = frozenset({"validator", "adjudicator", "redteam"})
_RUBRIC_MARKERS: tuple[str, ...] = (
    "rubric",
    "grading_rubric",
    "hidden_tests",
    "hidden_test",
    "validator_rubric",
    "validator_only",
    "answer_key",
)
_NON_JSON_MARKERS: tuple[str, ...] = (
    *_RUBRIC_MARKERS,
    "hidden tests",
    "hidden test",
    "grading rubric",
    "validator rubric",
    "answer key",
    "kind: validator_rubric",
)
_EVENT_TYPE_MARKERS: tuple[str, ...] = (
    "rubric",
    "hidden_test",
    "validator_only",
    "answer_key",
)
_VALIDATOR_PROVIDER_HINTS: tuple[str, ...] = (
    "rubric",
    "grading",
    "hidden_test",
    "hidden",
    "validator_only",
    "answer_key",
)
_MAX_SCAN_DEPTH = 6


def _is_allowed_role(session_role: str) -> bool:
    return session_role.strip().lower() in RUBRIC_ALLOWED_ROLES


def _contains_any(text: str, markers: tuple[str, ...]) -> bool:
    lowered = text.lower()
    return any(marker in lowered for marker in markers)


def _scan_value(value: Any, markers: tuple[str, ...], depth: int = 0) -> bool:
    if depth > _MAX_SCAN_DEPTH:
        return False
    if isinstance(value, str):
        return _contains_any(value, markers)
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _contains_any(str(key), markers) or _scan_value(item, markers, depth + 1):
                return True
        return False
    if isinstance(value, (list, tuple)):
        return any(_scan_value(item, markers, depth + 1) for item in value)
    return False


def _has_restricted_subject(data: Mapping[str, Any]) -> bool:
    subject = data.get("subject")
    if not isinstance(subject, Mapping):
        return False
    role = str(subject.get("role") or "").strip().lower()
    visibility = str(subject.get("visibility") or "").strip().lower()
    return role == "validator" or visibility == "validator_only"


def _is_restricted_mapping(data: Mapping[str, Any]) -> bool:
    predicate = str(data.get("predicate_type") or "").lower()
    if predicate and (_contains_any(predicate, _RUBRIC_MARKERS) or "validator" in predicate):
        return True
    for field in ("kind", "operation", "provider"):
        raw_val = data.get(field)
        if isinstance(raw_val, str) and _contains_any(raw_val, _RUBRIC_MARKERS):
            return True
    if _has_restricted_subject(data):
        return True
    provider = str(data.get("provider") or "").strip().lower()
    if provider == "validator" and _scan_value(data, _VALIDATOR_PROVIDER_HINTS):
        return True
    return _scan_value(data, _RUBRIC_MARKERS)


def _is_restricted_in_index(db: KernelDatabase | None, evidence_id: str | None) -> bool:
    if db is None or not evidence_id:
        return False
    try:
        row = db.query_one(
            "SELECT * FROM evidence_index WHERE evidence_id = ?",
            (evidence_id,),
        )
    except sqlite3.Error:
        return False
    if row is None:
        return False
    row_map = dict(row)
    for col in ("kind", "predicate_type", "provider"):
        val = row_map.get(col)
        if isinstance(val, str) and _contains_any(val, _RUBRIC_MARKERS):
            return True
    pred_col = row_map.get("predicate_type")
    if isinstance(pred_col, str) and "validator" in pred_col.lower():
        return True
    meta_raw = row_map.get("metadata_json")
    if not isinstance(meta_raw, str) or not meta_raw.strip():
        return False
    try:
        meta = json.loads(meta_raw)
    except ValueError:
        return _contains_any(meta_raw, _RUBRIC_MARKERS)
    if isinstance(meta, Mapping):
        return _is_restricted_mapping(meta)
    return _scan_value(meta, _RUBRIC_MARKERS)


def is_rubric_restricted_evidence(
    raw_bytes: bytes,
    *,
    db: KernelDatabase | None = None,
    evidence_id: str | None = None,
) -> bool:
    """Return True if evidence blob or index metadata contains validator/rubric data (#483)."""
    if _is_restricted_in_index(db, evidence_id):
        return True
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = raw_bytes.decode("utf-8", errors="replace")
        return _contains_any(text, _NON_JSON_MARKERS)
    try:
        parsed = json.loads(text)
    except ValueError:
        return _contains_any(text, _NON_JSON_MARKERS)
    if isinstance(parsed, Mapping):
        return _is_restricted_mapping(parsed)
    return _scan_value(parsed, _RUBRIC_MARKERS)


def assert_evidence_accessible(
    session_role: str,
    raw_bytes: bytes,
    *,
    db: KernelDatabase | None = None,
    evidence_id: str | None = None,
) -> None:
    """Enforce #483 validator/rubric evidence isolation for the caller's session role."""
    if _is_allowed_role(session_role):
        return
    if is_rubric_restricted_evidence(raw_bytes, db=db, evidence_id=evidence_id):
        raise PermissionError(
            f"Role '{session_role}' is forbidden from reading validator/rubric evidence "
            "(#483 isolation)."
        )


def is_rubric_restricted_event(event: Mapping[str, Any]) -> bool:
    """Return True if an outbox event carries validator rubric or hidden-test information."""
    event_type = str(event.get("event_type") or "")
    if _contains_any(event_type, _EVENT_TYPE_MARKERS):
        return True
    payload = event.get("payload")
    if isinstance(payload, Mapping):
        return _is_restricted_mapping(payload)
    if payload is not None:
        return _scan_value(payload, _RUBRIC_MARKERS)
    return False


def filter_outbox_events_for_role(
    session_role: str,
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Strip validator/rubric outbox events when session_role is outside RUBRIC_ALLOWED_ROLES."""
    if _is_allowed_role(session_role):
        return events
    return [event for event in events if not is_rubric_restricted_event(event)]
