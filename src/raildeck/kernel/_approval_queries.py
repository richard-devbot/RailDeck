"""Scrypt hashing, row mappers, and tx-scoped SoD/verdict queries for ApprovalStore (L3)."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import unicodedata
from dataclasses import dataclass
from datetime import datetime
from typing import Literal

from raildeck.contracts import Approval, ValidationVerdict
from raildeck.kernel.db import iso_to_dt

_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, _SCRYPT_DKLEN = 2**14, 8, 1, 32
_SYSTEM_ACTORS: frozenset[str] = frozenset({
    "kernel", "validator", "orchestrator", "goal_verifier", "system",
})
_RUN_WIDE_STAGES: frozenset[str] = frozenset({
    "review", "release", "08-testing", "09-deployment",
    "12-security-threat-model", "13-compliance-checker",
})


@dataclass(frozen=True)
class Principal:
    """Public principal identity (never exposes scrypt salt or hash)."""

    principal_id: str
    display_name: str
    roles: tuple[str, ...]
    created_at: datetime
    active: bool = True


def _hash_secret(secret: str, salt: bytes) -> str:
    """Derive a hex scrypt digest for principal secret authentication."""
    return hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=_SCRYPT_DKLEN,
    ).hex()


def _row_to_principal(row: sqlite3.Row) -> Principal:
    """Hydrate public `Principal` metadata from a SQLite `principals` row."""
    roles = json.loads(str(row["roles_json"]))
    return Principal(
        principal_id=str(row["principal_id"]),
        display_name=str(row["display_name"]),
        roles=tuple(str(r) for r in roles),
        created_at=iso_to_dt(str(row["created_at"])),
        active=bool(int(row["active"])),
    )


def _row_to_approval(row: sqlite3.Row) -> Approval:
    """Hydrate a Layer 1 `Approval` contract from a SQLite `approvals` row."""
    decision: Literal["approved", "rejected"] = (
        "approved" if str(row["decision"]) == "approved" else "rejected"
    )
    return Approval(
        approval_id=str(row["approval_id"]),
        run_id=str(row["run_id"]),
        gate_id=str(row["gate_id"]),
        principal_id=str(row["principal_id"]),
        role=str(row["role"]),
        artifact_digest=str(row["artifact_digest"]),
        decision=decision,
        reason=str(row["reason"]),
        created_at=iso_to_dt(str(row["created_at"])),
        expires_at=iso_to_dt(str(row["expires_at"])),
    )


def _parse_json_dict(raw: object) -> dict[str, object]:
    try:
        parsed = json.loads(str(raw))
    except ValueError:
        return {}
    return parsed if isinstance(parsed, dict) else {}


_CONFUSABLE_MAP = str.maketrans({
    "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
    "\u0443": "y", "\u0445": "x", "\u0456": "i", "\u0455": "s", "\u0458": "j",
    "\u04bb": "h", "\u04cf": "l", "\u043d": "h", "\u043a": "k", "\u043c": "m",
    "\u0442": "t", "\u03b1": "a", "\u03b5": "e", "\u03bf": "o", "\u03c1": "p",
    "\u03b9": "i", "\u03ba": "k", "\u03bd": "v", "\u03c7": "x",
})


def canonical_principal_id(value: str) -> str:
    """Normalize principal identity (NFKC, casefold, confusables) for SoD and uniqueness checks."""
    return unicodedata.normalize("NFKC", value).strip().casefold().translate(_CONFUSABLE_MAP)


def validate_principal_id(value: str) -> str:
    """Validate that a newly registered principal_id is non-empty, printable ASCII."""
    cleaned = unicodedata.normalize("NFKC", value).strip()
    if not cleaned:
        raise ValueError("principal_id must be non-empty")
    if any(ord(ch) < 33 or ord(ch) > 126 for ch in cleaned):
        raise ValueError(f"principal_id must be printable ASCII without confusables: {value!r}")
    return cleaned


def _add_actor(target: set[str], value: object, *, exclude_system: bool = False) -> None:
    if (
        isinstance(value, str)
        and (cleaned := canonical_principal_id(value))
        and (not exclude_system or cleaned not in _SYSTEM_ACTORS)
    ):
        target.add(cleaned)


def derive_run_builders_in_tx(conn: sqlite3.Connection, run_id: str) -> frozenset[str]:
    """Derive all builder principals for `run_id` inside an active SQLite transaction."""
    builders: set[str] = set()
    for row in conn.execute(
        "SELECT lease_owner FROM tasks WHERE run_id = ? AND role = 'builder' "
        "AND lease_owner IS NOT NULL AND lease_owner != ''",
        (run_id,),
    ).fetchall():
        _add_actor(builders, row["lease_owner"])

    for row in conn.execute(
        "SELECT o.actor, o.payload_json FROM outbox AS o JOIN tasks AS t ON t.task_id = o.task_id "
        "WHERE o.run_id = ? AND t.role = 'builder' AND o.event_type = 'task.leased'",
        (run_id,),
    ).fetchall():
        _add_actor(builders, row["actor"])
        _add_actor(builders, _parse_json_dict(row["payload_json"]).get("lease_owner"))

    for row in conn.execute(
        "SELECT sender, payload_json FROM inbox WHERE run_id = ?", (run_id,)
    ).fetchall():
        payload = _parse_json_dict(row["payload_json"])
        if payload.get("kind") != "harness_submission":
            continue
        for val in (
            row["sender"], payload.get("harness_id"), payload.get("actor"),
            payload.get("submitted_by"),
        ):
            _add_actor(builders, val, exclude_system=True)
    return frozenset(builders)


def derive_latest_verdict_in_tx(
    conn: sqlite3.Connection,
    run_id: str,
    *,
    stage: str | None = None,
) -> ValidationVerdict | None:
    """Derive fail-dominant latest validation verdict for `run_id` inside an active tx."""
    clean_stage = stage.strip() if isinstance(stage, str) and stage.strip() else None
    stage_base = clean_stage.split(".", 1)[0].lower() if clean_stage is not None else None
    run_wide = stage_base is None or stage_base in _RUN_WIDE_STAGES

    if not run_wide and clean_stage is not None and stage_base is not None:
        failed_row = conn.execute(
            "SELECT 1 FROM tasks WHERE run_id = ? AND (stage = ? OR LOWER(stage) = ?) "
            "AND state = 'failed' LIMIT 1",
            (run_id, clean_stage, stage_base),
        ).fetchone()
        if failed_row is not None:
            return ValidationVerdict.FAIL
        rows = conn.execute(
            "SELECT a.task_id, a.verdict FROM attempts AS a "
            "JOIN tasks AS t ON t.task_id = a.task_id "
            "WHERE a.run_id = ? AND (t.stage = ? OR LOWER(t.stage) = ?) "
            "ORDER BY a.started_at ASC, a.rowid ASC",
            (run_id, clean_stage, stage_base),
        ).fetchall()
    else:
        failed_row = conn.execute(
            "SELECT 1 FROM tasks WHERE run_id = ? AND state = 'failed' LIMIT 1",
            (run_id,),
        ).fetchone()
        if failed_row is not None:
            return ValidationVerdict.FAIL
        rows = conn.execute(
            "SELECT task_id, verdict FROM attempts WHERE run_id = ? "
            "ORDER BY started_at ASC, rowid ASC",
            (run_id,),
        ).fetchall()

    if not rows:
        return None
    latest_by_task: dict[str, ValidationVerdict] = {}
    for row in rows:
        raw_v = row["verdict"]
        latest_by_task[str(row["task_id"])] = (
            ValidationVerdict.UNAVAILABLE
            if raw_v is None or not str(raw_v).strip()
            else ValidationVerdict(str(raw_v))
        )
    return ValidationVerdict.combine(list(latest_by_task.values()))
