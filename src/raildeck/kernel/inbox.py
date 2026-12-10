"""Bidirectional typed inbox between DAG workers, subagents, and the AI Manager."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Literal

from raildeck.contracts import VALID_VISIBILITIES, InboxMessage, VisibilityScope, utc_now
from raildeck.kernel.db import (
    KernelDatabase,
    dt_to_iso,
    ensure_utc,
    iso_to_dt,
    json_dumps_canonical,
    json_loads_dict,
)
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore

_VALID_DIRECTIONS = frozenset({"manager_to_agent", "agent_to_manager", "agent_to_agent"})
_VALID_KINDS = frozenset({"whisper", "pause", "resume", "question", "status", "escalation"})
_PRIVILEGED_ROLES = frozenset({"validator", "adjudicator", "redteam"})


def _role_root(identity: str) -> str:
    return identity.strip().lower().split(":", maxsplit=1)[0].split("/", maxsplit=1)[0].strip()


def _resolve_inbox_scope(message: InboxMessage) -> tuple[VisibilityScope, str]:
    if message.visibility not in VALID_VISIBILITIES:
        raise ValueError(f"Invalid inbox visibility scope: {message.visibility!r}")
    sender_root = _role_root(message.sender)
    recipient_root = _role_root(message.recipient)
    owner = message.owner_role.strip() or "agent"
    if sender_root in _PRIVILEGED_ROLES or recipient_root in _PRIVILEGED_ROLES:
        if message.visibility == "human_only":
            return ("human_only", owner)
        promoted_owner = sender_root if sender_root in _PRIVILEGED_ROLES else recipient_root
        return ("validator_only", promoted_owner)
    return (message.visibility, owner)


def _validate_visibilities(allowed_visibilities: tuple[str, ...]) -> tuple[str, ...]:
    for item in allowed_visibilities:
        if item not in VALID_VISIBILITIES:
            raise ValueError(f"Invalid visibility filter: {item!r}")
    return allowed_visibilities


def _row_to_message(row: sqlite3.Row) -> InboxMessage:
    direction_raw = str(row["direction"])
    kind_raw = str(row["kind"])
    vis_raw = str(row["visibility"])
    acked_raw = row["acked_at"]
    if (
        direction_raw not in _VALID_DIRECTIONS
        or kind_raw not in _VALID_KINDS
        or vis_raw not in VALID_VISIBILITIES
    ):
        raise ValueError(f"Corrupt inbox metadata: {direction_raw}/{kind_raw}/{vis_raw}")
    direction: Literal["manager_to_agent", "agent_to_manager", "agent_to_agent"] = direction_raw  # type: ignore[assignment]
    kind: Literal["whisper", "pause", "resume", "question", "status", "escalation"] = kind_raw  # type: ignore[assignment]
    visibility: VisibilityScope = vis_raw  # type: ignore[assignment]
    return InboxMessage(
        message_id=str(row["message_id"]),
        run_id=str(row["run_id"]),
        sender=str(row["sender"]),
        recipient=str(row["recipient"]),
        direction=direction,
        kind=kind,
        body=str(row["body"]),
        payload=json_loads_dict(str(row["payload_json"])),
        visibility=visibility,
        owner_role=str(row["owner_role"]),
        created_at=iso_to_dt(str(row["created_at"])),
        acked_at=None if acked_raw is None else iso_to_dt(str(acked_raw)),
    )


class InboxStore:
    """SQLite-backed bidirectional message inbox with atomic outbox notifications."""

    def __init__(self, db: KernelDatabase, outbox: OutboxStore | None = None) -> None:
        self._db = db
        self._outbox = outbox if outbox is not None else OutboxStore(db)

    def send(self, message: InboxMessage) -> InboxMessage:
        """Persist a typed inbox message and emit `inbox.message_sent` atomically."""
        visibility, owner_role = _resolve_inbox_scope(message)
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO inbox (message_id, run_id, sender, recipient, direction, kind,
                                   body, payload_json, created_at, acked_at, visibility, owner_role)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    message.message_id,
                    message.run_id,
                    message.sender,
                    message.recipient,
                    message.direction,
                    message.kind,
                    message.body,
                    json_dumps_canonical(message.payload),
                    dt_to_iso(message.created_at),
                    None if message.acked_at is None else dt_to_iso(message.acked_at),
                    visibility,
                    owner_role,
                ),
            )
            self._outbox.append(
                OutboxEventInput(
                    run_id=message.run_id,
                    event_type="inbox.message_sent",
                    actor=message.sender,
                    payload={
                        "message_id": message.message_id,
                        "recipient": message.recipient,
                        "direction": message.direction,
                        "kind": message.kind,
                    },
                    visibility=visibility,
                    owner_role=owner_role,
                ),
            )
        return self.get_message(message.message_id)

    def get_message(self, message_id: str) -> InboxMessage:
        """Fetch a single inbox message by ID."""
        row = self._db.query_one("SELECT * FROM inbox WHERE message_id = ?", (message_id,))
        if row is None:
            raise KeyError(f"Inbox message not found: {message_id}")
        return _row_to_message(row)

    def receive_unread(
        self,
        run_id: str,
        recipient: str,
        *,
        limit: int = 50,
        allowed_visibilities: tuple[str, ...] | None = None,
    ) -> list[InboxMessage]:
        """Return unacknowledged messages for a recipient in FIFO order."""
        clauses = ["run_id = ?", "recipient = ?", "acked_at IS NULL"]
        params: list[object] = [run_id, recipient]
        if allowed_visibilities is not None:
            valid_vis = _validate_visibilities(allowed_visibilities)
            if not valid_vis:
                return []
            placeholders = ",".join("?" for _ in valid_vis)
            clauses.append(f"visibility IN ({placeholders})")
            params.extend(valid_vis)
        params.append(limit)
        where = " AND ".join(clauses)
        rows = self._db.query_all(
            f"SELECT * FROM inbox WHERE {where} ORDER BY created_at ASC, rowid ASC LIMIT ?",
            tuple(params),
        )
        return [_row_to_message(row) for row in rows]

    def ack(self, message_id: str, *, acked_at: datetime | None = None) -> InboxMessage:
        """Acknowledge a message idempotently and emit `inbox.message_acked` on first ack."""
        ts = ensure_utc(utc_now() if acked_at is None else acked_at)
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT * FROM inbox WHERE message_id = ?",
                (message_id,),
            ).fetchone()
            if row is None:
                raise KeyError(f"Inbox message not found: {message_id}")
            if row["acked_at"] is None:
                conn.execute(
                    "UPDATE inbox SET acked_at = ? WHERE message_id = ?",
                    (dt_to_iso(ts), message_id),
                )
                row_vis = str(row["visibility"])
                vis: VisibilityScope = row_vis if row_vis in VALID_VISIBILITIES else "public"  # type: ignore[assignment]
                self._outbox.append(
                    OutboxEventInput(
                        run_id=str(row["run_id"]),
                        event_type="inbox.message_acked",
                        actor=str(row["recipient"]),
                        payload={"message_id": message_id},
                        visibility=vis,
                        owner_role=str(row["owner_role"]),
                    ),
                )
        return self.get_message(message_id)

    def list_messages(
        self,
        run_id: str,
        *,
        recipient: str | None = None,
        direction: str | None = None,
        allowed_visibilities: tuple[str, ...] | None = None,
    ) -> list[InboxMessage]:
        """List bidirectional inbox messages for a run with optional recipient/direction filter."""
        clauses = ["run_id = ?"]
        params: list[object] = [run_id]
        if recipient is not None:
            clauses.append("recipient = ?")
            params.append(recipient)
        if direction is not None:
            clauses.append("direction = ?")
            params.append(direction)
        if allowed_visibilities is not None:
            valid_vis = _validate_visibilities(allowed_visibilities)
            if not valid_vis:
                return []
            placeholders = ",".join("?" for _ in valid_vis)
            clauses.append(f"visibility IN ({placeholders})")
            params.extend(valid_vis)
        where = " AND ".join(clauses)
        rows = self._db.query_all(
            f"SELECT * FROM inbox WHERE {where} ORDER BY created_at ASC, rowid ASC",
            tuple(params),
        )
        return [_row_to_message(row) for row in rows]
