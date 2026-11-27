"""Bidirectional typed inbox between DAG workers, subagents, and the AI Manager."""

from __future__ import annotations

import sqlite3
from datetime import datetime
from typing import Literal

from raildeck.contracts import InboxMessage, utc_now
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


def _row_to_message(row: sqlite3.Row) -> InboxMessage:
    direction_raw = str(row["direction"])
    kind_raw = str(row["kind"])
    acked_raw = row["acked_at"]
    if direction_raw not in _VALID_DIRECTIONS or kind_raw not in _VALID_KINDS:
        raise ValueError(f"Corrupt inbox metadata: {direction_raw}/{kind_raw}")
    direction: Literal["manager_to_agent", "agent_to_manager", "agent_to_agent"] = direction_raw  # type: ignore[assignment]
    kind: Literal["whisper", "pause", "resume", "question", "status", "escalation"] = kind_raw  # type: ignore[assignment]
    return InboxMessage(
        message_id=str(row["message_id"]),
        run_id=str(row["run_id"]),
        sender=str(row["sender"]),
        recipient=str(row["recipient"]),
        direction=direction,
        kind=kind,
        body=str(row["body"]),
        payload=json_loads_dict(str(row["payload_json"])),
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
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO inbox (message_id, run_id, sender, recipient, direction, kind,
                                   body, payload_json, created_at, acked_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
    ) -> list[InboxMessage]:
        """Return unacknowledged messages for a recipient in FIFO order."""
        rows = self._db.query_all(
            """
            SELECT * FROM inbox
            WHERE run_id = ? AND recipient = ? AND acked_at IS NULL
            ORDER BY created_at ASC, rowid ASC
            LIMIT ?
            """,
            (run_id, recipient, limit),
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
                self._outbox.append(
                    OutboxEventInput(
                        run_id=str(row["run_id"]),
                        event_type="inbox.message_acked",
                        actor=str(row["recipient"]),
                        payload={"message_id": message_id},
                    ),
                )
        return self.get_message(message_id)

    def list_messages(
        self,
        run_id: str,
        *,
        recipient: str | None = None,
        direction: str | None = None,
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
        where = " AND ".join(clauses)
        rows = self._db.query_all(
            f"SELECT * FROM inbox WHERE {where} ORDER BY created_at ASC, rowid ASC",
            tuple(params),
        )
        return [_row_to_message(row) for row in rows]
