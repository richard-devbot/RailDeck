"""Strictly monotonic outbox event log and idempotent CAS CommandEnvelope store."""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from raildeck.contracts import CommandEnvelope, OutboxEvent, utc_now
from raildeck.kernel.db import (
    KernelDatabase,
    dt_to_iso,
    iso_to_dt,
    json_dumps_canonical,
    json_loads_dict,
)


class StaleRevisionError(RuntimeError):
    """Raised when a CommandEnvelope expected_revision disagrees with stored run revision."""

    def __init__(self, expected_revision: int, actual_revision: int) -> None:
        super().__init__(
            f"Stale revision: expected {expected_revision}, actual {actual_revision}",
        )
        self.expected_revision = expected_revision
        self.actual_revision = actual_revision


class CommandConflictError(RuntimeError):
    """Raised when a duplicate command_id is replayed with mismatched parameters."""


@dataclass(frozen=True)
class OutboxEventInput:
    """Input payload for appending a persisted monotonic outbox event."""

    run_id: str
    event_type: str
    actor: str
    task_id: str | None = None
    payload: dict[str, Any] = field(default_factory=dict)
    event_id: str | None = None
    occurred_at: datetime | None = None


@dataclass(frozen=True)
class CommandReceipt:
    """Result of executing or replaying an idempotent CommandEnvelope."""

    command_id: str
    replayed: bool
    revision: int
    result: dict[str, Any]


def _row_to_event(row: sqlite3.Row) -> OutboxEvent:
    return OutboxEvent(
        seq=int(row["seq"]),
        event_id=str(row["event_id"]),
        run_id=str(row["run_id"]),
        task_id=row["task_id"],
        event_type=str(row["event_type"]),
        actor=str(row["actor"]),
        payload=json_loads_dict(str(row["payload_json"])),
        occurred_at=iso_to_dt(str(row["occurred_at"])),
    )


class OutboxStore:
    """Monotonic event log and idempotent compare-and-set command processor."""

    def __init__(self, db: KernelDatabase) -> None:
        self._db = db

    def append(self, entry: OutboxEventInput) -> OutboxEvent:
        """Append a strictly monotonic event atomically inside the active transaction."""
        event_id = entry.event_id or f"evt_{secrets.token_hex(12)}"
        occurred_at = entry.occurred_at or utc_now()
        payload_json = json_dumps_canonical(entry.payload)
        with self._db.transaction() as conn:
            cur = conn.execute(
                """
                INSERT INTO outbox (event_id, run_id, task_id, event_type, actor, payload_json,
                                    occurred_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    event_id,
                    entry.run_id,
                    entry.task_id,
                    entry.event_type,
                    entry.actor,
                    payload_json,
                    dt_to_iso(occurred_at),
                ),
            )
            seq = int(cur.lastrowid or 0)
        return OutboxEvent(
            seq=seq,
            event_id=event_id,
            run_id=entry.run_id,
            task_id=entry.task_id,
            event_type=entry.event_type,
            actor=entry.actor,
            payload=dict(entry.payload),
            occurred_at=occurred_at,
        )

    def list_events(
        self,
        run_id: str,
        *,
        after_seq: int = 0,
        limit: int = 100,
    ) -> list[OutboxEvent]:
        """List persisted outbox events strictly after `after_seq` in ascending order."""
        rows = self._db.query_all(
            """
            SELECT seq, event_id, run_id, task_id, event_type, actor, payload_json, occurred_at
            FROM outbox
            WHERE run_id = ? AND seq > ?
            ORDER BY seq ASC
            LIMIT ?
            """,
            (run_id, after_seq, limit),
        )
        return [_row_to_event(row) for row in rows]

    def latest_seq(self, run_id: str | None = None) -> int:
        """Return the highest persisted outbox sequence number (0 if empty)."""
        if run_id is None:
            row = self._db.query_one("SELECT MAX(seq) AS max_seq FROM outbox")
        else:
            row = self._db.query_one(
                "SELECT MAX(seq) AS max_seq FROM outbox WHERE run_id = ?",
                (run_id,),
            )
        if row is None or row["max_seq"] is None:
            return 0
        return int(row["max_seq"])

    def apply_command(
        self,
        run_id: str,
        envelope: CommandEnvelope,
        handler: Callable[[sqlite3.Connection], dict[str, Any]],
    ) -> CommandReceipt:
        """Execute a command with command_id idempotency and expected_revision CAS check."""
        payload_json = json_dumps_canonical(envelope.payload)
        with self._db.transaction() as conn:
            existing = conn.execute(
                """
                SELECT run_id, expected_revision, actor, command_type, payload_json, result_json
                FROM commands
                WHERE command_id = ?
                """,
                (envelope.command_id,),
            ).fetchone()
            if existing is not None:
                self._verify_replay_match(existing, run_id, envelope, payload_json)
                return CommandReceipt(
                    command_id=envelope.command_id,
                    replayed=True,
                    revision=int(existing["expected_revision"]) + 1,
                    result=json_loads_dict(str(existing["result_json"])),
                )

            run_row = conn.execute(
                "SELECT revision FROM runs WHERE run_id = ?",
                (run_id,),
            ).fetchone()
            if run_row is None:
                raise KeyError(f"Unknown run_id: {run_id}")
            actual_revision = int(run_row["revision"])
            if actual_revision != envelope.expected_revision:
                raise StaleRevisionError(envelope.expected_revision, actual_revision)

            result = handler(conn)
            new_revision = actual_revision + 1
            now_iso = dt_to_iso(utc_now())
            conn.execute(
                "UPDATE runs SET revision = ?, updated_at = ? WHERE run_id = ?",
                (new_revision, now_iso, run_id),
            )
            conn.execute(
                """
                INSERT INTO commands (command_id, run_id, expected_revision, actor, command_type,
                                      payload_json, result_json, issued_at, applied_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    envelope.command_id,
                    run_id,
                    envelope.expected_revision,
                    envelope.actor,
                    envelope.command_type,
                    payload_json,
                    json_dumps_canonical(result),
                    dt_to_iso(envelope.issued_at),
                    now_iso,
                ),
            )
            return CommandReceipt(
                command_id=envelope.command_id,
                replayed=False,
                revision=new_revision,
                result=result,
            )

    @staticmethod
    def _verify_replay_match(
        existing: sqlite3.Row,
        run_id: str,
        envelope: CommandEnvelope,
        payload_json: str,
    ) -> None:
        if (
            str(existing["run_id"]) != run_id
            or str(existing["command_type"]) != envelope.command_type
            or str(existing["actor"]) != envelope.actor
            or str(existing["payload_json"]) != payload_json
        ):
            raise CommandConflictError(
                f"command_id {envelope.command_id!r} already exists with different parameters",
            )
