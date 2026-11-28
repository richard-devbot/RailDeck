"""Durable SQLite Outbox Notifications Pump (#129) with #485 coalescing (Layer 4)."""

from __future__ import annotations

import asyncio
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, TypedDict, Unpack

from raildeck.contracts import OutboxEvent, utc_now
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.db import KernelDatabase, dt_to_iso, iso_to_dt, json_loads_dict
from raildeck.kernel.outbox import OutboxStore
from raildeck.runtime.notifications.channels import DeliveryResult, NotificationChannel
from raildeck.runtime.notifications.coalescer import (
    IncidentCoalescer,
    IncidentSeverity,
    NotificationAlert,
    normalize_severity,
)

NOTIFIABLE_EVENT_TYPES: frozenset[str] = frozenset(
    {
        "task.suspended",
        "manager.pause",
        "decision.asked",
        "approval.recorded",
        "daemon.exited",
        "breaker.tripped",
        "drift.detected",
    }
)

_CREATE_PUMP_STATE_SQL = """
CREATE TABLE IF NOT EXISTS notification_pump_state (
    pump_id TEXT PRIMARY KEY,
    last_seq INTEGER NOT NULL,
    delivered_count INTEGER NOT NULL DEFAULT 0,
    suppressed_count INTEGER NOT NULL DEFAULT 0,
    failed_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL
) STRICT
"""

_EVENT_SEVERITY: dict[str, IncidentSeverity] = {
    "breaker.tripped": "critical",
    "drift.detected": "high",
    "daemon.exited": "high",
    "task.suspended": "medium",
    "manager.pause": "medium",
    "decision.asked": "medium",
    "approval.recorded": "info",
}


class PumpOptions(TypedDict, total=False):
    """Optional configuration kwargs for `OutboxNotificationPump`."""

    coalescer: IncidentCoalescer | None
    redactor: SecretRedactor | None
    pump_id: str


@dataclass(frozen=True)
class PumpBatchResult:
    """Summary of one `OutboxNotificationPump.pump_once()` execution."""

    pump_id: str
    previous_seq: int
    new_seq: int
    scanned: int
    matched: int
    emitted: int
    delivered: int
    suppressed: int
    failed: int
    deliveries: tuple[DeliveryResult, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize batch result into a JSON-safe dictionary."""
        return {
            "pump_id": self.pump_id,
            "previous_seq": self.previous_seq,
            "new_seq": self.new_seq,
            "scanned": self.scanned,
            "matched": self.matched,
            "emitted": self.emitted,
            "delivered": self.delivered,
            "suppressed": self.suppressed,
            "failed": self.failed,
            "deliveries": [item.to_dict() for item in self.deliveries],
        }


def _is_notifiable(event: OutboxEvent) -> bool:
    if event.event_type in NOTIFIABLE_EVENT_TYPES:
        return True
    return event.event_type == "task.validation_committed" and bool(
        event.payload.get("breaker_tripped")
    )


def _event_to_alert(event: OutboxEvent) -> NotificationAlert:
    payload = event.payload
    raw_sev = payload.get("severity")
    if isinstance(raw_sev, str) and raw_sev.strip():
        severity = normalize_severity(raw_sev)
    elif event.event_type == "task.validation_committed" and payload.get("breaker_tripped"):
        severity = "critical"
    elif event.event_type == "approval.recorded" and payload.get("decision") == "rejected":
        severity = "high"
    else:
        severity = _EVENT_SEVERITY.get(event.event_type, "medium")

    category = str(payload.get("category") or event.event_type)
    signature = str(
        payload.get("signature")
        or payload.get("failure_signature")
        or payload.get("reason")
        or payload.get("gate_id")
        or payload.get("question_id")
        or event.event_type
    )
    title = str(payload.get("title") or f"Raildeck {event.event_type}")
    body = str(
        payload.get("message")
        or payload.get("reason")
        or f"Event {event.event_type} by {event.actor} on run {event.run_id}"
    )
    return NotificationAlert(
        event_type=event.event_type,
        category=category,
        severity=severity,
        run_id=event.run_id,
        title=title,
        body=body,
        signature=signature,
        task_id=event.task_id,
        event_seq=event.seq,
        metadata=dict(payload),
    )


def ensure_pump_table(db: KernelDatabase) -> None:
    """Create the `notification_pump_state` SQLite STRICT table if missing."""
    with db.transaction() as conn:
        conn.execute(_CREATE_PUMP_STATE_SQL)


def read_pump_state(db: KernelDatabase, pump_id: str = "default") -> dict[str, Any]:
    """Read durable cursor and delivery counters for `pump_id`."""
    ensure_pump_table(db)
    row = db.query_one(
        "SELECT pump_id, last_seq, delivered_count, suppressed_count, failed_count, updated_at "
        "FROM notification_pump_state WHERE pump_id = ?",
        (pump_id,),
    )
    if row is None:
        return {
            "pump_id": pump_id,
            "last_seq": 0,
            "delivered_count": 0,
            "suppressed_count": 0,
            "failed_count": 0,
            "updated_at": None,
        }
    return {
        "pump_id": str(row["pump_id"]),
        "last_seq": int(row["last_seq"]),
        "delivered_count": int(row["delivered_count"]),
        "suppressed_count": int(row["suppressed_count"]),
        "failed_count": int(row["failed_count"]),
        "updated_at": str(row["updated_at"]),
    }


class OutboxNotificationPump:
    """Durable SQLite outbox cursor pump with #485 coalescing and concurrent fan-out."""

    def __init__(
        self,
        db: KernelDatabase,
        outbox: OutboxStore,
        channels: Sequence[NotificationChannel],
        **options: Unpack[PumpOptions],
    ) -> None:
        self._db = db
        self._outbox = outbox
        self._channels: tuple[NotificationChannel, ...] = tuple(channels)
        coalescer = options.get("coalescer")
        redactor = options.get("redactor")
        self._coalescer = coalescer if coalescer is not None else IncidentCoalescer()
        self._redactor = redactor if redactor is not None else SecretRedactor()
        self._pump_id = str(options.get("pump_id") or "default")
        ensure_pump_table(self._db)

    @property
    def pump_id(self) -> str:
        """Return durable cursor identifier for this pump."""
        return self._pump_id

    @property
    def channels(self) -> tuple[NotificationChannel, ...]:
        """Return configured notification channel adapters."""
        return self._channels

    @property
    def coalescer(self) -> IncidentCoalescer:
        """Return the active `IncidentCoalescer`."""
        return self._coalescer

    def _fetch_events(
        self,
        run_id: str | None,
        after_seq: int,
        limit: int,
    ) -> list[OutboxEvent]:
        if run_id is not None:
            return self._outbox.list_events(run_id, after_seq=after_seq, limit=limit)
        rows = self._db.query_all(
            "SELECT seq, event_id, run_id, task_id, event_type, actor, payload_json, occurred_at "
            "FROM outbox WHERE seq > ? ORDER BY seq ASC LIMIT ?",
            (after_seq, limit),
        )
        return [
            OutboxEvent(
                seq=int(row["seq"]),
                event_id=str(row["event_id"]),
                run_id=str(row["run_id"]),
                task_id=row["task_id"],
                event_type=str(row["event_type"]),
                actor=str(row["actor"]),
                payload=json_loads_dict(str(row["payload_json"])),
                occurred_at=iso_to_dt(str(row["occurred_at"])),
            )
            for row in rows
        ]

    def _persist_cursor(
        self,
        new_seq: int,
        delivered_delta: int,
        suppressed_delta: int,
        failed_delta: int,
    ) -> None:
        now_iso = dt_to_iso(utc_now())
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO notification_pump_state (
                    pump_id, last_seq, delivered_count, suppressed_count, failed_count, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(pump_id) DO UPDATE SET
                    last_seq = excluded.last_seq,
                    delivered_count = notification_pump_state.delivered_count
                        + excluded.delivered_count,
                    suppressed_count = notification_pump_state.suppressed_count
                        + excluded.suppressed_count,
                    failed_count = notification_pump_state.failed_count + excluded.failed_count,
                    updated_at = excluded.updated_at
                """,
                (self._pump_id, new_seq, delivered_delta, suppressed_delta, failed_delta, now_iso),
            )

    async def pump_once(
        self,
        run_id: str | None = None,
        *,
        limit: int = 100,
    ) -> PumpBatchResult:
        """Read new outbox events after persisted cursor, coalesce, dispatch, and commit cursor."""
        state = read_pump_state(self._db, self._pump_id)
        prev_seq = int(state["last_seq"])
        events = self._fetch_events(run_id, prev_seq, max(1, limit))
        if not events:
            return PumpBatchResult(
                pump_id=self._pump_id,
                previous_seq=prev_seq,
                new_seq=prev_seq,
                scanned=0,
                matched=0,
                emitted=0,
                delivered=0,
                suppressed=0,
                failed=0,
                deliveries=(),
            )

        matched = 0
        emitted = 0
        delivered = 0
        suppressed = 0
        failed = 0
        deliveries: list[DeliveryResult] = []
        new_seq = prev_seq

        for event in events:
            new_seq = max(new_seq, event.seq)
            if not _is_notifiable(event):
                continue
            matched += 1
            decision = self._coalescer.evaluate(_event_to_alert(event))
            if not decision.emit:
                suppressed += 1
                continue
            emitted += 1
            if not self._channels:
                continue
            batch = await asyncio.gather(
                *(ch.send(decision.alert, redactor=self._redactor) for ch in self._channels)
            )
            for item in batch:
                deliveries.append(item)
                if item.ok:
                    delivered += 1
                else:
                    failed += 1

        self._persist_cursor(new_seq, delivered, suppressed, failed)
        return PumpBatchResult(
            pump_id=self._pump_id,
            previous_seq=prev_seq,
            new_seq=new_seq,
            scanned=len(events),
            matched=matched,
            emitted=emitted,
            delivered=delivered,
            suppressed=suppressed,
            failed=failed,
            deliveries=tuple(deliveries),
        )

    def status(self) -> dict[str, Any]:
        """Return persisted cursor, configured channel count, and coalescer stats."""
        persisted = read_pump_state(self._db, self._pump_id)
        return {
            **persisted,
            "channel_count": len(self._channels),
            "channels": [ch.name for ch in self._channels],
            "coalescer": self._coalescer.stats(),
        }


__all__ = [
    "NOTIFIABLE_EVENT_TYPES",
    "OutboxNotificationPump",
    "PumpBatchResult",
    "PumpOptions",
    "ensure_pump_table",
    "read_pump_state",
]
