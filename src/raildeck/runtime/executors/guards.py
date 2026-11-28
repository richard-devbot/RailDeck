"""Peer anti-loop guard, human-reserved slot scheduler, and stall watchdog (Layer 4)."""

from __future__ import annotations

import asyncio
import hashlib
import time
from collections import defaultdict, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Any

from raildeck.contracts import canonical_json_bytes


@dataclass(frozen=True)
class GuardVerdict:
    """Result of evaluating a tool or delegation call against `PeerAntiLoopGuard`."""

    allowed: bool
    reason: str = ""
    signature: str | None = None


@dataclass(frozen=True)
class StallStatus:
    """Snapshot for one worker task exceeding the `StallWatchdog` idle threshold."""

    task_id: str
    idle_seconds: float
    last_heartbeat: float


def _call_signature(actor: str, target: str, payload: Any) -> str:
    encoded = canonical_json_bytes({"actor": actor, "target": target, "payload": payload})
    return hashlib.sha256(encoded).hexdigest()[:16]


class PeerAntiLoopGuard:
    """Blocks identical repeated calls and cross-agent ping-pong delegation loops."""

    def __init__(self, max_duplicates: int = 3, window_seconds: float = 60.0) -> None:
        if max_duplicates < 1:
            raise ValueError("max_duplicates must be >= 1")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be > 0")
        self._max_duplicates = max_duplicates
        self._window_seconds = window_seconds
        self._by_signature: dict[str, deque[float]] = defaultdict(deque)
        self._pair_hops: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(deque)

    @property
    def max_duplicates(self) -> int:
        return self._max_duplicates

    @property
    def window_seconds(self) -> float:
        return self._window_seconds

    def _prune_window(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] < cutoff:
            bucket.popleft()

    def _check_ping_pong(self, actor: str, target: str, moment: float) -> GuardVerdict | None:
        if actor == target:
            return None
        pair = (actor, target) if actor < target else (target, actor)
        hops = self._pair_hops[pair]
        cutoff = moment - self._window_seconds
        while hops and hops[0][0] < cutoff:
            hops.popleft()
        reversals = 0
        prev_sender: str | None = None
        for _, sender in hops:
            if prev_sender is not None and sender != prev_sender:
                reversals += 1
            prev_sender = sender
        if prev_sender is not None and actor != prev_sender:
            reversals += 1
        if reversals >= self._max_duplicates:
            return GuardVerdict(
                allowed=False,
                reason=(
                    f"Ping-pong delegation loop blocked between '{pair[0]}' and '{pair[1]}' "
                    f"({reversals} reversals within {self._window_seconds:g}s)."
                ),
            )
        hops.append((moment, actor))
        return None

    def record_call(
        self,
        actor: str,
        target: str,
        payload: Any = None,
        *,
        now: float | None = None,
    ) -> GuardVerdict:
        """Record a tool or delegation call and reject duplicates or ping-pong cycles."""
        moment = time.monotonic() if now is None else now
        sig = _call_signature(actor, target, payload)
        bucket = self._by_signature[sig]
        self._prune_window(bucket, moment - self._window_seconds)
        if len(bucket) >= self._max_duplicates:
            return GuardVerdict(
                allowed=False,
                reason=(
                    f"Repeated call '{actor}->{target}' blocked after {len(bucket)} "
                    f"identical calls within {self._window_seconds:g}s."
                ),
                signature=sig,
            )
        ping_pong = self._check_ping_pong(actor, target, moment)
        if ping_pong is not None:
            return GuardVerdict(allowed=False, reason=ping_pong.reason, signature=sig)
        bucket.append(moment)
        return GuardVerdict(allowed=True, signature=sig)

    def reset(self) -> None:
        """Clear all recorded sliding-window history."""
        self._by_signature.clear()
        self._pair_hops.clear()


class HumanSlotScheduler:
    """Concurrency scheduler reserving at least one slot for AI Manager steering/approvals."""

    def __init__(self, max_workers: int = 4, reserved_human_slots: int = 1) -> None:
        if max_workers < 2:
            raise ValueError("max_workers must be >= 2 to reserve a human slot")
        if reserved_human_slots < 1 or reserved_human_slots >= max_workers:
            raise ValueError("reserved_human_slots must satisfy 1 <= reserved < max_workers")
        self._max_workers = max_workers
        self._reserved_human_slots = reserved_human_slots
        self._active_workers: set[str] = set()
        self._active_humans: set[str] = set()
        self._cond = asyncio.Condition()

    @property
    def max_workers(self) -> int:
        return self._max_workers

    @property
    def reserved_human_slots(self) -> int:
        return self._reserved_human_slots

    @property
    def worker_capacity(self) -> int:
        return self._max_workers - self._reserved_human_slots

    @property
    def active_workers(self) -> frozenset[str]:
        return frozenset(self._active_workers)

    @property
    def active_humans(self) -> frozenset[str]:
        return frozenset(self._active_humans)

    @property
    def available_worker_slots(self) -> int:
        total_free = self._max_workers - len(self._active_workers) - len(self._active_humans)
        return max(0, min(self.worker_capacity - len(self._active_workers), total_free))

    @property
    def available_human_slots(self) -> int:
        return max(0, self._max_workers - len(self._active_workers) - len(self._active_humans))

    def try_acquire_worker(self, owner_id: str) -> bool:
        """Acquire a worker slot without violating the reserved human-slot invariant."""
        if owner_id in self._active_workers:
            return True
        if self.available_worker_slots <= 0:
            return False
        self._active_workers.add(owner_id)
        return True

    def try_acquire_human(self, owner_id: str) -> bool:
        """Acquire a human steering/approval slot (can always use reserved capacity)."""
        if owner_id in self._active_humans:
            return True
        if self.available_human_slots <= 0:
            return False
        self._active_humans.add(owner_id)
        return True

    def release(self, owner_id: str) -> bool:
        """Release a held worker or human slot synchronously."""
        removed = owner_id in self._active_workers or owner_id in self._active_humans
        self._active_workers.discard(owner_id)
        self._active_humans.discard(owner_id)
        return removed

    @asynccontextmanager
    async def worker_slot(self, owner_id: str) -> AsyncIterator[None]:
        """Wait for a non-reserved worker slot and release it on exit."""
        async with self._cond:
            await self._cond.wait_for(lambda: self.try_acquire_worker(owner_id))
        try:
            yield
        finally:
            async with self._cond:
                self._active_workers.discard(owner_id)
                self._cond.notify_all()

    @asynccontextmanager
    async def human_slot(self, owner_id: str) -> AsyncIterator[None]:
        """Acquire a human steering/approval slot and release it on exit."""
        async with self._cond:
            await self._cond.wait_for(lambda: self.try_acquire_human(owner_id))
        try:
            yield
        finally:
            async with self._cond:
                self._active_humans.discard(owner_id)
                self._cond.notify_all()


class StallWatchdog:
    """Tracks monotonic per-task heartbeats and flags stalled workers cleanly."""

    def __init__(self, idle_timeout_seconds: float = 120.0) -> None:
        if idle_timeout_seconds <= 0:
            raise ValueError("idle_timeout_seconds must be > 0")
        self._idle_timeout_seconds = idle_timeout_seconds
        self._heartbeats: dict[str, float] = {}

    @property
    def idle_timeout_seconds(self) -> float:
        return self._idle_timeout_seconds

    def heartbeat(self, task_id: str, *, now: float | None = None) -> float:
        """Record a strictly non-decreasing monotonic heartbeat for `task_id`."""
        moment = time.monotonic() if now is None else now
        previous = self._heartbeats.get(task_id)
        if previous is not None and moment < previous:
            raise ValueError(
                f"Non-monotonic heartbeat for '{task_id}': {moment} < {previous}."
            )
        self._heartbeats[task_id] = moment
        return moment

    def clear(self, task_id: str) -> None:
        """Stop tracking a finished or cancelled task."""
        self._heartbeats.pop(task_id, None)

    def is_stalled(self, task_id: str, *, now: float | None = None) -> bool:
        """Return True iff `task_id` has been silent for at least `idle_timeout_seconds`."""
        last = self._heartbeats.get(task_id)
        if last is None:
            return False
        moment = time.monotonic() if now is None else now
        return (moment - last) >= self._idle_timeout_seconds

    def stalled_tasks(self, *, now: float | None = None) -> tuple[StallStatus, ...]:
        """Return deterministic `StallStatus` snapshots for all stalled tasks."""
        moment = time.monotonic() if now is None else now
        out: list[StallStatus] = []
        for task_id in sorted(self._heartbeats):
            idle = moment - self._heartbeats[task_id]
            if idle >= self._idle_timeout_seconds:
                out.append(StallStatus(task_id, idle, self._heartbeats[task_id]))
        return tuple(out)
