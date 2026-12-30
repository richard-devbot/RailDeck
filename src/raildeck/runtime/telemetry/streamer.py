"""Live async SQLite outbox OpenTelemetry tailing streamer (Layer 4)."""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Coroutine
from dataclasses import asdict, dataclass
from typing import Any

from raildeck.runtime.telemetry.otel_exporter import (
    OtelEndpointError,
    OtelExportResult,
    OutboxOtelExporter,
)
from raildeck.runtime.telemetry.otlp_signals import parse_signals

SleepFn = Callable[[float], Coroutine[Any, Any, None]]


@dataclass(frozen=True)
class StreamerConfig:
    """Configuration for `OutboxOtelStreamer` live polling and exponential backoff."""

    poll_interval_seconds: float = 2.0
    backoff_base_seconds: float = 1.0
    backoff_cap_seconds: float = 60.0
    signals: tuple[str, ...] = ("traces", "metrics", "logs")
    run_id: str | None = None
    dry_run: bool = False
    max_cycles: int | None = None


@dataclass(frozen=True)
class StreamerStats:
    """Aggregated outcome metrics for one `OutboxOtelStreamer.run()` session."""

    cycles: int
    batches_exported: int
    spans_exported: int
    consecutive_failures: int
    total_failures: int
    last_seq: int
    signals: tuple[str, ...]
    last_error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class OutboxOtelStreamer:
    """Async outbox tailing loop with exponential backoff and graceful shutdown."""

    def __init__(
        self,
        exporter: OutboxOtelExporter,
        config: StreamerConfig | None = None,
        *,
        sleep_fn: SleepFn | None = None,
    ) -> None:
        cfg = StreamerConfig() if config is None else config
        if cfg.poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be > 0.")
        if cfg.backoff_base_seconds <= 0:
            raise ValueError("backoff_base_seconds must be > 0.")
        if cfg.backoff_cap_seconds < cfg.backoff_base_seconds:
            raise ValueError("backoff_cap_seconds must be >= backoff_base_seconds.")
        if cfg.max_cycles is not None and cfg.max_cycles < 1:
            raise ValueError("max_cycles must be >= 1 when set.")
        self._exporter = exporter
        self._config = cfg
        self._signals = parse_signals(cfg.signals)
        self._sleep_fn: SleepFn = asyncio.sleep if sleep_fn is None else sleep_fn

    @property
    def signals(self) -> tuple[str, ...]:
        return self._signals

    def _compute_backoff(self, failures: int) -> float:
        exponent = min(max(0, failures - 1), 16)
        delay = self._config.backoff_base_seconds * float(2**exponent)
        return min(self._config.backoff_cap_seconds, delay)

    async def _wait_or_stop(self, delay: float, stop_event: asyncio.Event) -> bool:
        if stop_event.is_set():
            return True
        sleep_task = asyncio.create_task(self._sleep_fn(delay))
        stop_task = asyncio.create_task(stop_event.wait())
        done, pending = await asyncio.wait(
            {sleep_task, stop_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        await asyncio.gather(*pending, return_exceptions=True)
        for task in done:
            if not task.cancelled():
                task.result()
        return stop_event.is_set()

    async def step(self) -> OtelExportResult:
        """Execute one non-blocking export batch across all configured signals."""
        return await asyncio.to_thread(
            self._exporter.export_signals,
            signals=self._signals,
            run_id=self._config.run_id,
            dry_run=self._config.dry_run,
        )

    async def run(
        self,
        stop_event: asyncio.Event | None = None,
        *,
        on_cycle: Callable[[OtelExportResult], None] | None = None,
    ) -> StreamerStats:
        """Tail outbox events until `stop_event` is set or `max_cycles` is reached."""
        event = asyncio.Event() if stop_event is None else stop_event
        cycles = batches = spans_total = consecutive_failures = total_failures = last_seq = 0
        last_error: str | None = None

        while not event.is_set():
            try:
                result = await self.step()
            except OtelEndpointError:
                raise
            except Exception as exc:  # noqa: BLE001
                cycles += 1
                consecutive_failures += 1
                total_failures += 1
                last_error = str(exc)
                if self._config.max_cycles is not None and cycles >= self._config.max_cycles:
                    break
                if await self._wait_or_stop(self._compute_backoff(consecutive_failures), event):
                    break
                continue

            cycles += 1
            if result.ok:
                consecutive_failures = 0
                last_error = None
                last_seq = result.new_seq
                spans_total += result.spans_exported
                if result.spans_exported > 0:
                    batches += 1
                delay = self._config.poll_interval_seconds
            else:
                consecutive_failures += 1
                total_failures += 1
                last_error = result.error
                delay = self._compute_backoff(consecutive_failures)

            if on_cycle is not None:
                on_cycle(result)
            if self._config.max_cycles is not None and cycles >= self._config.max_cycles:
                break
            if await self._wait_or_stop(delay, event):
                break

        return StreamerStats(
            cycles=cycles,
            batches_exported=batches,
            spans_exported=spans_total,
            consecutive_failures=consecutive_failures,
            total_failures=total_failures,
            last_seq=last_seq,
            signals=self._signals,
            last_error=last_error,
        )
