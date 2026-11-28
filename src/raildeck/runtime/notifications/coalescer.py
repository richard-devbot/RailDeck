"""Cross-run incident coalescer (#485) preventing notification storms (Layer 4)."""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from typing import Any, Literal

IncidentSeverity = Literal["info", "low", "medium", "high", "critical"]
CoalesceAction = Literal["open", "suppress", "escalate", "reopen"]

_SEVERITY_RANK: dict[IncidentSeverity, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}
_HEX_OR_UUID_RE = re.compile(
    r"\b(?:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[0-9a-f]{12,})\b",
    re.IGNORECASE,
)
_RUN_TOKEN_RE = re.compile(r"\brun[-_][a-zA-Z0-9_-]+\b", re.IGNORECASE)
_DIGITS_RE = re.compile(r"\b\d+\b")
_WS_RE = re.compile(r"\s+")


def normalize_signature(raw: str) -> str:
    """Normalize an alert signature across runs, IDs, digests, and timestamps."""
    text = raw.strip().lower()
    text = _RUN_TOKEN_RE.sub("<run>", text)
    text = _HEX_OR_UUID_RE.sub("<id>", text)
    text = _DIGITS_RE.sub("<n>", text)
    text = _WS_RE.sub(" ", text).strip()
    return text[:160] or "default"


def normalize_severity(raw: str) -> IncidentSeverity:
    """Coerce an arbitrary severity string into a canonical `IncidentSeverity`."""
    cleaned = raw.strip().lower()
    if cleaned in {"critical", "fatal", "error"}:
        return "critical"
    if cleaned in {"high", "alert"}:
        return "high"
    if cleaned in {"medium", "warn", "warning"}:
        return "medium"
    if cleaned == "low":
        return "low"
    return "info"


@dataclass(frozen=True)
class NotificationAlert:
    """Structured outbound alert generated from a Raildeck governance/ops event."""

    event_type: str
    category: str
    severity: IncidentSeverity
    run_id: str
    title: str
    body: str
    signature: str = ""
    task_id: str | None = None
    event_seq: int | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    suppressed_count: int = 0
    affected_runs: tuple[str, ...] = ()


@dataclass(frozen=True)
class CoalesceDecision:
    """Result of evaluating a `NotificationAlert` against active incident windows."""

    emit: bool
    incident_key: tuple[str, str]
    action: CoalesceAction
    alert: NotificationAlert
    suppressed_count: int
    affected_runs: tuple[str, ...]


@dataclass
class _IncidentState:
    first_seen: float
    last_emitted: float
    last_seen: float
    highest_severity: IncidentSeverity
    suppressed_count: int
    total_count: int
    affected_runs: list[str]
    escalated_count: int = 0


class IncidentCoalescer:
    """Coalesces repeated identical alerts across runs within `window_seconds` (#485)."""

    def __init__(
        self,
        window_seconds: float = 300.0,
        *,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if window_seconds < 0:
            raise ValueError("window_seconds must be >= 0")
        self._window_seconds = float(window_seconds)
        self._clock: Callable[[], float] = time.monotonic if clock is None else clock
        self._incidents: dict[tuple[str, str], _IncidentState] = {}
        self._total_received = 0
        self._total_emitted = 0
        self._total_suppressed = 0
        self._total_escalated = 0

    @property
    def window_seconds(self) -> float:
        """Return the active coalescing window duration in seconds."""
        return self._window_seconds

    def incident_key_for(self, alert: NotificationAlert) -> tuple[str, str]:
        """Compute the normalized cross-run incident key `(category, signature)`."""
        cat = alert.category.strip().lower() or alert.event_type.strip().lower() or "ops"
        sig = normalize_signature(alert.signature or alert.title or alert.body)
        return (cat, sig)

    def evaluate(
        self,
        alert: NotificationAlert,
        *,
        now: float | None = None,
    ) -> CoalesceDecision:
        """Evaluate whether `alert` should emit immediately, suppress, escalate, or reopen."""
        ts = self._clock() if now is None else float(now)
        key = self.incident_key_for(alert)
        self._total_received += 1
        state = self._incidents.get(key)
        if state is None:
            return self._open_incident(key, alert, ts)
        if (ts - state.last_emitted) >= self._window_seconds:
            return self._reopen_incident(key, state, alert, ts)
        return self._update_active_incident(key, state, alert, ts)

    def _open_incident(
        self,
        key: tuple[str, str],
        alert: NotificationAlert,
        ts: float,
    ) -> CoalesceDecision:
        runs = [alert.run_id] if alert.run_id else []
        self._incidents[key] = _IncidentState(
            first_seen=ts,
            last_emitted=ts,
            last_seen=ts,
            highest_severity=alert.severity,
            suppressed_count=0,
            total_count=1,
            affected_runs=runs,
        )
        self._total_emitted += 1
        enriched = replace(alert, suppressed_count=0, affected_runs=tuple(runs))
        return CoalesceDecision(
            emit=True,
            incident_key=key,
            action="open",
            alert=enriched,
            suppressed_count=0,
            affected_runs=tuple(runs),
        )

    def _reopen_incident(
        self,
        key: tuple[str, str],
        state: _IncidentState,
        alert: NotificationAlert,
        ts: float,
    ) -> CoalesceDecision:
        if alert.run_id and alert.run_id not in state.affected_runs:
            state.affected_runs.append(alert.run_id)
        prior_suppressed = state.suppressed_count
        prior_runs = tuple(state.affected_runs)
        state.last_emitted = ts
        state.last_seen = ts
        state.highest_severity = alert.severity
        state.suppressed_count = 0
        state.total_count += 1
        state.affected_runs = [alert.run_id] if alert.run_id else []
        self._total_emitted += 1
        enriched = replace(alert, suppressed_count=prior_suppressed, affected_runs=prior_runs)
        return CoalesceDecision(
            emit=True,
            incident_key=key,
            action="reopen",
            alert=enriched,
            suppressed_count=prior_suppressed,
            affected_runs=prior_runs,
        )

    def _update_active_incident(
        self,
        key: tuple[str, str],
        state: _IncidentState,
        alert: NotificationAlert,
        ts: float,
    ) -> CoalesceDecision:
        if alert.run_id and alert.run_id not in state.affected_runs:
            state.affected_runs.append(alert.run_id)
        state.last_seen = ts
        state.total_count += 1
        runs_tuple = tuple(state.affected_runs)

        if _SEVERITY_RANK[alert.severity] > _SEVERITY_RANK[state.highest_severity]:
            prev_sev = state.highest_severity
            suppressed_so_far = state.suppressed_count
            state.highest_severity = alert.severity
            state.last_emitted = ts
            state.escalated_count += 1
            self._total_emitted += 1
            self._total_escalated += 1
            escalated_title = f"[ESCALATED {prev_sev}->{alert.severity}] {alert.title}"
            enriched = replace(
                alert,
                title=escalated_title,
                suppressed_count=suppressed_so_far,
                affected_runs=runs_tuple,
            )
            return CoalesceDecision(
                emit=True,
                incident_key=key,
                action="escalate",
                alert=enriched,
                suppressed_count=suppressed_so_far,
                affected_runs=runs_tuple,
            )

        state.suppressed_count += 1
        self._total_suppressed += 1
        enriched = replace(
            alert,
            suppressed_count=state.suppressed_count,
            affected_runs=runs_tuple,
        )
        return CoalesceDecision(
            emit=False,
            incident_key=key,
            action="suppress",
            alert=enriched,
            suppressed_count=state.suppressed_count,
            affected_runs=runs_tuple,
        )

    def get_incident(self, key: tuple[str, str]) -> dict[str, Any] | None:
        """Return a snapshot dict for an active incident key, or None if unseen."""
        state = self._incidents.get(key)
        if state is None:
            return None
        return {
            "category": key[0],
            "signature": key[1],
            "highest_severity": state.highest_severity,
            "suppressed_count": state.suppressed_count,
            "total_count": state.total_count,
            "escalated_count": state.escalated_count,
            "affected_runs": list(state.affected_runs),
        }

    def stats(self) -> dict[str, Any]:
        """Return coalescer telemetry suitable for Hub `/api/notifications/status`."""
        return {
            "window_seconds": self._window_seconds,
            "active_incidents": len(self._incidents),
            "total_received": self._total_received,
            "total_emitted": self._total_emitted,
            "total_suppressed": self._total_suppressed,
            "total_escalated": self._total_escalated,
        }


__all__ = [
    "CoalesceAction",
    "CoalesceDecision",
    "IncidentCoalescer",
    "IncidentSeverity",
    "NotificationAlert",
    "normalize_severity",
    "normalize_signature",
]
