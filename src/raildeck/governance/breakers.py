"""SRE cost, token, exec-time, and 3x failure-signature circuit breakers (Layer 2)."""

from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal

from raildeck.contracts import (
    RDK_FAILURE_SIGNATURE_CUTOFF,
    BudgetCeiling,
    TaskState,
    sha256_hex,
)

_ISO_TS_RE = re.compile(
    r"\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?\b",
    re.IGNORECASE,
)
_UUID_RE = re.compile(
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"\b0x[0-9a-f]+\b", re.IGNORECASE)
_TMP_PATH_RE = re.compile(r"(?:/tmp|/var/folders)/[^\s:\"']+")
_NUM_RE = re.compile(r"\b\d+\b")
_WS_RE = re.compile(r"\s+")


def normalize_failure_signature(raw_error: str) -> str:
    """Normalize volatile error details into a deterministic `sig_<sha256[:16]>` fingerprint."""
    text = raw_error.strip().lower()
    text = _ISO_TS_RE.sub("<ts>", text)
    text = _UUID_RE.sub("<uuid>", text)
    text = _HEX_RE.sub("<hex>", text)
    text = _TMP_PATH_RE.sub("<tmp>", text)
    text = _NUM_RE.sub("<n>", text)
    text = _WS_RE.sub(" ", text).strip()
    digest = sha256_hex(text.encode("utf-8"))[:16]
    return f"sig_{digest}"


@dataclass(frozen=True)
class BreakerTrip:
    """Result of evaluating or updating a CircuitBreaker."""

    tripped: bool
    rule_id: str
    reason: str
    target_state: TaskState
    signature: str | None = None


@dataclass(frozen=True)
class BreakerState:
    """Immutable telemetry snapshot of a CircuitBreaker."""

    spent_usd: Decimal
    used_tokens: int
    agent_exec_ms: int
    failure_counts: dict[str, int]
    tripped: bool
    trip_rule_id: str | None
    trip_reason: str | None
    target_state: TaskState


class CircuitBreaker:
    """Tracks USD spend, tokens, agent_exec_ms, and repeated failure signatures."""

    def __init__(
        self,
        ceiling: BudgetCeiling,
        failure_cutoff: int = RDK_FAILURE_SIGNATURE_CUTOFF,
    ) -> None:
        if failure_cutoff < 1:
            raise ValueError("failure_cutoff must be >= 1")
        self._ceiling = ceiling
        self._failure_cutoff = failure_cutoff
        self._spent_usd = Decimal("0")
        self._used_tokens = 0
        self._agent_exec_ms = 0
        self._failure_counts: dict[str, int] = {}
        self._trip: BreakerTrip | None = None

    @property
    def is_tripped(self) -> bool:
        """Return True once any budget or failure-signature cutoff has tripped."""
        return self._trip is not None

    def check(self) -> BreakerTrip:
        """Return current breaker status without mutating counters."""
        if self._trip is not None:
            return self._trip
        return BreakerTrip(
            tripped=False,
            rule_id="OK",
            reason="Within budget and failure cutoffs.",
            target_state=TaskState.RUNNING,
        )

    def _trip_now(self, rule_id: str, reason: str, signature: str | None = None) -> BreakerTrip:
        self._trip = BreakerTrip(
            tripped=True,
            rule_id=rule_id,
            reason=reason,
            target_state=TaskState.INPUT_REQUIRED,
            signature=signature,
        )
        return self._trip

    def record_usage(
        self,
        *,
        cost_usd: Decimal | None = None,
        tokens: int = 0,
        agent_exec_ms: int = 0,
    ) -> BreakerTrip:
        """Accumulate honest usage metrics and trip to `input_required` if any cap is exceeded."""
        if self._trip is not None:
            return self._trip
        if tokens < 0 or agent_exec_ms < 0:
            raise ValueError("tokens and agent_exec_ms must be non-negative")
        if cost_usd is not None:
            if not cost_usd.is_finite() or cost_usd < Decimal("0"):
                raise ValueError("cost_usd must be finite and non-negative")
            self._spent_usd += cost_usd
        self._used_tokens += tokens
        self._agent_exec_ms += agent_exec_ms
        return self._check_caps()

    def hydrate(
        self,
        *,
        spent_usd: Decimal | None = None,
        used_tokens: int = 0,
        agent_exec_ms: int = 0,
        failure_counts: Mapping[str, int] | None = None,
    ) -> BreakerTrip:
        """Seed cumulative task spend, tokens, exec time, and prior failure signature counts."""
        if used_tokens < 0 or agent_exec_ms < 0:
            raise ValueError("used_tokens and agent_exec_ms must be non-negative")
        if spent_usd is not None:
            if not spent_usd.is_finite() or spent_usd < Decimal("0"):
                raise ValueError("spent_usd must be finite and non-negative")
            self._spent_usd += spent_usd
        self._used_tokens += used_tokens
        self._agent_exec_ms += agent_exec_ms
        if failure_counts is not None:
            for sig, count in failure_counts.items():
                if count < 0:
                    raise ValueError("failure_counts values must be non-negative")
                if count > 0:
                    self._failure_counts[sig] = self._failure_counts.get(sig, 0) + count
        if self._trip is not None:
            return self._trip
        cap_trip = self._check_caps()
        if cap_trip.tripped:
            return cap_trip
        for sig, count in self._failure_counts.items():
            if count >= self._failure_cutoff:
                return self._trip_now(
                    "FAILURE_SIGNATURE_CUTOFF",
                    f"Failure signature {sig} repeated {count} times "
                    f"(cutoff {self._failure_cutoff}).",
                    signature=sig,
                )
        return self.check()

    def _check_caps(self) -> BreakerTrip:
        max_cost = self._ceiling.max_cost_usd
        if max_cost is not None and self._spent_usd > max_cost:
            return self._trip_now(
                "COST_CAP_EXCEEDED",
                f"Spend ${self._spent_usd} exceeded ceiling ${max_cost}.",
            )
        max_tokens = self._ceiling.max_tokens
        if max_tokens is not None and self._used_tokens > max_tokens:
            return self._trip_now(
                "TOKEN_CAP_EXCEEDED",
                f"Tokens {self._used_tokens} exceeded ceiling {max_tokens}.",
            )
        max_ms = self._ceiling.max_agent_exec_ms
        if max_ms is not None and self._agent_exec_ms > max_ms:
            return self._trip_now(
                "EXEC_TIME_CAP_EXCEEDED",
                f"Agent exec time {self._agent_exec_ms}ms exceeded ceiling {max_ms}ms.",
            )
        return self.check()

    def record_failure(
        self,
        error_text: str,
        *,
        already_normalized: bool = False,
    ) -> BreakerTrip:
        """Record a failure and trip cleanly to `input_required` at `failure_cutoff` repeats."""
        if self._trip is not None:
            return self._trip
        sig = error_text if already_normalized else normalize_failure_signature(error_text)
        count = self._failure_counts.get(sig, 0) + 1
        self._failure_counts[sig] = count
        if count >= self._failure_cutoff:
            return self._trip_now(
                "FAILURE_SIGNATURE_CUTOFF",
                f"Failure signature {sig} repeated {count} times (cutoff {self._failure_cutoff}).",
                signature=sig,
            )
        return BreakerTrip(
            tripped=False,
            rule_id="OK",
            reason=f"Failure signature {sig} count {count}/{self._failure_cutoff}.",
            target_state=TaskState.RUNNING,
            signature=sig,
        )

    def snapshot(self) -> BreakerState:
        """Return a snapshot of current counters and trip status."""
        return BreakerState(
            spent_usd=self._spent_usd,
            used_tokens=self._used_tokens,
            agent_exec_ms=self._agent_exec_ms,
            failure_counts=dict(self._failure_counts),
            tripped=self._trip is not None,
            trip_rule_id=None if self._trip is None else self._trip.rule_id,
            trip_reason=None if self._trip is None else self._trip.reason,
            target_state=TaskState.RUNNING if self._trip is None else self._trip.target_state,
        )

    def reset(self) -> None:
        """Clear trip status and failure counts after explicit manager intervention."""
        self._failure_counts.clear()
        self._trip = None
