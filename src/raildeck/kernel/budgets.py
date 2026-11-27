"""Atomic budget ledger separating infra vs content attempts, human wait, and unpriced cost."""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass
from decimal import Decimal

from raildeck.contracts import BudgetCeiling, utc_now
from raildeck.kernel.db import KernelDatabase, db_to_decimal, decimal_to_db, dt_to_iso


class BudgetExceededError(RuntimeError):
    """Raised when a budget usage delta would exceed a configured BudgetCeiling."""

    def __init__(self, metric: str, detail: str) -> None:
        super().__init__(f"Budget ceiling exceeded for {metric}: {detail}")
        self.metric = metric


@dataclass(frozen=True)
class BudgetUsage:
    """Honest telemetry usage delta separating agent time, human wait, and retry kinds."""

    run_id: str
    task_id: str | None = None
    attempt_id: str | None = None
    cost_usd: Decimal | None = None
    input_tokens: int = 0
    output_tokens: int = 0
    agent_exec_ms: int = 0
    human_wait_ms: int = 0
    infra_retry_delta: int = 0
    content_attempt_delta: int = 0


@dataclass(frozen=True)
class BudgetSummary:
    """Aggregated honest budget totals for a run or task."""

    total_cost_usd: Decimal | None
    has_unpriced: bool
    total_input_tokens: int
    total_output_tokens: int
    agent_exec_ms: int
    human_wait_ms: int
    infra_retry_count: int
    content_attempt_count: int

    @property
    def total_tokens(self) -> int:
        """Return combined input and output token count."""
        return self.total_input_tokens + self.total_output_tokens

    @property
    def cost_display(self) -> str:
        """Render None honestly as `unpriced`, never fabricating `$0.00`."""
        if self.total_cost_usd is None:
            return "unpriced"
        formatted = f"${self.total_cost_usd:.4f}"
        return f"{formatted} (+unpriced)" if self.has_unpriced else formatted


def _validate_usage(usage: BudgetUsage) -> None:
    for name, val in (
        ("input_tokens", usage.input_tokens),
        ("output_tokens", usage.output_tokens),
        ("agent_exec_ms", usage.agent_exec_ms),
        ("human_wait_ms", usage.human_wait_ms),
        ("infra_retry_delta", usage.infra_retry_delta),
        ("content_attempt_delta", usage.content_attempt_delta),
    ):
        if val < 0:
            raise ValueError(f"{name} must be non-negative")
    if usage.cost_usd is not None and (not usage.cost_usd.is_finite() or usage.cost_usd < 0):
        raise ValueError("cost_usd must be finite and non-negative")


def _aggregate_rows(rows: list[sqlite3.Row]) -> BudgetSummary:
    priced_total: Decimal | None = None
    has_unpriced = False
    in_tok = 0
    out_tok = 0
    exec_ms = 0
    wait_ms = 0
    infra = 0
    content = 0
    for row in rows:
        cost = db_to_decimal(row["cost_usd"])
        if cost is None:
            has_unpriced = True
        else:
            priced_total = cost if priced_total is None else priced_total + cost
        in_tok += int(row["input_tokens"])
        out_tok += int(row["output_tokens"])
        exec_ms += int(row["agent_exec_ms"])
        wait_ms += int(row["human_wait_ms"])
        infra += int(row["infra_retry_delta"])
        content += int(row["content_attempt_delta"])
    return BudgetSummary(
        total_cost_usd=priced_total,
        has_unpriced=has_unpriced,
        total_input_tokens=in_tok,
        total_output_tokens=out_tok,
        agent_exec_ms=exec_ms,
        human_wait_ms=wait_ms,
        infra_retry_count=infra,
        content_attempt_count=content,
    )


def _enforce_ceiling(
    summary: BudgetSummary,
    ceiling: BudgetCeiling,
    pending: BudgetUsage | None,
) -> None:
    add_cost = pending.cost_usd if pending is not None else None
    add_tokens = (pending.input_tokens + pending.output_tokens) if pending is not None else 0
    add_exec = pending.agent_exec_ms if pending is not None else 0

    if ceiling.max_cost_usd is not None:
        projected_cost = (summary.total_cost_usd or Decimal("0")) + (add_cost or Decimal("0"))
        if projected_cost > ceiling.max_cost_usd:
            raise BudgetExceededError("max_cost_usd", f"{projected_cost} > {ceiling.max_cost_usd}")
    if ceiling.max_tokens is not None:
        projected_tokens = summary.total_tokens + add_tokens
        if projected_tokens > ceiling.max_tokens:
            raise BudgetExceededError("max_tokens", f"{projected_tokens} > {ceiling.max_tokens}")
    if ceiling.max_agent_exec_ms is not None:
        # Human wait time (#629) is strictly excluded from agent_exec_ms ceilings.
        projected_exec = summary.agent_exec_ms + add_exec
        if projected_exec > ceiling.max_agent_exec_ms:
            raise BudgetExceededError(
                "max_agent_exec_ms",
                f"{projected_exec} > {ceiling.max_agent_exec_ms}",
            )


class BudgetLedger:
    """Atomic spend, token, execution-time, and retry-kind ledger backed by SQLite."""

    def __init__(self, db: KernelDatabase) -> None:
        self._db = db

    def _query_summary(
        self,
        conn: sqlite3.Connection,
        run_id: str,
        task_id: str | None,
    ) -> BudgetSummary:
        if task_id is None:
            rows = conn.execute(
                "SELECT * FROM budget_entries WHERE run_id = ?",
                (run_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                "SELECT * FROM budget_entries WHERE run_id = ? AND task_id = ?",
                (run_id, task_id),
            ).fetchall()
        return _aggregate_rows(rows)

    def summarize(self, run_id: str, *, task_id: str | None = None) -> BudgetSummary:
        """Compute current honest totals for a run or task."""
        with self._db.transaction() as conn:
            return self._query_summary(conn, run_id, task_id)

    def check_ceiling(
        self,
        run_id: str,
        ceiling: BudgetCeiling,
        *,
        pending: BudgetUsage | None = None,
    ) -> BudgetSummary:
        """Verify current + optional pending usage fits within `ceiling`."""
        if pending is not None:
            _validate_usage(pending)
        task_id = None if pending is None else pending.task_id
        with self._db.transaction() as conn:
            summary = self._query_summary(conn, run_id, task_id)
            _enforce_ceiling(summary, ceiling, pending)
            return summary

    def record_usage(
        self,
        usage: BudgetUsage,
        *,
        ceiling: BudgetCeiling | None = None,
    ) -> BudgetSummary:
        """Atomically check optional ceiling and commit a budget usage entry."""
        _validate_usage(usage)
        with self._db.transaction() as conn:
            if ceiling is not None:
                current = self._query_summary(conn, usage.run_id, usage.task_id)
                _enforce_ceiling(current, ceiling, usage)
            conn.execute(
                """
                INSERT INTO budget_entries (entry_id, run_id, task_id, attempt_id, cost_usd,
                                            input_tokens, output_tokens, agent_exec_ms,
                                            human_wait_ms, infra_retry_delta,
                                            content_attempt_delta, recorded_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f"bud_{secrets.token_hex(10)}",
                    usage.run_id,
                    usage.task_id,
                    usage.attempt_id,
                    decimal_to_db(usage.cost_usd),
                    usage.input_tokens,
                    usage.output_tokens,
                    usage.agent_exec_ms,
                    usage.human_wait_ms,
                    usage.infra_retry_delta,
                    usage.content_attempt_delta,
                    dt_to_iso(utc_now()),
                ),
            )
            return self._query_summary(conn, usage.run_id, usage.task_id)
