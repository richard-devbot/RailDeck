"""Strangler-fig extracted invoice service with feature-flagged cutover router."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from legacy.monolith_routes import legacy_dispatch

_TAX_BPS = 825


@dataclass(frozen=True)
class InvoiceLine:
    """Validated invoice line item."""

    qty: int
    unit_cents: int


def _parse_lines(raw_items: object) -> tuple[list[InvoiceLine] | None, str | None]:
    if not isinstance(raw_items, list) or not raw_items:
        return None, "ERR_EMPTY_ITEMS"
    parsed: list[InvoiceLine] = []
    for row in raw_items:
        if not isinstance(row, dict):
            return None, "ERR_BAD_ROW"
        qty = row.get("qty")
        unit = row.get("unit_cents")
        if (
            isinstance(qty, bool)
            or isinstance(unit, bool)
            or not isinstance(qty, int)
            or not isinstance(unit, int)
            or qty < 1
            or unit < 0
        ):
            return None, "ERR_BAD_ROW"
        parsed.append(InvoiceLine(qty=qty, unit_cents=unit))
    return parsed, None


def calculate_invoice_modern(
    body: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Extracted invoice calculation preserving exact legacy wire contract."""
    corr_id = (headers or {}).get("X-Correlation-ID", "corr-missing")
    resp_headers = {"X-Correlation-ID": corr_id, "X-Served-By": "invoice-api"}
    lines, err = _parse_lines(body.get("line_items"))
    if err == "ERR_EMPTY_ITEMS":
        return 400, resp_headers, {"err_code": err, "message": "line_items required"}
    if err == "ERR_BAD_ROW" or lines is None:
        return 400, resp_headers, {"err_code": "ERR_BAD_ROW", "message": "invalid line item"}
    subtotal = sum(line.qty * line.unit_cents for line in lines)
    tax_cents = (subtotal * _TAX_BPS + 5_000) // 10_000
    return 200, resp_headers, {
        "subtotal_cents": subtotal,
        "tax_cents": tax_cents,
        "total_cents": subtotal + tax_cents,
        "currency": str(body.get("currency", "USD")).upper(),
    }


class StranglerRouter:
    """Feature-flagged strangler router migrating one route while delegating the rest."""

    def __init__(self, *, migrate_invoice_calc: bool = False) -> None:
        self.migrate_invoice_calc = migrate_invoice_calc

    def dispatch(
        self,
        path: str,
        body: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        """Route migrated paths to modern service when flag is enabled; fallback to legacy."""
        if self.migrate_invoice_calc and path == "/api/v1/invoices/calculate":
            return calculate_invoice_modern(body, headers)
        return legacy_dispatch(path, body, headers)
