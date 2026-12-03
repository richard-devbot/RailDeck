"""Legacy monolithic route handler with quirky invariants to preserve during cutover."""

from __future__ import annotations

from typing import Any

# Legacy billing rule: half-up tax rounding at 8.25% (825 bps), legacy code strings.
_LEGACY_TAX_BPS = 825


def legacy_dispatch(
    path: str,
    body: dict[str, Any],
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    """Monolithic HTTP dispatcher handling both billing and untouched admin routes."""
    req_headers = headers or {}
    corr_id = req_headers.get("X-Correlation-ID", "corr-missing")
    resp_headers = {"X-Correlation-ID": corr_id, "X-Served-By": "invoice-api"}

    if path == "/api/v1/invoices/calculate":
        items = body.get("line_items")
        if not isinstance(items, list) or not items:
            err = {"err_code": "ERR_EMPTY_ITEMS", "message": "line_items required"}
            return 400, resp_headers, err
        subtotal = 0
        bad_row = {"err_code": "ERR_BAD_ROW", "message": "invalid line item"}
        for row in items:
            if not isinstance(row, dict):
                return 400, resp_headers, bad_row
            qty = row.get("qty")
            unit = row.get("unit_cents")
            if not isinstance(qty, int) or not isinstance(unit, int) or qty < 1 or unit < 0:
                return 400, resp_headers, bad_row
            subtotal += qty * unit
        tax_cents = (subtotal * _LEGACY_TAX_BPS + 5_000) // 10_000
        return 200, resp_headers, {
            "subtotal_cents": subtotal,
            "tax_cents": tax_cents,
            "total_cents": subtotal + tax_cents,
            "currency": str(body.get("currency", "USD")).upper(),
        }

    if path == "/api/v1/admin/export":
        # Unmigrated route that must stay on the legacy monolith.
        return 200, resp_headers, {"export_status": "queued", "source": "legacy-monolith"}

    return 404, resp_headers, {"err_code": "ERR_NOT_FOUND", "message": "unknown route"}
