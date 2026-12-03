"""Characterization test lock & dual-run parity tests for strangler migration."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from modern.invoice_service import StranglerRouter


class TestLegacyCharacterizationAndParity(unittest.TestCase):
    def setUp(self) -> None:
        self.legacy = StranglerRouter(migrate_invoice_calc=False)
        self.modern = StranglerRouter(migrate_invoice_calc=True)

    def _assert_parity(
        self,
        path: str,
        body: dict[str, Any],
        headers: dict[str, str] | None = None,
    ) -> tuple[int, dict[str, str], dict[str, Any]]:
        old_resp = self.legacy.dispatch(path, body, headers)
        new_resp = self.modern.dispatch(path, body, headers)
        self.assertEqual(new_resp, old_resp, f"Parity drift for {path} with body={body}")
        return new_resp

    def test_happy_path_and_half_up_tax_rounding_parity(self) -> None:
        status, headers, payload = self._assert_parity(
            "/api/v1/invoices/calculate",
            {
                "currency": "usd",
                "line_items": [
                    {"qty": 2, "unit_cents": 1999},
                    {"qty": 1, "unit_cents": 505},
                ],
            },
            {"X-Correlation-ID": "req-abc-123"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(headers["X-Correlation-ID"], "req-abc-123")
        self.assertEqual(payload["subtotal_cents"], 4503)
        self.assertEqual(payload["tax_cents"], 371)
        self.assertEqual(payload["total_cents"], 4874)
        self.assertEqual(payload["currency"], "USD")

    def test_error_envelopes_preserve_legacy_codes(self) -> None:
        s1, _, b1 = self._assert_parity("/api/v1/invoices/calculate", {"line_items": []})
        self.assertEqual(s1, 400)
        self.assertEqual(b1["err_code"], "ERR_EMPTY_ITEMS")

        s2, _, b2 = self._assert_parity(
            "/api/v1/invoices/calculate",
            {"line_items": [{"qty": 0, "unit_cents": 100}]},
        )
        self.assertEqual(s2, 400)
        self.assertEqual(b2["err_code"], "ERR_BAD_ROW")

    def test_unmigrated_admin_route_delegates_to_legacy_monolith(self) -> None:
        status, _, payload = self._assert_parity(
            "/api/v1/admin/export",
            {},
            {"X-Correlation-ID": "req-admin-9"},
        )
        self.assertEqual(status, 200)
        self.assertEqual(payload["source"], "legacy-monolith")


if __name__ == "__main__":
    unittest.main()
