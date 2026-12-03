"""TDD verification tests for the Greenfield Inventory Orders API example."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.api import InventoryOrdersApp


class TestInventoryOrdersApi(unittest.TestCase):
    def setUp(self) -> None:
        self.api = InventoryOrdersApp()

    def test_health_endpoint(self) -> None:
        status, body = self.api.handle("GET", "/health")
        self.assertEqual(status, 200)
        self.assertEqual(body["status"], "ok")
        self.assertEqual(body["service"], "inventory-orders")

    def test_create_and_fetch_order(self) -> None:
        status, created = self.api.handle(
            "POST",
            "/v1/orders",
            {"sku": "sku-100", "quantity": 3, "unit_price_cents": 1250},
        )
        self.assertEqual(status, 201)
        self.assertEqual(created["order_id"], "ord_0001")
        self.assertEqual(created["sku"], "SKU-100")
        self.assertEqual(created["total_cents"], 3750)

        get_status, fetched = self.api.handle("GET", "/v1/orders/ord_0001")
        self.assertEqual(get_status, 200)
        self.assertEqual(fetched, created)

    def test_rejects_invalid_quantity_and_sku(self) -> None:
        bad_qty_status, _ = self.api.handle(
            "POST",
            "/v1/orders",
            {"sku": "SKU-100", "quantity": 0, "unit_price_cents": 500},
        )
        self.assertEqual(bad_qty_status, 422)

        bad_sku_status, _ = self.api.handle(
            "POST",
            "/v1/orders",
            {"sku": "!!", "quantity": 1, "unit_price_cents": 500},
        )
        self.assertEqual(bad_sku_status, 422)

    def test_missing_order_returns_404(self) -> None:
        status, body = self.api.handle("GET", "/v1/orders/ord_9999")
        self.assertEqual(status, 404)
        self.assertEqual(body["detail"], "order_not_found")


if __name__ == "__main__":
    unittest.main()
