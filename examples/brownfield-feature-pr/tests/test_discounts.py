"""Unit tests for the scoped billing feature and untouched auth middleware."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src.auth.middleware import verify_bearer_token
from src.billing.discounts import calculate_volume_discount


class TestBillingDiscounts(unittest.TestCase):
    def test_standard_tier_has_no_discount(self) -> None:
        res = calculate_volume_discount(10_000, seats=5)
        self.assertEqual(res.discount_pct, 0)
        self.assertEqual(res.net_cents, 10_000)

    def test_mid_tier_applies_ten_percent(self) -> None:
        res = calculate_volume_discount(25_000, seats=15)
        self.assertEqual(res.discount_pct, 10)
        self.assertEqual(res.discount_cents, 2_500)
        self.assertEqual(res.net_cents, 22_500)

    def test_enterprise_tier_applies_twenty_percent(self) -> None:
        res = calculate_volume_discount(100_000, seats=50)
        self.assertEqual(res.discount_pct, 20)
        self.assertEqual(res.net_cents, 80_000)

    def test_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            calculate_volume_discount(-1, seats=5)
        with self.assertRaises(ValueError):
            calculate_volume_discount(1_000, seats=0)

    def test_unrelated_auth_middleware_intact(self) -> None:
        self.assertTrue(verify_bearer_token("tok_live_123", "tok_live_123"))
        self.assertFalse(verify_bearer_token("tok_live_123", "tok_other"))


if __name__ == "__main__":
    unittest.main()
