"""Billing discount calculator (in-scope target for scoped feature PR)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class DiscountResult:
    """Calculated invoice discount breakdown in integer cents."""

    subtotal_cents: int
    discount_pct: int
    discount_cents: int
    net_cents: int


def calculate_volume_discount(subtotal_cents: int, seats: int) -> DiscountResult:
    """Apply deterministic enterprise seat-tier volume discounts.

    Tiers:
    - 1..9 seats:   0%
    - 10..49 seats: 10%
    - 50+ seats:    20%
    """
    if subtotal_cents < 0 or seats < 1:
        raise ValueError("subtotal_cents must be >= 0 and seats must be >= 1")
    if seats >= 50:
        pct = 20
    elif seats >= 10:
        pct = 10
    else:
        pct = 0
    discount_cents = (subtotal_cents * pct) // 100
    return DiscountResult(
        subtotal_cents=subtotal_cents,
        discount_pct=pct,
        discount_cents=discount_cents,
        net_cents=subtotal_cents - discount_cents,
    )
