"""FastAPI-style Inventory Orders service using Pydantic v2 (zero extra runtime deps)."""

from __future__ import annotations

import re
from typing import Any

from pydantic import BaseModel, Field, ValidationError, field_validator

_SKU_RE = re.compile(r"^[A-Z0-9-]{3,32}$")


class OrderCreate(BaseModel):
    """Validated request contract for `POST /v1/orders`."""

    sku: str = Field(min_length=3, max_length=32)
    quantity: int = Field(ge=1, le=10_000)
    unit_price_cents: int = Field(ge=0)

    @field_validator("sku")
    @classmethod
    def _validate_sku(cls, value: str) -> str:
        normalized = value.strip().upper()
        if not _SKU_RE.match(normalized):
            raise ValueError("sku must contain 3-32 uppercase alphanumeric or hyphen characters")
        return normalized


class OrderRecord(BaseModel):
    """Response contract returned by `POST /v1/orders` and `GET /v1/orders/{id}`."""

    order_id: str
    sku: str
    quantity: int
    total_cents: int
    status: str = "confirmed"


class InventoryOrdersApp:
    """Minimal FastAPI-compatible route dispatcher for offline TDD verification."""

    def __init__(self) -> None:
        self._orders: dict[str, OrderRecord] = {}
        self._seq = 0

    def handle(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[int, dict[str, Any]]:
        """Dispatch an HTTP request and return `(status_code, json_body)`."""
        verb = method.upper()
        if verb == "GET" and path == "/health":
            return 200, {"status": "ok", "service": "inventory-orders", "version": "1.0.0"}
        if verb == "POST" and path == "/v1/orders":
            return self._create_order(payload or {})
        if verb == "GET" and path.startswith("/v1/orders/"):
            order_id = path.removeprefix("/v1/orders/").strip()
            record = self._orders.get(order_id)
            if record is None:
                return 404, {"detail": "order_not_found"}
            return 200, record.model_dump()
        return 404, {"detail": "route_not_found"}

    def _create_order(self, raw: dict[str, Any]) -> tuple[int, dict[str, Any]]:
        try:
            order = OrderCreate.model_validate(raw)
        except ValidationError as exc:
            return 422, {"detail": [err["msg"] for err in exc.errors()]}
        self._seq += 1
        order_id = f"ord_{self._seq:04d}"
        record = OrderRecord(
            order_id=order_id,
            sku=order.sku,
            quantity=order.quantity,
            total_cents=order.quantity * order.unit_price_cents,
        )
        self._orders[order_id] = record
        return 201, record.model_dump()
