# Greenfield Specification: Inventory Orders API (`v1`)

## Objective
Build a minimal, deterministic FastAPI-compatible Inventory Orders HTTP service with strict input validation and zero external database dependencies for local TDD verification.

## Endpoints
1. `GET /health` -> `200 OK`
   - Response: `{"status": "ok", "service": "inventory-orders", "version": "1.0.0"}`
2. `POST /v1/orders` -> `201 Created` (or `422 Unprocessable Entity`)
   - Request body: `{"sku": "SKU-100", "quantity": 2, "unit_price_cents": 1500}`
   - Rules: `sku` must match `^[A-Z0-9-]{3,32}$`; `quantity >= 1`; `unit_price_cents >= 0`.
   - Response: `{"order_id": "ord_0001", "sku": "SKU-100", "quantity": 2, "total_cents": 3000, "status": "confirmed"}`
3. `GET /v1/orders/{order_id}` -> `200 OK` (or `404 Not Found`)
   - Returns the stored order envelope or `{"detail": "order_not_found"}`.

## Governance Acceptance Criteria (`G1` / `G2` / `#483`)
- Every request payload is validated via Pydantic v2 models before mutating in-memory state.
- Negative quantities, zero quantities, and invalid SKUs are rejected deterministically with HTTP `422`.
- Passing `unittest` suite (`tests/test_api.py`) is required before DSSE release attestation.
