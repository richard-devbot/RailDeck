---
id: api-test-suite-builder
kind: skill
version: "2.1.0"
name: api-test-suite-builder
stage_ids: [08-testing]
roles: [builder, validator]
visibility: all
stack_tags: [rest, python, fastapi, typescript, express]
routing_tier: daily
output_schema: test_report.json
token_budget: 1200
license: MIT
collection: testing-qa
description: "Use PROACTIVELY when building deterministic unit and integration API test suites covering the 5-status boundary matrix (200/201, 400/422, 401, 403, 404), idempotency, and schema assertions."
---

# API Test Suite Builder

## Mission & Activation
- Use when creating or hardening automated REST API test suites in Python (`pytest` + `httpx`/`TestClient`) or TypeScript (`Vitest`/`Jest` + `Supertest`).
- Test every route across the 5-status boundary matrix (`200/201`, `400/422`, `401`, `403`, `404`), assert exact response schemas and persisted side effects (never `status == 200` alone), and isolate database state per test.
- Seal raw test runner stdout/exit codes in `EvidenceStore` via `store_evidence`.

## 1. Per-Endpoint 5-Status Coverage Matrix

For every API endpoint under test, write deterministic assertions for:
1. **Happy path (`200`/`201`/`204`):** Exact JSON keys/types, `Location` header on `201`, and verified DB persistence on subsequent read.
2. **Validation error (`400`/`422`):** Missing required fields, invalid types, out-of-range pagination (`limit=9999`), unknown fields rejected, structured error body verified.
3. **Unauthenticated (`401`):** Missing header, malformed token, expired token, wrong signing secret.
4. **Unauthorized / IDOR (`403`):** Valid token for regular user hitting admin route (BFLA) OR User B attempting to read/mutate User A's resource (BOLA).
5. **Missing / Conflict (`404`/`409`):** Nonexistent UUID/ID returns `404` without leaking stack trace; duplicate unique key returns `409`.

## 2. Reference Implementation Patterns

### Python (`pytest` + `httpx.AsyncClient` / FastAPI)
```python
import pytest
from httpx import ASGITransport, AsyncClient
from app.main import app

@pytest.mark.asyncio
async def test_items_crud_and_auth_boundaries(auth_headers_user_a: dict[str, str], auth_headers_user_b: dict[str, str]) -> None:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        # 401: unauthenticated
        unauth = await client.post("/api/v1/items", json={"name": "Widget"})
        assert unauth.status_code == 401

        # 422: schema validation
        bad = await client.post("/api/v1/items", json={"name": ""}, headers=auth_headers_user_a)
        assert bad.status_code == 422
        assert "detail" in bad.json()

        # 201: valid create
        created = await client.post("/api/v1/items", json={"name": "Widget"}, headers=auth_headers_user_a)
        assert created.status_code == 201
        item_id = created.json()["id"]

        # 403: cross-user IDOR blocked
        idor = await client.get(f"/api/v1/items/{item_id}", headers=auth_headers_user_b)
        assert idor.status_code in (403, 404)

        # 404: nonexistent resource
        missing = await client.get("/api/v1/items/00000000-0000-0000-0000-000000000000", headers=auth_headers_user_a)
        assert missing.status_code == 404
```

### TypeScript (`Vitest` + `Supertest`)
- Use isolated transaction rollback or per-worker test DB schema (`beforeEach` cleanup); never share mutable global rows across parallel tests.
- Mock external third-party HTTP calls (Stripe, OAuth providers, email) deterministically at the transport boundary; never make live internet calls in unit/CI suites.
- Include at least one regression test for every bug fix that fails before the fix and passes after.

## 3. Anti-Theater Verification Checklist

- Zero skipped tests (`@pytest.mark.skip`, `it.skip`) masking broken routes.
- Zero `assert response.status_code < 500` tautologies; assert exact expected HTTP status and response body fields.
- Verify test runner reports `collected > 0`, `failed == 0`, `errors == 0`.

## Stop & Escalation Conditions

- **Missing test DB or runtime dependency:** If database/container fixtures cannot start in the environment, record `UNAVAILABLE` (never `PASS`) and escalate via `inbox_send(kind="question")` (`NEEDS_CONTEXT`).
- **Undocumented endpoint auth contract:** If expected `401`/`403` behavior is undefined for a route, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed test-suite runs on the same root error, STOP and attach full runner output in `EvidenceStore`.
