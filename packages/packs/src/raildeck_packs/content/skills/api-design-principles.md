---
id: api-design-principles
kind: skill
version: "2.1.0"
name: api-design-principles
stage_ids: [06-architecture, 07-code]
roles: [builder, validator]
visibility: all
stack_tags: [rest, graphql, fastapi, python, typescript]
routing_tier: daily
output_schema: system_design.json
token_budget: 1800
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when designing or reviewing REST or GraphQL API contracts, pagination, error envelopes, versioning, or DataLoader N+1 prevention."
---

# API Design Principles (REST & GraphQL)

## Mission & Activation
- Use when defining new REST or GraphQL endpoints, reviewing API breaking changes, or designing pagination, error envelopes, versioning, and DataLoader batching.
- Enforce noun-based resource URLs, strict HTTP method semantics, bounded pagination (`le=100`), deterministic error envelopes, and schema-first GraphQL contracts with depth/complexity limits.
- Seal OpenAPI or GraphQL schema diffs in `EvidenceStore` via `store_evidence` and verify every route covers `200/201/204/400/401/403/404/409/422/429/500` semantics.

## 1. REST Resource & Method Contract

| Rule | Standard | Anti-Pattern |
|---|---|---|
| Resource nouns | Plural nouns, max 2 nesting levels (`/api/v1/users/{id}/orders`) | Action URLs (`/api/createUser`, `/api/deleteOrder`) |
| Method semantics | `GET` safe/idempotent; `PUT`/`DELETE` idempotent; `POST` create; `PATCH` partial | Mutating state on `GET` or returning `200` with `{error: ...}` |
| Versioning | Explicit URL prefix (`/api/v1/...`) or media-type header + `Deprecation`/`Sunset` headers | Unversioned breaking field renames |
| Pagination | Required on all collections; default `page_size=20`, hard ceiling `page_size<=100`; cursor pagination for high-churn feeds | Unbounded `SELECT *` list endpoints |
| Rate limiting | Return `429 Too Many Requests` with `Retry-After` and `RateLimit-*` headers | Silent drops or `500` on burst traffic |

### Bounded Pagination & Error Envelope (FastAPI / Pydantic)

```python
from typing import Any
from fastapi import FastAPI, HTTPException, Query, status
from pydantic import BaseModel, Field

class PaginatedResponse(BaseModel):
    items: list[dict[str, Any]]
    total: int
    page: int
    page_size: int
    pages: int
    has_next: bool
    has_prev: bool

class ErrorEnvelope(BaseModel):
    error: str
    message: str
    details: dict[str, Any] | None = None
    request_id: str

def raise_api_error(code: int, err: str, msg: str, details: dict[str, Any] | None = None) -> None:
    raise HTTPException(status_code=code, detail={"error": err, "message": msg, "details": details})

app = FastAPI()

@app.get("/api/v1/users", response_model=PaginatedResponse)
async def list_users(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    status_filter: str | None = Query(None, alias="status"),
) -> PaginatedResponse:
    total, users = await query_users_paginated(page=page, page_size=page_size, status=status_filter)
    pages = max(1, (total + page_size - 1) // page_size)
    return PaginatedResponse(
        items=users, total=total, page=page, page_size=page_size,
        pages=pages, has_next=page < pages, has_prev=page > 1,
    )
```

### Canonical HTTP Status Matrix
- `200 OK`: successful `GET`, `PUT`, `PATCH`.
- `201 Created`: successful `POST` with `Location` header.
- `204 No Content`: successful `DELETE` or state transition with empty body.
- `400 Bad Request` / `422 Unprocessable Entity`: malformed syntax vs schema/field validation failures (include per-field `[{field, message}]`).
- `401 Unauthorized` vs `403 Forbidden`: missing/expired credentials (`401`) vs authenticated principal lacking resource permission (`403`).
- `404 Not Found` / `409 Conflict`: absent resource vs unique-constraint or optimistic-concurrency conflict (`If-Match` / `ETag`).

## 2. GraphQL Schema & Resolver Contract

- **Schema-first modularity:** Organize by domain (`user.graphql`, `order.graphql`) with `extend type Query/Mutation`.
- **Nullability discipline:** Mark required identifiers non-null (`ID!`), keep resolvable fields nullable where partial failure is acceptable so one failing resolver does not null out the whole response.
- **Relay connections & mutation payloads:** Return `Connection { edges { node cursor } pageInfo { hasNextPage endCursor } totalCount }` for lists, and dedicated `CreateXInput` + `CreateXPayload { entity errors { field message } }` for mutations.
- **N+1 & DoS protection:** Wrap every relational resolver in a per-request **DataLoader** batcher, enforce query depth (`<= 7`) and complexity caps, and disable production introspection unless explicitly required.

```graphql
type OrderConnection {
  edges: [OrderEdge!]!
  pageInfo: PageInfo!
  totalCount: Int!
}
type OrderEdge { node: Order! cursor: String! }
type PageInfo { hasNextPage: Boolean! hasPreviousPage: Boolean! startCursor: String endCursor: String }

input CreateOrderInput { customerId: ID! idempotencyKey: String! items: [OrderItemInput!]! }
type CreateOrderPayload { order: Order errors: [FieldError!]! }
type FieldError { field: String message: String! }
```

## 3. Pre-Merge Verification Checklist

- [ ] Every collection endpoint enforces pagination (`<= 100` max) and deterministic sorting.
- [ ] Every mutating endpoint (`POST`/`PATCH`/`DELETE`) validates input schemas, enforces authN + resource-level authZ, and handles idempotency where retried.
- [ ] Sensitive tokens, secrets, and PII never appear in URL query strings or error stack traces.
- [ ] OpenAPI (`openapi.yaml`) or GraphQL SDL is updated alongside handler code and diff-checked for breaking removals.
- [ ] Automated integration tests verify `200/201`, `400/422`, `401`, `403`, and `404` responses on each new route.

## Stop & Escalation Conditions

- **Breaking contract change:** If a proposed endpoint edit removes/renames fields or alters status semantics for active clients without a deprecation window, STOP and escalate via `inbox_send(kind="question")` (`NEEDS_CONTEXT`) before modifying the contract.
- **Unresolved auth or multi-tenant boundary:** If ownership or tenant-scoping rules for a resource are ambiguous, mark `BLOCKED` and escalate via `DecisionQueueStore` (`inbox_send`) rather than defaulting to permissive access.
- **3-strike rule:** After 3 failed attempts to reconcile conflicting schema constraints, STOP and escalate with exact file/line citations sealed in `EvidenceStore`.
