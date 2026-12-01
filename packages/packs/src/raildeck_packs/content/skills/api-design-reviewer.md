---
id: api-design-reviewer
kind: skill
version: "2.1.0"
name: api-design-reviewer
stage_ids: [06-architecture, 07-code]
roles: [builder, validator]
visibility: all
stack_tags: [rest, graphql, security]
routing_tier: library
output_schema: system_design.json
token_budget: 1200
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when auditing REST or OpenAPI specifications for RPC anti-patterns, inconsistent naming, breaking changes, status-code misuse, missing pagination, or OWASP API flaws."
---

# API Design Reviewer

## Mission & Activation
- Use to audit OpenAPI/Swagger files, route handlers, or PR diffs against REST design rules and backward-compatibility contracts before implementation or release.
- Report every defect with concrete endpoint/file:line citations, severity (`CRITICAL`/`HIGH`/`MEDIUM`/`LOW`), and an exact drop-in fix; never approve `200 OK` error envelopes or breaking field removals.
- Seal OpenAPI lint outputs and review reports in `EvidenceStore` via `store_evidence`.

## 1. High-Severity API Anti-Pattern Checklist

| Anti-Pattern | Symptom | Required Fix |
|---|---|---|
| **Verb-based RPC URLs** | `POST /api/createUser`, `GET /api/deleteOrder/5` | Plural noun resources + HTTP verbs (`POST /api/v1/users`, `DELETE /api/v1/orders/5`) |
| **`200 OK` error masking** | HTTP `200` with `{ "status": "error", "code": 404 }` | Real HTTP `4xx`/`5xx` status + RFC 9457 `application/problem+json` |
| **Mixed casing** | `user_id`, `firstName`, `last-name` in one payload | Enforce single canonical casing (`camelCase` or `snake_case`) across all DTOs |
| **Deep URL nesting (`> 2`)** | `/orgs/1/teams/2/projects/3/tasks/4/comments/5` | Flatten to `/api/v1/tasks/4/comments` with query filters |
| **Unbounded collections** | `GET /api/v1/events` returning full table | Require `limit` (default `20`, max `100`) + cursor or page metadata |
| **GET state mutation** | `GET /api/v1/tokens/revoke` | Use `POST`/`DELETE`; `GET`/`HEAD` must remain safe and idempotent |
| **Silent breaking change** | Removing/renaming field, narrowing type, changing enum | Bump major version (`/v2/`) or additive expand-contract with `Deprecation` + `Sunset` |

## 2. REST Design Rules Verification Matrix

1. **Idempotency & concurrency:** `PUT` and `DELETE` are idempotent; `POST` payment/order mutations accept an `Idempotency-Key` header; concurrent updates validate `If-Match` / `ETag` (`412 Precondition Failed`).
2. **Validation & strict schemas:** Reject unknown properties on write payloads (`additionalProperties: false` / Zod `.strict()` / Pydantic `extra="forbid"`) with `422` field-level error arrays.
3. **AuthN / AuthZ clarity:** Distinct `401` (unauthenticated) vs `403` (authenticated but unauthorized); every object-scoped route enforces tenant/owner scoping.
4. **Rate limiting & caching:** Public and expensive endpoints declare `RateLimit-*` + `429 Retry-After`; read endpoints set explicit `Cache-Control` and `ETag` where appropriate.
5. **Observability:** Echo `X-Request-Id` / `traceparent` in error envelopes without leaking stack traces, SQL queries, or internal hostnames.

## 3. Structured Review Output Format

```markdown
## API Design Review Report
- **Target:** `<openapi.yaml or route directory>`
- **Breaking Changes Detected:** YES | NO
- **Summary:** N CRITICAL, M HIGH, K MEDIUM

| ID | Severity | Endpoint / File:Line | Rule Violated | Recommended Fix |
|---|---|---|---|---|
| API-01 | CRITICAL | `GET /api/deleteUser` (`routes/users.ts:44`) | Verb URL + unsafe GET | Change to `DELETE /api/v1/users/{id}` |
```

## Stop & Escalation Conditions

- **Missing OpenAPI / route source:** If neither spec nor handler files exist in scope, STOP (`NEEDS_CONTEXT`) and request target paths via `inbox_send(kind="question")`.
- **Unapproved breaking change in public API:** If a diff breaks existing external clients without a major version bump or deprecation plan, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed OpenAPI lint/validation passes on conflicting schemas, STOP and seal outputs in `EvidenceStore`.
