---
id: api-patterns
kind: skill
version: "2.1.0"
name: api-patterns
stage_ids: [06-architecture, 07-code]
roles: [builder, validator]
visibility: all
stack_tags: [rest, graphql, typescript, security]
routing_tier: daily
output_schema: system_design.json
token_budget: 1400
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when selecting between REST, GraphQL, tRPC, or gRPC, and specifying versioning, response envelopes, rate limiting, and OWASP API security tests."
---

# API Patterns (REST, GraphQL, tRPC & Security)

## Mission & Activation
- Use during architecture or implementation to choose the right API paradigm (`REST`, `GraphQL`, `tRPC`, `gRPC`, `WebSocket`) and define response envelopes, pagination, versioning, rate limits, and API security checks.
- Pick the simplest paradigm that satisfies consumer constraints; avoid GraphQL for plain CRUD or tRPC when non-TypeScript clients consume the API.
- Seal contract artifacts and verification outputs in `EvidenceStore` via `store_evidence`.

## 1. API Style Selection Decision Matrix

| Factor | REST + OpenAPI | GraphQL | tRPC | gRPC |
|---|---|---|---|---|
| **Best fit** | Public APIs, multi-platform clients, HTTP caching | Complex graph queries, multi-frontend over/under-fetching | TypeScript monorepo (same-team frontend + backend) | High-throughput internal microservices, streaming |
| **Type safety** | OpenAPI codegen | Schema SDL | End-to-end TS inference | Protobuf contracts |
| **Caching** | Native HTTP (`ETag`, `Cache-Control`) | Client cache / persisted queries | Client query cache | Application-level |
| **Avoid when** | Deep nested graphs cause N+1 client waterfalls | Simple CRUD, heavy binary uploads, CDN caching | External or non-TS consumers | Browser-direct public APIs without proxy |

## 2. Response Envelopes, Pagination & Versioning

- **Envelope consistency:** Choose one convention per service and never mix: either `{ data, meta, error }` or direct resource payloads with RFC 9457 `application/problem+json` errors (`type`, `title`, `status`, `detail`, `request_id`).
- **Pagination:**
  - *Cursor-based* (`cursor`, `limit <= 100`, `next_cursor`, `has_more`): default for infinite scroll, feeds, and mutable datasets (stable under inserts).
  - *Offset-based* (`page`, `page_size <= 100`, `total`): acceptable only for small admin tables needing arbitrary page jumps.
- **Versioning:** Use explicit URL major versioning (`/v1/...`) for public APIs or media-type headers for strict REST. Never make breaking changes (renaming fields, tightening types, removing enum variants) without a new major version and `Deprecation` + `Sunset` headers.

## 3. Rate Limiting & Abuse Protection

| Algorithm | Behavior | Use When |
|---|---|---|
| **Token bucket** | Allows short bursts while enforcing average refill rate | Standard user/API traffic |
| **Sliding window log/counter** | Smooth boundary enforcement, prevents window-edge spikes | Strict quota tiers & billing APIs |
| **Fixed window** | Low-memory counter per interval | Coarse internal guardrails |

- Emit standard headers on every response: `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`; return `429 Too Many Requests` with `Retry-After` when throttled.
- Apply stricter buckets on auth (`/login`, `/token`, `/reset`), search, export, and LLM/cost-amplifying endpoints.

## 4. Auth & OWASP API Top 10 Verification Matrix

- **API1 (BOLA/IDOR):** Test accessing and mutating another user's/tenant's object ID with a valid low-privilege token; expect `403` or `404`.
- **API2 (Broken Auth):** Verify JWT signature, explicit `alg` allowlist, `exp`/`iss`/`aud`, short access TTL (`<= 15m`), and refresh revocation.
- **API3 (Mass Assignment / Excessive Data):** Send unexpected fields (`role: "admin"`, `isVerified: true`) in `POST`/`PATCH` bodies; verify strict schema rejection (`400`/`422`) and explicit output allowlists.
- **API4 (Unrestricted Resource Consumption):** Enforce request body size caps, pagination ceilings (`<= 100`), GraphQL depth/complexity caps, and upstream timeouts.
- **API5 (BFLA):** Call admin/staff routes with a regular user token; expect `403`.

## Stop & Escalation Conditions

- **Undecided consumer boundary:** If external vs internal client requirements or backwards-compatibility SLA are unknown, STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Unmitigated BOLA/BFLA or breaking contract:** If an endpoint exposes cross-tenant data or breaks published clients without a version bump, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed contract-test attempts, STOP and attach failing transcripts in `EvidenceStore`.
