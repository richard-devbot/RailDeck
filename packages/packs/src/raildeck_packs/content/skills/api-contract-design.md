---
id: api-contract-design
kind: skill
version: "2.2.0"
name: api-contract-design
practice: architecture-design
status: approved
role_class: planner
stage_ids: [06-architecture, 07-code]
roles: [orchestrator, builder, validator]
visibility: all
stack_tags: [rest, graphql, typescript, python, go, java]
not_for: [css-styling, infrastructure-dr, cost-finops]
routing_tier: daily
output_schema: system_design.json
token_budget: 1100
license: MIT
description: "Use when selecting REST, GraphQL, or gRPC paradigms and defining OpenAPI/Protobuf contracts, pagination, idempotency, versioning, error envelopes, and rate limits."
---

# Skill: API Contract Design & Versioning

## Mission & Activation
- Select the simplest API paradigm (REST/OpenAPI, GraphQL, gRPC) matching consumer needs and lock machine-readable contracts before coding.
- Standardize RFC 9457 error envelopes, cursor pagination, major versioning, idempotency keys, and rate-limit headers.
- Seal OpenAPI/schema specs and breaking-change diffs via `store_evidence`.

## 1. Paradigm Selection Matrix
| Factor | REST + OpenAPI 3.1 | GraphQL | gRPC / Protobuf |
|---|---|---|---|
| **Best fit** | Public/partner APIs, HTTP caching, CRUD/resource workflows | Multi-client graph reads avoiding N+1 waterfalls | Low-latency internal service mesh, streaming |
| **Contract** | OpenAPI YAML + JSON Schema | SDL schema + persisted queries | `.proto` with `buf breaking` checks |
| **Avoid when** | Deep arbitrary nested projections | Simple CRUD, CDN caching, large binary uploads | Direct public browser clients without gateway |

## 2. Mandatory Contract Standards
- **Error Envelope:** Use RFC 9457 `application/problem+json` (`type`, `title`, `status`, `detail`, `instance`, `request_id`) across every endpoint; never leak stack traces.
- **Pagination:** Default to opaque cursor pagination (`cursor`, `limit <= 100`, `next_cursor`, `has_more`) on mutable collections.
- **Idempotency:** Require `Idempotency-Key` on state-mutating `POST` operations (payments, provisioning, job creation) with bounded TTL storage.
- **Versioning & Deprecation:** Version public routes explicitly (`/v1/...`); breaking changes (field removal, type narrowing, enum contraction) require a new major version plus `Deprecation` and `Sunset` headers.
- **Rate Limits:** Emit `RateLimit-Limit`, `RateLimit-Remaining`, `RateLimit-Reset`, and `429` with `Retry-After`. Pair security verification with `raildeck://skill/api-security-fuzzing`.

## Stop & Escalation Conditions
- **Unknown external consumer SLA or deprecation window:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Unversioned breaking contract change affecting live callers:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed OpenAPI/schema lint passes, STOP and seal schema errors via `store_evidence`.
