---
id: backend-service-patterns
kind: skill
version: "2.2.0"
name: backend-service-patterns
practice: app-engineering
status: approved
role_class: builder
stage_ids: [07-code]
roles: [builder, validator]
visibility: all
stack_tags: [python, typescript, go, java, rest, redis]
not_for: [frontend-styling, compliance-iso, cloud-finops]
routing_tier: daily
output_schema: code_report.json
token_budget: 1100
license: MIT
description: "Use when implementing clean backend service layers, caching, retries, idempotency, structured logging, health checks, and clean PR diffs."
---

# Skill: Backend Service & Reliability Patterns

## Mission & Activation
- Apply clean layered architecture (transport -> domain service -> repository), safe caching, bounded retries, structured logging, and graceful shutdown in backend services.
- Keep modules small, cohesive, and free of cross-layer leaks, hardcoded secrets, or unbounded network calls.
- Seal unit/integration verification outputs via `store_evidence`.

## 1. Core Service Architecture Rules
- **Thin Handlers, Pure Domain:** Keep HTTP/RPC handlers limited to auth, input validation, and serialization; place business rules in pure testable services decoupled from framework globals.
- **Resilience Primitives:**

| Pattern | Mandatory Guardrail |
|---|---|
| **Outbound I/O** | Explicit connect + read timeout; never default to infinite wait |
| **Retries** | Idempotent ops only, capped attempts (<= 3), exponential backoff + jitter |
| **Caching (Redis/mem)** | Explicit TTL, key namespace + version prefix, stampede guard, safe cache-miss fallback |
| **Background jobs** | Idempotent payload, visibility timeout, bounded DLQ |

## 2. Observability & Lifecycle
- Emit structured JSON logs carrying `request_id`/`trace_id`, latency, and status code; redact tokens, cookies, and PII fields.
- Expose distinct `/healthz` (liveness: process alive) and `/readyz` (readiness: critical dependencies reachable) probes; drain in-flight requests cleanly on `SIGTERM`.
- Keep PR diffs tightly scoped to the task's `allowed_paths` without drive-by reformatting.

## Stop & Escalation Conditions
- **Unclear idempotency or external dependency SLA:** STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Change requires mutating files outside `allowed_paths` or disabling auth middleware:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed build/test attempts on the same signature, STOP and seal transcripts via `store_evidence`.
