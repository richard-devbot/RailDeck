---
id: observability-slo-alerting
kind: skill
version: "2.2.0"
name: observability-slo-alerting
practice: release-sre-delivery
status: approved
role_class: builder
stage_ids: [09-deployment, 11-feedback-loop]
roles: [builder, adjudicator, validator]
visibility: all
stack_tags: [kubernetes, docker, aws, gcp, azure]
not_for: [ux-wireframes, jira-grooming, sql-schema-design]
routing_tier: daily
output_schema: ops_report.json
token_budget: 1100
license: MIT
description: "Use when defining OpenTelemetry instrumentation, Golden Signals dashboards, SLIs/SLOs, multi-window error-budget burn-rate alerts, and log cardinality controls."
---

# Skill: Observability, SLOs & Burn-Rate Alerting

## Mission & Activation
- Design OpenTelemetry traces/metrics/logs, Four Golden Signals dashboards, and multi-window SLO burn-rate alerts that page only on actionable user impact.
- Enforce strict metric label cardinality caps and PII/secret redaction across all logs and span attributes.
- Seal alert rule lints and SLO definitions via `store_evidence`.

## 1. SLIs, SLOs & Four Golden Signals
Track four signals per critical service entrypoint: **Latency** (histograms: p50/p95/p99), **Traffic** (req/s), **Errors** (5xx + failed business invariants), and **Saturation** (CPU, memory, DB pool, queue depth).

## 2. Actionable Alerting Rules
| Alert Class | Pattern | Routing |
|---|---|---|
| **Fast Burn (Page)** | > 2% monthly error budget consumed in 1h (short + long window confirm) | Immediate on-call page + runbook link |
| **Slow Burn (Ticket)** | > 5% budget consumed in 6h–24h | Business-hours ticket |
| **Noisy Cause Alert** | Raw single-node CPU spike with zero SLO impact | Remove or demote to dashboard panel |

## 3. Telemetry Hygiene
- Never put unbounded high-cardinality values (`user_id`, `request_id`, full URL with IDs) in Prometheus metric labels; keep them in structured logs or trace spans.
- Scrub authorization headers, cookies, tokens, and PII at the SDK/collector boundary before export.

## Stop & Escalation Conditions
- **Missing SLO availability/latency target or monitoring stack:** STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Alert lacks runbook/owner or telemetry emits raw secrets/PII:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed rule-syntax/promtool validation checks, STOP and seal outputs via `store_evidence`.
