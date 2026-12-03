---
id: database-performance-tuning
kind: skill
version: "2.2.0"
name: database-performance-tuning
practice: app-engineering
status: approved
role_class: builder
stage_ids: [07-code, 08-testing]
roles: [builder, validator]
visibility: all
stack_tags: [sql, postgres, sqlite, redis, mongodb, sqlalchemy]
not_for: [ui-accessibility, jira-backlog, sbom-audit]
routing_tier: daily
output_schema: code_report.json
token_budget: 1100
license: MIT
description: "Use when diagnosing slow SQL queries, inspecting EXPLAIN ANALYZE plans, designing composite/partial indexes, eliminating N+1 ORM queries, and tuning connection pools."
---

# Skill: Database Query & Index Performance Tuning

## Mission & Activation
- Measure query plans before optimizing: capture baseline `EXPLAIN (ANALYZE, BUFFERS)` (or `EXPLAIN QUERY PLAN`) and actual p95 latency first.
- Eliminate sequential scans on hot tables, N+1 ORM waterfalls, unbounded `OFFSET` pagination, and connection pool exhaustion.
- Seal before/after execution plans and latency numbers via `store_evidence`.

## 1. Evidence-First Query Diagnosis
1. **Capture Baseline:** Run `EXPLAIN (ANALYZE, BUFFERS)` on realistic row cardinality; record shared buffer hits/reads, execution time, and estimated vs actual row divergence.
2. **Common Bottleneck Fixes:**

| Plan Red Flag | Root Cause | Targeted Remediation |
|---|---|---|
| `Seq Scan` on large filtered table | Missing index or non-sargable predicate (`LOWER(col)`) | Composite B-tree `(equality_col, range_col)` or expression index |
| High `Rows Removed by Filter` | Wrong column order or missing partial index | Reorder index (equality first, sort/range second) or `WHERE active = true` |
| Hundreds of identical single-row selects | ORM lazy-load N+1 loop | Batch `WHERE id = ANY(...)`, `JOIN FETCH`, or DataLoader |
| Deep `OFFSET 50000` slowdown | Engine scans & discards skipped rows | Switch to keyset/cursor pagination (`WHERE (ts, id) < ($1, $2)`) |
| `Sort Method: external merge Disk` | Large unindexed `ORDER BY` | Align index order or bound query result set |

## 2. Write & Pool Discipline
- Audit every new index against write amplification on high-TPS tables; remove redundant prefix indexes.
- Size connection pools to DB CPU capacity (not unbounded per worker) and use transaction-mode pooling (PgBouncer) for high-concurrency workloads.

## Stop & Escalation Conditions
- **No representative row volume or query plan available:** STOP (`NEEDS_CONTEXT`) and request sanitized `EXPLAIN` output via `inbox_send(kind="question")`.
- **Proposed index risks blocking production writes without `CONCURRENTLY`:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 tuning iterations without measurable plan improvement, STOP and seal plans via `store_evidence`.
