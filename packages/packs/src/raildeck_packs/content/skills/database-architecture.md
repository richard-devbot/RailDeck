---
id: database-architecture
kind: skill
version: "2.1.0"
name: database-architecture
stage_ids: [06-architecture, 07-code]
roles: [builder, validator]
visibility: all
stack_tags: [sql, postgres, sqlite, redis, mongodb, prisma, sqlalchemy]
routing_tier: daily
output_schema: system_design.json
token_budget: 1400
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when designing relational or NoSQL database schemas, indexing strategies, partitioning, connection pooling, or zero-downtime expand-contract migrations."
---

# Database Architecture & Migration Design

## Mission & Activation
- Use when choosing a database engine, normalizing/denormalizing schemas, designing composite indexes, configuring connection pools, or planning zero-downtime production migrations.
- Ground every indexing and partitioning decision in real access patterns (`EXPLAIN (ANALYZE, BUFFERS)`) and enforce reversible expand-contract migrations with explicit rollback commands.
- Seal schema definitions, migration SQL, and query plans in `EvidenceStore` via `store_evidence`.

## 1. Storage Engine Selection Matrix

| Workload Profile | Primary Engine | Secondary / Cache | Avoid |
|---|---|---|---|
| **Transactional OLTP, ACID, joins, multi-tenant SaaS** | PostgreSQL | Redis (hot read cache / rate limits) | Document store for heavily relational joins |
| **Embedded local state, CLI/desktop, single-node** | SQLite (WAL mode + `foreign_keys=ON`) | In-process LRU | High-concurrency multi-writer distributed clusters |
| **Flexible document catalogs / variable attributes** | PostgreSQL `JSONB` (GIN) or MongoDB | Redis | Schemaless writes without app-level schema validation |
| **Ephemeral sessions, queues, leaderboards** | Redis (with TTL + `maxmemory-policy`) | Durable backing DB | Treating Redis as sole unbacked system of record |

## 2. Schema & Indexing Discipline

- **Primary & foreign keys:** Use `UUIDv7` (time-ordered, B-tree friendly) or `BIGINT GENERATED ALWAYS AS IDENTITY`; index **every** foreign key column used in joins or cascading deletes.
- **Composite B-tree order:** Place equality predicates first, sort/range predicates second (`WHERE tenant_id = $1 AND status = $2 ORDER BY created_at DESC` -> `INDEX (tenant_id, status, created_at DESC)`).
- **Partial & covering indexes:** Use `WHERE deleted_at IS NULL` partial indexes for soft-delete tables and `INCLUDE (...)` for index-only scans on hot read paths.
- **Multi-tenant isolation:** Include `tenant_id` as the leading key on tenant-scoped tables and enforce row-level filtering (or PostgreSQL RLS) in every query path.
- **Constraints in the database:** Enforce `NOT NULL`, `UNIQUE`, `CHECK`, and `FOREIGN KEY` constraints at the DB layer — never rely solely on application validation.

## 3. Zero-Downtime Expand-Contract Migrations

Never run lock-heavy `ALTER TABLE` statements (`ADD COLUMN ... DEFAULT` rewrite on old engines, blocking `CREATE INDEX`, or immediate column drops) against live traffic:
1. **Expand:** Add new nullable column/table; create indexes with `CREATE INDEX CONCURRENTLY`; deploy code writing both old and new shapes.
2. **Backfill:** Run idempotent, throttled batched backfills (`1,000–5,000` rows/tx) with progress logging and lock timeout (`SET lock_timeout = '2s'`).
3. **Switch reads & validate:** Add `NOT VALID` constraints followed by `VALIDATE CONSTRAINT` (non-blocking); switch reads to new column.
4. **Contract (next release):** Stop writing legacy column, verify zero live queries, then drop old column in a separate migration.

## 4. Connection Pooling, Reliability & Capacity

- **Pooling:** Terminate app connections through PgBouncer (transaction mode) or bounded pool sizes (`max_conns = (cpu_cores * 2) + effective_spindles`); set `statement_timeout` and `idle_in_transaction_session_timeout`.
- **Backups & RPO/RTO:** Enable automated WAL archiving / point-in-time recovery (PITR) and verify restore drills; define explicit numeric RPO/RTO targets.
- **Partitioning threshold:** Introduce range/time partitioning only when a single table exceeds `~50–100 GB` or retention drops require instant `DROP PARTITION` instead of `DELETE`.

## Stop & Escalation Conditions

- **Destructive migration or data loss risk:** If a requested change drops columns/tables with active readers or rewrites tables without an expand-contract plan, STOP (`BLOCKED`) and escalate via `inbox_send(kind="escalation")`.
- **Missing scale/retention/compliance targets:** If RPO/RTO, encryption-at-rest, or PII retention/deletion rules are undefined, mark `NEEDS_CONTEXT` and ask via `inbox_send(kind="question")`.
- **3-strike rule:** After 3 failed migration or query-plan tuning attempts, STOP and seal `EXPLAIN` outputs in `EvidenceStore`.
