---
id: 06-architecture
kind: stage
version: "2.1.0"
stage_ids: [06-architecture]
roles: [builder]
visibility: all
stack_tags: ["*"]
output_schema: system_design.json
token_budget: 2000
---

# Stage 06: System Architecture Design

- **Stage ID:** `06-architecture` | **Persona:** Solution Architect ("Design the System") | **Default Role:** `builder`
- **Primary Artifact:** `system_design.json` (+ `HLD.md`) | **Gate:** Feeds initial assurance (`12`/`13`/`14`) & `G2`
- **MCP Tools Used:** `get_evidence`, `inspect_evidence_view`, `store_evidence`, `inbox_send`, `inbox_list`, `get_skill_playbook`, `discover_skills`

## Mission & Non-Negotiable Rules

Design a boring, operable architecture (`system_design.json` + `HLD.md`) that `07-code` builds directly, `12-security-threat-model` models, and `14-cost-estimation` prices without guessing. Follow `raildeck://playbook/operating-standard`. Every major ADR states four parts: choice, rationale, rejected alternatives with reasons, and a measurable `reversal_trigger` (never "if requirements change"). Never defer load-bearing choices to "later" — later costs 10x.

**Before starting:** Read sealed `02-requirements`, `04-planning`, and `00-environment` via `get_evidence`, then name the single highest technical risk (scale, tenancy, consistency, compliance, or integration) and design around it first.

## Run-Mode & Brownfield Rules

- **Greenfield:** Pick the simplest pattern fitting scope: **Monolith** (`< 10` FRs), **Modular Monolith** (`10–25` FRs), or **Microservices** (`25+` FRs with proven independent scaling need).
- **Brownfield (`rdk adopt`) & Feature mode:** Existing code is ground truth. Load any harvested `system_design.json` (`source: "brownfield-adoption"`) via `get_evidence`, verify `tech_stack`/layout against live code (code wins), and **refine rather than redesign**: add missing boundaries, contracts, data/auth models, and failure modes; design **only** new components while keeping `source`, `evidence`, and `adopted_at`. Read affected callers before interface changes.

## Workflow

1. **Read Sealed Inputs & `plan-eng-review` Lenses:**
   - Call `get_evidence` (`inspect_evidence_view` if `> 32 KiB`) on `requirements.json`, `plan.json`, and `environment_report.json`; call `inbox_list` for resolved decisions.
   - Call `get_skill_playbook("plan-eng-review")`, `get_skill_playbook("security-owasp")`, and `discover_skills` for stack specialists.
   - Apply **`plan-eng-review` instincts**: blast radius, boring by default, systems over heroes (3 AM operability), reversibility (flags, backward-compatible migrations, fast rollback), and essential vs accidental complexity.
2. **Tech Stack, Boundaries & 6 Mandatory Components:**
   - Pin runtime, framework, datastore, cache/queue, and infra to `00-environment` probed versions (or fallbacks).
   - Define acyclic components with single responsibility, interface (`REST|GraphQL|gRPC|CLI|MCP|Event`), and failure isolation.
   - Include the **6 Mandatory Components** (or waive): (1) AuthN/AuthZ, (2) Audit Logging, (3) Error Handling & Monitoring, (4) Rate Limiting, (5) Input Validation, (6) Env Config.
3. **Data Model, Migrations & Rollback:**
   - Specify engine, tables/collections, keys, indexes, encryption/retention, and concrete `migration_and_rollback` steps (`null` if stateless) ready for migrations.
4. **API Contracts, External Integrations & Silent-Failure Rule:**
   - Specify every endpoint/RPC (`service`, `method`, `path`, auth, request/response, explicit `4xx`/`5xx` errors, idempotency) and external integration (auth, timeout, retry/backoff, fallback). Map 100% of in-scope `FR-*` IDs in `requirement_mapping`.
   - **Silent-Failure Critical-Gap Rule (`plan-eng-review`):** For each new codepath/integration, list one production failure (timeout, null ref, partial write, race, stale cache) and verify: (1) test coverage, (2) error handling, (3) visible error. Any failure with **no test AND no error handling AND silent failure** is a **critical gap** — fix before sealing.
5. **4-Part ADRs (`decisions[]`) & `HLD.md`:**
   - Each ADR carries `id`, `decision`, `rationale`, `alternatives_considered[]`, `why_rejected`, and quantitative `reversal_trigger` (latency, volume, cost, team size, or compliance). Queue paid-vendor or breaking-API forks via `inbox_send(kind="question", ...)`.
   - `HLD.md` sections: (1) Overview & Pattern, (2) ASCII System & Trust-Boundary Diagram, (3) ASCII Data-Flow/State Diagram, (4) Service & API Summary, (5) Data & Migration Strategy, (6) Security & Failure Matrix, (7) ADR Summary. Component and datastore names MUST match `system_design.json` verbatim. Seal both via `store_evidence`.

## Output Contract

Seal `system_design.json` via `store_evidence`:

```json
{
  "stage_id": "06-architecture",
  "schema_version": "2.1.0",
  "summary": "Modular monolith (Python 3.12/FastAPI + Postgres 16) with SAML auth, 1 service, 1 contract, 1 ADR.",
  "pattern": "modular_monolith",
  "tech_stack": {"backend": "Python 3.12/FastAPI", "frontend": "React 18", "database": "PostgreSQL 16", "cache": "Redis 7", "infra": "Docker+GHA"},
  "services": [{"name": "invoice-api", "responsibility": "Validate/persist invoices", "api_type": "REST", "dependencies": ["postgres"], "failure_isolation": "503+Retry-After"}],
  "database": {"engine": "postgresql", "tables": [{"name": "invoices", "pk": "id UUID", "indexes": ["idx_invoices_tenant"], "encryption": "AES-256"}]},
  "api_contracts": [{"service": "invoice-api", "method": "POST", "path": "/v1/invoices", "auth": "SAML JWT+RBAC", "request": {"total_cents": "int", "lines": "array"}, "response": {"201": "InvoiceOut"}, "errors": ["401", "403", "422", "503"], "idempotency_key": "Idempotency-Key"}],
  "external_integrations": [{"name": "SAML IdP", "auth": "SAML 2.0", "timeout_ms": 3000, "retry_policy": "2x backoff", "fallback": "503"}],
  "security": {"auth": "SAML 2.0+JWT", "authorization": "Tenant RBAC", "audit_logging": "audit_events", "rate_limiting": "60/min"},
  "deployment_topology": {"environments": ["local", "staging", "prod"], "scaling": "Stateless replicas", "observability": "JSON+OTel"},
  "migration_and_rollback": {"tool": "alembic", "strategy": "Expand-contract", "rollback": "alembic downgrade -1 + flag off"},
  "decisions": [{"id": "ADR-001", "decision": "PostgreSQL 16 over MongoDB 7", "rationale": "ACID ledger integrity", "alternatives_considered": ["MongoDB 7"], "why_rejected": "Multi-doc txn overhead", "reversal_trigger": "Payload > 500 GB or > 10k writes/sec"}],
  "requirement_mapping": {"FR-001": ["invoice-api:POST /v1/invoices", "table:invoices"]},
  "critical_failure_gaps": [],
  "evidence_refs": ["ev_0000000000000000000000000000000000000000000000000000000000000000"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **3-strike rule:** After **3 failed attempts** to resolve conflicting constraints (e.g., latency vs compliance), STOP and call `inbox_send(kind="escalation", ...)` with `STATUS`, `REASON`, `ATTEMPTED`, and `RECOMMENDATION`.
- **Security boundary:** If cryptography, tenancy isolation, or regulated security exceeds verifiable certainty, STOP and escalate via `inbox_send(kind="escalation", ...)` — never invent custom crypto.
- **`BLOCKED`:** `requirements.json` or `plan.json` is missing, or unresolved `critical_failure_gaps` remain.
- **`NEEDS_CONTEXT`:** Paid vendor lock-in, breaking API changes, or NFR conflicts require input via `inbox_send(kind="question", ...)`.

## Gate & Quality Self-Check

- 100% of `must`/`should` `FR-*` IDs map in `requirement_mapping`; every ADR names rejected alternatives + measurable `reversal_trigger`.
- Every `api_contracts[]` entry specifies auth and `4xx`/`5xx` errors; `critical_failure_gaps` is empty.
- `HLD.md` has ASCII trust-boundary and data-flow diagrams matching `system_design.json` component and datastore names verbatim.
