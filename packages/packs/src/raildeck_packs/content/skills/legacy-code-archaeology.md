---
id: legacy-code-archaeology
kind: skill
version: "2.2.0"
name: legacy-code-archaeology
practice: app-engineering
status: approved
role_class: reviewer
stage_ids: [00-environment, 06-architecture, 07-code]
roles: [orchestrator, builder, validator]
visibility: all
stack_tags: [java, python, typescript, go, sql]
not_for: [greenfield-init, direct-code-mutation, prod-deploy]
routing_tier: daily
output_schema: system_design.json
token_budget: 1100
license: MIT
description: "Use in read-only mode to map legacy routes, callers, database tables, auth filters, hidden side effects, and dead code before any brownfield or migration change."
---

# Skill: Legacy Code Archaeology (Read-Only)

## Mission & Activation
- Conduct strictly read-only forensic archaeology of brownfield and legacy repositories before any refactor or migration plan is drafted.
- Harvest verified routes, entrypoints, caller graphs, DB tables, config/env keys, and auth filters with exact `file:line` citations.
- Seal the ground-truth inventory via `store_evidence` to prevent hidden caller breakage.

## 1. Read-Only Discovery Checklist
Never assume architecture diagrams or old READMEs match runtime reality; inspect source code and deployment manifests directly:
1. **Entrypoints & Routes:** Enumerate HTTP routes, RPC endpoints, CLI commands, scheduled cron/batch jobs, and queue consumers (`file:line`).
2. **Data & Side-Effect Map:** Identify every table read/written, external HTTP/SOAP client, filesystem path, cache key prefix, and global mutable singleton.
3. **Security & Session Seams:** Locate auth middleware, CSRF/CORS rules, session cookie formats, and tenant-scoping predicates.
4. **Dead Code & Coupling:** Flag unused modules, circular imports, reflection/dynamic dispatch targets, and tightly coupled shared libraries.

## 2. Ground-Truth Deliverable Table
| Artifact | Required Evidence |
|---|---|
| **Caller Graph** | Upstream consumers -> entrypoint -> service -> DB/external call (`file:line`) |
| **Hidden Invariants** | Implicit header contracts, ordering assumptions, magic status codes |
| **Test Coverage Baseline** | Existing automated tests vs untested critical seams |
| **Safe Seams** | Candidate boundaries for `raildeck://skill/holdout-contract-testing` |

## Stop & Escalation Conditions
- **Generated/obfuscated artifacts or missing external service source:** STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Undocumented dynamic code execution or unowned production table discovered:** Flag risk in `DecisionQueueStore` before planning proceeds.
- **3-strike rule:** After 3 inconclusive trace attempts on a dynamic dispatch path, STOP (`UNAVAILABLE`) and seal partial call graphs via `store_evidence`.
