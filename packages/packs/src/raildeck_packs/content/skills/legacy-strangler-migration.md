---
id: legacy-strangler-migration
kind: skill
version: "2.2.0"
name: legacy-strangler-migration
practice: architecture-design
status: approved
role_class: planner
stage_ids: [04-planning, 06-architecture, 07-code]
roles: [orchestrator, builder, validator]
visibility: all
stack_tags: [java, python, sql, rest, docker]
not_for: [greenfield-prototype, ui-theming, marketing-docs]
routing_tier: daily
output_schema: system_design.json
token_budget: 1100
license: MIT
description: "Use when planning incremental Strangler-Fig legacy migrations with seam identification, characterization locks, dual-write parity, traffic shifting, and instant rollback."
---

# Skill: Legacy Strangler-Fig Migration

## Mission & Activation
- Decompose high-risk legacy monoliths (Java/Struts, Django, COBOL/mainframe wrappers, custom edge configs) into incremental Strangler-Fig slices with zero big-bang rewrites.
- Enforce strict 4-phase order: Read-Only Archaeology -> Characterization Test Lock -> Flagged Shadow/Canary Cutover -> Legacy Decommission.
- Seal baseline caller maps, parity diffs, and rollback runbooks via `store_evidence`.

## 1. Four-Phase Strangler-Fig Protocol
1. **Seam & Archaeology (`raildeck://skill/legacy-code-archaeology`):** Map inbound routes, shared tables, batch jobs, session cookies, and hidden side effects before editing code.
2. **Characterization Lock (`raildeck://skill/holdout-contract-testing`):** Lock blackbox regression tests against current legacy responses (status codes, wire formats, headers, DB mutations) and verify `#483` baseline pass.
3. **Incremental Cutover Behind Routing Facade:** Place an edge proxy or feature flag (`migration.<slice>.mode = legacy|shadow|canary|modern`) in front of one vertical seam at a time.
4. **Data & Schema Transition (Expand-Contract):**

| Step | Database Action | Rollback Safety |
|---|---|---|
| **1. Expand** | Add new columns/tables + dual-write trigger or outbox | Instant toggle back to legacy |
| **2. Backfill & Verify** | Idempotent chunked backfill + row-checksum parity audit | Zero downtime |
| **3. Shadow / Canary** | Mirror read traffic, diff payloads, shift 1% -> 10% -> 50% -> 100% | Instant flag revert |
| **4. Contract** | Remove legacy route & drop dead columns after soak window | Separate approved PR |

## 2. Hard Migration Invariants
- Never combine destructive schema drops with behavioral controller rewrites in one PR.
- Keep rollback time under 5 minutes until the post-cutover soak SLA passes with zero parity drift.

## Stop & Escalation Conditions
- **Undocumented downstream caller, batch job, or shared DB writer:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Missing baseline characterization tests or parity diff > 0 on critical fields:** Mark `BLOCKED` in `DecisionQueueStore` — never cut over blind.
- **3-strike rule:** After 3 consecutive parity failures on a seam, STOP and seal diff transcripts via `store_evidence`.
