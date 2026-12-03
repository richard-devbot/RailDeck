---
id: jira-backlog-slicing
kind: skill
version: "2.2.0"
name: jira-backlog-slicing
practice: product-delivery
status: approved
role_class: planner
stage_ids: [04-planning, 05-jira]
roles: [orchestrator, builder]
visibility: all
stack_tags: ["*"]
not_for: [production-deploy, security-audit, performance-profiling]
routing_tier: library
output_schema: jira_plan.json
token_budget: 1100
license: MIT
description: "Use when slicing epics into vertical, INVEST-compliant Jira stories, technical subtasks, acceptance checklists, and release dependency links."
---

# Skill: Jira Backlog Slicing & Delivery

## Mission & Activation
- Decompose approved requirements into vertical, independently shippable Jira stories and bounded engineering subtasks.
- Enforce INVEST discipline: each slice declares `REQ-*` links, `allowed_paths` scope hints, acceptance checks, and explicit dependencies.
- Seal the structured backlog export via `store_evidence` before execution handoff.

## 1. Vertical Slicing Rules
- Slice by **end-to-end user capability or contract boundary**, never by horizontal silos (`"build all DB tables"` + `"build all UI later"`).
- Cap each story to 1–3 engineering days; split any item touching > 2 services or mixing schema migration with behavioral rewrites.

## 2. Standard Ticket Template
| Field | Required Content |
|---|---|
| **Summary** | Verb-first outcome (`Add idempotency key to billing webhook`) |
| **Traceability** | Parent Epic ID + `REQ-*` IDs + ADR link |
| **Scope & Non-Goals** | Target modules/services + explicit out-of-scope exclusions |
| **Acceptance Criteria** | Numbered Given/When/Then checks + negative error cases |
| **Verification** | Required unit/contract/E2E tests + security/compliance gate tags |
| **Dependencies** | `blocks` / `is blocked by` ticket IDs |

## 3. Sprint & Release Hygiene
- Tag operational risks (migration, feature flag, rollback step) on every ticket touching live traffic.
- Reject vague tickets (`"improve performance"`, `"clean up API"`) lacking measurable done criteria.

## Stop & Escalation Conditions
- **Unapproved PRD or missing `REQ-*` baseline:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Circular dependency across epics or unbounded scope:** Mark `BLOCKED` and request architecture arbitration via `DecisionQueueStore`.
- **3-strike rule:** After 3 slicing revisions still failing INVEST checks, STOP and seal the draft backlog via `store_evidence`.
