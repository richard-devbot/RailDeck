---
id: adr-and-system-diagrams
kind: skill
version: "2.2.0"
name: adr-and-system-diagrams
practice: architecture-design
status: approved
role_class: planner
stage_ids: [03-documentation, 04-planning, 06-architecture]
roles: [orchestrator, builder, validator]
visibility: all
stack_tags: ["*"]
not_for: [hotfix-patching, fuzz-testing, billing-audit]
routing_tier: daily
output_schema: system_design.json
token_budget: 1100
license: MIT
description: "Use when authoring Architecture Decision Records (ADRs) with rejected alternatives and clean Mermaid C4, sequence, state, or ER diagrams."
---

# Skill: ADRs & System Architecture Diagrams

## Mission & Activation
- Author crisp Architecture Decision Records (ADRs) capturing context, decision drivers, options compared, trade-offs, and rollback/revisit triggers.
- Produce valid, syntax-clean Mermaid diagrams (`flowchart`, `sequenceDiagram`, `stateDiagram-v2`, `erDiagram`) showing trust boundaries and failure paths.
- Seal final ADR files and diagram diffs via `store_evidence`.

## 1. Canonical ADR Structure
Keep each ADR focused on one architectural decision (`docs/adr/NNNN-short-title.md`):
1. **Status & Date:** `Proposed | Accepted | Superseded by ADR-XXXX`
2. **Context & Drivers:** Concrete technical/business constraints and scale numbers.
3. **Options Considered:** Minimum 2 realistic alternatives with pros, cons, cost, and operational burden.
4. **Decision:** Exact choice, scope boundary, and affected services/modules.
5. **Consequences & Revisit Trigger:** Accepted debt, security/compliance impact, and explicit metric that forces re-evaluation.

## 2. Mermaid Diagram Rules
| Diagram Need | Mermaid Type | Quality Rule |
|---|---|---|
| **Component / C4 topology** | `flowchart LR` / `TD` | Quote labels with parens/brackets; group trust zones in `subgraph` |
| **Request / auth handshake** | `sequenceDiagram` | Include timeout, error (`alt`), and async boundary arrows |
| **Lifecycle / gate machine** | `stateDiagram-v2` | Show terminal states and explicit rejection/rollback edges |
| **Schema / entity model** | `erDiagram` | Mark primary/foreign keys and cardinality (`||--o{`) |

- Keep every diagram <= 18 nodes; split complex systems into Context (L1) and Container (L2) views so engineers read them in under 10 seconds.

## Stop & Escalation Conditions
- **Missing trade-off criteria or unconfirmed constraints:** STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Single-option rubber-stamp ADR lacking alternatives or security boundary:** Mark `BLOCKED` until alternatives are evaluated.
- **3-strike rule:** After 3 diagram syntax or review failures, STOP and seal artifacts via `store_evidence`.
