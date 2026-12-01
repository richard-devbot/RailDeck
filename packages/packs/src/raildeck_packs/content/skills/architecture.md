---
id: architecture
kind: skill
version: "2.1.0"
name: architecture
stage_ids: [06-architecture]
roles: [builder, validator]
visibility: all
stack_tags: ["*"]
routing_tier: daily
output_schema: system_design.json
token_budget: 1200
license: MIT
collection: architecture-design
description: "Use PROACTIVELY when making system architecture decisions, selecting between monolith vs services, evaluating data/domain patterns, or authoring ADRs with explicit trade-offs and reversal triggers."
---

# Architectural Decision-Making & Pattern Selection

## Mission & Activation
- Use during system design (`06-architecture`) to gather scale/team/timeline constraints, pick the simplest fitting architectural style, and document every decision in a verifiable ADR with concrete reversal triggers.
- Never default to microservices, event sourcing, or extra abstraction layers without proving the scale, team topology, or compliance constraint that requires them.
- Seal architectural diagrams and ADRs in `EvidenceStore` via `store_evidence`.

## 1. Context Discovery (Answer Before Designing)

| Dimension | Questions That Gate Complexity |
|---|---|
| **Scale** | Expected active users (`10`, `1K`, `100K`, `1M+`), data volume (`MB`/`GB`/`TB`), peak RPS, p95 latency SLA |
| **Team** | Solo vs small team (`2–5`) vs multi-team org; stack fluency; on-call rotation |
| **Timeline** | MVP validation vs long-lived platform; acceptable rework vs time-to-market |
| **Domain** | Simple CRUD vs complex invariants/state machines; real-time vs batch; regulated data (HIPAA/PCI/SOC2) |
| **Constraints** | Monthly cloud budget ceiling, existing legacy systems, required vendor/region lock-in |

## 2. Architecture Style & Pattern Selection

### System Topology Matrix
| Archetype | Default Topology | Data Layer | Upgrade Trigger (Reversal Threshold) |
|---|---|---|---|
| **MVP / Solo (`< 5K` users)** | Modular monolith | Single Postgres + direct ORM | Team `> 5` engineers OR single hot module exceeds vertical DB scale |
| **Growth SaaS (`5K–100K`)** | Modular monolith + async worker queue | Postgres + Redis cache/queue | Independent deploy cadence or isolated compliance boundary needed |
| **Enterprise / Multi-Team** | Bounded-context services + API gateway | Database-per-service + event outbox | Only split along stable domain seams with clear data ownership |

### Code-Level Pattern Selection
| Pattern | Use When | Avoid When |
|---|---|---|
| **Active Record / Direct ORM** | Straightforward CRUD, fast iteration | Complex cross-aggregate invariants |
| **Repository + Unit of Work** | Complex queries, multiple data sources, strict domain testability | Thin CRUD apps with one DB |
| **Hexagonal / Clean Architecture** | Long-lived core domain with swappable adapters (payments, LLMs, queues) | Short-lived scripts or prototypes |
| **Transactional Outbox / CQRS** | Reliable async side effects or divergent read/write scaling profiles | Low-volume systems where one relational query suffices |

## 3. Mandatory ADR Structure (With Numeric Reversal Triggers)

```markdown
## ADR-NNN: [Decision Title]
- **Status:** Proposed | Accepted | Superseded
- **Context:** [Problem, scale numbers, team/budget constraints]
- **Options Considered:**
  | Option | Pros | Cons | Complexity | Valid When |
  |---|---|---|---|---|
  | A (Chosen) | ... | ... | Low | ... |
  | B (Rejected) | ... | ... | High | ... |
- **Decision & Rationale:** [Tied directly to constraints]
- **Trade-offs Accepted:** [Explicit limitations accepted today]
- **Reversal Trigger:** [Numeric threshold: e.g., "Split billing service when p95 > 400ms at > 500 RPS or team > 8 devs"]
```

## Stop & Escalation Conditions

- **Conflicting NFRs:** If latency, consistency, cost, and compliance constraints cannot all be satisfied simultaneously, STOP (`NEEDS_CONTEXT`) and present 2–3 quantified trade-off options via `inbox_send(kind="question")`.
- **Missing security/compliance boundary:** If data classification or regulated-tenant isolation rules are unspecified, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed design iterations without resolving a core architectural bottleneck, STOP and escalate with sealed diagram/benchmark evidence.
