---
id: mermaid-diagrams
kind: skill
version: "2.1.0"
name: mermaid-diagrams
stage_ids: [03-documentation, 06-architecture]
roles: [builder, validator]
visibility: all
stack_tags: ["*"]
routing_tier: library
output_schema: documentation.json
token_budget: 1000
license: MIT
collection: documentation-writing
description: "Use PROACTIVELY when authoring valid, syntax-safe Mermaid diagrams (flowcharts, sequence diagrams, ERDs, state machines, class diagrams, and C4 views) inside HLD and architecture documentation."
---

# Mermaid Architecture & Technical Diagrams

## Mission & Activation
- Use when documenting system architecture, API request flows, database schemas, or state transitions in `HLD.md`, ADRs, or technical docs using Mermaid fenced blocks.
- Quote all labels containing parentheses, brackets, colons, or punctuation; verify every component/table name matches the actual codebase and `system_design.json` (stale diagrams are worse than no diagrams).
- Seal diagram validation outputs and doc diffs in `EvidenceStore` via `store_evidence`.

## 1. Diagram Selection Guide

| Need | Diagram Type | Mermaid Header |
|---|---|---|
| Service topology, C4 Context/Container, decision flows | Flowchart | `flowchart LR` or `flowchart TD` |
| API auth, webhook, or microservice call order | Sequence | `sequenceDiagram` |
| Relational database tables & foreign keys | ERD | `erDiagram` |
| Order/job/gate lifecycle transitions | State | `stateDiagram-v2` |
| Domain models, interfaces & inheritance | Class | `classDiagram` |

## 2. Syntax-Safe Reference Templates

### Flowchart / Architecture Topology
```mermaid
flowchart LR
    Client["Web Client (SPA)"] -->|"HTTPS / JWT"| GW["API Gateway"]
    GW --> API["App Service"]
    API -->|"SQL (TLS)"| DB[("PostgreSQL")]
    API -->|"Enqueue"| Q[["Redis Queue"]]
    Q --> Worker["Async Worker"]
```

### Sequence Diagram (Auth & Error Branches)
```mermaid
sequenceDiagram
    actor User
    participant API as Order API
    participant DB as PostgreSQL
    User->>API: POST /api/v1/orders (Idempotency-Key)
    alt Key already processed
        API-->>User: 200 OK (cached order)
    else New request
        API->>DB: INSERT order + outbox event (TX)
        DB-->>API: COMMIT
        API-->>User: 201 Created
    end
```

### Entity-Relationship Diagram (ERD)
```mermaid
erDiagram
    TENANT ||--o{ USER : owns
    USER ||--o{ ORDER : places
    ORDER ||--|{ ORDER_ITEM : contains
    USER {
        uuid id PK
        uuid tenant_id FK
        string email UK
        timestamp created_at
    }
```

### State & Class Diagrams
- **State (`stateDiagram-v2`):** `[*] --> PENDING`, `PENDING --> ACTIVE : approve`, `ACTIVE --> FAILED : timeout`, `FAILED --> [*]`.
- **Class (`classDiagram`):** `--|>` inheritance, `..|>` implementation, `*--` composition, `o--` aggregation, `-->` association.

## 3. Syntax Pitfalls to Prevent

- Always quote labels with special characters: `node["Auth Service (OAuth2)"]` instead of `node[Auth Service (OAuth2)]`.
- Avoid HTML tags (`<br>`, `<b>`) inside labels when rendering across strict Markdown viewers; use concise text.
- Never use spaces or hyphens in node IDs (`api_gw`, not `api gw` or `end` — `end` is a reserved keyword in flowcharts!).
- Keep each diagram focused (`<= 15` nodes); split mega-diagrams into Context + per-subsystem Container views.

## Stop & Escalation Conditions

- **Code-vs-doc contradiction:** If service names, datastores, or API flows in existing docs conflict with source code, STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")` before publishing conflicting diagrams.
- **Unverified diagram syntax:** If a Mermaid CLI/lint check fails on 3 consecutive edits, STOP (`BLOCKED`) and seal exact parser errors in `EvidenceStore`.
