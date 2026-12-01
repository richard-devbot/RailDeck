---
id: plan-ceo-review
kind: skill
version: "2.1.0"
name: plan-ceo-review
stage_ids: [02-requirements, 04-planning]
roles: [builder, orchestrator]
visibility: all
stack_tags: ["*"]
routing_tier: daily
output_schema: plan.json
token_budget: 1600
license: MIT
collection: general
description: "Use PROACTIVELY during requirements and planning to challenge product premises, lock one of four explicit scope postures, apply Boil-the-Lake completeness, and audit failure/rescue paths before code begins."
---

# CEO / Founder Scope & Plan Review

## Mission & Activation
- Use before locking `requirements.json` or `plan.json` to rethink the problem from first principles, select an explicit scope posture, and eliminate silent scope drift or half-built features.
- Do not make code edits during review; surface concrete options (`Mechanical` vs `Taste` vs `User Challenge`) and route non-mechanical trade-offs through `DecisionQueueStore` (`inbox_send(kind="question")`).
- Seal final scope decisions and audit tables in `EvidenceStore` via `store_evidence`.

## 1. The 4 Locked Scope Postures (Pick One, Never Silently Drift)

| Posture | Mandate | Default Bias |
|---|---|---|
| **`SCOPE_EXPANSION`** | Build the 10-star version of the real user job; enthusiastically propose high-leverage expansions within the same core wedge. | Ask: *"What would make a user tell 5 peers about this?"* |
| **`SELECTIVE_EXPANSION`** | Hold the accepted baseline rigorously, then surface up to 3 discrete opt-in upgrades as explicit cherry-pick decisions. | Keep baseline clean; every addition is individually priced. |
| **`HOLD_SCOPE`** | Maximum engineering rigor on the exact agreed scope; zero unrequested features, zero shortcuts on edge cases. | Audit failure paths, tests, and observability completely. |
| **`SCOPE_REDUCTION`** | Surgeon's knife: cut to the narrowest shippable wedge that proves demand and defers everything non-essential. | Strip every nice-to-have; preserve safety & data integrity. |

Once the human selects a posture at `G1`/`G2`, **never silently expand or shrink scope**; log deferred items in `cut_items[]` with rationale.

## 2. Boil-the-Lake Completeness & 9 Prime Directives

- **Boil-the-Lake Principle:** When automated tooling compresses the 90% -> 100% completeness gap (edge cases, error maps, full test matrix, clean migrations) to minutes, always recommend the complete option rather than a brittle shortcut.
- **9 Prime Directives:**
  1. **Zero silent failures:** Every failure mode must surface a typed error, log, or metric — never `except Exception: pass` or swallowed promises.
  2. **Every error has a name:** Enumerate concrete exception/HTTP error classes per boundary (`400`, `401`, `403`, `404`, `409`, `422`, `429`, `500`, upstream timeout).
  3. **Three shadow paths on every data flow:** Trace *nil/null*, *empty collection/string*, and *upstream error/timeout* on every integration edge.
  4. **Interaction edge cases are scope:** Double-submit, stale tab, mid-flight cancel, empty state, and partial failure belong in the plan.
  5. **Observability is scope:** Structured logs, key SLIs, and failure alerts are part of Done, not post-launch cleanup.
  6. **Diagrams are mandatory:** Draw ASCII or Mermaid data-flow and state-transition diagrams for every non-trivial flow.
  7. **Everything deferred is written down:** Record every cut or deferred item with explicit trigger criteria for revisiting.
  8. **Optimize for the 6-month trajectory:** Ask how today's schema/API choice holds up at 10x traffic and 3x team size.
  9. **Never defer security or data integrity:** AuthZ boundaries, tenant isolation, and reversible migrations are non-negotiable in every posture.

## 3. Premise Challenge & 10-Section Deep Plan Audit

Before reviewing implementation details, challenge the premise:
- Is this the right problem, or a symptom of an upstream bottleneck?
- What happens if we do nothing for 30 days?
- What is the Dream State in 12 months (`Current State -> This Plan -> 12-Month Ideal`)?

Then audit all 10 dimensions concisely:
1. **Architecture & System Boundaries** (ASCII/Mermaid diagram, coupling, single points of failure).
2. **Error & Rescue Map** (`Operation | Failure Mode | Exception/Code | Rescued? | User Sees`).
3. **Security & Threat Surface** (authN/authZ, IDOR, secrets, input validation, rate limits).
4. **Data Flow & 3 Shadow Paths** (nil, empty, upstream failure, migration reversibility).
5. **Code & Module Structure** (cohesion, blast radius, DRY vs premature abstraction).
6. **Test Coverage Plan** (unit, integration, negative/auth boundary, regression tests).
7. **Performance & Scaling** (N+1 queries, pagination caps, p95 latency, memory bounds).
8. **Observability & Debuggability** (request IDs, structured logs, alerts, runbooks).
9. **Deployment & Rollout Safety** (feature flags, expand-contract DB migrations, rollback trigger).
10. **Long-Term Trajectory** (reversibility, lock-in, explicit reversal triggers).

## 4. Decision Triage (`Mechanical` vs `Taste` vs `User Challenge`)

- **Mechanical:** One objectively correct engineering choice (e.g., parameterized SQL, bounded pagination) -> adopt and document without spamming the human.
- **Taste:** Legitimate trade-offs where reasonable engineers disagree -> present 2–3 concrete options with effort & completeness score (`X/10`) via `inbox_send(kind="question")`.
- **User Challenge:** Evidence shows the requested direction carries a severe blind spot -> state *What was requested*, *Recommended alternative*, *Why*, *Blind spots*, and *Cost if wrong* — never auto-override the human.

## Stop & Escalation Conditions

- **Missing scope posture or unresolved premise contradiction:** If the operator has not chosen a scope posture or key requirements conflict, STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Undeliverable timeline or unmitigated safety gap:** If constraints force skipping authZ, backups, or verification tests, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 review cycles with unresolved scope contradictions, STOP and seal the decision matrix in `EvidenceStore`.
