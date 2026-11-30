# Validator Rubric — Stage 04: Delivery Planning & G2 Approval Bundle

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `04-planning` (and `04-planning.approve`) | **Artifact:** `plan.json` | **Gate:** `G2`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `plan_artifact_schema` | `plan.json` exists, valid JSON, `stage_id == "04-planning"`, populated `milestones[]`, `tasks[]`, `risks[]`, `budget_forecast`, and `evidence_refs[]`. | `CRITICAL` |
| `plan_requirement_coverage` | Every `must` and `should` requirement from `02-requirements` maps to at least one WBS task; zero `wont_have` items smuggled into active tasks. | `HIGH` |
| `plan_dag_acyclic` | Task `depends_on[]` graph references only valid task IDs and contains ZERO cycles; critical path is logically ordered. | `CRITICAL` |
| `plan_task_specificity` | Every task specifies `owner_role`, bounded duration, `writable_paths[]`, and a concrete Definition of Done (no vague "implement X" tasks). | `HIGH` |
| `plan_risk_mitigations` | Top 3 risks carry probability, impact, observable `trigger`, and concrete `mitigation` action (reject generic "monitor" entries). | `HIGH` |
| `plan_g2_bundle_integrity` | For `04-planning.approve`: all 6 upstream artifacts (`03`, `04`, `06`, `12.initial`, `13.initial`, `14.initial`) are sealed with matching SHA-256 digests, 0 unresolved `CRITICAL` findings, 0 open blocking `DecisionQueueStore` items, and NO self-approval of `G2`. | `CRITICAL` |
| `plan_brownfield_scope` | On adopted runs, WBS contains zero tasks rebuilding already-shipped baseline functionality and includes brownfield regression risks. | `HIGH` |

## Automatic Fail Triggers

- Cyclic dependency graph or dangling `depends_on` task ID -> `CRITICAL` (`block`).
- Missing any `must` requirement in WBS -> `HIGH` (`retry_builder`).
- `04-planning.approve` attempting to bundle unsealed/missing assurance receipts or self-approving `G2` -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; DAG verified acyclic; G2 bundle digests verified when approving.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
