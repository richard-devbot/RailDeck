# Validator Rubric — Stage 10: Handoff Summary & Defect Analysis

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `10-summary` | **Artifact:** `summary.json` + `PROJECT_SUMMARY.md` | **Gate:** Feeds `11-feedback-loop` (`G4`)

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `sum_artifact_schema` | `summary.json` and `PROJECT_SUMMARY.md` exist, valid JSON, `stage_id == "10-summary"`, populated `built`, `architecture_decisions[]`, `open_risks[]`, `defect_analysis`, `next_steps[]`, `evidence_refs[]`. | `CRITICAL` |
| `sum_commands_accurate` | "How to run locally", test, deploy, and rollback commands in `PROJECT_SUMMARY.md` match actual verified commands from `07-code`, `08-testing`, and `09-deployment` (no stale or invented commands). | `HIGH` |
| `sum_adr_fidelity` | Key architecture decisions and reversal triggers from `06-architecture` are accurately summarized without contradicting `system_design.json`. | `HIGH` |
| `sum_defect_grounding` | Every entry in `defect_analysis.defects[]` traces to a real validation/retry/guardrail event; zero fabricated defects and zero omitted `FAIL`/`BLOCKED` run events. | `HIGH` |
| `sum_honest_nulls_and_scope` | Every metric carries `"scope": "project"` or `"scope": "process"`, and every unavailable metric is `null` with an explicit `"reason"` (zero fabricated cost/token numbers). | `HIGH` |
| `sum_unfixed_risks_surfaced` | Any defect with `fixed_at == null` AND any missing upstream contract or unexecuted brownfield baseline test appears explicitly in `open_risks[]`. | `HIGH` |
| `sum_brownfield_split` | On adopted/feature runs, `PROJECT_SUMMARY.md` clearly distinguishes adopted baseline from work built in this run. | `MEDIUM` |

## Automatic Fail Triggers

- Fabricated defect counts, fabricated cost/token metrics, or silently omitted run failures -> `HIGH` (`retry_builder`).
- Missing `PROJECT_SUMMARY.md` or invalid `summary.json` -> `CRITICAL` (`block`).
- Hiding unfixed defects or missing upstream contracts from `open_risks[]` -> `HIGH` (`retry_builder`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; event-to-defect audit matches run ledger.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
