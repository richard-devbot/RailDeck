# Validator Rubric — Stage 05: Work Item & Ticket Mapping

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `05-jira` | **Artifact:** `jira_tickets.json` | **Gate:** Post-`G2`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `jira_artifact_schema` | `jira_tickets.json` exists, valid JSON, `stage_id == "05-jira"`, valid `summary` counts matching actual `epics[]` -> `user_stories[]` -> `tasks[]` hierarchy. | `CRITICAL` |
| `jira_fr_coverage` | 100% of in-scope `FR-*` requirements from `02-requirements` are linked by at least one User Story (`linked_requirements[]`); zero dangling requirement IDs. | `HIGH` |
| `jira_acceptance_criteria` | Every User Story has `>= 3` concrete `GIVEN / WHEN / THEN` acceptance criteria that are independently testable (no vague "works correctly" lines). | `HIGH` |
| `jira_sizing_and_capacity` | Every story uses Fibonacci points (`1,2,3,5,8,13`, none `> 13`), is assigned to a sprint, respects dependency order (blockers scheduled before dependents), and never overloads a developer (`<= 15` pts/dev/sprint). | `HIGH` |
| `jira_task_ownership` | Every technical task has a single `assignee_role`, bounded `estimated_hours`, and clear type (`development|testing|documentation|security`). | `MEDIUM` |
| `jira_no_secret_or_unauth_push` | Zero API tokens/credentials written into ticket files; no unauthorized external tracker mutation without configured capability/approval. | `CRITICAL` |
| `jira_brownfield_delta` | On adopted/feature runs, zero duplicate tickets backfilled for already-existing baseline functionality. | `HIGH` |

## Automatic Fail Triggers

- Any `must` FR missing from `linked_requirements[]` -> `HIGH` (`retry_builder`).
- Developer assigned `> 15` points in one sprint or blocking story scheduled after its dependent -> `HIGH` (`retry_builder`).
- Credentials leaked into ticket artifacts or unauthorized live tracker push -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; summary totals match actual array counts.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
