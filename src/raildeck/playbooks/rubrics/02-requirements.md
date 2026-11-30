# Validator Rubric — Stage 02: Requirements Specification

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `02-requirements` | **Artifact:** `requirements.json` | **Gate:** `G1`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `req_artifact_schema` | `requirements.json` exists, valid JSON, `stage_id == "02-requirements"`, unique requirement IDs, populated `functional[]`, `non_functional[]`, `user_stories[]`, `out_of_scope[]`. | `CRITICAL` |
| `req_category_moscow` | Every requirement carries exactly one valid `category` (`business|user|functional|nonfunctional|implementation`) and MoSCoW `priority` (`must|should|could|wont`). | `HIGH` |
| `req_verifiability` | Every requirement includes a concrete `verification` sentence naming an observable test, command, or measurable validator check (zero unverifiable wishes). | `HIGH` |
| `req_banned_words_scan` | Zero unquantified comparatives (`faster, better, more, cheaper, easier, greater`) or vague adjectives (`fast, responsive, robust, user-friendly, intuitive, efficient, flexible, scalable, seamless, simple, reliable`) without an explicit numeric threshold and measurement method. | `HIGH` |
| `req_furps_coverage` | Non-functional requirements walk all FURPS+ dimensions (`functionality`, `usability`, `reliability`, `performance`, `supportability`, `+` constraints) with numeric `metric` values or explicit reasoned waivers. | `HIGH` |
| `req_story_traceability` | Every user story follows `As/I want/so that` with Given/When/Then criteria and cites ONLY existing requirement IDs; every `wont_have` carries a `reason`. | `MEDIUM` |
| `req_consistency_and_g1` | Zero contradictory requirements silently resolved; conflicting rules queued in `DecisionQueueStore`; builder did not self-approve `G1`. | `CRITICAL` |
| `req_brownfield_delta` | On adopted/feature runs, spec scopes strictly to the change delta and preserves `requirement_sources[]`. | `HIGH` |

## Automatic Fail Triggers

- Unquantified vague NFR (e.g. "system must be fast and scalable" with no numbers) -> `HIGH` (`retry_builder`).
- Missing `verification` on any `must` requirement -> `HIGH` (`retry_builder`).
- Builder attempting to mark `G1` approved or silently modifying post-`G1` requirements without a `DecisionQueueStore` record -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; ready to seal digest for human `G1` sign-off.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
