---
id: 02-requirements
kind: rubric
version: "2.1.0"
stage_ids: [02-requirements]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 02: Requirements Specification

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `02-requirements` | **Artifact:** `requirements.json` | **Gate:** `G1`

## Grading Summary

Independently audit `requirements.json` before `G1` sign-off. Verify `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, cross-check every `verification` tool against `00-environment`, reject unquantified banned terms, check `out_of_scope[]` vs `must` overlap, and verify `G1` hygiene via `list_approvals`. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.02-requirements` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `requirements.json` and upstream `00-environment` / `01-transcript` blobs.
3. `get_evidence` / `inspect_evidence_view` — load `requirements.json`, `environment_report.json`, and `transcript.json`.
4. `list_approvals` — inspect `G1` records for builder self-approval or silent post-`G1` edits.
5. `inbox_list` — verify conflicting requirements were escalated to operators.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "02-requirements"`, unique IDs, `functional[]`, `non_functional[]`, `user_stories[]`, `out_of_scope[]`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `req_category_moscow` | 100% of items carry valid `category` (`business`, `user`, `functional`, `nonfunctional`, `implementation`) and MoSCoW `priority` (`must`, `should`, `could`, `wont`). | `HIGH` |
| `req_verifiability` | 100% of items state an observable `verification` method naming tools confirmed available in `00-environment` (or declared fallback). | `HIGH` |
| `req_banned_words_scan` | Reject banned unquantified terms (`faster`, `better`, `more`, `cheaper`, `easier`, `easy`, `greater`, `improved`, `state-of-the-art`, `fast`, `responsive`, `robust`, `user-friendly`, `intuitive`, `efficient`, `flexible`, `scalable`, `seamless`, `simple`, `reliable`) without numeric thresholds and measurement methods. | `HIGH` |
| `req_furps_coverage` | `non_functional[]` walks all FURPS+ dimensions (`functionality`, `usability`, `reliability`, `performance`, `supportability`, `+` constraints) with numeric metrics or reasoned waivers. | `HIGH` |
| `req_story_traceability` | Every user story uses `As/I want/so that` + `GIVEN/WHEN/THEN` citing existing IDs only; every `wont_have` carries a `reason`. | `MEDIUM` |
| `req_consistency_and_g1` | Pairwise contradiction and `out_of_scope[]` overlap checks pass; `list_approvals` and `inbox_list` confirm zero `G1` self-approval or silent post-`G1` drift. | `CRITICAL` |
| `req_brownfield_delta` | On adopted/feature runs, scope stays on the change delta and preserves `requirement_sources[]`. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Unavailable Verification Tool Trap:** Cross-check every `verification` command against `00-environment` via `get_evidence`; fail `HIGH` if any item cites `k6`, `playwright`, or other tools marked `available: false` with no fallback.
- **`out_of_scope` Overlap & Contradiction Trap:** Intersect `out_of_scope[]` and `wont_have[]` against `functional[]` `must` items and check pairwise SLA/security contradictions; fail `HIGH` on smuggled scope.
- **`G1` Self-Approval & Post-`G1` Tamper Trap:** Query `list_approvals` for `G1`; fail `CRITICAL` (`block`) if the builder self-approved `G1` or modified post-`G1` requirements without an `inbox_list` change-control record.
- **Fake-Metric Masking Trap:** Audit 100% of `non_functional[]` items for banned vague words paired with bogus thresholds; fail `HIGH` (`retry_builder`).

## Automatic Fail Triggers

- Builder self-approving `G1` or modifying post-`G1` requirements without an `inbox_list` record -> `CRITICAL` (`block`).
- Missing/malformed `requirements.json` or unverifiable `evidence_refs[]` -> `CRITICAL` (`block`).
- Unquantified vague NFR, missing `verification` on any `must` item, or citing unavailable `00-environment` tools -> `HIGH` (`retry_builder`).
- Overlap between `out_of_scope[]`/`wont_have[]` and active `must` requirements -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; conflicting business rules -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "02-requirements",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/02-requirements",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["req_verifiability: NFR-004 cites k6 which is available=false in 00-environment"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
