---
id: 11-feedback-loop
kind: rubric
version: "2.1.0"
stage_ids: [11-feedback-loop]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 11: Post-Release Feedback Loop & Cross-Contract Audit

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `11-feedback-loop` | **Artifact:** `feedback.json` + `REMEDIATION_PLAN.md` | **Gate:** `G4`

## Grading Summary

Independently verify `feedback.json` and `REMEDIATION_PLAN.md` before `G4`. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, recompute traceability and consistency-score math from `02-requirements`, call `verify_evidence` on 100% of `goal_evaluation.criteria[]` evidence IDs, verify exact `iteration` via `list_outbox_events`, and block policy auto-promotion. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.11-feedback-loop` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `feedback.json`, `REMEDIATION_PLAN.md`, and 100% of `goal_evaluation.criteria[]` `ev_<64-hex>` IDs.
3. `get_evidence` / `inspect_evidence_view` — load `feedback.json`, `REMEDIATION_PLAN.md`, `02-requirements`, `05-jira`, `07-code`, `08-testing`.
4. `list_outbox_events` — inspect latest `loop_iteration_started` event for exact `iteration` and verify zero unauthorized OKF/policy writes.
5. `list_approvals` and `run_summary` — confirm `G4` remains human-gated and inspect adopted/skipped stage provenance.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | `feedback.json` + `REMEDIATION_PLAN.md` exist; JSON carries `summary`, `evidence_refs[]`, `stage_id == "11-feedback-loop"`, `analysis_scope`, `traceability_matrix`, `issues[]`, `goal_evaluation`, `pipeline_complete == true`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]` and `goal_evaluation.criteria[].evidence[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `fbk_score_math` | Recompute `max(0, 100 - 10*critical - 3*warning - 0.5*info)` from `issues[]`; assert equality with `overall_consistency_score` and health band (`90+`, `70-89`, `<70`). | `HIGH` |
| `fbk_traceability_math` | Recompute `total_requirements` from `02-requirements`; assert `requirements_fully_traced <= min(with_stories, with_code, with_tests)` and exact `coverage_percentage`. | `HIGH` |
| `fbk_evidence_backed_issues` | 100% of `CRITICAL` issues cite exact artifact paths and concrete IDs (`FR-*`, `US-*`, `THR-*`, endpoint, or table). | `HIGH` |
| `fbk_maintenance_taxonomy` | Every remediation sets `maintenance_category` (`perfective`, `adaptive`, `corrective`, `preventive`); `>= 3` corrective findings on one module/stage trigger `bug_swarms[]`. | `HIGH` |
| `fbk_goal_eval_integrity` | Valid `goal_evaluation.status` (`PASS`, `RETRY`, `ASK_USER`, `BLOCK`), exact `iteration` matching `list_outbox_events`, verified criteria evidence, `11-feedback-loop` in `recommended_rerun_stages[]` when `not_met`. | `CRITICAL` |
| `fbk_no_auto_policy_mutation` | `list_outbox_events` and `list_approvals` confirm OKF/policy updates remain proposals pending human `G4` sign-off. | `CRITICAL` |
| `fbk_brownfield_scoring` | On adopted runs, adoption-skipped stages are not penalized while new-work traceability is scored cleanly. | `MEDIUM` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Traceability & Score-Math Trap:** Recompute `total_requirements` from `02-requirements`, assert `requirements_fully_traced <= min(with_stories, with_code, with_tests)`, and verify `overall_consistency_score`; fail `HIGH` on inflated numbers.
- **Goal-Criterion Evidence Forgery Trap:** Run `verify_evidence` on 100% of `evidence_id`s in `goal_evaluation.criteria[]`; fail `CRITICAL` (`block`) on any `met` criterion citing missing or wrong-stage blobs.
- **Over-Stamped Iteration Trap:** Query `list_outbox_events` for `loop_iteration_started` and assert `goal_evaluation.iteration == active_iteration`; fail `CRITICAL` (`block`) on `N+1` or stale `N-1`.
- **Silent Policy Auto-Promotion Trap:** Audit `list_outbox_events` and `list_approvals`; fail `CRITICAL` (`block`) on auto-written OKF/policy rules or self-approved `G4`.

## Automatic Fail Triggers

- `goal_evaluation` claiming `met` with unverifiable evidence, or `iteration` contradicting `list_outbox_events` -> `CRITICAL` (`block`).
- Auto-promoting OKF/policy rules or self-approving `G4` -> `CRITICAL` (`block`).
- Consistency-score or traceability math mismatch vs `issues[]`/`02-requirements`, or missing `bug_swarms[]` -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; >50% missing contracts or human goal override -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "11-feedback-loop",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/11-feedback-loop",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["fbk_goal_eval_integrity: goal_evaluation.iteration=3 != active iteration=2 in list_outbox_events"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
