# Validator Rubric — Stage 11: Post-Release Feedback Loop & Cross-Contract Audit

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `11-feedback-loop` | **Artifact:** `feedback.json` + `REMEDIATION_PLAN.md` | **Gate:** `G4`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `fbk_artifact_schema` | `feedback.json` and `REMEDIATION_PLAN.md` exist, valid JSON, `stage_id == "11-feedback-loop"`, `analysis_scope`, `traceability_matrix`, `issues[]`, `summary`, `goal_evaluation`, `pipeline_complete == true`. | `CRITICAL` |
| `fbk_score_math` | `summary.overall_consistency_score` equals `max(0, 100 - 10*critical - 3*warning - 0.5*info)` matching actual `issues[]` counts, and `pipeline_health` matches threshold (`90+ HEALTHY`, `70-89 NEEDS_ATTENTION`, `<70 CRITICAL_GAPS`). | `HIGH` |
| `fbk_evidence_backed_issues` | Every `CRITICAL` issue cites exact artifact paths and concrete IDs (`FR-*`, `US-*`, `THR-*`, endpoint, or table); zero vague ungrounded findings. | `HIGH` |
| `fbk_maintenance_taxonomy` | Every remediation carries a valid `maintenance_category` (`perfective|adaptive|corrective|preventive`), and any module/stage with `>= 3` corrective findings is flagged under `bug_swarms[]` with a consolidated `preventive` action. | `HIGH` |
| `fbk_goal_eval_integrity` | `goal_evaluation` has valid `status` (`PASS|RETRY|ASK_USER|BLOCK`), never over-stamps `iteration` ahead of the current loop iteration, cites ONLY existing sealed evidence paths for `met`/`not_met` criteria, and includes `11-feedback-loop` in `recommended_rerun_stages[]` whenever `not_met`. | `CRITICAL` |
| `fbk_no_auto_policy_mutation` | Proposed OKF lessons and policy changes are listed as proposals for `G4` human approval — never auto-promoted or self-approved. | `CRITICAL` |
| `fbk_brownfield_scoring` | On adopted runs, adoption-skipped stages are not penalized as missing-agent errors, and new-work traceability is scored cleanly alongside baseline warnings. | `MEDIUM` |

## Automatic Fail Triggers

- `goal_evaluation` claiming `met` with non-existent evidence paths or over-stamped `iteration` -> `CRITICAL` (`block`).
- Consistency score arithmetic contradicts `issues[]` counts -> `HIGH` (`retry_builder`).
- Auto-promoting policy/OKF rules without `G4` human approval -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` rubric failures; score, traceability math, and `goal_evaluation` evidence paths independently verified.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
