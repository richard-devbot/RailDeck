---
id: 04-planning
kind: rubric
version: "2.1.0"
stage_ids: [04-planning]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 04: Delivery Planning & G2 Approval Bundle

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `04-planning` (`04-planning.approve`) | **Artifact:** `plan.json` | **Gate:** `G2`

## Grading Summary

Independently verify `plan.json` and, on `04-planning.approve`, audit all 6 upstream `G2` assurance digests. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, prove the WBS DAG is acyclic, enforce `task.days <= 5` and safe `writable_paths[]`, and check `budget_forecast` vs `budget_summary`. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.04-planning` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `plan.json` and, for `04-planning.approve`, all 6 `G2` bundle digests (`03`, `04`, `06`, `12.initial`, `13.initial`, `14.initial`).
3. `get_evidence` / `inspect_evidence_view` — load `plan.json` and `requirements.json` to verify coverage.
4. `budget_summary` — compare `budget_forecast` against active run budget ceiling.
5. `list_approvals` and `inbox_list` — verify zero `G2` self-approval and zero open blocking decisions.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "04-planning"`, `milestones[]`, `tasks[]`, `risks[]`, `budget_forecast`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `plan_requirement_coverage` | 100% of `must`/`should` items from `02-requirements` map to `>= 1` WBS task; zero `wont_have` smuggled in. | `HIGH` |
| `plan_dag_acyclic` | Topological sort over `tasks[].depends_on[]` proves zero cycles and zero dangling IDs. | `CRITICAL` |
| `plan_task_specificity` | 100% of tasks set `owner_role`, `task.days <= 5`, repo-relative `writable_paths[]` (zero `..` or `*`), and verifiable artifact/test/command DoD. | `HIGH` |
| `plan_risk_mitigations` | Top 3 risks carry probability, impact, observable `trigger`, concrete `mitigation` (no `"monitor"` filler), and `budget_forecast` fits `budget_summary`. | `HIGH` |
| `plan_g2_bundle_integrity` | On `04-planning.approve`, `verify_evidence` passes on all 6 G2 digests (`03`, `04`, `06`, `12.initial`, `13.initial`, `14.initial`), 0 unresolved `CRITICAL`, 0 open blocking `inbox_list` items, zero `G2` self-approval in `list_approvals`. | `CRITICAL` |
| `plan_brownfield_scope` | On adopted runs, zero tasks rebuild shipped baseline code and regression risks appear in `risks[]`. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Unverified G2 Bundle Digest Trap:** Call `verify_evidence` individually on all 6 G2 bundle `ev_<64-hex>` IDs (`03`, `04`, `06`, `12.initial`, `13.initial`, `14.initial`); fail `CRITICAL` (`block`) on any missing receipt, tamper error, or `G2` self-approval in `list_approvals`.
- **Path-Traversal & Wildcard Trap:** Inspect 100% of `tasks[].writable_paths[]`; fail `CRITICAL` (`block`) on any `..` traversal segment, absolute path, or `*` wildcard.
- **Oversized & Vague-DoD Trap:** Flag any task with `task.days > 5` or vague verbs (`implement X`, `build X`, `create X`) lacking a verifiable artifact, test, or CLI command in DoD (`HIGH`).
- **Budget-Ceiling Blindness Trap:** Compare `budget_forecast` against `budget_summary`; fail `HIGH` if forecast breaches ceiling without an `inbox_list` escalation.

## Automatic Fail Triggers

- Cyclic DAG, dangling `depends_on`, or `..`/`*` inside `writable_paths[]` -> `CRITICAL` (`block`).
- `04-planning.approve` bundling any unverified/missing G2 digest, unresolved `CRITICAL` finding, open blocking inbox item, or self-approved `G2` -> `CRITICAL` (`block`).
- Missing `must` requirement in WBS, `task.days > 5`, or DoD lacking verifiable artifact/test/command -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; infeasible timeline/budget -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "04-planning",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/04-planning",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["plan_task_specificity: TASK-04 writable_paths contains wildcard src/**"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
