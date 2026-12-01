---
id: 14-cost-estimation
kind: rubric
version: "2.1.0"
stage_ids: [14-cost-estimation]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 14: Cloud & Operational Cost Estimation (FinOps)

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `14-cost-estimation` (`.initial` & `.final`) | **Artifact:** `cost_estimate.json` + `COST_BREAKDOWN.md` | **Gate:** Feeds `G2` (`.initial`) & `G3` (`.final`)

## Grading Summary

Independently verify `cost_estimate.json` and `COST_BREAKDOWN.md` across `.initial` and `.final`. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, cross-check `host_measured_utilization` against `budget_summary`, catch `$0` regulated line items and rollup math errors, and verify `.final` freshness against sealed `07-code`/`08-testing`. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.14-cost-estimation` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `cost_estimate.json`, `COST_BREAKDOWN.md`, and on `.final` referenced `07-code`/`08-testing` blobs.
3. `get_evidence` / `inspect_evidence_view` — load `cost_estimate.json`, `COST_BREAKDOWN.md`, `06-architecture`, `13-compliance-checker`, and on `.final` `code_report.json` + `test_report.json`.
4. `budget_summary` — verify `host_measured_utilization` matches Raildeck ledger spend (or honest `null` with `reason`).
5. `inbox_list` — confirm traffic or compliance assumptions causing `> 50%` cost swing were escalated to operators.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | `cost_estimate.json` + `COST_BREAKDOWN.md` exist; JSON carries `summary`, `evidence_refs[]`, `stage_id == "14-cost-estimation"`, `evidence_pass`, `usage_profile`, `assumptions[]`, `uncertainty_range`, `cost_estimates`, `cheapest_provider`, `projections`, `disclaimer`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `cost_assumptions_explicit` | Traffic, storage, SLA, LLM usage (when invoking LLM APIs), and compliance tier stated before totals; swings `> 50%` escalate via `inbox_list`. | `HIGH` |
| `cost_env_and_provider_coverage` | Covers `development`, `staging`, `production` across AWS, Azure, GCP (or cites explicit single-cloud mandate from `02-requirements`). | `HIGH` |
| `cost_arithmetic_consistency` | Recompute category sums to `total_monthly`, `total_annual == total_monthly * 12`, lowest `cheapest_provider`, and `low_monthly <= expected_monthly <= high_monthly`. | `HIGH` |
| `cost_architecture_alignment` | Compute, DB, cache, storage/CDN, KMS/audit/backups, and LLM inference match `06-architecture` and `13-compliance-checker` with non-zero regulated pricing. | `HIGH` |
| `cost_caps_and_utilization` | Concrete `budget_caps[]`, ranked `cost_optimization[]`, and `host_measured_utilization` matching `budget_summary` (or `null` with `reason`). | `CRITICAL` |
| `cost_final_freshness` | On `.final`, `evidence_refs[]` cites verified `07-code`/`08-testing` blobs and reflects implemented services rather than stale `.initial`. | `HIGH` |
| `cost_brownfield_delta` | On adopted runs, separates baseline infra spend from change-driven delta. | `MEDIUM` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Ledger Utilization Fabrication Trap:** Call `budget_summary` and cross-check `host_measured_utilization`; fail `CRITICAL` (`block`) on invented spend/token figures instead of `null` + `"reason"`.
- **Regulated `$0` Line-Item Trap:** Cross-check `13-compliance-checker` frameworks; fail `HIGH` (`retry_builder`) on `$0` DB backups, KMS, audit logging, egress, or monitoring under HIPAA/PCI/SOC 2, or fantasy pricing (e.g., `$5/mo` HA DB + cluster).
- **Stale `.final` Copy-Paste Trap:** On `.final`, verify `07-code`/`08-testing` `ev_<64-hex>` IDs via `verify_evidence` and diff vs `.initial`; fail `HIGH` if `.final` reused `.initial` unchanged.
- **Rollup & Range Inversion Trap:** Independently sum raw items across clouds and environments; fail `HIGH` on `total_monthly`, `total_annual`, `cheapest_provider`, or `low <= expected <= high` errors.

## Automatic Fail Triggers

- Fabricated `host_measured_utilization` contradicting `budget_summary`, or missing/malformed `cost_estimate.json` -> `CRITICAL` (`block`).
- Totals lacking assumptions or variance range, or arithmetic mismatch in monthly/annual/provider totals -> `HIGH` (`retry_builder`).
- `$0` mandatory regulated components (KMS/backups/audit under HIPAA/PCI/SOC 2) or `.final` lacking `07-code`/`08-testing` freshness evidence -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; unconfirmed assumption driving `> 50%` swing -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "14-cost-estimation",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/14-cost-estimation",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["cost_architecture_alignment: HIPAA active in 13-compliance-checker but KMS and audit logging priced at $0/mo"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
