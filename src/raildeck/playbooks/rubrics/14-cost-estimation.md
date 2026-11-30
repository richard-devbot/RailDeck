# Validator Rubric — Stage 14: Cloud & Operational Cost Estimation (FinOps)

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `14-cost-estimation` (`.initial` & `.final`) | **Artifact:** `cost_estimate.json` + `COST_BREAKDOWN.md` | **Gate:** Feeds `G2` (`.initial`) & `G3` (`.final`)

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `cost_artifact_schema` | `cost_estimate.json` and `COST_BREAKDOWN.md` exist, valid JSON, `stage_id == "14-cost-estimation"`, valid `evidence_pass` (`initial|final`), `usage_profile`, `assumptions[]`, `uncertainty_range`, `cost_estimates`, `cheapest_provider`, `projections`, `disclaimer`. | `CRITICAL` |
| `cost_assumptions_explicit` | All traffic, storage, availability SLA, LLM usage (if applicable), and compliance-tier assumptions are stated explicitly before totals; default assumptions are flagged under `DONE_WITH_CONCERNS` or queued in `DecisionQueueStore` if swing >50%. | `HIGH` |
| `cost_env_and_provider_coverage` | Covers `development`, `staging`, AND `production` environments across AWS, Azure, and GCP (or cites an explicit single-cloud requirement from `02-requirements`). | `HIGH` |
| `cost_arithmetic_consistency` | Line items sum accurately to `total_monthly`; `total_annual == total_monthly * 12` (within rounding tolerance); `cheapest_provider` matches the lowest computed provider total; `low_monthly <= expected_monthly <= high_monthly`. | `HIGH` |
| `cost_architecture_alignment` | Priced components (compute, DB, cache, storage/CDN, compliance KMS/audit, LLM inference) match `06-architecture` (`system_design.json`) and `13-compliance-checker` requirements. | `HIGH` |
| `cost_caps_and_utilization` | Includes concrete `budget_caps[]`, top `cost_optimization[]` actions, and `host_measured_utilization` grounded in real Raildeck budget-ledger data (or honest `null` with `reason` — never fabricated spend). | `HIGH` |
| `cost_brownfield_delta` | On adopted runs, separates existing baseline infra cost from incremental change-driven delta. | `MEDIUM` |

## Automatic Fail Triggers

- Totals with zero stated assumptions or missing variance range -> `HIGH` (`retry_builder`).
- Arithmetic mismatch between category line items, monthly/annual totals, or `cheapest_provider` -> `HIGH` (`retry_builder`).
- Fabricated `host_measured_utilization` numbers not backed by ledger evidence -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; arithmetic and architecture alignment verified.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
