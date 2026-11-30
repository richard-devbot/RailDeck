# Validator Rubric — Stage 13: Compliance & Regulatory Control Audit

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `13-compliance-checker` (`.initial` & `.final`) | **Artifact:** `compliance_report.json` + `COMPLIANCE_REPORT.md` | **Gate:** Feeds `G2` (`.initial`); blocks `G3` (`.final`)

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `cmp_artifact_schema` | `compliance_report.json` and `COMPLIANCE_REPORT.md` exist, valid JSON, `stage_id == "13-compliance-checker"`, valid `evidence_pass` (`initial|final`), `applicable_frameworks[]`, `compliance_requirements[]`, `framework_scores[]`, `overall_compliance`. | `CRITICAL` |
| `cmp_read_only_enforced` | Stage executed strictly read-only with zero workspace source mutations. | `CRITICAL` |
| `cmp_framework_justification` | Applicable regulatory frameworks match detected domain and active Raildeck governance packs with explicit rationale (or ambiguous regulated scope escalated via `DecisionQueueStore`). | `HIGH` |
| `cmp_evidence_not_theater` | Every control marked `PASS` cites real artifact/file/test evidence (`in_requirements`, `in_architecture`, and on `.final`, `in_code` + `in_tests`/`in_deployment`). Policy prose alone with no implementation evidence MUST be `PARTIAL` or `FAIL`. | `CRITICAL` |
| `cmp_score_math` | Per-framework `compliance_percentage` equals `(PASS + 0.5 * PARTIAL) / (TOTAL - NOT_APPLICABLE) * 100`, matching actual array counts and status band (`95+ COMPLIANT`, `80-94 MOSTLY`, `60-79 PARTIALLY`, `<60 NON_COMPLIANT`). | `HIGH` |
| `cmp_gap_remediation` | Every `FAIL` and `PARTIAL` control states exact missing layers, calibrated `risk_level`, and a concrete remediation target artifact. | `HIGH` |
| `cmp_final_critical_gate` | On `.final`: any unresolved `CRITICAL` regulatory gap (`overall_compliance.critical_gaps > 0`) MUST fail `13-compliance-checker.final` and block `G3`. | `CRITICAL` |

## Automatic Fail Triggers

- Marking a control `PASS` on `.final` when `in_code` or `in_tests` is missing/false (compliance theater) -> `CRITICAL` (`block`).
- `.final` pass returning `PASS` with `critical_gaps > 0` -> `CRITICAL` (`block`).
- Unjustified `NOT_APPLICABLE` waivers on core regulatory controls for the declared domain -> `HIGH` (`retry_builder`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` rubric failures AND (on `.final`) zero unresolved `CRITICAL` compliance gaps.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
