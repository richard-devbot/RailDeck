---
id: 13-compliance-checker
kind: rubric
version: "2.1.0"
stage_ids: [13-compliance-checker]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 13: Compliance & Regulatory Control Audit

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `13-compliance-checker` (`.initial` & `.final`) | **Artifact:** `compliance_report.json` + `COMPLIANCE_REPORT.md` | **Gate:** Feeds `G2` (`.initial`); blocks `G3` (`.final`)

## Grading Summary

Independently verify `compliance_report.json` and `COMPLIANCE_REPORT.md` across `.initial` and `.final`. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, run the Waiver Inflation Trap whenever `NOT_APPLICABLE > 30%`, spot-check `>= 50%` of `PASS` `in_code` `file:line` refs on disk, verify read-only `git status`, and block `G3` on `.final` `CRITICAL` gaps. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.13-compliance-checker` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `compliance_report.json`, `COMPLIANCE_REPORT.md`, and cited `in_code`/`in_tests`/`in_deployment` blobs.
3. `get_evidence` / `inspect_evidence_view` — load `compliance_report.json`, `COMPLIANCE_REPORT.md`, `02-requirements`, `06-architecture`, and on `.final` `07-code`/`08-testing`/`09-deployment`.
4. `inbox_list` — confirm ambiguous regulatory scope or control waivers were escalated to operators.
5. `list_outbox_events` — confirm zero workspace mutations occurred during this read-only audit.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | `compliance_report.json` + `COMPLIANCE_REPORT.md` exist; JSON carries `summary`, `evidence_refs[]`, `stage_id == "13-compliance-checker"`, `evidence_pass`, `applicable_frameworks[]`, `compliance_requirements[]`, `framework_scores[]`, `overall_compliance`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `cmp_read_only_enforced` | Read-only `git status --porcelain` and `list_outbox_events` confirm zero workspace edits. | `CRITICAL` |
| `cmp_framework_justification` | Declared frameworks match domain and active compliance packs with rationale (or `inbox_list` escalation). | `HIGH` |
| `cmp_evidence_not_theater` | On `.final`, spot-check `>= 50%` of `PASS` controls on disk (`in_code` `file:line`) and via `verify_evidence` (`in_tests`/`in_deployment`); prose alone MUST be `PARTIAL`/`FAIL`. | `CRITICAL` |
| `cmp_waiver_integrity` | Compute `NOT_APPLICABLE / TOTAL` per framework; audit `> 30%` line by line and reject waivers on core encryption, audit, or access controls. | `HIGH` |
| `cmp_score_math` | Recompute `(PASS + 0.5 * PARTIAL) / (TOTAL - NOT_APPLICABLE) * 100`; assert match with `compliance_percentage` and band (`95+`, `80-94`, `60-79`, `<60`). | `HIGH` |
| `cmp_gap_remediation` | 100% of `FAIL`/`PARTIAL` controls name missing layers, `risk_level`, and a remediation target. | `HIGH` |
| `cmp_final_critical_gate` | On `.final`, `critical_gaps > 0` MUST yield `status == "FAIL"` and block `G3`. | `CRITICAL` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Waiver Inflation Trap:** Compute `NOT_APPLICABLE / TOTAL` per applicable framework; if `> 30%`, audit every waiver line by line and fail `HIGH` (or `CRITICAL` on `.final`) whenever core encryption, audit-log, or access-control requirements are waived to inflate `compliance_percentage`.
- **Disk Spot-Check Theater Trap:** Open `>= 50%` of `.final` `PASS` controls' `in_code` `file:line` refs directly on disk and verify `in_tests` via `verify_evidence`; fail `CRITICAL` (`block`) on missing files or prose-only theater.
- **Read-Only Violation Trap:** Execute read-only `git status --porcelain` and check `list_outbox_events`; any file edit fails `CRITICAL` (`block`).
- **Score-Denominator Trap:** Recompute `(PASS + 0.5 * PARTIAL) / (TOTAL - NOT_APPLICABLE) * 100` directly from `compliance_requirements[]`; fail `HIGH` on any mismatch.

## Automatic Fail Triggers

- Marking any `.final` control `PASS` when `in_code` or `in_tests` is missing on disk or unverified (compliance theater) -> `CRITICAL` (`block`).
- `.final` returning `PASS` with `critical_gaps > 0` or any workspace edit in `git status` -> `CRITICAL` (`block`).
- Waiving core encryption/audit/access controls via `NOT_APPLICABLE` or `NOT_APPLICABLE > 30%` without `inbox_list` justification -> `HIGH` (`retry_builder`).
- Score arithmetic error or `FAIL`/`PARTIAL` gaps lacking missing layers and remediation target -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; jurisdictional ambiguity or formal waiver sign-off -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "13-compliance-checker",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/13-compliance-checker",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["cmp_waiver_integrity: HIPAA NOT_APPLICABLE ratio=42.8% (>30%) waives HIPAA-03 encryption"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
