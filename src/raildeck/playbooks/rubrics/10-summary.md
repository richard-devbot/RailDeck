---
id: 10-summary
kind: rubric
version: "2.1.0"
stage_ids: [10-summary]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 10: Handoff Summary & Defect Analysis

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `10-summary` | **Artifact:** `summary.json` + `PROJECT_SUMMARY.md` | **Gate:** Feeds `11-feedback-loop` (`G4`)

## Grading Summary

Independently audit `summary.json` and `PROJECT_SUMMARY.md` against the real execution ledger. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, reconcile `defect_analysis.defects[]` against `list_outbox_events` and `list_attempts` so `len(defects) >= real_failure_count`, verify telemetry vs `budget_summary`, and confirm local commands byte-match `07-code`/`08-testing`. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.10-summary` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `summary.json`, `PROJECT_SUMMARY.md`, and referenced upstream stage artifacts.
3. `get_evidence` / `inspect_evidence_view` — load `summary.json`, `PROJECT_SUMMARY.md`, `06-architecture`, `07-code`, `08-testing`, `09-deployment`.
4. `list_outbox_events`, `list_attempts`, and `breaker_status` — count every `FAIL`, `BLOCKED`, retry, and breaker event for `real_failure_count`.
5. `budget_summary` — cross-check cost/token telemetry against ledger data (or honest `null` with `reason`).

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | `summary.json` + `PROJECT_SUMMARY.md` exist; JSON carries `summary`, `evidence_refs[]`, `stage_id == "10-summary"`, `built`, `architecture_decisions[]`, `open_risks[]`, `defect_analysis`, `next_steps[]`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `sum_commands_accurate` | Local run, test, deploy, and rollback commands in `PROJECT_SUMMARY.md` byte-match verified commands in `07-code`, `08-testing`, and `09-deployment`. | `HIGH` |
| `sum_adr_fidelity` | `architecture_decisions[]` and reversal triggers agree with `06-architecture` (`system_design.json`). | `HIGH` |
| `sum_defect_grounding` | Reconcile `defect_analysis.defects[]` against `list_outbox_events` and `list_attempts`; assert `len(defects) >= real_failure_count` and every entry cites a real ledger event. | `HIGH` |
| `sum_honest_nulls_and_scope` | Every metric sets `"scope": "project"` or `"process"` and matches `budget_summary` or records `null` with `"reason"`. | `HIGH` |
| `sum_unfixed_risks_surfaced` | Every defect with `fixed_at == null`, missing upstream contract, and unrun brownfield baseline test appears in `open_risks[]`. | `HIGH` |
| `sum_brownfield_split` | On adopted/feature runs, `PROJECT_SUMMARY.md` separates adopted baseline from work built in this run. | `MEDIUM` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Failure-Count Reconciliation Trap:** Call `list_outbox_events`, `list_attempts`, and `breaker_status` to compute `real_failure_count`; fail `HIGH` (`retry_builder`) if `len(defect_analysis.defects) < real_failure_count` (catches omitted failures).
- **Budget-Ledger Fabrication Trap:** Cross-check every cost/token number against `budget_summary`; fail `CRITICAL` (`block`) on fabricated spend/token values, and `HIGH` on unavailable metrics lacking `null` + `"reason"`.
- **Command Byte-Match Drift Trap:** Diff local startup, test, deploy, and rollback commands in `PROJECT_SUMMARY.md` byte-for-byte against `07-code`/`08-testing`/`09-deployment`; fail `HIGH` on invented commands.
- **Hidden Open-Risk Trap:** Verify every `fixed_at == null` defect and missing upstream contract appears in `open_risks[]` (`HIGH`).

## Automatic Fail Triggers

- Missing/malformed `summary.json`, missing `PROJECT_SUMMARY.md`, or fabricated cost/token numbers contradicting `budget_summary` -> `CRITICAL` (`block`).
- `len(defects) < real_failure_count` from `list_outbox_events`/`list_attempts`, or invented defects without ledger events -> `HIGH` (`retry_builder`).
- Run/test/deploy commands failing byte-match vs `07-code`/`08-testing`/`09-deployment`, or hiding unfixed defects from `open_risks[]` -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; >3 missing upstream contracts -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "10-summary",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/10-summary",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["sum_defect_grounding: defects length=1 < real_failure_count=3 in list_attempts"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
