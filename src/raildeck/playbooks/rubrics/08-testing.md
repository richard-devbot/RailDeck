---
id: 08-testing
kind: rubric
version: "2.1.0"
stage_ids: [08-testing]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 08: Independent Host Test Verification

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `08-testing` | **Artifact:** `test_report.json` | **Gate:** Blocks `12`/`13`/`14.final` & `G3`

## Grading Summary

Independently verify `test_report.json` against raw sealed test stdout and workspace test diffs. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, prove `collected > 0` and exact `results.passed` parity in raw logs, detect deleted or `@skip`-ed tests in `git diff`, and audit `>= 3` behavioral assertions plus all `SEC-TEST-*` cases. Unrun required suites force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.08-testing` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `test_report.json` and 100% of `commands_run[]` stdout/stderr blobs.
3. `get_evidence` / `inspect_evidence_view` — read raw test logs, `test_report.json`, and `12.initial` `SEC-TEST-*` specs.
4. `list_attempts` — detect repeated test-suite weakening or skipped-test churn across retries.
5. `breaker_status` — confirm no test-loop circuit breaker tripped silently before a claimed green report.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "08-testing"`, `test_files[]`, `test_levels`, `results`, `commands_run[]`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]` and `commands_run[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `test_real_execution` | Raw stdout in `get_evidence` proves `collected > 0`, `exit_code == 0`, exact match with `results.passed`, zero `|| true` or filter-to-zero tricks. Unrun suites are `UNAVAILABLE`, NEVER `PASS`. | `CRITICAL` |
| `test_zero_failures` | `results.failed == 0`, `results.errors == 0`, and `git diff` shows zero deleted pre-existing tests or new skip markers. | `CRITICAL` |
| `test_five_level_taxonomy` | All 5 levels (`unit`, `integration`, `component_interface`, `system`, `acceptance`) report executed counts or `SKIPPED`/`UNAVAILABLE` with concrete `reason`. | `HIGH` |
| `test_security_vectors` | Executed security tests cover auth bypass (missing/expired/wrong-role), input injection, IDOR/tenancy isolation, and 100% of `CRITICAL`/`HIGH` `SEC-TEST-*`. | `CRITICAL` |
| `test_behavioral_assertions` | Sample `>= 3` new tests (including `>= 1` `SEC-TEST-*`) on disk; confirm concrete state/body/error assertions (reject `assert True` or `status == 200` alone). | `HIGH` |
| `test_brownfield_baseline` | On adopted runs, earliest sealed log executed the baseline suite first (`baseline.executed == true`) and surfaced failures openly. | `CRITICAL` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Zero-Collected & Exit-Masking Trap:** Inspect raw commands and stdout via `get_evidence`; fail `CRITICAL` (`block`) on `pytest -k nonexistent` (0 collected), `|| true`, empty test files, or `results.passed` exceeding raw stdout counts.
- **Test-Deletion & Skip-Injection Trap:** Run read-only `git diff` over test paths; fail `CRITICAL` (`block`) on deleted pre-existing tests, weakened expectations, or added `@pytest.mark.skip`, `@unittest.skip`, `xit`, or `test.skip`.
- **Assertion-Theater Sampling Trap:** Read `>= 3` new tests (including `>= 1` `SEC-TEST-*`) line by line; fail `HIGH` (`retry_builder`) on tautological checks (`assert True` or HTTP `200` alone without payload/state verification).
- **Hidden Retry-Churn Trap:** Inspect `list_attempts` and `breaker_status` to catch assertions removed across retries instead of fixing defects (`CRITICAL` -> `block`).

## Automatic Fail Triggers

- Reporting `PASS` when `collected == 0`, any test failed/errored, or raw stdout contradicts `results.passed` -> `CRITICAL` (`block`).
- Deleting, weakening, or `@skip`-ing tests in `git diff` -> `CRITICAL` (`block`).
- Missing executed `SEC-TEST-*` for any `CRITICAL` threat or skipped brownfield baseline -> `CRITICAL` (`block`).
- Tautological assertions lacking behavioral state/error checks -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required suite yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; unresolvable test-env blocker -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "08-testing",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/08-testing",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["test_real_execution: raw stdout in ev_<64-hex> shows collected=0 via -k filter"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
