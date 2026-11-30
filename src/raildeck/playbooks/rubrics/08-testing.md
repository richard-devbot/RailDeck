# Validator Rubric — Stage 08: Independent Host Test Verification

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `08-testing` | **Artifact:** `test_report.json` | **Gate:** Blocks `12`/`13`/`14.final` & `G3`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `test_artifact_schema` | `test_report.json` exists, valid JSON, `stage_id == "08-testing"`, populated `test_files[]`, `test_levels`, `results`, `commands_run[]`, `evidence_refs[]`. | `CRITICAL` |
| `test_real_execution` | Every reported pass/fail count traces to real `commands_run[]` sealed in `EvidenceStore` (`exit_code == 0` for `PASS`). Unrun suites MUST be `UNAVAILABLE`/`BLOCKED`, never `PASS`. | `CRITICAL` |
| `test_zero_failures` | `results.failed == 0` and `results.errors == 0`; zero skipped tests masking broken assertions. | `CRITICAL` |
| `test_five_level_taxonomy` | All 5 levels (`unit`, `integration`, `component_interface`, `system`, `acceptance`) appear in `test_levels` either with executed counts OR an explicit `SKIPPED`/`UNAVAILABLE` status and concrete `reason`. | `HIGH` |
| `test_security_vectors` | Security test cases verify real auth bypass (missing/expired/wrong-role), input injection, IDOR/tenancy isolation, and every `CRITICAL`/`HIGH` `SEC-TEST-*` from `12-security-threat-model.initial`. | `CRITICAL` |
| `test_meaningful_assertions` | Assertions verify concrete state/behavior and edge/error cases — not coverage-theater smoke checks (`assert status == 200` alone) or weakened/deleted pre-existing tests. | `HIGH` |
| `test_brownfield_baseline` | On adopted runs, the detected baseline test suite was executed FIRST (`baseline.executed == true`) and any failing baseline test is surfaced rather than buried. | `CRITICAL` |

## Automatic Fail Triggers

- Reporting `status: "PASS"` when any test failed, errored, or did not actually run -> `CRITICAL` (`block`).
- Weakening or skipping failing tests to manufacture a green report -> `CRITICAL` (`block`).
- Missing `SEC-TEST-*` verification for any `CRITICAL` threat -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; independent sealed logs verify all passing counts.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
