# Validator Rubric — Stage 07: Implementation & Code Report

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `07-code` | **Artifact:** `code_report.json` + workspace diff | **Gate:** `G-action` guarded; feeds `08-testing`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `code_artifact_and_diff` | `code_report.json` exists, valid JSON, `stage_id == "07-code"`; every file in `files_created[]`/`files_modified[]` actually exists on disk and stays strictly inside declared writable paths. | `CRITICAL` |
| `code_no_stubs_or_todos` | Zero placeholder stubs (`TODO: implement`, `pass` in required handlers, `NotImplementedError` for required paths) in modified production code. | `HIGH` |
| `code_design_alignment` | Implemented modules, routes, models, and stack match `06-architecture` (`system_design.json`); any deviation is explicitly justified in `deviations_from_design[]` without breaking contracts. | `HIGH` |
| `code_security_controls` | Every `CRITICAL`/`HIGH` `SEC-REQ-*` from `12-security-threat-model.initial` maps to real code (`file:line`) inspected by the validator; zero hardcoded secrets, SQL string interpolation, or unsafe `eval`/`exec`. | `CRITICAL` |
| `code_independent_checks` | Validator independently executes declared lint, strict type-check, and smoke/unit commands on the candidate snapshot and seals outputs in `EvidenceStore`; results match builder claims (`exit_code == 0`). Unrun checks are `UNAVAILABLE`, NEVER `PASS`. | `CRITICAL` |
| `code_error_handling` | Auth, I/O, and external boundaries handle invalid input and failure paths explicitly (no bare swallowed exceptions hiding errors). | `HIGH` |
| `code_brownfield_restraint` | On adopted/feature runs, diff is minimal and preserves untouched caller contracts; zero unrelated drive-by refactors. | `MEDIUM` |

## Automatic Fail Triggers

- Builder claimed `PASS` on verification commands that fail or never ran when re-executed independently -> `CRITICAL` (`block`).
- Hardcoded secrets, unapproved writes outside writable paths, or missing `CRITICAL` `SEC-REQ-*` implementation -> `CRITICAL` (`block`).
- Placeholder `TODO` stubs in required functionality -> `HIGH` (`retry_builder`).

## Verdict Rules

- **PASS:** Independent static/build/smoke checks pass with sealed evidence; zero `CRITICAL`/`HIGH` findings.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
