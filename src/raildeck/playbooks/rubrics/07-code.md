---
id: 07-code
kind: rubric
version: "2.1.0"
stage_ids: [07-code]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 07: Implementation & Code Report

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `07-code` | **Artifact:** `code_report.json` + workspace diff | **Gate:** `G-action` guarded; feeds `08-testing`

## Grading Summary

Independently verify `code_report.json` and workspace git diff without mutating files. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, reconcile `git diff --name-only` vs `writable_paths` and JSON file lists, catch newly added lint/type suppressions, inspect every `SEC-REQ-*` `file:line` on disk, and re-run static/smoke checks. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Run the shared read-only protocol in `raildeck://playbook/operating-standard` (`validate_profile` for `validator.07-code`, `verify_evidence` — verify `code_report.json`, builder `verification_runs[]`, and upstream `04-planning`/`06-architecture`/`12.initial`, and `get_evidence`/`inspect_evidence_view` — load `code_report.json`, `plan.json` (`writable_paths`), `system_design.json`, and `12.initial` `SEC-REQ-*`). Stage-specific checks:
- `list_attempts` and `list_outbox_events` — audit retries and confirm zero unapproved `G-action` side effects.
- `check_policy` — verify workspace write-path guardrails before checking `git diff --name-only`.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "07-code"`, `files_created[]`, `files_modified[]`, `verification_runs[]`. | `CRITICAL` |
| `code_artifact_and_diff` | Read-only `git diff --name-only` and `git status --porcelain` assert 100% of changed files sit in `writable_paths` AND match `files_created[]`/`files_modified[]`. | `CRITICAL` |
| `code_no_stubs_or_todos` | Grep diff additions for `TODO: implement`, `NotImplementedError`, empty `pass` handlers, or newly added `# type: ignore`, `# noqa`, `@ts-ignore`, `eslint-disable`. | `HIGH` |
| `code_design_alignment` | Modules, routes, models, and stack match `06-architecture`; deviations justified in `deviations_from_design[]` without breaking contracts. | `HIGH` |
| `code_security_controls` | Open 100% of `CRITICAL`/`HIGH` `SEC-REQ-*` `file:line` citations on disk to verify executable controls (not comments); zero hardcoded secrets, SQL interpolation, or `eval`/`exec`. | `CRITICAL` |
| `code_independent_checks` | Independently re-run declared lint, strict type-check, and smoke/unit commands on the candidate snapshot (`exit_code == 0`). Unrun checks are `UNAVAILABLE`, NEVER `PASS`. | `CRITICAL` |
| `code_error_handling` | Auth, I/O, and external boundaries handle invalid input and failures explicitly (no bare swallowed exceptions). | `HIGH` |
| `code_brownfield_restraint` | On adopted/feature runs, diff stays scoped to delta without drive-by refactors or broken caller signatures. | `MEDIUM` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Undeclared Diff & Scope Escape Trap:** Run `git diff --name-only` and assert exact subset of `plan.json` `writable_paths` AND exact match with `code_report.json` file lists; fail `CRITICAL` (`block`) on out-of-scope edits or omitted files.
- **Suppression Laundering Trap:** Grep `git diff` additions (`^+`) for `# type: ignore`, `# noqa`, `@ts-ignore`, `@ts-expect-error`, or `eslint-disable`; fail `HIGH` (`retry_builder`) on unjustified suppressions silencing static checks.
- **Comment-Only `SEC-REQ-*` Trap:** Open every cited `SEC-REQ-*` `file:line` on disk; fail `CRITICAL` (`block`) if the line is a comment, stub, or dead branch rather than real security enforcement.
- **Green-Log Replay Trap:** Call `verify_evidence` on `verification_runs[]` AND re-run lint, type-check, and smoke commands independently; any failing claim triggers `CRITICAL` (`block`).

## Automatic Fail Triggers

- Builder claimed `PASS` on lint/type/smoke commands that fail or never ran on independent re-execution -> `CRITICAL` (`block`).
- Modified files outside `writable_paths`, omitted from `code_report.json`, hardcoded secrets, or comment-only/missing `CRITICAL` `SEC-REQ-*` -> `CRITICAL` (`block`).
- Newly added `# type: ignore`/`# noqa`/`@ts-ignore`/`eslint-disable` suppressions or `TODO`/`NotImplementedError` stubs -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

Follow the shared fail-dominant verdict precedence in `raildeck://playbook/operating-standard` (`FAIL` > `UNAVAILABLE` > `WARN` > `PASS`; unrun/missing/errored required checks -> `UNAVAILABLE` + `block`; ambiguous contract deviation -> `ask_user`). Emit `validation_verdict.json`:

```json
{"stage_id": "07-code", "verdict": "pass|warn|unavailable|fail", "retry_recommendation": "none|retry_builder|ask_user|block", "rubric_uri": "raildeck://playbook/rubric/07-code",
 "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}], "issues": ["code_artifact_and_diff: src/config.py modified in git diff but absent from writable_paths"], "evidence_refs": ["ev_<64-hex>"]}
```
