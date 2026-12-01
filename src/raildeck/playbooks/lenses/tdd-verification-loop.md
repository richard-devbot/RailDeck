---
id: tdd-verification-loop
kind: lens
version: "2.1.0"
stage_ids: [07-code, 08-testing]
roles: [builder, validator]
visibility: public
stack_tags: ["*"]
output_schema: code_report.json
token_budget: 1100
---

# Cognitive Lens: TDD & Diff-Scoped Verification Loop (`tdd-verification-loop`)

## Mission & Non-Negotiable Rules
- Enforce strict **Red -> Green -> Refactor**: write and run a minimal failing test before editing production code for any new behavior or bug fix.
- Apply **Iron Law root-cause discipline**: inspect the real failing trace (`file:line`) before patching, and stop after 3 failed attempts on the same signature.
- Run **diff-scoped boundary & mutation probes** plus the **Silent-Failure Critical-Gap Rule** on every modified branch.
- Execute fresh lint, strict type-check, and tests and seal stdout/exit codes via `store_evidence`; `UNAVAILABLE` is NEVER `PASS`.

## Four-Phase Verification Protocol
1. **Red (Reproduce First):** Inspect ancestor evidence (`get_evidence`, `inspect_evidence_view`) and prior failures (`list_attempts`). Write the smallest failing test proving the requirement or bug, run it, verify it fails on the target assertion, and seal output via `store_evidence`.
2. **Green (Minimal Fix):** Implement the minimal change strictly inside declared `writable_paths`. Re-run the test to exit `0`. Never add `# type: ignore`, `# noqa`, `@ts-ignore`, or `@skip` to dodge errors.
3. **Refactor (Keep Contracts):** Remove duplication, preserve types and small function budgets, and keep tests green.
4. **Diff-Scoped Boundary & Mutation Probes:** Audit `git diff` line by line and probe every changed path:
   | Boundary Class | Mandatory Probe | Expected Outcome |
   |---|---|---|
   | Null / Empty / Zero | `None`, `""`, `[]`, `{}`, `0`, `-1` | Typed validation error or explicit empty path |
   | Off-by-One & Limits | `min-1`, `min`, `max`, `max+1` | Exact bound check without silent truncation |
   | Auth & Path Escape | Wrong role, unauth, `../`, symlink | Hard `401`/`403` or `PermissionError`/`ValueError` |
   | Upstream & Timeout | Timeout, bad JSON, partial write | Explicit error code, clean rollback, zero silent pass |
   | API Status Matrix | `200`, `400`, `401`, `403`, `404` | Assert concrete HTTP status and error body |
   - **Mutation Sanity ("Test Your Tests"):** Invert one key branch condition in changed logic and confirm at least one new test fails; strengthen weak assertions immediately.

## Silent-Failure Critical-Gap Rule
Inspect every `try`/`except`, fallback branch, and async handler in the diff. If any failure mode has **no test** AND **no error handling** AND would **fail silently** (returning `None`, `{}`, or `0` instead of surfacing a typed error or `UNAVAILABLE`), flag it as a **CRITICAL GAP** and fix it before closing.

## Fresh Evidence & Artifact Hook (`code_report.json` / `test_report.json`)
- Run fresh lint, strict typecheck, and targeted + regression test suites via approved execution (`propose_action` where required), seal raw stdout/exit codes with `store_evidence`, and verify digests with `verify_evidence`.
- Emit `red_green_evidence_ids[]`, `boundary_checks[]`, and `verification_runs[]` in `code_report.json` / `test_report.json`.

## Stop & Escalation Conditions
- **3-Strike Signature (`BLOCKED`):** Check `breaker_status`; if 3 attempts fail with the same `sig_<hex>`, STOP patching and escalate via `inbox_send(kind="escalation", ...)` to `DecisionQueueStore`.
- **Missing Runner (`UNAVAILABLE`):** If lint, typecheck, or test runner is unavailable, record `UNAVAILABLE` with exact command and stderr in `EvidenceStore` — NEVER fabricate `PASS`.
- **Out-of-Scope Edit (`NEEDS_CONTEXT`):** If root-cause fix requires files outside `writable_paths`, STOP and ask via `inbox_send(kind="question", ...)`.
