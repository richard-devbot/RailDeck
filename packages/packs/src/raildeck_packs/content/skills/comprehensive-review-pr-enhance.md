---
id: comprehensive-review-pr-enhance
kind: skill
version: "2.1.0"
name: comprehensive-review-pr-enhance
stage_ids: [07-code, 08-testing, 09-deployment]
roles: [builder, validator]
visibility: all
stack_tags: [github-actions, rest, security]
routing_tier: library
output_schema: code_report.json
token_budget: 1200
license: MIT
collection: testing-qa
description: "Use PROACTIVELY when analyzing a git branch diff to generate structured PR summaries, risk/impact classifications, breaking-change notices, and targeted reviewer checklists."
---

# Pull Request Enhancement & Diff Analysis

## Mission & Activation
- Use before opening or updating a pull request to turn raw `git diff` and commit history into an evidence-backed PR description, risk classification, test verification summary, and breaking-change notice.
- Ground every claim in actual git commands (`git diff --name-status`, `git diff --shortstat`, `git log`); never fabricate test coverage, benchmark numbers, or reviewer sign-offs.
- Seal diff analysis and verification outputs in `EvidenceStore` via `store_evidence`.

## 1. Deterministic Diff & Risk Analysis Workflow

1. **Collect diff facts** against the base branch (e.g., `main`):
   ```bash
   git diff --name-status origin/main...HEAD
   git diff --shortstat origin/main...HEAD
   git log --oneline origin/main..HEAD
   ```
2. **Categorize every changed file** into one of 6 buckets: `source`, `test`, `config`, `docs`, `migrations`, `ci_build`.
3. **Compute objective risk level:**
   - **HIGH:** Touches auth/permissions, migrations, CI/CD workflows, secrets/crypto, public API removals, or `> 500` net source LOC without matching tests.
   - **MEDIUM:** Multi-module feature changes (`150–500` LOC), dependency upgrades, or config/schema updates.
   - **LOW:** Isolated bug fix, test additions, or docs-only updates (`< 150` LOC).
4. **Detect breaking & cross-file risks:**
   - Removed/renamed exported functions, CLI flags, env vars, DB columns, or JSON response keys.
   - New enum/status values missing sibling handlers outside the diff (`git grep` for sibling variants).
   - Dependency manifest diffs (`package.json`, `pyproject.toml`, `go.mod`, `Cargo.toml`) and license checks.

## 2. Structured PR Description Template

```markdown
## Summary
[1-2 sentences stating what changed and the user/system outcome.]

- **Scope:** N files changed (+X / -Y) across [modules]
- **Risk Level:** LOW | MEDIUM | HIGH — [concrete justification]
- **Estimated Review Time:** ~M min

## Why
- [Link issue/requirement IDs and root cause or business objective.]

## What Changed
- `path/to/file.py`: [exact behavior change]

## Breaking Changes & Migration
- None *(or exact breaking contract, migration command, and rollback path)*

## Verification Evidence
- [ ] Unit tests: `<exact command>` — [PASS/FAIL + counts]
- [ ] Lint / typecheck: `<exact command>` — [PASS/FAIL]
- [ ] Security / boundary checks: [specific auth/input/error paths tested]

## Reviewer Focus Areas
1. `path/to/critical_file:line` — [invariant to scrutinize]
```

## 3. Quality & Anti-Noise Checks

- Reject vague summaries (*"Various improvements"*, *"Fixed stuff"*); cite exact symbols and file paths.
- Flag any PR with source changes and zero test diffs unless explicitly justified (docs/comments only).
- Surface any `TODO`/`FIXME`, suppressed lint directives (`# noqa`, `# type: ignore`, `@ts-ignore`), or deleted assertions introduced by the diff.

## Stop & Escalation Conditions

- **Unverified claims or missing base branch:** If the target base ref cannot be resolved or required tests have not been executed, record `UNAVAILABLE` (never fabricate `PASS`) and escalate via `inbox_send(kind="question")` (`NEEDS_CONTEXT`).
- **Undocumented breaking change or secret in diff:** If the diff removes public interfaces without deprecation or introduces credentials/tokens, mark `BLOCKED` and escalate immediately via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed diff/test verification attempts, STOP and attach sealed command stderr in `EvidenceStore`.
