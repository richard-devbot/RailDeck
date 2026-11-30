# Skill: Pre-Landing Code & PR Review (`code-review-pr`)

- **URI:** `raildeck://skill/code-review-pr`
- **Best For:** Stages `07-code` (builder self-check), `08-testing`, and validator diff audits
- **Role Compatibility:** Builder (self-review), Validator (read-only audit)

Analyze a branch diff against its base branch for structural bugs, trust-boundary violations, concurrency hazards, enum drift, and test gaps that unit suites routinely miss.

Follow `raildeck://playbook/operating-standard`. Validators remain strictly read-only; builders may apply clean mechanical fixes inside their writable scope.

## Step 1: Scope & Plan Drift Check

1. Inspect the full diff stat (`git diff <base>...HEAD --stat`) and commit history (`git log <base>..HEAD --oneline`).
2. Compare changed files against the task objective, approved `04-planning` / `06-architecture` spec, and declared writable paths:
   - **Scope Creep:** Flag unrelated files, unrequested refactors, or "while I was in there" edits that enlarge blast radius.
   - **Missing Requirements:** Cross-reference every planned actionable item against the diff (`DONE | PARTIAL | NOT DONE | CHANGED`). Require concrete code evidence for `DONE` — merely touching a file does not count.

## Step 2: Two-Pass Structural Review

Read the **full changed files** (not only diff hunks) to evaluate surrounding invariants:

### Pass 1 — CRITICAL (Must Block or Fix Before Landing)
1. **SQL, Injection & Data Safety:** Parameterized queries only, safe deserialization, atomic transactions, no destructive writes without `G-action`, zero hardcoded secrets or credential echoes in logs.
2. **Race Conditions & Concurrency:** Shared mutable state, check-then-act TOCTOU bugs, missing file/DB locks, non-idempotent retries, leaked handles or unclosed transactions.
3. **LLM / Untrusted Input Trust Boundary:** Untrusted repository text, user content, or tool output never interpolated into privileged instructions, shell commands, SQL, or HTML; strict schema validation on model outputs; `#483` validator rubric isolation preserved.
4. **Enum, Status & Constant Completeness (MUST Search Outside Diff):** Whenever the diff adds or renames an enum variant, status, role, gate, or error code, grep the **entire repository** for sibling variants and verify every switch/match/serializer/validator handles the new value.

### Pass 2 — INFORMATIONAL / QUALITY
5. **Conditional Side Effects & Error Paths:** Silent exception swallowing, partial state updates on failure, missing error propagation, unvalidated None/empty boundaries.
6. **Magic Numbers & String Coupling:** Duplicated literals, hardcoded paths/ports, mismatched contract field names across layers.
7. **Dead Code, Layer Boundaries & Complexity:** Circular imports, upward layer imports, oversized functions/files, stale comments or ASCII diagrams.
8. **Performance & Bundle Impact:** N+1 queries, O(N^2) loops on unbounded inputs, heavy top-level imports breaking CLI cold-start isolation, oversized assets.

## Step 3: Codepath Test Coverage Audit

1. Trace each new/modified function's branches (conditionals, error handlers, boundary inputs).
2. Verify matching tests exist and assert real behavior (not trivial non-throw checks).
3. **Regression Iron Rule:** Any modification to existing behavior without test coverage is a mandatory test gap.
4. Note any unexecuted tests as `UNAVAILABLE` — never assume passing tests without sealed execution evidence.

## Step 4: Confidence Calibration & False-Positive Discipline

Format every finding: `[SEVERITY] (confidence: N/10) file:line — concrete failure mode and fix`.
- Only report findings with confidence `>= 7/10` (or `5–6/10` explicitly labeled for verification); suppress speculation `<5/10` unless `CRITICAL`.
- **Proof burden:** Every `CRITICAL`/`HIGH` finding MUST state (1) exact `file:line`, (2) concrete triggering input/state, and (3) provable wrong outcome.
- **Zero manufactured findings:** Clean diffs get zero findings and `APPROVE`. Check common false positives first (redacted test fixtures, documented intentional trade-offs).

## Output Format

- **Scope Check:** `CLEAN | DRIFT DETECTED | REQUIREMENTS MISSING`
- **Summary:** `N issues (X CRITICAL, Y HIGH, Z MEDIUM/LOW)`
- **Findings List:** Ordered by severity with `file:line`, confidence, trigger, and concrete fix
- **Test Coverage Verdict:** Covered paths vs concrete gaps + sealed test command evidence
- **Verdict:** `APPROVE` or `CHANGES REQUESTED`
