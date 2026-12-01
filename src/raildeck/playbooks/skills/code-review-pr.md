---
id: code-review-pr
kind: skill
version: "2.1.0"
stage_ids: [07-code, 08-testing]
roles: [builder, validator]
visibility: all
stack_tags: ["*"]
output_schema: pr_review_report.json
token_budget: 1850
---

# Skill: Pre-Landing Code & PR Review (`code-review-pr`)

## Mission & Non-Negotiable Rules

- Inspect full changed files (never diff hunks alone) in two passes: **Pass 1 CRITICAL** (injection, concurrency, trust boundaries, cross-file enum completeness) and **Pass 2 INFORMATIONAL**.
- Enforce the **Cross-File Enum & Value Completeness Rule**: whenever a diff adds or renames an enum variant, status, role, gate, or error code, grep the **entire repository outside the diff** to confirm every consumer handles it.
- Calibrate every finding (`1–10` confidence, proof burden with `file:line` + trigger + wrong outcome) and emit zero findings on clean diffs.
- Validators stay strictly read-only; builders apply only mechanical fixes inside declared `writable_paths[]` and seal evidence via `store_evidence`.

Follow `raildeck://playbook/operating-standard`. Load approved plans via `get_evidence` / `inspect_evidence_view` and verify prior test digests via `verify_evidence`.

## Step 1: Plan-vs-Diff Scope Drift Check

1. Inspect `git diff <base>...HEAD --stat` and `git log <base>..HEAD --oneline`.
2. Cross-reference every planned requirement from `04-planning` / `06-architecture` against the diff:
   - Tag each requirement `DONE | PARTIAL | NOT DONE | CHANGED`. Require concrete implementation evidence for `DONE` — touching a file alone fails.
   - Flag **Scope Creep**: files outside declared `writable_paths[]`, unrequested refactors, or unrelated formatting churn.

## Step 2: Two-Pass Structural Review

Read the full source of every modified file to check invariants outside the changed lines.

### Pass 1 — CRITICAL (Must Block or Fix Before Landing)
1. **SQL, Injection & Data Safety:** Parameterized queries only, safe deserialization, atomic writes/transactions, zero destructive mutations without `G-action`, zero hardcoded secrets or credential logs.
2. **Race Conditions & Concurrency:** Shared mutable state, check-then-act TOCTOU races, missing file/DB locks, non-idempotent retries, unclosed handles or partial commits.
3. **LLM / Untrusted Input Trust Boundary:** Untrusted repo text, user briefs, or tool output never interpolated into privileged instructions, shell commands, SQL, or raw HTML; strict schema validation on model output; `#483` validator rubric isolation preserved.
4. **Cross-File Enum & Value Completeness (Search Outside Diff):** For every added, renamed, or removed enum variant, status, role, gate, or constant, grep the entire repository for sibling values (`git grep`) and inspect every switch, `match`, serializer, validator, and UI mapper outside the diff.

### Pass 2 — INFORMATIONAL / QUALITY
5. **Conditional Side Effects & Error Paths:** Swallowed exceptions (`except Exception: pass`), partial state writes on failure, unchecked `None`/empty inputs.
6. **Magic Numbers & Contract Coupling:** Hardcoded ceilings violating registered limits, mismatched JSON keys across layers.
7. **Layer Boundaries, Dead Code & Stale Diagrams:** Upward layer imports, circular imports, oversized functions, stale inline comments or ASCII diagrams.
8. **Performance & Cold-Start Impact:** N+1 queries, quadratic scans on unbounded input, heavy top-level imports slowing CLI startup.

## Step 3: Fix-First vs Escalate Decision Matrix

| Finding Class | Builder Action (Within `writable_paths`) | Validator Action (Read-Only) |
|---|---|---|
| Mechanical defect (typo, missing guard, unhandled enum branch with obvious spec) | Apply minimal fix, add regression test, seal via `store_evidence` | Report `HIGH`/`CRITICAL` finding with exact `file:line` |
| Product/API behavior fork or cross-boundary contract change | STOP and queue `inbox_send(kind="question", ...)` | Report `HIGH` and recommend `retry_recommendation="ask_user"` |
| Security exploit, data loss, or out-of-scope mutation | STOP (`BLOCKED`) and escalate via `inbox_send(kind="escalation", ...)` | Report `CRITICAL` and recommend `retry_recommendation="block"` |

## Step 4: Test Coverage Audit & Confidence Calibration

- Trace every new/modified branch; any behavior change without test coverage violates the **Regression Iron Rule**. Mark unrun suites `UNAVAILABLE`, never `PASS`.
- Score every finding `1–10` and format as `[SEVERITY] (confidence: N/10) file:line — trigger and concrete fix`:

| Confidence | Meaning | Display Rule |
|---|---|---|
| `9–10` | Proven in code with concrete trigger and wrong outcome | Report directly |
| `7–8` | High-confidence defect pattern backed by file inspection | Report directly |
| `5–6` | Moderate confidence; possible edge case | Report with explicit verification caveat |
| `1–4` | Low confidence or speculation | Suppress unless `CRITICAL` |

- **Calibration Event Rule:** When an operator confirms a `< 7/10` finding is a real defect, record a calibration note in `calibration_events[]` so `11-feedback-loop` harvests the pattern into OKF advisory memory.

## Output Contract

```json
{
  "skill_id": "code-review-pr",
  "scope_check": "CLEAN|DRIFT_DETECTED|REQUIREMENTS_MISSING",
  "requirement_trace": [{"req_id": "FR-001", "status": "DONE|PARTIAL|NOT_DONE|CHANGED", "location": "src/auth.py:42"}],
  "enum_completeness_checked": true,
  "findings": [
    {"pass": 1, "severity": "CRITICAL|HIGH|MEDIUM|LOW", "confidence": 9, "location": "src/router.py:74", "trigger": "status='unavailable'", "wrong_outcome": "Falls through to default PASS branch", "fix": "Add explicit 'unavailable' branch returning block"}
  ],
  "calibration_events": [],
  "verdict": "APPROVE|CHANGES_REQUESTED",
  "evidence_refs": ["ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **`BLOCKED`:** Unresolved Pass 1 `CRITICAL` defect (injection, data corruption, `#483` leak, out-of-scope mutation) or missing required test evidence. Escalate via `inbox_send(kind="escalation", ...)`.
- **`NEEDS_CONTEXT`:** Spec contradicts existing callers or requires an unapproved public API change. Queue via `inbox_send(kind="question", ...)`.
- After 3 failed review/fix cycles on the same defect, STOP and escalate.
