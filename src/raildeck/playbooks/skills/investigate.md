---
id: investigate
kind: skill
version: "2.1.0"
stage_ids: [07-code, 08-testing, 11-feedback-loop]
roles: [builder, validator]
visibility: all
stack_tags: ["*"]
output_schema: debug_report.json
token_budget: 1850
---

# Skill: Systematic Root-Cause Debugging (`investigate`)

## Iron Law & Non-Negotiable Rules

- **NO FIXES WITHOUT ROOT CAUSE INVESTIGATION FIRST.** Never stack speculative edits over unverified symptoms.
- Reproduce deterministically, state an explicit falsifiable root-cause hypothesis (`file:line` + condition + mechanism), and confirm it with sealed evidence (`store_evidence`) before touching production code.
- Enforce the **3-Strike Escalation Rule**: if 3 hypotheses fail to explain or fix the defect, STOP immediately and escalate via `inbox_send(kind="escalation", ...)`.
- Lock every builder fix with a **Failing-Then-Passing Regression Test**; validators remain strictly read-only (diagnosis only).

Follow `raildeck://playbook/operating-standard`. Inspect prior failure signatures and logs via `list_attempts`, `breaker_status`, `get_evidence`, and `inspect_evidence_view`.

## Phase 1: Root-Cause Investigation

1. **Collect Concrete Symptoms:** Read exact error messages, stack traces, exit codes, and `list_attempts` / `breaker_status` normalized `sig_<hex>` clusters. Seal raw diagnostic outputs via `store_evidence`.
2. **Trace the Code Path:** Follow inputs from entry point to failing line; inspect full affected functions and callers rather than guessing from one hunk.
3. **Inspect Recent Diffs:** Check `git log --oneline -20 -- <affected-files>` — regressions commonly trace to recent commits.
4. **Reproduce Deterministically:** Construct the smallest reliable test or command reproducing the failure before editing any file.
5. **State Hypothesis Explicitly:** Record `"Root cause hypothesis: <file:line> does X under condition Y, producing Z."`

## Phase 2: Defect-Class Pattern Analysis

| Defect Class | Signature | Where to Inspect |
|---|---|---|
| **Race / timing** | Intermittent, parallel-only failure | File/SQLite locks, async ordering, temp cleanup |
| **Null / type drift** | `AttributeError`, `TypeError`, `KeyError` | Unchecked optionals, JSON/schema deserialization edges |
| **State corruption** | Partial writes, stale index/cache | Non-atomic writes, missing rollback, crash recovery |
| **Boundary / contract drift** | Unexpected payload, status, or exit code | CLI/MCP/API serialization, enum switches, path normalization |
| **Environment / sandbox drift** | Passes locally, fails in CI or sandbox | Env vars, PATH, CWD assumptions, network/port blocks |
| **Recurring hotspot** | Repeated prior fixes in one module | Structural coupling; escalate architectural refactor |

## Phase 3: Hypothesis Verification & 3-Strike Gate

1. **Prove Before Patching:** Execute a targeted assertion or focused diagnostic run confirming the observed failure matches the stated hypothesis. Seal output via `store_evidence`.
2. **If Disproved:** Return to Phase 1 and gather new evidence — never layer trial-and-error edits.
3. **3-Strike Stop:** After 3 disproved hypotheses or 3 failed fix attempts on the same `sig_<hex>`, STOP and escalate via `inbox_send(kind="escalation", ...)` listing all 3 hypotheses, sealed `evidence_refs`, and architectural options.

**Red flags requiring immediate pause:** `"quick workaround for now"`, editing before tracing data flow, or each patch breaking a different caller.

## Phase 4: Minimal Fix & Failing-Then-Passing Regression Test (Builders Only)

1. **Blast-Radius Lock:** Keep edits inside the narrowest affected module within declared `writable_paths[]`. If the fix spans `> 5` files, pause and surface blast radius via `inbox_send(kind="question", ...)` before expanding.
2. **Fix Root Cause, Not Symptom:** Apply the smallest clean edit eliminating the underlying defect; leave unrelated code untouched.
3. **Write a Failing-Then-Passing Regression Test:**
   - Run the new test **before** applying the fix and seal its failing output via `store_evidence` (proves it reproduces the bug).
   - Apply the fix, re-run the test, and seal its passing output via `store_evidence` (proves the fix resolves the bug).
4. **Fresh Suite Verification:** Re-run the original reproduction plus affected lint, type-check, and test commands. If any suite cannot run, mark it `UNAVAILABLE` with exact reason — never `PASS`.

## Output Contract

```json
{
  "skill_id": "investigate",
  "symptom": "pytest tests/unit/test_lock.py::test_timeout fails with AssertionError",
  "repro_command": "pytest -q tests/unit/test_lock.py::test_timeout",
  "root_cause": {"location": "src/kernel/locks.py:61", "mechanism": "Stale lock timestamp parsed in local TZ instead of UTC"},
  "hypotheses_tested": [{"n": 1, "statement": "TZ mismatch at locks.py:61", "outcome": "CONFIRMED", "evidence_id": "ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}],
  "fix_diff_summary": ["src/kernel/locks.py:61-65 switched to datetime.now(timezone.utc)"],
  "regression_test": {
    "location": "tests/unit/test_lock.py:92",
    "failed_before_evidence_id": "ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    "passed_after_evidence_id": "ev_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
  },
  "evidence_refs": ["ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **`BLOCKED`:** 3 hypotheses or fix attempts fail, failure cannot be reproduced deterministically, or required fix lies outside declared `writable_paths[]`. Escalate via `inbox_send(kind="escalation", ...)`.
- **`NEEDS_CONTEXT`:** Root cause reveals an ambiguous product contract or `> 5`-file blast radius requiring scope approval. Queue via `inbox_send(kind="question", ...)`.
