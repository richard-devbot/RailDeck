# Skill: Systematic Root-Cause Debugging (`investigate`)

- **URI:** `raildeck://skill/investigate`
- **Best For:** Stage `07-code` bug fixes, `08-testing` failure triage, and incident root-cause analysis
- **Role Compatibility:** Builder (diagnose + fix), Validator (root-cause diagnosis only, read-only)

## Iron Law

**NO FIXES WITHOUT ROOT CAUSE INVESTIGATION FIRST.**

Patching symptoms produces whack-a-mole regressions and hides structural defects. Reproduce the failure, isolate the exact mechanism, confirm your hypothesis with evidence, then apply the minimal fix and lock it with a failing-then-passing regression test.

Follow `raildeck://playbook/operating-standard`.

## Phase 1: Root Cause Investigation

1. **Collect Concrete Symptoms:** Read exact error messages, stack traces, exit codes, and failing assertions. Seal diagnostic outputs in `EvidenceStore`.
2. **Trace the Code Path:** Follow data from entry point to failure line; read the full affected functions and their callers rather than guessing from a single line.
3. **Inspect Recent Diffs:** Check `git log --oneline -20 -- <affected-files>` and recent commits — a newly broken behavior usually traces to a recent change.
4. **Reproduce Deterministically:** Construct the smallest reliable command or test case that triggers the bug before touching production code.
5. **State Hypothesis Explicitly:** Write `"Root cause hypothesis: <file:line> does X under condition Y, causing Z."`

## Phase 2: Pattern Analysis

Check whether the failure matches a classic defect class:

| Pattern | Signature | Where to Inspect |
|---|---|---|
| **Race / timing** | Intermittent, parallel-only | Shared files/SQLite locks, async ordering, temp cleanup |
| **Null / type propagation** | `AttributeError`, `TypeError`, missing key | Unchecked optionals, schema/deserialization edges |
| **State corruption** | Partial writes, stale records | Non-atomic writes, missing rollback, cache/index drift |
| **Boundary / contract drift** | Unexpected payload or exit code | CLI/MCP/API serialization, enum mismatch, path normalization |
| **Environment / config drift** | Passes locally, fails in CI/sandbox | Env vars, PATH, CWD assumptions, network/port sandbox |
| **Recurring hotspot** | Multiple prior fixes in same file | Architectural smell — consider structural fix instead of patch |

## Phase 3: Hypothesis Testing & 3-Strike Rule

1. **Verify Before Fixing:** Prove the hypothesis with a targeted test, assertion, or focused diagnostic run. Confirm observed behavior matches your prediction.
2. **If Disproved:** Return to Phase 1 and inspect new evidence — never stack speculative edits.
3. **3-Strike Escalation Rule:** If 3 hypotheses fail to explain or resolve the bug, **STOP immediately**. Escalate via `DecisionQueueStore` / `BLOCKED` with:
   - What was tested (all 3 hypotheses + sealed evidence)
   - Why the architecture or environment assumptions may be wrong
   - Concrete options for the operator/orchestrator

**Red flags to stop on:** "Quick workaround for now", editing before tracing data flow, or each fix breaking a different caller.

## Phase 4: Minimal Fix & Regression Proof (Builders Only)

1. **Scope Lock:** Restrict edits to the narrowest affected module within your declared writable paths. If the fix unexpectedly spans >5 files, pause and flag the blast radius before expanding scope.
2. **Fix Root Cause, Not Symptom:** Make the smallest clean edit that eliminates the underlying defect; do not refactor unrelated code.
3. **Write a Meaningful Regression Test:**
   - Verify the test **FAILS** before the fix (proves it reproduces the bug).
   - Verify the test **PASSES** after the fix (proves the fix works).
4. **Fresh Full Verification:** Re-run the original reproduction AND the relevant test/lint/type suite, sealing outputs in `EvidenceStore`. Never claim "this should fix it" without observed passing output.

## Structured Debug Report

- **Symptom:** Observed failure and reproduction command
- **Root Cause:** Exact `file:line` and failure mechanism
- **Fix:** Concrete diff summary (`file:line`)
- **Regression Test:** Exact test `file:line` (confirmed fail-before / pass-after)
- **Evidence:** Sealed `evidence_id` digests for repro and verification runs
- **Status:** `DONE | DONE_WITH_CONCERNS | BLOCKED`
