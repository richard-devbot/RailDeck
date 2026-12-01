---
id: plan-eng-review
kind: skill
version: "2.1.0"
stage_ids: [02-requirements, 04-planning, 06-architecture]
roles: [orchestrator, builder, validator]
visibility: all
stack_tags: ["*"]
output_schema: eng_review_report.json
token_budget: 1850
---

# Skill: Engineering Plan Review (`plan-eng-review`)

## Mission & Non-Negotiable Rules

- Interrogate architecture, code quality, test coverage, and performance BEFORE writing code so hidden blast-radius and silent-failure landmines surface while fixes cost minutes.
- Emit mandatory **ASCII data-flow and test-coverage diagrams** plus an **Error/Rescue Map** and **Module-Level Parallelization Lane** table.
- Enforce the **Silent-Failure Critical-Gap Rule**: any production failure mode with NO test AND NO error handling AND silent impact is a **CRITICAL gap**.
- Route unresolved design forks to `DecisionQueueStore` via `inbox_send(kind="question", ...)` with 2–3 bounded options and one recommendation; seal reviews via `store_evidence`.

Follow `raildeck://playbook/operating-standard`. Load upstream specs via `get_evidence` / `inspect_evidence_view` and discover stack specialists via `discover_skills`.

## 15 Engineering-Manager Instincts

Apply these pattern-recognition lenses across every section:

1. **State diagnosis (Larson):** Identify whether the system is falling behind, treading water, repaying debt, or innovating; match intervention to state.
2. **Blast radius instinct:** Evaluate every decision by worst-case failure and count of affected users/systems.
3. **Boring by default (McKinley):** Spend the 3 innovation tokens only on true differentiation; pick proven tech everywhere else.
4. **Incremental over revolutionary (Fowler):** Strangler fig over big bang; canary over global cutover; refactor over rewrite.
5. **Systems over heroes (3 AM test):** Design for a tired engineer debugging at 3 AM, not peak heroics.
6. **Reversibility preference:** Feature flags, backward-compatible migrations, fast rollbacks keep wrong-decision cost low.
7. **Failure is information (Allspaw / SRE):** Design observable failure modes and blameless diagnostics into the system.
8. **Org structure is architecture (Conway's Law):** Align module ownership boundaries with team/agent boundaries.
9. **DX is product quality:** Slow CI, broken local dev, and painful deploys predict production defects.
10. **Essential vs accidental complexity (Brooks):** Challenge every abstraction: does it solve a domain problem or a self-inflicted one?
11. **Two-week smell test:** If a competent engineer cannot ship a small change in two weeks, architecture is hiding onboarding debt.
12. **Glue work awareness (Reilly):** Name coordination overhead explicitly; prevent unbounded cross-module coupling.
13. **Make the change easy, then make the easy change (Beck):** Separate structural refactors from behavioral edits.
14. **Own your code in production (Majors):** Operational runbooks, telemetry, and rollback belong inside scope, not afterthoughts.
15. **Error budgets over uptime targets (SRE):** Translate reliability SLOs into explicit failure budgets and alert thresholds.

## Step 0: Scope & Complexity Challenge

Before section walk-through, answer 5 checks:
1. **Existing reuse:** Which existing modules already solve part or all of each sub-problem?
2. **Minimal diff:** What smallest set of file edits satisfies all acceptance criteria?
3. **Complexity smell test:** If the plan touches `> 8` files or adds `> 2` new services/classes, challenge whether fewer moving parts work.
4. **Stdlib / existing-dep check:** Flag custom reimplementations of stdlib or installed library primitives.
5. **Distribution check:** Confirm packaging, wheel/container budget, CI gates, and rollback are accounted for.

## Four-Section Sequential Audit (Max 8 Findings Per Section)

### 1. Architecture & ASCII Diagrams
- Verify acyclic layer direction, trust boundaries (auth, tenant isolation, untrusted inputs), and realistic production failure scenarios (timeouts, partial writes, restarts, schema drift).
- Emit an ASCII diagram for non-obvious pipelines or state machines. **Diagram Maintenance Rule:** stale diagrams actively mislead; update or flag every touched stale diagram in the same change.

### 2. Code Quality & Error/Rescue Map
- Check cohesion, file/function size caps, boundary inputs (null/empty, invalid types, idempotency, concurrency locks).
- Populate an explicit **Error/Rescue Map** for every new external/IO/state call:

| Method / Callsite | Failure / Exception | Rescued? | User / Caller Sees |
|---|---|---|---|
| `store.commit()` | `SQLiteOperationalError` (lock timeout) | Yes (retry 3x -> `BLOCKED`) | Structured lock-timeout error + `evidence_id` |

- **Silent-Failure Critical-Gap Rule:** If ANY failure mode has **no test** AND **no error handling** AND **would fail silently**, mark it `[CRITICAL]` and block sign-off.

### 3. Test Coverage Diagram & Regression Iron Rule
- Trace every planned codepath and user flow (happy path, double-submit, abort, stale state, slow dependency, empty/max boundaries).
- Rate existing/planned tests: `***` (edge + error paths), `**` (happy path), `*` (smoke only), or `[GAP]`.
- **Regression Iron Rule:** Any change to existing behavior lacking a test requires an explicit regression test before landing.
- Classify new tests: Unit (pure logic), Integration/`[->E2E]` (API/DB/auth mutations), or `[->EVAL]` (prompts/tool contracts).

### 4. Performance & Module-Level Parallelization Lanes
- Flag N+1 queries, unbounded scans, cold-start regressions, lock contention, and cache-invalidation hazards.
- When `>= 2` independent workstreams exist, map module-level parallel lanes (never file-level guesses):

| Step | Modules Touched | Depends On | Parallel Lane |
|---|---|---|---|
| Data schema + repo | `contracts/`, `kernel/` | — | Lane A |
| UI projection | `surfaces/web/` | Data schema | Lane B |

## Output Contract

Tag findings `[SEVERITY] (confidence: N/10) path:line — failure mode and fix` (show `>= 7/10`, caveat `5–6/10`, suppress `< 5/10` unless `CRITICAL`). Seal via `store_evidence`:

```json
{
  "skill_id": "plan-eng-review",
  "scope_verdict": "ACCEPTED|REDUCED|NEEDS_DECISION",
  "critical_silent_failure_gaps": 0,
  "findings": [
    {"section": "architecture|quality|tests|performance", "severity": "CRITICAL|HIGH|MEDIUM|LOW", "confidence": 9, "location": "src/service.py:88", "detail": "Swallowed TimeoutError returns empty list silently."}
  ],
  "ascii_coverage_map": "entry -> validate [***] -> persist [GAP: lock timeout]",
  "parallel_lanes": [{"lane": "A", "modules": ["contracts/"], "depends_on": []}],
  "open_decisions": [],
  "evidence_refs": ["ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **`BLOCKED`:** Unresolved `CRITICAL` silent-failure gap, cyclic layer violation, or unresolvable scale/security constraint. Escalate via `inbox_send(kind="escalation", ...)`.
- **`NEEDS_CONTEXT`:** Architecture fork affecting product behavior, paid infra, or public APIs. Queue via `inbox_send(kind="question", ...)` with 2–3 options and effort estimates.
- After 3 failed attempts to reconcile conflicting constraints, STOP and escalate.
