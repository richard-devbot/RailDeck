# Skill: Engineering Plan Review (`plan-eng-review`)

- **URI:** `raildeck://skill/plan-eng-review`
- **Best For:** Stages `02-requirements`, `04-planning`, `06-architecture`, and any pre-implementation design review
- **Role Compatibility:** Orchestrator, Builder, Validator

Lock in an execution plan before writing code: challenge scope, map architecture and data flow, trace every codepath and user flow with an ASCII coverage diagram, expose edge cases and failure modes, and verify performance and distribution readiness.

Follow `raildeck://playbook/operating-standard`. Route unresolved design forks to `DecisionQueueStore` with concrete options and one opinionated recommendation.

## Core Engineering Instincts

Apply these lenses throughout every review:
- **Blast radius instinct:** What is the worst-case failure and how many users/systems does it affect?
- **Boring by default:** Spend innovation tokens only where differentiation demands it; prefer proven patterns everywhere else.
- **Systems over heroes:** Design for a tired engineer at 3 AM, not peak heroics.
- **Reversibility preference:** Feature flags, staged rollouts, backward-compatible migrations, fast rollbacks.
- **Essential vs accidental complexity:** Ask whether each new abstraction solves a real domain problem or a self-inflicted one.
- **Make the change easy, then make the easy change:** Separate structural refactors from behavioral edits.
- **Completeness over shortcuts:** When covering edge cases and tests costs minutes, recommend the complete fix over brittle shortcuts.

## Step 0: Scope & Complexity Challenge

Before reviewing sections, answer:
1. **Existing reuse:** What code in the repository already partially or fully solves each sub-problem?
2. **Minimal viable diff:** What is the smallest set of file edits and abstractions that achieves the stated goal?
3. **Complexity smell test:** If the plan touches >8 files or introduces >2 new services/classes, explicitly challenge whether fewer moving parts achieve the same outcome.
4. **Built-in check:** Does the language stdlib or existing dependency already provide this capability? Flag custom reimplementations.
5. **Distribution check:** If introducing a new CLI, wheel, container, or service, verify packaging, CI/CD, and rollback are accounted for (or explicitly listed as out-of-scope).

Once scope is confirmed, commit fully — do not silently drop planned components later.

## Review Sections (Walk Sequentially, Max 8 Top Issues Each)

### 1. Architecture Review
- Component boundaries, layer direction (acyclic dependencies), and coupling.
- Data flow and trust boundaries (auth, authorization, tenant isolation, untrusted input handling).
- Realistic production failure scenarios for every new integration or codepath (timeouts, partial writes, restarts, schema drift).
- Include concise ASCII diagrams for non-obvious pipelines, state machines, and data flows; flag stale diagrams in touched files.

### 2. Code Quality Review
- Module cohesion, DRY violations, file/function size budgets, and explicit error paths.
- Boundary handling: null/empty inputs, invalid types, idempotency, concurrency races, and retry safety.

### 3. Test & Coverage Review (ASCII Diagram Required)
1. **Trace every planned codepath:** Entry points -> validation -> transformations -> side effects -> error handlers.
2. **Trace every user/operator flow:** Happy path, double-submit, mid-operation abort, stale state, slow dependency, empty/max boundary states.
3. **Score existing/planned tests:** `★★★` (edge cases + error paths), `★★` (happy path), `★` (smoke/non-throw only), or `[GAP]`.
4. **Test-tier selection:**
   - **Unit:** Pure functions, helpers, single-module edge cases.
   - **Integration / `[->E2E]`:** Multi-component flows (API -> DB -> worker), auth, payments, data mutations.
   - **`[->EVAL]`:** Prompt templates, system instructions, or LLM tool-contract changes.
5. **Regression Iron Rule:** Any change to existing behavior lacking test coverage requires an explicit regression test — no exceptions.
6. Emit a compact ASCII coverage map showing tested paths, `[GAP]` items, and concrete test files/assertions to add.

### 4. Performance Review
- N+1 queries, unbounded scans, memory spikes, cold-start regressions, lock contention, and caching invalidation hazards.

## Confidence Calibration & Output

Tag every finding: `[SEVERITY] (confidence: N/10) path:line — concrete failure mode and fix`.
- `9–10`: Verified in code/plan; show directly.
- `7–8`: High-confidence pattern; show directly.
- `5–6`: Medium confidence; flag explicitly for verification.
- `<5`: Suppress unless `CRITICAL`/`P0`.

Close with a structured summary: Scope Verdict, Architecture/Quality/Test/Performance Findings, ASCII Coverage Map, Open `DecisionQueueStore` Questions, and `STATUS: DONE | DONE_WITH_CONCERNS | NEEDS_CONTEXT`.
