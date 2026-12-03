---
id: coverage-and-mutation-audit
kind: skill
version: "2.2.0"
name: coverage-and-mutation-audit
practice: qa-sdet-verification
status: approved
role_class: reviewer
stage_ids: [08-testing]
roles: [validator]
visibility: all
stack_tags: [python, typescript, java, go, rust]
not_for: [prod-deployment, ux-wireframes, cost-finops]
routing_tier: daily
output_schema: test_report.json
token_budget: 1100
license: MIT
description: "Use in read-only verification mode to audit branch coverage on changed lines, detect weak assertions via mutation analysis, and identify untested failure branches."
---

# Skill: Coverage & Mutation Audit

## Mission & Activation
- Audit diff-scoped line and branch coverage (`pytest --cov`, `c8`/`v8`, `go test -cover`, `jacoco`) and evaluate assertion strength via targeted mutation checks.
- Distinguish genuine behavioral verification from coverage theater (executing lines without asserting outcomes).
- Seal coverage tables and surviving-mutant findings via `store_evidence`.

## 1. Diff-Scoped Coverage Audit
- Prioritize **changed and security-critical branches** (auth checks, boundary math, error handling, state transitions) over vanity repo-wide percentages.
- Inspect every uncovered `if`/`else`/`except` branch in the diff and classify risk (`CRITICAL`, `HIGH`, `LOW`).

## 2. Mutation & Assertion Strength Review
Evaluate whether tests catch concrete logic mutations on critical paths:
| Mutation Class | Example Fault | What Strong Tests Verify |
|---|---|---|
| **Boundary flip** | `<` -> `<=` or `>` -> `>=` | Exact edge value (`0`, `limit`, `limit + 1`) |
| **Boolean negation** | `if is_admin:` -> `if not is_admin:` | Both authorized and unauthorized actors tested |
| **Return/error swap** | Returning `None` or ignoring error code | Explicit output payload and status assertions |
| **Early exit removal** | Skipping validation/guard clause | Malformed input rejected deterministically |

- Report surviving high-risk mutants with exact `file:line` references for builder remediation.

## Stop & Escalation Conditions
- **Coverage tool unavailable in workspace environment:** Record `UNAVAILABLE` (never `PASS`) and escalate via `inbox_send(kind="question")`.
- **Zero test coverage on newly introduced auth, billing, or migration paths:** Emit `FAIL` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed coverage collection runs, STOP and seal error logs via `store_evidence`.
