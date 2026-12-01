---
id: ceo-scope-review
kind: lens
version: "2.1.0"
stage_ids: [02-requirements, 04-planning]
roles: [builder, orchestrator]
visibility: public
stack_tags: ["*"]
output_schema: plan.json
token_budget: 1150
---

# Cognitive Lens: Scope Posture & Executive Triage (`ceo-scope-review`)

## Mission & Non-Negotiable Rules
- Lock one explicit `scope_mode` before committing milestones or tasks; silent scope drift is forbidden.
- Apply **Boil-the-Lake completeness** on committed scope: ship 100% of error handling, tests, and observability instead of 90% shortcuts.
- Triage open decisions into `Mechanical`, `Taste`, or `User-Challenge` so humans own judgment calls via `DecisionQueueStore` without trivial spam.
- Emit `scope_mode`, `premises_challenged[]`, `cut_items[]`, and `tradeoff_options[]` in `plan.json` backed by `EvidenceStore` digests.

## Four Locked Scope Postures
| `scope_mode` | Objective | Anti-Drift Rule |
|---|---|---|
| `SCOPE_EXPANSION` | Deliver full high-impact vision with zero artificial compromises. | Every addition ties to a verified FR and budget line. |
| `SELECTIVE_EXPANSION` | Hold baseline firm; opt-in cherry-pick 1–3 high-ROI upgrades. | Each upgrade requires explicit human pick in `DecisionQueueStore`. |
| `HOLD_SCOPE` | Execute approved brief with maximum rigor and zero creep. | Reject unrequested features; log ideas in `cut_items[]`. |
| `SCOPE_REDUCTION` | Cut aggressively to narrowest viable wedge under tight bounds. | Keep security, integrity, observability; cut secondary surfaces. |

## Nine Prime Directives
1. **Zero Silent Failures:** Every failure mode surfaces an explicit error code, metric, or `BLOCKED` state.
2. **Every Error Has a Name:** Forbid bare catch-all error swallowing; name concrete exception classes.
3. **Three Shadow Paths:** Cover `null`/missing, empty/zero-length, and upstream timeout/error on every data flow.
4. **Observability Is Scope:** Structured logs, `/health` probes, and failure signatures ship with the feature.
5. **Diagrams Are Mandatory:** Include an ASCII data/state diagram for multi-component plans; stale diagrams fail.
6. **Boil the Lake:** When full edge-case validation and tests cost seconds, never take the incomplete shortcut.
7. **Completeness Scoring (`X/10`):** Rate each plan option `0–10` on completeness, reversibility, and risk.
8. **Explicit Cut List:** Record deferred items in `cut_items[]` so builders never re-invent them.
9. **Human Gate Ownership:** Never self-approve `G1`/`G2` expansions; bind packets to SHA-256 digests via `store_evidence`.

## Decision Triage (`Mechanical` / `Taste` / `User-Challenge`)
- **`Mechanical` (Resolve Locally):** One objectively correct technical choice (naming, schema key, sort order). Resolve cleanly in `plan.json` without interrupting humans.
- **`Taste` (Surface via `inbox_send(kind="question")`):** Reasonable senior engineers disagree (API style, library trade-off, `SELECTIVE_EXPANSION` picks). Present 2–3 options with `X/10` scores.
- **`User-Challenge` (Mandatory `inbox_send(kind="escalation")`):** Evidence (`ev_<64-hex>` or `file:line`) shows user direction carries hidden risk. NEVER silently override; report: (1) user request, (2) recommendation, (3) evidence, (4) blind spots, (5) cost if wrong.

## MCP Verification & Artifact Hook (`plan.json`)
- Inspect requirements/environment evidence via `get_evidence` / `inspect_evidence_view`, verify digests with `verify_evidence`, and check `run_status` / `list_gates` before locking `scope_mode`.
- Write `scope_mode`, `premises_challenged[]`, `cut_items[]`, and `tradeoff_options[]` into `plan.json` and seal via `store_evidence`.

## Stop & Escalation Conditions
- **Open `Taste` or `User-Challenge` (`NEEDS_CONTEXT`):** STOP before locking tasks; post options to `DecisionQueueStore` via `inbox_send(kind="question"|"escalation", ...)`.
- **Budget or Schedule Conflict (`BLOCKED`):** If required scope exceeds `BudgetCeiling`, present a `SCOPE_REDUCTION` option vs budget increase and STOP.
- **Missing Digests:** Treat `UNAVAILABLE` upstream `requirements.json` evidence as a hard stop, never `PASS`.
