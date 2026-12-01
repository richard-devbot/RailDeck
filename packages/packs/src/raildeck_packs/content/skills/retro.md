---
id: retro
kind: skill
version: "2.1.0"
name: retro
stage_ids: [10-summary, 11-feedback-loop]
roles: [builder, orchestrator]
visibility: all
stack_tags: ["*"]
routing_tier: daily
output_schema: feedback.json
token_budget: 1400
license: MIT
collection: general
description: "Use PROACTIVELY during run retrospectives and feedback loops to compute git-grounded engineering telemetry (fix-ratio, churn hotspots, test-to-prod LOC, focus score) and harvest advisory OKF instincts."
---

# Engineering Retrospective & Instinct Harvest

## Mission & Activation
- Use in `10-summary` and `11-feedback-loop` to run an evidence-grounded retrospective from real `git log` history and sealed Raildeck run records (`list_attempts`, `list_outbox_events`, `budget_summary`).
- Anchor every praise, bottleneck, and improvement proposal in concrete commit SHAs, file churn counts, and failure rates — never vague team platitudes. Emit structured advisory instincts for `OkfKnowledgeStore` and human-gated (`auto_enforced=False`) policy proposals.
- Seal raw git telemetry and retro reports in `EvidenceStore` via `store_evidence`.

## 1. Git-Grounded Telemetry Collection

Run deterministic read-only git queries over the chosen window (default: last 7 days or active run branch):
```bash
git log --since="7 days ago" --format="%H|%an|%ae|%ai|%s" --numstat
git log --since="7 days ago" --name-only --pretty=format: | sort | uniq -c | sort -rn | head -20
```
Compute these exact metrics (record `null` with reason if git history is empty — never invent numbers):
1. **Commit & PR Velocity:** Total commits, net LOC (`+insertions / -deletions`), median & p95 commit/PR size.
2. **Test-vs-Prod LOC Ratio:** `test_loc_added / max(1, prod_loc_added)` — flag `< 0.25` when shipping non-trivial feature/bugfix changes.
3. **Fix-Ratio Alert (`> 50%`):** Share of commits prefixed or classified as `fix:` / `hotfix:` / `revert:` — **if `> 50%`, raise an explicit review/testing gap warning** (*"ship fast, fix fast"*).
4. **File Churn Hotspots:** Any file modified `>= 5` times in the window (signals unstable interface, missing abstraction, or recurring bug swarm).
5. **Focus Score:** Percentage of commits concentrated in the top 1–2 directories (detects thrashing / context-switching).
6. **Work Session Distribution:** Cluster commit timestamps into Deep (`>= 50m`), Medium (`20–50m`), and Micro (`< 20m`) sessions; note AI co-author attribution where present in commit trailers.
7. **Ship of the Window:** Single highest-impact merged change backed by commit SHA and verified test evidence.

## 2. Data-Anchored Synthesis Rules

- **Praise with receipts:** Cite exact commits, reduced complexity, or caught bugs.
- **Growth areas with receipts:** Pair each bottleneck (high fix-ratio, hot-file churn, skipped tests, repeated `FAIL` attempts from `list_attempts`) with one concrete corrective or preventive change.
- **Bug-swarm threshold:** When `>= 3` corrective fixes cluster in the same module or error signature, classify as a systemic defect requiring a targeted refactor/guardrail task.

## 3. Structured Instinct & Policy Harvest Schema

Emit reusable lessons in a strict 5-type taxonomy (`pattern | pitfall | preference | architecture | tool`) deduplicated by `(key, type)`:
```json
{
  "instinct_proposals": [
    {
      "type": "pitfall",
      "key": "missing-enum-branch-outside-diff",
      "insight": "Adding a new status enum variant broke switch statements in 2 untouched files; grep sibling variants before finishing.",
      "confidence": 8,
      "advisory_only": true,
      "source": "git:abc1234",
      "files": ["src/orders/state.py"]
    }
  ],
  "cedar_policy_proposals": [
    {
      "proposal_id": "prop-001",
      "rationale": "Prevent unpinned CI actions after repeated supply-chain review failures",
      "auto_enforced": false
    }
  ]
}
```
All harvested instincts remain **advisory only**; any Cedar/policy rule proposal MUST set `auto_enforced: false` and await explicit `G4` human approval.

## Stop & Escalation Conditions

- **Empty or unreadable git history:** If the workspace is not a git repo or has zero commits in the window, record `UNAVAILABLE` for git metrics and escalate via `inbox_send(kind="question")` (`NEEDS_CONTEXT`) rather than fabricating telemetry.
- **Systemic failure spike:** If run failure/fix-ratio exceeds `50%` or a security/compliance regression repeated across `>= 2` iterations, escalate via `DecisionQueueStore` (`inbox_send(kind="escalation")`).
- **3-strike rule:** After 3 failed attempts to correlate git and run-ledger records, STOP (`BLOCKED`) and seal raw outputs in `EvidenceStore`.
