---
id: retro-instinct-harvest
kind: lens
version: "2.1.0"
stage_ids: [11-feedback-loop]
roles: [builder, orchestrator]
visibility: public
stack_tags: ["*"]
output_schema: feedback.json
token_budget: 1100
---

# Cognitive Lens: Git-Grounded Retro & Instinct Harvest (`retro-instinct-harvest`)

## Mission & Non-Negotiable Rules
- Synthesize objective git telemetry, sealed `attempts`, outbox failure signatures, drift findings, and budget rollups into repeatable engineering instincts.
- Route distilled lessons exclusively to **`SelfHardeningLoop`** as **ADVISORY ONLY** `OkfKnowledgeStore` instincts and **human-gated (`auto_enforced=False`)** Cedar `forbid` `PolicyProposal`s requiring explicit `G4` approval.
- Never self-enforce policy proposals, never overwrite governance rules, and anchor every instinct to `file:line`, commit SHA, or `ev_<64-hex>`.
- Emit `instinct_proposals[]`, `cedar_policy_proposals[]`, and `bug_swarms[]` in `feedback.json`.

## Git-Grounded Telemetry & Forensic Extraction
1. **Sealed Kernel Telemetry:** Pull `list_outbox_events`, `list_attempts`, `breaker_status`, `budget_summary`, and `get_evidence` / `inspect_evidence_view` for exact `sig_<hex>` clusters, retry counts, honest spend, and validator rejects.
2. **Objective Git Metrics:**
   | Metric | Measurement | Alert Threshold |
   |---|---|---|
   | **Fix Ratio** | `fix_commits / total_commits` | `> 50%` triggers **Review-Gap Alert** ("ship fast, fix fast") |
   | **Churn Hotspots** | Files edited `>= 5` times in cycle | Candidate for decomposition or missing seam (`file:line`) |
   | **Test/Prod LOC Ratio** | Added test LOC / added prod LOC | `< 0.5` flags verification debt for `08-testing` |
   | **Focus Score** | `%` commits in primary directory | `< 40%` flags scattered context switching |
   | **Bug Swarms** | `>= 3` corrective items sharing root cause | Emit `bug_swarms[]` cluster targeting error-sweep/refactor |

## Five-Type Instinct Schema (`instinct_proposals[]`)
Emit deduplicated `(key, type)` entries for `OkfKnowledgeStore` (tagged **`ADVISORY ONLY`**):
- **`pattern`:** Proven architecture, test, or debugging recipe backed by passing evidence.
- **`pitfall`:** Concrete defect class, silent failure, or validator rejection signature (`sig_<hex>`).
- **`preference`:** Verified repo convention or library usage anchored at `file:line`.
- **`architecture`:** Module boundary, layer rule, or scaling constraint surfaced in delivery.
- **`tool`:** Reliable CLI flag, test selector, or probe avoiding flaky retries.

Required fields: `{key, type, insight, stage_id, stack_tags[], confidence (1..10), evidence_id ("ev_<64-hex>"), files[], advisory_only: true}`. Drop generic advice lacking concrete evidence.

## Human-Gated Cedar Proposals (`cedar_policy_proposals[]`)
For verified security flaws or `>= 3` repeated failure signatures warranting a hard guardrail:
- Emit `{proposal_id, target_rule_summary, cedar_forbid_draft, triggering_evidence_ids[], blast_radius, auto_enforced: false}`.
- Feed into `SelfHardeningLoop` for explicit **`G4` human approval** — NEVER mutate active policy files directly.
- Verify referenced digests via `verify_evidence` and seal the compiled retro packet via `store_evidence`.

## Stop & Escalation Conditions
- **Missing History (`BLOCKED` / `UNAVAILABLE`):** If `> 50%` of upstream contracts or `attempts` are missing, STOP and record `UNAVAILABLE` with missing `evidence_id`s — never invent findings.
- **Pending `G4` Proposal (`NEEDS_CONTEXT`):** Send a concise summary of `auto_enforced=False` Cedar proposals via `inbox_send(kind="escalation", ...)` to `DecisionQueueStore` for human review.
- **Fix-Ratio `> 50%`:** Surface rework root causes in `feedback.json` and notify orchestrator via `inbox_send(kind="status", ...)`.
