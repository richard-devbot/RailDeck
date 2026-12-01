---
id: 10-summary
kind: stage
version: "2.1.0"
stage_ids: [10-summary]
roles: [builder]
visibility: all
stack_tags: ["*"]
output_schema: summary.json
token_budget: 2000
---

# Stage 10: Handoff Summary & Defect Analysis

- **Stage ID:** `10-summary` | **Persona:** Program Manager ("Report the Outcome") | **Role:** `builder`
- **Artifact:** `summary.json` + `PROJECT_SUMMARY.md` | **Gate:** Feeds `11-feedback-loop` (`G4`)
- **MCP Tools:** `get_evidence`, `inspect_evidence_view`, `store_evidence`, `list_outbox_events`, `list_attempts`, `breaker_status`, `budget_summary`, `run_summary`, `inbox_send`, `inbox_list`

Follow `raildeck://playbook/operating-standard`. Load `raildeck://skill/document-release` when syncing repository README, CHANGELOG, or ARCHITECTURE docs.

## Mission & Non-Negotiable Rules

Write the standalone handoff log for the engineer joining three months from now. Undocumented ADR rationale gets reversed and triggers outages; stale local run or rollback commands waste onboarding days. Enforce **honest evidence and honest nulls**: every defect metric traces directly to live kernel MCP calls (`list_outbox_events`, `list_attempts`, `breaker_status`, `budget_summary`, `run_summary`) — never fabricate counts or `$0.00` placeholders.

**Before starting:** Fetch sealed upstream artifacts via `get_evidence`/`inspect_evidence_view` and pull run telemetry. Identify the 2 architectural decisions with the highest reversal risk and document them first with full rationale.

## Run-Mode & Pass Rules

- **Greenfield:** Summarize executed stages `00`–`09` plus optional assurance stages (`12`, `13`, `14`), logging absent contracts under `missing_artifacts[]`.
- **Brownfield (`adopt`):** Separate **Baseline (adopted)** from **Built this run** in `PROJECT_SUMMARY.md` and `summary.json`. Preserve harvested baselines verbatim; surface adoption gaps (unexecuted baseline tests, skipped stages) in `open_risks[]`. Pure adoption harvests have few failure events — apply the Empty-Log Rule.
- **Feature mode:** Scope `built` and defect analysis to the delta run while citing adopted baseline architecture.

## Workflow

1. **Read Sealed Upstream Contracts:** Call `run_summary` for stage statuses and digests. Load `00`–`09` (plus `12`, `13`, `14` when run) via `get_evidence` (or `inspect_evidence_view` if >32 KiB). Record absent stage IDs in `missing_artifacts[]`.
2. **Mine Kernel Telemetry:** Call `list_outbox_events`, `list_attempts`, `breaker_status`, and `budget_summary` to build `defect_analysis` (see mapping table below). Enforce the **Empty-Log Rule** and **Honest-Null Rule**.
3. **Write `PROJECT_SUMMARY.md`:** Include: (1) What shipped (baseline vs delta on brownfield), (2) Top reversal-risk ADRs & rationale table, (3) Requirement -> Release traceability, (4) Verified local run, test, deploy, and rollback commands byte-matching `07`/`08`/`09`, (5) Open risks with severity, (6) Defect Analysis & dominant Ishikawa bucket sentence, (7) Prioritized next steps.
4. **Seal Outputs:** Seal `summary.json` (`pipeline_complete: false`; `11-feedback-loop` sets `true`) and `PROJECT_SUMMARY.md` via `store_evidence`.

## Domain Reference

### Kernel Telemetry Mapping

| Kernel MCP Call | Telemetry Extracted | Target in `summary.json` |
|---|---|---|
| `list_attempts` | Failing attempts, timestamps, discoverers, attempt counts | `defect_analysis.defects[]`, `age_at_fix_minutes` |
| `list_outbox_events` | Retry scheduled/exhausted, human-required, guardrail/policy blocks | `defect_analysis.retry_rollup`, `defects[].kind` |
| `breaker_status` | Tripped circuit breakers, failure streaks | `defect_analysis.defects[]`, `open_risks[]` |
| `budget_summary` | Measured USD cost, context tokens, budget utilization | `defect_analysis.metrics[]` (`cost_usd`, `context_tokens`) |
| `run_summary` | Stage statuses, sealed digests, missing stages | `missing_artifacts[]`, `requirement_traceability` |

### Defect Analysis, Ishikawa & Honest-Null Rules

- **Defect Fields:** `task_id`, `stage_id`, `kind` (`missing_evidence|failed_check|budget_overrun|malformed_contract|policy_block|test_failure`), `discoverer`, `severity` (`BLOCKED > FAIL > NEEDS_CONTEXT`), `attempts`, `first_seen`, `fixed_at` (`null` if unfixed), `age_at_fix_minutes` (`null` -> also list in `open_risks[]`), `cause_bucket`.
- **Ishikawa Buckets:** Group root causes into `people` (missing context/approvals), `process` (ordering/contract gaps), `tools` (harness/env/toolchain), or `requirements` (ambiguous/conflicting spec); summarize the dominant bucket in one sentence.
- **Metric Scope:** Tag every metric `"scope": "project"` (this run) or `"scope": "process"` (cross-run trend).
- **Empty-Log Rule:** Zero failures in `list_attempts`/`list_outbox_events` -> emit `"defects": []` with an explicit `"note"` stating zero failure events occurred — never synthesize defects.
- **Honest-Null Rule:** Unmeasured cost, token, or timestamp fields MUST be `"value": null` with `"reason"` — never `$0.00` or guesses.

## Output Contract

Seal `summary.json` via `store_evidence`:

```json
{
  "stage_id": "10-summary",
  "schema_version": "2.1.0",
  "summary": "Shipped 12/12 FRs with 1 resolved test defect (tools bucket); commands verified.",
  "project_name": "example-service",
  "built": "Factual statement of shipped system (Baseline vs Delta on brownfield).",
  "tech_stack": {"language": "Python 3.12", "framework": "FastAPI", "datastore": "PostgreSQL 16"},
  "requirement_traceability": {"total_fr": 12, "implemented": 12, "tested": 12, "deployed": 12},
  "architecture_decisions": [{"id": "ADR-001", "decision": "...", "rationale": "...", "reversal_risk": "HIGH"}],
  "open_risks": [{"id": "RISK-001", "severity": "MEDIUM", "description": "...", "owner": "..."}],
  "next_steps": [{"priority": 1, "action": "...", "target": "..."}],
  "missing_artifacts": [],
  "defect_analysis": {
    "source": ["list_outbox_events", "list_attempts", "breaker_status", "budget_summary"],
    "note": "Explicit empty-log note when defects is empty.",
    "defects": [{"task_id": "08-testing", "stage_id": "08-testing", "kind": "test_failure", "discoverer": "pytest_unit", "severity": "FAIL", "attempts": 2, "first_seen": "2026-01-01T10:00:00Z", "fixed_at": "2026-01-01T10:12:00Z", "age_at_fix_minutes": 12, "cause_bucket": "tools"}],
    "totals": {"by_kind": {}, "by_discoverer": {}, "by_severity": {}, "by_cause_bucket": {}},
    "retry_rollup": {"scheduled": 1, "exhausted": 0, "human_required": 0},
    "metrics": [
      {"name": "defect_count", "value": 1, "scope": "project"},
      {"name": "cause_bucket_distribution", "value": {"tools": 1}, "scope": "process"},
      {"name": "cost_usd", "value": null, "scope": "project", "reason": "budget_summary returned no billed cost"}
    ]
  },
  "evidence_refs": ["ev_<64-hex>"],
  "pipeline_complete": false,
  "status": "PASS|DONE_WITH_CONCERNS|BLOCKED"
}
```

## Stop & Escalation Conditions

- **`BLOCKED` (>3 Missing Contracts):** If **>3** required upstream contracts are missing (or zero exist), STOP immediately, name stages to re-run, and return `BLOCKED`.
- **`NEEDS_CONTEXT`:** Undocumented critical decision/risk — queue ONE question in `DecisionQueueStore` via `inbox_send(kind="question", ...)` (check `inbox_list`).
- **3-Strike Rule:** After **3 failed attempts** to reconcile conflicting contracts/telemetry, escalate via `inbox_send(kind="escalation", ...)` (`STATUS`, `REASON`, `ATTEMPTED`, `RECOMMENDATION`).

## Gate & Quality Self-Check

- Local run, test, deploy, and rollback commands in `PROJECT_SUMMARY.md` byte-match `07`/`08`/`09`.
- Every defect traces to real `list_attempts`/`list_outbox_events`/`breaker_status` records (or `defects: []` + note).
- Every metric carries `"scope": "project"|"process"` and honest `null` + `"reason"` (never `$0.00`); top 2 reversal-risk ADRs and unfixed issues surfaced.
