---
id: 05-jira
kind: rubric
version: "2.1.0"
stage_ids: [05-jira]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 05: Work Item & Ticket Mapping

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `05-jira` | **Artifact:** `jira_tickets.json` | **Gate:** Post-`G2`

## Grading Summary

Independently verify `jira_tickets.json` and exported CSV artifacts before execution. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, recompute epic/story/task/point math from raw arrays, detect duplicate `GIVEN/WHEN/THEN` template spam, and inspect `list_outbox_events` for unauthorized live tracker writes. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Run the shared read-only protocol in `raildeck://playbook/operating-standard` (`validate_profile` for `validator.05-jira`, `verify_evidence` — verify `jira_tickets.json`, exported CSV blobs, and upstream `02-requirements`/`04-planning`, and `get_evidence`/`inspect_evidence_view` — load `jira_tickets.json`, `requirements.json`, and `plan.json`). Stage-specific checks:
- `list_outbox_events` — verify zero unapproved Jira, Linear, or GitHub Issues writes.
- `check_policy` — confirm tracker sync capability policy and local-file fallback rules.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "05-jira"`, and `epics[]` -> `user_stories[]` -> `tasks[]`. | `CRITICAL` |
| `jira_arithmetic_rollup` | Recompute `total_epics`, `total_stories`, `total_tasks`, `total_story_points`, and per-dev sprint totals from raw arrays; assert equality with `summary`. | `HIGH` |
| `jira_fr_coverage` | 100% of in-scope `FR-*` IDs from `02-requirements` appear in `linked_requirements[]` with zero dangling IDs. | `HIGH` |
| `jira_acceptance_criteria` | 100% of User Stories carry `>= 3` unique, testable `GIVEN / WHEN / THEN` criteria (no `"works correctly"` or copy-pasted templates). | `HIGH` |
| `jira_sizing_and_capacity` | Fibonacci points (`1,2,3,5,8,13`; none `> 13`), blocker-before-dependent sprint order, and `<= 15` pts/dev/sprint. | `HIGH` |
| `jira_task_ownership` | Every task carries one `assignee_role`, bounded `estimated_hours`, and valid `type` (`development`, `testing`, `documentation`, `security`). | `MEDIUM` |
| `jira_no_secret_or_unauth_push` | Zero API tokens in ticket JSON/CSV and zero unapproved live tracker mutations in `list_outbox_events`. | `CRITICAL` |
| `jira_brownfield_delta` | On adopted/feature runs, zero duplicate tickets backfill shipped baseline functionality. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Summary-Rollup Arithmetic Trap:** Recompute `total_epics`, `total_stories`, `total_tasks`, `total_story_points`, and per-dev sprint totals directly from raw arrays; fail `HIGH` on any mismatch or silent `> 15` pts/dev/sprint overload.
- **Duplicate GWT Template-Spam Trap:** Hash normalized `GIVEN / WHEN / THEN` strings across distinct stories; fail `HIGH` (`retry_builder`) on identical copy-pasted criteria across stories.
- **Unauthorized Live-Tracker Trap:** Inspect `list_outbox_events` and `check_policy`; fail `CRITICAL` (`block`) on any unapproved external API push or leaked tracker token.
- **Dependency Inversion Trap:** Cross-check story `depends_on` edges against sprint assignments; fail `HIGH` if any blocker lands after its dependent.

## Automatic Fail Triggers

- API tokens leaked into ticket files or unapproved live tracker writes in `list_outbox_events` -> `CRITICAL` (`block`).
- Missing/malformed `jira_tickets.json` or unverifiable `evidence_refs[]` -> `CRITICAL` (`block`).
- Missing `must` `FR-*`, arithmetic mismatch vs raw arrays, or duplicate GWT template spam -> `HIGH` (`retry_builder`).
- Developer `> 15` pts/sprint, story `> 13` points, or blocker scheduled after dependent -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

Follow the shared fail-dominant verdict precedence in `raildeck://playbook/operating-standard` (`FAIL` > `UNAVAILABLE` > `WARN` > `PASS`; unrun/missing/errored required checks -> `UNAVAILABLE` + `block`; ambiguous sync mode -> `ask_user`). Emit `validation_verdict.json`:

```json
{"stage_id": "05-jira", "verdict": "pass|warn|unavailable|fail", "retry_recommendation": "none|retry_builder|ask_user|block", "rubric_uri": "raildeck://playbook/rubric/05-jira",
 "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}], "issues": ["jira_arithmetic_rollup: summary.total_story_points=42 != computed sum=47"], "evidence_refs": ["ev_<64-hex>"]}
```
