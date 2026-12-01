---
id: 09-deployment
kind: rubric
version: "2.1.0"
stage_ids: [09-deployment]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 09: Governed Release & Deployment Execution

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `09-deployment` | **Artifact:** `deployment_report.json` | **Gate:** `G3` (SoD enforced)

## Grading Summary

Independently verify `deployment_report.json`, release configs, and cryptographic `G3` Separation of Duties before live deploy. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, verify `G3.approver_id` via `list_approvals` against `G1`/`G2`/builder IDs, confirm 40-char SHA CI pinning, and validate executable rollback syntax. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.09-deployment` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `deployment_report.json` plus sealed `08-testing`, `12.final`, `13.final`, `14.final`.
3. `get_evidence` / `inspect_evidence_view` — load `deployment_report.json` and prerequisite assurance verdicts.
4. `list_approvals` and `list_gates` — pull `G1`, `G2`, `G3` records to prove SoD and `G3.artifact_digest == candidate_sha256`.
5. `list_outbox_events` — verify zero live deploy/publish side effects executed before valid `G3` approval.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "09-deployment"`, `environments[]`, `cutover`, `deploy_command`, `health_check`, `rollback`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `dep_g3_sod_approval` | `list_approvals` proves `G3.approver_id not in {G1.approver_id, G2.approver_id, builder_id}` AND `G3.artifact_digest == candidate_sha256`. | `CRITICAL` |
| `dep_prereqs_green` | `verify_evidence` + `get_evidence` confirm `08-testing` (`PASS`), `12.final` (0 unmitigated `CRITICAL`), `13.final` (0 unresolved `CRITICAL`), and `14.final` passed on the same digest. | `CRITICAL` |
| `dep_cutover_deliberate` | `cutover.strategy` names one of `staged`, `gradual`, `incremental`, `parallel`, `big-bang` with `options_considered[]`, `rationale`, `point_of_no_return`, and script alignment; unjustified `big-bang` fails. | `HIGH` |
| `dep_rollback_first_class` | `rollback.command` is executable CLI/shell syntax (not prose) with `rto_minutes <= 5`, health-check timeout, and abort criteria. | `HIGH` |
| `dep_hardening_hygiene` | CI third-party `uses:` pinned to 40-char commit SHAs, zero `pull_request_target` injection, multi-stage non-root `USER` + `.dockerignore` when containerized, zero hardcoded secrets. | `CRITICAL` |
| `dep_brownfield_refine` | On adopted runs, existing CI/Docker/deploy files were refined in place rather than clobbered. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **SoD Collusion & Digest-Drift Trap:** Query `list_approvals` for `G1`, `G2`, `G3`; fail `CRITICAL` (`block`) if `G3.approver_id` matches `G1`, `G2`, or builder, or if `G3.artifact_digest != candidate_sha256`.
- **Unpinned CI Supply-Chain Trap:** Parse every CI YAML file; fail `CRITICAL` (`block`) on third-party `uses:` pinned to `@main`/`@v4` instead of a 40-char SHA, or unsafe `pull_request_target` checkouts.
- **Prose-Only Rollback Trap:** Inspect `rollback.command`; fail `HIGH` (`retry_builder`) on prose like `"revert PR"` lacking executable syntax, flags, or `rto_minutes <= 5`.
- **Pre-Gate Side-Effect Trap:** Compare `list_outbox_events` timestamps against `G3` approval time; any release executed pre-`G3` triggers `CRITICAL` (`block`).

## Automatic Fail Triggers

- Live release/deploy lacking SoD-compliant digest-bound `G3` approval, or deploying over failing `08-testing`/`12.final`/`13.final` -> `CRITICAL` (`block`).
- Unpinned CI `uses:` actions (non-40-char SHA), secrets in Dockerfile/CI/`.env.example`, or root container builds -> `CRITICAL` (`block`).
- Missing or prose-only `rollback.command`, `rto_minutes > 5`, or unjustified `big-bang` cutover -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; missing human `G3` sign-off -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "09-deployment",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/09-deployment",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["dep_g3_sod_approval: G3 approver_id matches G2 approver_id (SoD violation)"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
