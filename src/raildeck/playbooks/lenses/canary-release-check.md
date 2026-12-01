---
id: canary-release-check
kind: lens
version: "2.1.0"
stage_ids: [09-deployment]
roles: [builder, validator, adjudicator]
visibility: public
stack_tags: [docker, kubernetes, helm, terraform, ansible, github-actions, aws, gcp, azure]
output_schema: deployment_report.json
token_budget: 1100
---

# Cognitive Lens: Canary Release & Rollback Readiness (`canary-release-check`)

## Mission & Non-Negotiable Rules
- Treat every release as a reversible state transition verified by pre-deploy baselines, **delta-only alerting**, **`>=2` consecutive-check anti-flap**, and an executable rollback plan.
- Verify cryptographic `G3` Separation of Duties via `list_approvals` before promotion: `G3` approver MUST differ from `G1`/`G2` approvers and builders NEVER self-approve.
- Enforce quantitative SLI / latency / Core Web Vitals (CWV) budgets relative to baseline; never alert on uncalibrated absolutes.
- Emit `sli_baselines[]`, `rollback_triggers[]`, `rollback_verified`, and `sod_checked` in `deployment_report.json` backed by `EvidenceStore` digests.

## Pre-Release Blast-Radius & Reversibility Check
1. **Receipts & SoD:** Call `list_approvals`, `list_gates`, and `verify_evidence` to prove `07-code`, `08-testing`, and security digests match the candidate commit SHA and satisfy `G3` SoD.
2. **Migration Reversibility:** Confirm expand-and-contract compatibility so the prior binary runs cleanly against the new schema during canary and rollback; flag destructive drops as `BLOCKED`.
3. **Supply Chain & Probes:** Verify zero plaintext secrets in manifests, pinned container digests / 40-char CI action SHAs, and working `/health` + `/ready` checks.

## Delta-Only Alerting & Anti-Flap Protocol
Alert strictly on **deltas against pre-deploy baseline** ("alert on regressions, not inherited noise"):
| Signal Delta vs Baseline | Severity | Anti-Flap Rule | Action |
|---|---|---|---|
| `/health` fail or 5xx delta `>= +1.0%` | `CRITICAL` | `>= 2` consecutive probes (immediate on outage) | Halt rollout and execute verified rollback |
| New unhandled exceptions / console errors | `HIGH` | `>= 2` consecutive probes | Pause canary, seal logs via `store_evidence` |
| p95 latency `> +50%` or `> +500ms` (warn `> +20%`) | `MEDIUM` | `>= 2` consecutive probes | Hold ramp; inspect bottleneck |
| Bundle `> +25%` (warn `> +10%`) or new 404s | `LOW` | `>= 2` consecutive probes | Log defect or patch before cutover |

- **Anti-Flap Persistence:** A single transient blip triggers an immediate re-probe, NEVER a reflexive rollback; only regressions persisting across **`>= 2` consecutive checks** flip verdict to `DEGRADED` or `BROKEN`.
- **CWV Budget (when web UI exists):** `FCP < 1.8s`, `LCP < 2.5s`, Total JS `< 500 KB`, CSS `< 100 KB`, Transfer `< 2 MB`, Requests `< 50`.

## Canary Verdict & Artifact Hook (`deployment_report.json`)
- **`HEALTHY`:** All SLI deltas within threshold across `>= 2` checks, `rollback_verified == true`, `sod_checked == true`.
- **`DEGRADED`:** Persistent `MEDIUM`/`LOW` delta; hold ramp and route `Investigate / Continue / Rollback` decision to human operator.
- **`BROKEN`:** Persistent `CRITICAL`/`HIGH` delta; execute verified rollback immediately and seal post-rollback stdout via `store_evidence`.
- Inspect upstream evidence with `get_evidence` / `inspect_evidence_view`, verify `run_status`, and seal receipts via `store_evidence`.

## Stop & Escalation Conditions
- **Invalid `G3` SoD (`BLOCKED`):** Missing `G3` approval, mismatched candidate SHA-256, or self-approval -> STOP and escalate via `inbox_send(kind="escalation", ...)` to `DecisionQueueStore`.
- **Unverified Rollback (`BLOCKED`):** Never promote when `rollback_verified == false`.
- **Missing Probes (`UNAVAILABLE`):** If baseline or canary health probes cannot run, record `UNAVAILABLE` with exact endpoint/error — NEVER assume `PASS`.
