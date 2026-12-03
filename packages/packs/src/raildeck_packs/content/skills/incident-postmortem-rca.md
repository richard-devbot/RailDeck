---
id: incident-postmortem-rca
kind: skill
version: "2.2.0"
name: incident-postmortem-rca
practice: release-sre-delivery
status: approved
role_class: reviewer
stage_ids: [10-summary, 11-feedback-loop]
roles: [adjudicator, validator, orchestrator]
visibility: all
stack_tags: ["*"]
not_for: [greenfield-scaffolding, css-styling, feature-pr]
routing_tier: library
output_schema: ops_report.json
token_budget: 1100
license: MIT
description: "Use in read-only analysis mode to author blameless SEV1/SEV2 postmortems with UTC timelines, MTTD/MTTR metrics, contributing factors, and tracked preventive actions."
---

# Skill: Blameless Incident Postmortem & RCA

## Mission & Activation
- Produce blameless, evidence-grounded postmortems for SEV1/SEV2 incidents and near-misses focusing on system gaps rather than individual blame.
- Reconstruct exact UTC timelines (trigger, detection, mitigation, recovery), quantify user/SLO impact, and assign bounded preventive engineering actions.
- Seal postmortem artifacts and linked telemetry digests via `store_evidence`.

## 1. Required Postmortem Structure
1. **Impact Summary:** Severity (`SEV1`/`SEV2`), start/end UTC timestamps, duration, affected tenants/routes, error budget consumed, MTTD, and MTTR.
2. **UTC Evidence Timeline:** Chronological log of deploys, alerts, commands, and recovery actions backed by timestamps and sealed telemetry (`get_evidence`).
3. **Contributing Factors (Systems View):** Separate **Trigger** (immediate change/event), **Amplifiers** (missing circuit breaker, blind alert, slow rollback), and **What Worked Well** (effective detection/mitigation).
4. **Action Item Table:**

| Priority | Action Type | Concrete Engineering Deliverable | Owner & Due Date |
|---|---|---|---|
| **P0** | Prevent recurrence | Guardrail, policy rule, or automated gate | Named owner + date |
| **P1** | Detect faster | Burn-rate alert or synthetic check | Named owner + date |
| **P2** | Mitigate faster | Runbook automation or rollback improvement | Named owner + date |

- Reject vague action items (`"be more careful"`, `"remind team"`); every P0/P1 item must yield a verifiable code, test, alert, or policy change.

## Stop & Escalation Conditions
- **Missing incident timestamps, alert logs, or impact scope:** STOP (`NEEDS_CONTEXT`) and request telemetry via `inbox_send(kind="question")`.
- **Postmortem assigns human blame instead of systemic controls or omits P0 prevention owners:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 incomplete timeline reconciliations, STOP and seal available evidence via `store_evidence`.
