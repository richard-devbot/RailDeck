---
id: autoscaling-dr-backup
kind: skill
version: "2.2.0"
name: autoscaling-dr-backup
practice: platform-infra-netsec
status: approved
role_class: builder
stage_ids: [06-architecture, 09-deployment]
roles: [builder, validator]
visibility: all
stack_tags: [kubernetes, aws, gcp, azure, postgres, terraform]
not_for: [frontend-components, api-fuzzing, backlog-grooming]
routing_tier: library
output_schema: ops_report.json
token_budget: 1100
license: MIT
description: "Use when configuring HPA/KEDA autoscaling, stabilization windows, encrypted backup schedules, cross-region replication, and verified DR restore drills."
---

# Skill: Autoscaling, Backup & DR Drills

## Mission & Activation
- Configure bounded autoscaling (HPA/KEDA/ASG) with hard `min`/`max` caps, stabilization windows, and saturation metrics aligned to real bottlenecks.
- Enforce encrypted, immutable backup retention paired with periodic automated restore drills proving RTO and RPO targets.
- Seal scaling configs and restore-drill verification logs via `store_evidence`.

## 1. Bounded Autoscaling Controls
- **Metric Alignment:** Scale web services on request latency / concurrency / CPU saturation and workers on queue depth or consumer lag; never autoscale on noisy single-second spikes.
- **Guardrails:** Always set `minReplicas >= 2` for HA services, an explicit `maxReplicas` cost ceiling, and conservative `scaleDown.stabilizationWindowSeconds` (e.g., 300s) to prevent thrashing.
- **Downstream Protection:** Verify DB connection pools and upstream rate limits absorb `maxReplicas` burst without cascading overload.

## 2. Backup & DR Verification Matrix
| Control | Required Standard |
|---|---|
| **3-2-1 & Immutability** | Encrypted backups replicated cross-region with object-lock / WORM retention |
| **Point-in-Time Recovery** | Continuous WAL/binlog archiving aligned to declared RPO |
| **Restore Proof** | Untested backups are `UNAVAILABLE` — run isolated restore + checksum/query verification |
| **Runbook** | Step-by-step failover & failback commands with named decision owner |

## Stop & Escalation Conditions
- **Missing RTO, RPO, or maximum scale cost ceiling:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Unbounded autoscaling (`maxReplicas` unset) or unencrypted backup bucket:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed restore-drill or scaling dry-run checks, STOP and seal logs via `store_evidence`.
