---
id: nist-ai-rmf
kind: compliance
version: "2.2.0"
name: compliance-nist-ai-rmf
practice: grc-compliance-finops
status: approved
role_class: reviewer
stage_ids: [02-requirements, 04-planning, 12-security-threat-model, 13-compliance-checker]
roles: [validator, adjudicator, orchestrator]
visibility: all
stack_tags: [compliance, security, ml]
not_for: [feature-coding, ui-styling, infrastructure-deploy]
routing_tier: library
output_schema: compliance_report.json
token_budget: 1100
license: MIT
description: "Use when mapping NIST AI RMF 1.0 core functions (GOVERN, MAP, MEASURE, MANAGE) onto verifiable Raildeck PolicyBroker, EvidenceStore, ApprovalStore, and drift-scan artifacts."
---

# NIST AI RMF 1.0 -> Raildeck Evidence Mapping

## Mission & Activation
- Maps the four core functions of NIST AI RMF 1.0 (**GOVERN**, **MAP**, **MEASURE**, **MANAGE**) onto machine-verified Raildeck run artifacts.
- Introduces zero extra blocking rules; substantiates AI risk management with `EvidenceStore` digests, `PolicyBroker` logs, `ApprovalStore` SoD gates, and drift scans.
- Inspect live artifacts via `run_status`, `list_approvals`, `verify_evidence`, and `inspect_evidence_view`.

## Function-to-Evidence Matrix

| NIST AI RMF Function | Reviewer Question | Raildeck Evidence & Controls |
| --- | --- | --- |
| **GOVERN** — policies & accountability | Who approved work, under what policy and authority? | `PolicyBroker` default-deny rules (`R6_EGRESS_ALLOWLIST`, `R8_DEFAULT_DENY_BROKER`), digest-bound `ApprovalStore` SoD (`G0`–`G4`), guardrail audit trail |
| **MAP** — context & risk identification | What was asked, and what risks were named pre-build? | `RunStore` objective & DAG, `02-requirements` scope & exclusions, `DecisionQueueStore` decisions, `12-security-threat-model` STRIDE/OWASP analysis |
| **MEASURE** — analysis & verification | How is "it works and is safe" substantiated? | Independent builder/validator `TaskStore` ledgers, `0400` SHA-256 `EvidenceStore` blobs, `#483` validator rubrics, DSSE attestations, `TraceabilityDriftScanner` |
| **MANAGE** — response & monitoring | What happened on failure and who decided? | Retry-policy & fail-dominant verdicts in `EventStore`, `BLOCKED` transitions, `DecisionQueueStore` + `ApprovalStore` resolutions, `WorkspaceCheckpoint` rollbacks |

## Stage Alignment & Review Export
- **`02-requirements`** (`MAP`), **`04-planning`** (`GOVERN`, `MAP`), **`12-security-threat-model`** (`MAP`, `MEASURE`), **`13-compliance-checker`** (`MEASURE`, `MANAGE`).
- Collect run status, drift scan, attestation summary, and approvals via `rdk status --json`, `rdk approve list --json`, or MCP tools (`run_status`, `inspect_evidence_view`, `verify_evidence`).

## Stop & Escalation Conditions
- **Missing or tampered evidence digest:** If `verify_evidence` fails on any artifact cited under `GOVERN`, `MAP`, `MEASURE`, or `MANAGE`, record `FAIL` and escalate via `inbox_send(kind="escalation")`.
- **Missing organizational risk tolerance:** If deployment context or prohibited use cases are undefined, mark `NEEDS_CONTEXT` and ask via `inbox_send(kind="question")`.
- **Unverified controls:** If a function lacks generated evidence for the current run, record `UNAVAILABLE` honestly — never fabricate compliance coverage.
