---
id: nist-ai-rmf
kind: compliance
version: "2.1.0"
name: compliance-nist-ai-rmf
stage_ids: [02-requirements, 04-planning, 12-security-threat-model, 13-compliance-checker]
roles: [builder, validator, orchestrator, adjudicator]
visibility: all
stack_tags: [compliance, security, ml]
routing_tier: library
output_schema: compliance_report.json
token_budget: 1400
license: MIT
description: "Use PROACTIVELY when mapping NIST AI RMF 1.0 core functions (GOVERN, MAP, MEASURE, MANAGE) onto verifiable Raildeck PolicyBroker, EvidenceStore, ApprovalStore, and drift-scan artifacts."
---

# NIST AI RMF 1.0 -> Raildeck Evidence Mapping

## Mission & Audit Scope
- Maps the four core functions of NIST AI RMF 1.0 (**GOVERN**, **MAP**, **MEASURE**, **MANAGE**) onto machine-verified Raildeck run artifacts.
- Introduces zero extra blocking rules; substantiates risk management claims with sealed `EvidenceStore` digests, `PolicyBroker` logs, `ApprovalStore` SoD gates, and drift reports.
- Inspect live artifacts via `run_status`, `list_approvals`, `verify_evidence`, and `inspect_evidence_view`.

## Function-to-Evidence Matrix

| NIST AI RMF Function | What the Reviewer Asks | Raildeck Evidence & Controls |
| --- | --- | --- |
| **GOVERN** — policies, roles, accountability | Who approved this work, under what policy, and with what authority? | `PolicyBroker` default-deny rules (`R6_EGRESS_ALLOWLIST`, `R8_DEFAULT_DENY_BROKER`), `ApprovalStore` records with digest-bound actor identity (`G0`–`G4` SoD gates), guardrail evaluation audit trail in `EventStore`, and active governance packs |
| **MAP** — context, capabilities, risks identified | What was the system asked to do, and what risks were named before build? | Run objective and stage DAG (`RunStore` + `sdlc15_dag.json`), stage `02-requirements` specification with explicit out-of-scope exclusions, `DecisionQueueStore` blocking/advisory decisions, and stage `12-security-threat-model` STRIDE/OWASP analysis |
| **MEASURE** — risks analyzed, tracked, verified | How is the claim "it works and is safe" substantiated? | Independent builder/validator attempt ledgers (`TaskStore`), sealed `0400` SHA-256 `EvidenceStore` artifacts, validator-only rubric checks (`#483`), DSSE attestation envelopes, and `TraceabilityDriftScanner` reports |
| **MANAGE** — risks prioritized, responded to, monitored | What happened when something failed, and who decided the response? | Retry-policy decisions and fail-dominant verdicts in `EventStore`, `BLOCKED` task transitions, `DecisionQueueStore` + `ApprovalStore` resolutions, `WorkspaceCheckpoint` rollback records, and Raildeck Hub live alerts |

## Stage Alignment

- **`02-requirements`**: Define scope, acceptance criteria, and explicit exclusions (`MAP`).
- **`04-planning`**: Front-load architecture, security, and budget decisions into `DecisionQueueStore` (`GOVERN`, `MAP`).
- **`12-security-threat-model`**: Enumerate trust boundaries, abuse cases, and mitigations (`MAP`, `MEASURE`).
- **`13-compliance-checker`**: Cross-check all four RMF functions against sealed `EvidenceStore` digests (`MEASURE`, `MANAGE`).

## Using This Mapping in a Review

Collect the run status, traceability drift scan, attestation verification report, and approval ledger via Raildeck CLI (`rdk status --json`, `rdk approve list --json`) or MCP governance tools (`run_status`, `inspect_evidence_view`, `verify_evidence`) and attach them to the review packet. That substantiates the **GOVERN**, **MAP**, **MEASURE**, and **MANAGE** rows with cryptographic, current evidence rather than manual screenshots.

## Stop & Escalation Conditions

- **Missing or tampered evidence digest:** If `verify_evidence` fails on any artifact cited under `GOVERN`, `MAP`, `MEASURE`, or `MANAGE`, record `FAIL` and escalate via `inbox_send(kind="escalation")` (`DecisionQueueStore`).
- **Missing organizational risk tolerance:** If deployment context, risk appetite, or prohibited use cases are undefined, mark `NEEDS_CONTEXT` and ask via `inbox_send(kind="question")`.
- **Unverified controls:** If a function lacks generated evidence for the current run, record `UNAVAILABLE` honestly — never fabricate compliance coverage.
