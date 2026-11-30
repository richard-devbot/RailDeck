# NIST AI RMF 1.0 -> Raildeck Evidence Mapping

<!-- License: MIT | Owner: Raildeck Governance Packs (Richardson Gunde) -->

This governance pack maps the four core functions of the NIST AI Risk Management Framework
(**GOVERN**, **MAP**, **MEASURE**, **MANAGE**) onto the verifiable artifacts produced by a
governed Raildeck run. It introduces no extra blocking enforcement — it makes existing
Raildeck evidence directly citable in a compliance or risk review.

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

Collect the run status, traceability drift scan, attestation verification report, and
approval ledger via Raildeck CLI (`rdk status --json`, `rdk approve list --json`) or the Hub
`/api/security` endpoint and attach them to the review packet. That substantiates the
**GOVERN**, **MAP**, **MEASURE**, and **MANAGE** rows with machine-verified, current evidence
rather than manual screenshots.
