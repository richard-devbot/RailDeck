---
id: holdout-contract-testing
kind: skill
version: "2.2.0"
name: holdout-contract-testing
practice: qa-sdet-verification
status: approved
role_class: reviewer
stage_ids: [08-testing, 06-architecture]
roles: [validator]
visibility: all
stack_tags: [rest, graphql, python, typescript, java, go]
not_for: [direct-source-mutation, ui-theming, cloud-billing]
routing_tier: daily
output_schema: test_report.json
token_budget: 1100
license: MIT
description: "Use in read-only verification mode to audit blackbox characterization suites, consumer-driven API contracts, and holdout test isolation before cutover or release."
---

# Skill: Holdout & Characterization Contract Testing

## Mission & Activation
- Verify external behavioral parity using blackbox characterization tests and holdout contract suites that builders cannot game or dilute.
- Critical for legacy migrations (`raildeck://skill/legacy-strangler-migration`) and multi-team APIs: lock exact HTTP status, wire payloads, headers, and error codes.
- Seal baseline and post-change contract verification digests via `store_evidence`.

## 1. Characterization & Holdout Verification Rules
1. **Blackbox Only:** Exercise public interfaces (HTTP/RPC/CLI/event envelopes) with real serialized payloads; avoid asserting internal private method calls.
2. **Pre-Migration Lock:** Confirm characterization tests pass against the unmodified baseline BEFORE any refactor or strangler cutover begins; record baseline commit SHA and pass digest.
3. **Contract Diff Matrix:**

| Surface | Verified Invariants |
|---|---|
| **Success payloads** | Field names, types, nullability, enum values, sort order, pagination tokens |
| **Error responses** | Exact HTTP status (`400`/`401`/`403`/`404`/`409`/`422`), error codes, no stack trace leak |
| **Headers & Side Effects** | Correlation/idempotency headers, content-type, persisted DB/event invariants |
| **Holdout integrity** | Verify builder diff did not weaken, skip, or delete contract assertions |

## 2. Fail-Dominant Adjudication
Any breaking contract mismatch or skipped holdout case produces `FAIL`; an unexecuted suite produces `UNAVAILABLE`.

## Stop & Escalation Conditions
- **Missing consumer contract spec or baseline capture:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Builder diff weakened holdout tests or broke published wire contract:** Emit `FAIL` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 contract verification failures on the same endpoint, STOP (`BLOCKED`) and seal diff outputs via `store_evidence`.
