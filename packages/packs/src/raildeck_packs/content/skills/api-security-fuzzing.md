---
id: api-security-fuzzing
kind: skill
version: "2.2.0"
name: api-security-fuzzing
practice: security-appsec-redteam
status: approved
role_class: redteam
stage_ids: [08-testing, 12-security-threat-model]
roles: [redteam, validator]
visibility: all
stack_tags: [security, rest, graphql, python, typescript]
not_for: [live-prod-targets, ui-design, backlog-grooming]
routing_tier: library
output_schema: security_report.json
token_budget: 1100
license: MIT
description: "Use in authorized test environments to fuzz REST/GraphQL APIs against OWASP API Top 10: BOLA/IDOR, BFLA, mass assignment, schema abuse, and rate-limit bypass."
---

# Skill: API Security Testing & Fuzzing

## Mission & Activation
- Execute structured OWASP API Top 10 security tests and boundary fuzzing against authorized local or staging APIs.
- Verify deterministic rejection of cross-tenant BOLA/IDOR, privilege escalation (BFLA), mass assignment, parser bombs, and rate-limit evasion.
- Seal reproducible request/response pairs and redaction-checked transcripts via `store_evidence`.

## 1. OWASP API Top 10 Verification Matrix
| Risk | Deterministic Security Probe | Expected Outcome |
|---|---|---|
| **API1 BOLA/IDOR** | Replay `GET`/`PUT`/`DELETE` with Tenant A token against Tenant B resource ID | `403` or `404` with zero data leak |
| **API2 Broken Auth** | Expired, tampered, `alg=none`, or stripped `Authorization` header | `401` on every protected route |
| **API3 Mass Assignment** | Inject `role`, `is_admin`, `tenant_id`, `price` into `POST`/`PATCH` JSON | `400`/`422` rejection or strict ignore |
| **API4 Resource Abuse** | `limit=100000`, deep nested JSON/GraphQL, oversized body | Bounded cap / `413` / `429` |
| **API5 BFLA** | Call `/admin/*` or staff endpoints using standard user token | `403` |
| **API7 SSRF** | Supply loopback/link-local/private-CIDR URLs to webhook/fetch inputs | Blocked before socket connect |

## 2. Boundary Fuzzing Hygiene
- Fuzz numeric extremes, Unicode/null bytes, wrong JSON types, duplicate keys, and unexpected `Content-Type` headers.
- Assert zero unhandled `500` stack traces or internal SQL errors in any fuzz response.

## Stop & Escalation Conditions
- **Target points to unapproved production endpoint:** Immediately STOP (`BLOCKED`) — fuzz only authorized local/staging instances.
- **Any cross-tenant read/write (API1) or privilege escalation (API5) succeeds:** Record `CRITICAL` `FAIL` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 target crashes or harness errors blocking verification, STOP (`UNAVAILABLE`) and seal transcripts via `store_evidence`.
