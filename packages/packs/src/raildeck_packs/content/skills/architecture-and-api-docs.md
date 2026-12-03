---
id: architecture-and-api-docs
kind: skill
version: "2.2.0"
name: architecture-and-api-docs
practice: release-sre-delivery
status: approved
role_class: builder
stage_ids: [03-documentation, 06-architecture, 10-summary]
roles: [builder, validator]
visibility: all
stack_tags: [rest, graphql, python, typescript, go, java]
not_for: [redteam-fuzzing, prod-rollback, cost-billing]
routing_tier: daily
output_schema: stage_output.json
token_budget: 1100
license: MIT
description: "Use when producing structured READMEs, OpenAPI/SDK reference docs, system overviews, changelogs, and runnable onboarding guides verified against source code."
---

# Skill: Architecture, README & API Documentation

## Mission & Activation
- Produce accurate READMEs, API reference docs, system architecture overviews, and upgrade guides tightly coupled to code and OpenAPI/schema truth.
- Include copy-paste quickstarts, concrete request/response examples (including error codes), and verified relative links.
- Seal doc lint and example verification transcripts via `store_evidence`.

## 1. Document Type Blueprints
| Artifact | Mandatory Sections |
|---|---|
| **README.md** | 1-sentence value prop, 60-second quickstart, architecture overview, config/env table, testing commands, security/license links |
| **API Reference** | Auth mechanism, base URL/versioning, endpoint table, concrete request/response JSON, RFC 9457 error catalog, rate limits |
| **Migration / Upgrade Guide** | Breaking changes list, exact before/after diffs, verification command, rollback steps |
| **Runbook** | Trigger symptoms, read-only triage commands, mitigation actions, escalation contacts |

## 2. Accuracy & Drift Guard
- Derive API docs from machine-readable OpenAPI/Protobuf/JSON Schema whenever present instead of hand-duplicating drifting tables.
- Verify all relative file links exist and all CLI flags match current `--help` output.

## Stop & Escalation Conditions
- **Source contract or CLI surface still unstable/unmerged:** STOP (`NEEDS_CONTEXT`) and confirm target branch via `inbox_send(kind="question")`.
- **Docs contain broken links, secret literals, or invalid schema examples:** Mark `BLOCKED` until fixed.
- **3-strike rule:** After 3 failed doc-lint/example checks, STOP and seal outputs via `store_evidence`.
