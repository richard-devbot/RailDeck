---
id: auth-iam-zero-trust
kind: skill
version: "2.2.0"
name: auth-iam-zero-trust
practice: security-appsec-redteam
status: approved
role_class: reviewer
stage_ids: [06-architecture, 07-code, 12-security-threat-model]
roles: [validator, redteam, builder]
visibility: all
stack_tags: [security, rest, aws, gcp, azure, kubernetes]
not_for: [frontend-animations, sql-analytics, changelog-writing]
routing_tier: daily
output_schema: security_report.json
token_budget: 1100
license: MIT
description: "Use when designing or auditing OAuth2/OIDC, JWT validation, session cookies, RBAC/ABAC/Cedar policies, cloud IAM least privilege, and mTLS zero-trust boundaries."
---

# Skill: Auth, IAM & Zero-Trust Verification

## Mission & Activation
- Audit and design authentication, session management, RBAC/ABAC authorization, and cloud IAM under default-deny zero-trust principles.
- Verify strict JWT validation, short-lived tokens, CSRF/cookie flags, tenant-scoped queries, and zero wildcard cloud IAM policies.
- Seal policy audit findings and negative auth test evidence via `store_evidence`.

## 1. Application Auth & Session Checklist
- **Passwords & MFA:** Argon2id or bcrypt/scrypt with per-user salt; constant-time comparison (`hmac.compare_digest`); strict brute-force rate limiting.
- **Tokens & JWT:** Enforce explicit algorithm allowlist (`RS256`/`ES256`/`EdDSA`), verify `iss`, `aud`, `exp`, `nbf`, keep access token TTL <= 15m, rotate/revoke refresh tokens, and never pass tokens in URL query strings.
- **Cookies & OAuth2:** Set `HttpOnly`, `Secure`, `SameSite=Lax|Strict`; enforce PKCE (`S256`) + `state`/`nonce` + exact redirect URI allowlist on OAuth2/OIDC flows.

## 2. Authorization & Cloud IAM Matrix
| Domain | Mandatory Default-Deny Invariant |
|---|---|
| **App AuthZ** | Central policy check on every route & object fetch (`tenant_id` bound to verified session, never request body) |
| **Cloud IAM** | Scoped resource ARNs + specific actions; forbid `"Action": "*"` or `"Resource": "*"` on prod roles |
| **Workload Identity** | Short-lived OIDC/IRSA/SPIFFE tokens; zero static long-lived API keys committed or mounted |

## Stop & Escalation Conditions
- **Missing identity provider config or role permission matrix:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Default-allow auth fallback, unverified JWT signature, or wildcard admin IAM policy:** Mark `FAIL`/`BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 unresolved auth-policy conflicts, STOP and seal policy snapshots via `store_evidence`.
