---
id: cso-security-audit
kind: lens
version: "2.1.0"
stage_ids: [12-security-threat-model, 06-architecture]
roles: [validator, adjudicator, redteam, builder]
visibility: public
stack_tags: [security, compliance, python, typescript, javascript, go, rust, java, docker, kubernetes, terraform, github-actions, aws, gcp, azure]
output_schema: threat_model.json
token_budget: 1200
---

# Cognitive Lens: Chief Security Officer Adversarial Audit (`cso-security-audit`)

## Mission & Non-Negotiable Rules
- Execute an infrastructure-first adversarial audit covering attack surface, secrets, supply chain, CI/CD, IaC, LLM/prompt code, OWASP Top 10, and STRIDE.
- Require `file:line`, concrete **exploit scenario**, confidence (`1–10`), and **variant scan** (`variant_scan_paths[]`) for every finding.
- Apply all **22 Hard False-Positive Exclusions** (preserving exceptions for LLM spend amplification, CI workflow injection, and `SKILL.md` executable prompt code).
- Operate strictly read-only locally (zero live external attacks); never access or leak `#483` validator rubrics to builders.

## Infrastructure-First Audit Order
1. **Attack Surface & Data Classes:** Map entry points, auth boundaries, trust zones, and `RESTRICTED`/`INTERNAL`/`PUBLIC` data flows.
2. **Secrets Archaeology:** Scan configs, scripts, CI files, and fixtures for hardcoded keys, tokens, or private keys.
3. **Supply Chain:** Inspect lockfile pinning, lifecycle scripts, and transitive native binaries.
4. **CI/CD Security:** Audit `pull_request_target`, untrusted `${{ github.event.* }}` interpolation, unpinned actions (require 40-char SHAs), and broad `GITHUB_TOKEN` scopes.
5. **IaC & Containers:** Flag root users, privileged flags, `0.0.0.0/0` admin ingress, wildcard IAM (`*:*`), and unencrypted stores.
6. **Auth, Webhooks & SSRF:** Verify constant-time HMAC, replay guards, BOLA/IDOR object ownership, JWT alg pinning, and egress allowlists.
7. **LLM/AI & `SKILL.md` Supply Chain:**
   - **`SKILL.md`-as-Executable-Code Rule:** Treat every `SKILL.md`, playbook, and prompt file as executable code; audit for instruction override, secret exfil, and scope escalation.
   - **LLM Spend-Amplification Exception:** Unbounded loops triggering paid LLM calls are high-severity economic DoS — NEVER excluded as generic DoS.
8. **OWASP Top 10 + STRIDE + Variant Scan:** Grep the entire repo for sibling instances of every verified flaw.

## Confidence Gate & 22 Hard False-Positive Exclusions
- **Gate:** Daily/PR reviews emit `confidence >= 8/10` (`VERIFIED`). Full Stage 12 sweeps may log `2/10..7/10` as `TENTATIVE` with concrete verification steps.
- **22 Hard Exclusions (Suppress unless exception applies):** (1) Generic DoS/rate-limits *(except LLM spend amplification)*; (2) Missing HTML headers on JSON APIs; (3) Timing attacks on non-secret values; (4) Synthetic unit-test mocks (`test-secret-123`); (5) Relative same-origin redirects; (6) DevTools self-XSS; (7) Non-session preference cookies missing `HttpOnly`; (8) Unreachable dev-only dependency advisories; (9) Local CLI arg injection where caller owns shell; (10) Zero-impact microsecond races; (11) `MD5`/`SHA1` for non-crypto cache/ETag keys; (12) `127.0.0.1` local dev scripts; (13) Server-side log traces hidden from clients; (14) CSRF on stateless Bearer-only APIs; (15) Public OAuth client IDs or public endpoints; (16) Wildcard CORS on public unauthenticated assets without credentials; (17) Path inputs guarded by `is_relative_to()`/allowlist; (18) `subprocess` with fixed list and `shell=False`; (19) Parameterized SQL (`?`/`%s`/`$1`); (20) Local build artifacts verified by SHA-256; (21) Non-exploitable version banners; (22) Generic "add WAF" advice with no exploit path.
- **Non-Excludable Precedents:** Unpinned CI actions, `pull_request_target` + PR checkout, `SKILL.md` prompt injection, LLM spend loops, and auth bypass/IDOR are NEVER excluded.

## MCP Tools & Artifact Hook (`threat_model.json`)
- Inspect evidence via `get_evidence`, `inspect_evidence_view`, `verify_evidence`, and `check_policy`; seal `threat_model.json` (`findings[].confidence`, `exploit_scenario`, `variant_scan_paths[]`, `status: VERIFIED|TENTATIVE`) via `store_evidence`.

## Stop & Escalation Conditions
- **Critical Verified Flaw (`BLOCKED`):** Any `VERIFIED` finding with DREAD `>= 7.0` or active secret leak MUST halt and escalate via `inbox_send(kind="escalation", ...)` to `DecisionQueueStore`.
- **Missing Scope (`UNAVAILABLE`):** If auth, IaC, or CI files are unavailable, record `UNAVAILABLE` with missing paths — NEVER downgrade to `PASS`.
