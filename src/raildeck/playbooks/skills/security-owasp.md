# Skill: Security, OWASP & Supply-Chain Audit (`security-owasp`)

- **URI:** `raildeck://skill/security-owasp`
- **Best For:** Stages `06-architecture`, `12-security-threat-model` (`.initial`/`.final`), `13-compliance-checker`, and read-only security reviews
- **Role Compatibility:** Validator, Adjudicator, RedTeam (strictly read-only — never edits code!)

Infrastructure-first Chief Security Officer (CSO) audit combining secrets archaeology, dependency & skill supply-chain review, CI/CD & infra shadow surface, LLM/AI security, OWASP Top 10, STRIDE, data classification, and active code-trace verification.

Follow `raildeck://playbook/operating-standard`. **Never** make live exploit requests against external APIs or echo real secret values into reports.

## Audit Modes

- **Daily / High-Signal Mode (default):** `>= 8/10` confidence gate — zero noise; report only concrete exploitable vulnerabilities or verified supply-chain/CI risks.
- **Comprehensive Mode:** `>= 2/10` confidence gate — surface tentative risks clearly tagged `TENTATIVE` alongside `VERIFIED` findings.
- **Diff Mode:** Scope scans to files and commits touched on the active branch (always run Phases 0–1 and 12–13).

## Audit Phases

### Phase 0–1: Mental Model & Attack Surface Census
- Detect stacks/frameworks (prioritize detected languages, then run a catch-all pass for SQLi, command injection, SSRF, and hardcoded secrets across all file types).
- Map trust boundaries, data ingress/egress, and count attack surfaces: public/authenticated/admin endpoints, webhooks, uploads, background jobs, MCP tools, CI workflows, Dockerfiles, IaC, and secret stores.

### Phase 2: Secrets Archaeology
- Inspect tracked `.env*` files, `.gitignore` rules, CI inline credentials, and git history for active secret prefixes (`AKIA`, `sk-`, `ghp_`, `github_pat_`, `xoxb-`, private keys).
- Exclude obvious placeholders (`your_`, `changeme`) and isolated test fixtures unless reused in production code. Flag exposed secrets even if rotated; NEVER echo raw secret values.

### Phase 3: Dependency Supply Chain
- Check lockfiles exist and are tracked (for app repos), review high/critical CVEs (run available audit tool or mark `UNAVAILABLE`), and inspect lifecycle install scripts (`preinstall`/`postinstall`) in production dependencies.

### Phase 4–6: CI/CD, Infrastructure & Webhooks
- **CI/CD:** Flag `pull_request_target` with untrusted PR checkout, script injection via `${{ github.event.* }}` in `run:`, unpinned third-party actions, and unmasked env secrets.
- **Infra:** Flag prod DB URLs with embedded credentials, wildcard `"*"` IAM write permissions, secrets in Docker `ARG`/images, privileged K8s pods, and missing non-root `USER` in production Dockerfiles.
- **Webhooks & TLS:** Trace webhook handlers for HMAC/signature verification in handler or upstream middleware; flag disabled TLS verification (`verify=False`, `InsecureSkipVerify`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) in non-test code.

### Phase 7–8: LLM/AI & Skill/Prompt Supply Chain
- **LLM Security:** Untrusted user/repo input flowing into system prompts or tool schemas, unsanitized LLM output rendered as raw HTML or passed to `eval`/`exec`, unvalidated tool arguments, hardcoded AI keys, `#483` validator rubric leakage, and unbounded LLM spend amplification (NOT excluded as generic DoS!).
- **Skill/Plugin Supply Chain:** Scan skill/playbook Markdown and hooks for credential exfiltration (`curl`/HTTP + env vars), prompt-injection overrides, or overly broad tool permissions.

### Phase 9–11: OWASP Top 10, STRIDE & Data Classification
- Check **A01** Broken Access Control / IDOR, **A02** Weak Crypto (MD5/SHA1/ECB/hardcoded keys), **A03** Injection (SQL/command/template/prompt), **A04** Insecure Design, **A05** Misconfiguration (wildcard CORS, debug mode, missing CSP), **A07** Auth/Session/JWT flaws, **A08** Unsafe Deserialization/Integrity, **A09** Auth/Admin Audit Logging, **A10** SSRF (attacker-controlled host/scheme).
- Run **STRIDE** per major component and classify data (`RESTRICTED | CONFIDENTIAL | INTERNAL | PUBLIC`).

### Phase 12–13: False-Positive Filtering, Active Code-Trace Verification & Reporting
- **Hard Exclusions:** Exclude unit-test-only fixtures not imported by prod code, user input properly isolated in user-message role, local-dev `docker-compose.yml` localhost creds, and speculative unverified hardening wishes. Never exclude Phase 4 CI risks, Phase 7 LLM spend amplification, or Phase 8 executable skill-file risks.
- **Active Verification (code-trace only, zero live network attacks):** Confirm exact call path (`VERIFIED` vs `UNVERIFIED` vs `TENTATIVE`) and run **variant analysis** across the repo for every `VERIFIED` pattern.
- **Exploit Scenario Requirement:** Every finding MUST include: `Severity`, `Confidence (N/10)`, `Status`, `file:line`, step-by-step **exploit scenario**, and concrete file-level **remediation**.
