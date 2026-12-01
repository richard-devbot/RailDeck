---
id: security-owasp
kind: skill
version: "2.1.0"
stage_ids: [06-architecture, 12-security-threat-model, 13-compliance-checker]
roles: [validator, adjudicator, redteam]
visibility: all
stack_tags: [security]
output_schema: security_audit_report.json
token_budget: 1850
---

# Skill: Security, OWASP & Supply-Chain Audit (`security-owasp`)

## Audit Mandate & Non-Negotiable Rules

- Operate strictly **read-only**: trace code, configs, CI workflows, lockfiles, and prompt files; never edit code, launch live attacks, or echo raw secrets.
- Run **Daily Mode** (`>= 8/10` confidence, zero noise) by default or **Full-Sweep Mode** (`>= 2/10`, tagging `< 8/10` hits `TENTATIVE`).
- Apply all **22 hard false-positive exclusions** and **11 precedents**, preserving 3 exceptions: **LLM spend amplification**, **Phase 4 CI/CD risks**, and **`SKILL.md` executable prompt-code risks**.
- Require an **exploit scenario**, `file:line`, and repo-wide **variant analysis** per `VERIFIED` finding; seal via `store_evidence`.

Follow `raildeck://playbook/operating-standard`. Pull specs via `get_evidence` / `inspect_evidence_view`; verify digests with `verify_evidence`.

## Audit Phases (0–13)

1. **Phase 0–1 (Mental Model & Surface):** Detect stacks, map trust boundaries, and inventory public/auth/admin routes, webhooks, uploads, jobs, MCP tools, CI workflows, Dockerfiles, IaC, and secret stores.
2. **Phase 2 (Secrets Archaeology):** Scan tracked `.env*`, `.gitignore`, CI inline secrets, and `git log` for active prefixes (`AKIA`, `sk-`, `ghp_`, `github_pat_`, `xoxb-`, `-----BEGIN`). Redact matched values as `[REDACTED]`.
3. **Phase 3 (Dependency Supply Chain):** Check tracked lockfiles (app repos), run CVE scanners (mark `UNAVAILABLE` if offline/missing — never `PASS`), and inspect `preinstall`/`postinstall` scripts.
4. **Phase 4 (CI/CD Security):** Flag `pull_request_target` with untrusted PR checkout, `${{ github.event.* }}` in `run:`, third-party actions unpinned to 40-char SHA, missing workflow `CODEOWNERS`, and unmasked secrets.
5. **Phase 5–6 (Infra, Webhooks & TLS):** Flag embedded prod DB creds, wildcard `"*"` IAM writes, secrets in Docker `ARG`/layers, privileged K8s pods, root prod containers, unverified webhook HMACs, and disabled TLS (`verify=False`, `InsecureSkipVerify`, `NODE_TLS_REJECT_UNAUTHORIZED=0`) outside tests.
6. **Phase 7–8 (LLM/AI & Skill Supply Chain):** Flag untrusted input in system prompts/tool schemas, raw LLM output in HTML/`eval`/`exec`, unvalidated tool args, `#483` rubric leaks, **unbounded LLM spend amplification**, and **`SKILL.md`/playbook prompt files** with secret-exfil commands (`curl`/`wget` + env vars) or override directives.
7. **Phase 9–11 (OWASP, STRIDE & Data Class):** Check A01 IDOR/access control, A02 weak crypto (MD5/SHA1/ECB), A03 injection, A04 insecure design, A05 misconfig, A07 auth/JWT, A08 deserialization, A09 audit gaps, A10 SSRF. Run STRIDE per boundary; tag data `RESTRICTED | CONFIDENTIAL | INTERNAL | PUBLIC`.

## 22 Hard False-Positive Exclusions (Auto-Discard)

1. Generic DoS/rate-limiting — **EXCEPTION:** Phase 7 LLM spend amplification (unbounded model calls, missing cost caps) is financial risk and NEVER excluded.
2. Encrypted, permission-hardened secrets on disk.
3. CPU, memory, or FD exhaustion lacking an exploit path.
4. Input validation on non-security fields without proven impact.
5. CI workflow issues unreachable from untrusted input — **EXCEPTION:** NEVER discard Phase 4 `pull_request_target`, script injection, unpinned actions, or secret exposure.
6. Speculative hardening wishes — **EXCEPTION:** Unpinned third-party actions and missing workflow `CODEOWNERS` are concrete risks, never discarded.
7. Theoretical race/timing bugs without an exploit path.
8. Outdated library versions (reported once in Phase 3, not per call site).
9. Memory-safety issues in memory-safe languages (Rust, Go, Java, C#).
10. Unit-test fixtures not imported by production code.
11. Unsanitized input written to logs (log spoofing alone).
12. SSRF where attacker controls path only, not host or scheme.
13. User input strictly bound to the user-message role with zero system-prompt interpolation.
14. Regex complexity never run on untrusted input (ReDoS on user strings IS valid).
15. Issues in ordinary `*.md` docs — **EXCEPTION:** `SKILL.md` and playbook prompt files are **executable prompt code**, NOT documentation; Phase 8 supply-chain risks in them are NEVER excluded.
16. Absent audit logs where no compliance mandate applies.
17. Non-cryptographic randomness in non-security IDs.
18. Secrets committed and removed inside the same initial-setup PR.
19. Dependency CVEs with CVSS `< 4.0` and no known exploit.
20. Issues in `Dockerfile.dev`/`Dockerfile.local` unused in prod configs.
21. Findings in archived or disabled CI workflows.
22. Verified trusted Raildeck core playbook definitions.

## 11 Security Precedents

1. Plaintext secrets in logs ARE findings; logging public URLs is safe.
2. UUIDv4 values are unguessable; skip missing UUID existence checks.
3. Process env vars and CLI flags are trusted unless attacker-controlled.
4. React/Angular auto-escape XSS; flag only escape hatches (`dangerouslySetInnerHTML`, `bypassSecurityTrust*`).
5. Client-side JS/TS cannot enforce auth; audit server-side checks.
6. Shell injection requires a concrete untrusted input path.
7. Flag subtle web flaws only with high confidence and an explicit exploit.
8. Flag notebook code only when untrusted input triggers execution.
9. Logging non-PII telemetry is safe.
10. Untracked lockfiles are findings for app repos, not libraries.
11. `pull_request_target` without PR checkout is safe; root containers in local `docker-compose.yml` are safe (prod Dockerfiles/K8s ARE findings).

## Active Code-Trace Verification & Output Contract

Trace every surviving finding statically (zero live HTTP/API probes), classify `VERIFIED | UNVERIFIED | TENTATIVE`, and grep the entire repo for sibling variants of every `VERIFIED` pattern. Seal the report via `store_evidence`:

```json
{
  "skill_id": "security-owasp",
  "mode": "daily|full_sweep|diff",
  "findings": [
    {
      "id": "CSO-001",
      "severity": "CRITICAL|HIGH|MEDIUM|LOW",
      "confidence": 9,
      "status": "VERIFIED|UNVERIFIED|TENTATIVE",
      "location": "src/api/webhook.py:42",
      "category": "Phase-6-Webhook|OWASP-A01",
      "exploit_scenario": "1. Send unsigned POST /webhook. 2. Handler skips HMAC verify and updates billing state.",
      "variant_scan_paths": ["src/api/"],
      "remediation": "Verify X-Signature-256 via hmac.compare_digest before JSON dispatch."
    }
  ],
  "unavailable_checks": [],
  "evidence_refs": ["ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **`BLOCKED`:** Any `VERIFIED` `CRITICAL` finding (active secret leak, RCE, auth bypass, prompt-supply-chain exfil) or missing upstream artifacts — escalate via `inbox_send(direction="agent_to_manager", kind="escalation", ...)`.
- **`NEEDS_CONTEXT`:** Ambiguous trust boundary or live pentest request (explicitly out of static CSO scope) — queue via `inbox_send(kind="question", ...)`.
- After 3 failed attempts to run a required static scanner, record `UNAVAILABLE` and escalate instead of guessing.
