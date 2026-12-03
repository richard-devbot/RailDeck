---
id: supply-chain-sbom-audit
kind: skill
version: "2.2.0"
name: supply-chain-sbom-audit
practice: security-appsec-redteam
status: approved
role_class: reviewer
stage_ids: [00-environment, 09-deployment, 12-security-threat-model, 13-compliance-checker]
roles: [validator, redteam]
visibility: all
stack_tags: [security, compliance, docker, github-actions, python, typescript, java, go]
not_for: [ui-layout, product-discovery, sql-query-writing]
routing_tier: daily
output_schema: security_report.json
token_budget: 1100
license: MIT
description: "Use in read-only audit mode to verify SBOM generation (CycloneDX/SPDX), lockfile pinning, SPDX license allowlists, CVE triage, and SLSA/DSSE provenance."
---

# Skill: Supply-Chain, SBOM & Dependency Audit

## Mission & Activation
- Audit third-party dependencies, container layers, CI actions, and build artifacts for lockfile integrity, known CVEs, SPDX license compliance, and SLSA/DSSE provenance.
- Reject unpinned floating dependencies, typosquatted packages, proprietary/copyleft license violations, and unverified install scripts.
- Seal SBOM digests, vulnerability reports, and attestation verification outputs via `store_evidence`.

## 1. Supply-Chain Verification Controls
| Control | Verification Check |
|---|---|
| **Lockfile & Hash Pinning** | Verify committed lockfiles (`uv.lock`, `package-lock.json`, `go.sum`, `Cargo.lock`) with integrity hashes and full-SHA GitHub Actions |
| **SBOM Completeness** | Generate CycloneDX or SPDX JSON covering direct + transitive OS and language packages |
| **Vulnerability Triage** | Run `pip-audit`/`npm audit`/`govulncheck`/`trivy`; classify reachable `CRITICAL`/`HIGH` CVEs with fixed versions |
| **SPDX License Gate** | Flag non-allowlisted, unknown, or restrictive licenses before release |
| **Provenance & Signing** | Verify DSSE/in-toto attestation envelopes (`attestation_preview` / `verify_evidence`) bind exact artifact SHA-256 |

## 2. Prompt & Plugin Supply-Chain Hygiene
- Audit imported skills/prompts/MCP definitions for hidden shell execution, secret exfiltration, Unicode obfuscation, or unapproved external hosts.

## Stop & Escalation Conditions
- **Missing lockfile or offline vulnerability database unavailable:** Record `UNAVAILABLE` (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Reachable CRITICAL CVE, tampered artifact digest, or disallowed SPDX license:** Emit `FAIL` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 scanner execution errors, STOP (`UNAVAILABLE`) and seal tool logs via `store_evidence`.
