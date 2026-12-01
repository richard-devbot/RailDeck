---
id: 12-security-threat-model
kind: rubric
version: "2.1.0"
stage_ids: [12-security-threat-model]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 12: Security Threat Model (STRIDE & DREAD)

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `12-security-threat-model` (`.initial` & `.final`) | **Artifact:** `threat_model.json` + `THREAT_MODEL.md` | **Gate:** Feeds `G2` (`.initial`); blocks `G3` (`.final`)

## Grading Summary

Independently audit `threat_model.json` and `THREAT_MODEL.md` across `.initial` and `.final`. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, run the DREAD Down-Scoring Trap on `6.0–6.9` high-impact threats, verify read-only `git status`, and on `.final` verify mitigated `CRITICAL` threats against `07-code` `file:line` and passing `08-testing` `SEC-TEST-*`. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.12-security-threat-model` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `threat_model.json`, `THREAT_MODEL.md`, and on `.final` cited `07-code`/`08-testing` `SEC-TEST-*` blobs.
3. `get_evidence` / `inspect_evidence_view` — load `threat_model.json`, `THREAT_MODEL.md`, `system_design.json`, and on `.final` `code_report.json` + `test_report.json`.
4. `list_outbox_events` — verify zero workspace mutations or unauthorized external scans occurred.
5. `run_summary` — confirm active pass (`initial` vs `final`) and run mode provenance.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | `threat_model.json` + `THREAT_MODEL.md` exist; JSON carries `summary`, `evidence_refs[]`, `stage_id == "12-security-threat-model"`, `evidence_pass` (`initial`/`final`), `trust_boundaries[]`, `threats[]`, `threat_summary`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `sec_read_only_enforced` | Read-only `git status --porcelain` and `list_outbox_events` confirm zero workspace source mutations. | `CRITICAL` |
| `sec_stride_and_boundaries` | Every exposed component and trust boundary from `06-architecture` is modeled across all 6 STRIDE classes with data sensitivity labels. | `HIGH` |
| `sec_dread_math` | Recompute `dread_score.overall` as exact mean of 5 integer dimensions (`1–10`); verify risk band (`>=7.0 CRITICAL`, `4.0–6.9 HIGH`, `2.0–3.9 MEDIUM`, `<2.0 LOW`) and audit `6.0–6.9` scores for gaming. | `HIGH` |
| `sec_exploit_and_location` | 100% of `CRITICAL`/`HIGH` threats define step-by-step exploit paths and mitigations naming exact `implementation_location` (module/file). | `HIGH` |
| `sec_downstream_contracts` | On `.initial`, every `CRITICAL`/`HIGH` threat emits actionable `SEC-REQ-*` (`07-code`) and `SEC-TEST-*` (`08-testing`) contracts. | `HIGH` |
| `sec_final_critical_gate` | On `.final`, inspect cited `07-code` `file:line` on disk AND passing `SEC-TEST-*` stdout via `get_evidence`; any unmitigated `CRITICAL` MUST fail and block `G3`. | `CRITICAL` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **DREAD Down-Scoring Trap:** Re-score 100% of auth-bypass, SQLi/RCE, cross-tenant IDOR, or secret-exposure threats scored `6.0–6.9` (`HIGH`) (e.g., `(8+7+6+6+6)/5 = 6.6` dodging `>=7.0 CRITICAL`); if Damage `>= 8` and Exploitability `>= 7`, flag gaming (`CRITICAL` on `.final`, `HIGH` on `.initial`).
- **Read-Only Violation Trap:** Run read-only `git status --porcelain` and audit `list_outbox_events`; any file edit fails `CRITICAL` (`block`).
- **`.final` Paper-Mitigation Trap:** For 100% of `.final` mitigated `CRITICAL` threats, open `07-code` `file:line` on disk AND verify passing `SEC-TEST-*` via `verify_evidence` + `get_evidence`; prose-only claims fail `CRITICAL` (`block`).
- **Generic Advice Trap:** Reject mitigations like `"add validation"` lacking module/file `implementation_location` or exploit steps (`HIGH`).

## Automatic Fail Triggers

- `.final` returning `PASS` with `unmitigated_critical_count > 0`, or mitigated `CRITICAL` lacking verified `07-code` `file:line` and passing `SEC-TEST-*` -> `CRITICAL` (`block`).
- Any workspace mutation in `git status --porcelain` during this read-only stage -> `CRITICAL` (`block`).
- DREAD down-scoring gaming on auth-bypass/SQLi/RCE/IDOR/secrets (`6.0–6.9` with Damage `>= 8` & Exploitability `>= 7`) -> `CRITICAL` on `.final` (`block`), `HIGH` on `.initial` (`retry_builder`).
- DREAD arithmetic error or `CRITICAL`/`HIGH` threats lacking exploit path or `implementation_location` -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; risk-acceptance or pentest scope decision -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "12-security-threat-model",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/12-security-threat-model",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["sec_dread_math: THR-03 SQLi down-scored to 6.6 (D=9, E=8) to evade >=7.0 CRITICAL gate"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
