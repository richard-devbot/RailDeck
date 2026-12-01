---
id: 00-environment
kind: rubric
version: "2.1.0"
stage_ids: [00-environment]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 00: Environment Readiness Probe

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `00-environment` | **Artifact:** `environment_report.json` | **Gate:** `G0`

## Grading Summary

Independently verify `environment_report.json` before `G0` opens. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP tools, cross-check every probed version against verbatim command stdout, verify `git.head_sha` against host git state, and scan the full payload for leaked secrets. Any unrun or unavailable required check forces `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading any builder claim:

1. `validate_profile` — fetch `validator.00-environment` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify cryptographic integrity of every `ev_<64-hex>` ID listed in `evidence_refs[]`.
3. `get_evidence` / `inspect_evidence_view` — pull `environment_report.json` and raw stdout blobs from probe commands (page over-budget blobs by byte offset).
4. `inbox_list` — inspect queued `setup_needs[]` decisions and confirm stage-gated routing without over-blocking `01-transcript`.
5. `run_summary` — confirm run mode provenance (`greenfield`, `brownfield`, or `feature`) and adoption baseline metadata.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm `raildeck://playbook/rubric/00-environment` loaded under an authorized checker role with matching SHA-256 digest. | `CRITICAL` |
| `output_contract` | Confirm `environment_report.json` parses as valid JSON with non-empty `summary`, `evidence_refs[]`, `stage_id == "00-environment"`, and boolean `pipeline_ready`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]` IDs; reject missing, malformed, or tampered `ev_<64-hex>` blobs. | `CRITICAL` |
| `env_real_versions` | For 100% of tools marked `available: true`, confirm the reported version string appears verbatim in sealed probe stdout retrieved via `get_evidence`. | `HIGH` |
| `env_no_secret_leak` | Regex-scan the entire `environment_report.json` (`env_vars`, `fallbacks`, `user_preferences`, `run_mode_evidence`) for raw credentials or tokens; allow presence booleans only. | `CRITICAL` |
| `env_run_mode_evidenced` | Confirm `run_mode` is `greenfield`, `brownfield`, or `feature`, `run_mode_evidence[]` is non-empty, and `git.head_sha` equals host `git rev-parse HEAD`. | `HIGH` |
| `env_fallbacks_complete` | Confirm every missing required tool carries an actionable fallback entry and no unavailable tool claims `available: true`. | `MEDIUM` |
| `env_setup_queue_hygiene` | Cross-check unsatisfied `setup_needs[]` against `inbox_list`; confirm each item is gated on its consuming stage (`05-jira`, `09-deployment`, `10-summary`), never blocking `01-transcript`. | `MEDIUM` |
| `env_brownfield_provenance` | On adopted runs, verify baseline `source` and `adopted_at` fields from `run_summary` are preserved and refined rather than wiped or fabricated. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **Hallucinated Version String Trap:** Call `verify_evidence` and read raw probe stdout via `get_evidence` for 100% of `available: true` tools; fail `HIGH` if a reported version (e.g., `"3.12.0"`) does not appear verbatim in sealed command output or came from a stale run.
- **Fabricated Git State Trap:** Execute read-only `git rev-parse HEAD` and inspect repository manifests on disk; fail `HIGH` if `git.head_sha` or `run_mode_evidence[]` contradicts actual workspace state.
- **Hidden Credential Leak Trap:** Scan every string field of `environment_report.json` — including `fallbacks` and `run_mode_evidence` — with regex `AKIA|sk-|ghp_|Bearer|-----BEGIN`; any literal match triggers `CRITICAL` (`block`).
- **Boolean-Only Probe Theater:** Reject any tool entry claiming `available: true` backed by `which`/`command -v` exit code alone without a captured version string in sealed stdout (`HIGH`).

## Automatic Fail Triggers

- Any literal secret, API key, bearer token, or private key block anywhere in `environment_report.json` -> `CRITICAL` (`block`).
- Missing, malformed, or tampered `environment_report.json` or unverifiable `evidence_refs[]` -> `CRITICAL` (`block`).
- Tool marked `available: true` without verbatim version stdout in sealed evidence -> `HIGH` (`retry_builder`).
- `git.head_sha` or `run_mode_evidence[]` contradicting actual workspace git/manifest state -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check evaluates to `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. Any `CRITICAL` failure -> `verdict="fail"` with retry_recommendation="block"; any `HIGH` failure or `>= 3` `MEDIUM` failures -> `verdict="fail"` with retry_recommendation="retry_builder"; ambiguous operator environment policy -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH` failures, `< 3` `MEDIUM` findings, and zero `UNAVAILABLE` checks -> `verdict="pass"` (`retry_recommendation="none"`).

```json
{
  "stage_id": "00-environment",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/00-environment",
  "checks": [
    {
      "name": "rubric_loaded",
      "verdict": "pass",
      "detail": "Loaded rubric sha256 verified"
    }
  ],
  "issues": [
    "env_real_versions: python version 3.12.0 absent from ev_<64-hex> stdout"
  ],
  "evidence_refs": [
    "ev_<64-hex>"
  ]
}
```
