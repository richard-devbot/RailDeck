# Validator Rubric — Stage 00: Environment Readiness Probe

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `00-environment` | **Artifact:** `environment_report.json` | **Gate:** `G0`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `env_artifact_schema` | `environment_report.json` exists, parses as valid JSON, has `stage_id == "00-environment"`, boolean `pipeline_ready`, and `evidence_refs[]`. | `CRITICAL` |
| `env_real_versions` | Every tool marked `available: true` includes an actual probed version string backed by sealed `EvidenceStore` command output — never boolean-only guesses. | `HIGH` |
| `env_no_secret_leak` | Zero secret values, API keys, tokens, or credential-shaped entries appear in `env_vars`, `user_preferences`, or logs (presence booleans ONLY). | `CRITICAL` |
| `env_run_mode_evidenced` | `run_mode` is one of `greenfield | brownfield | feature` with non-empty `run_mode_evidence[]` matching actual repository state (git/manifests). | `HIGH` |
| `env_fallbacks_complete` | Every missing required tool has an explicit, actionable entry in `fallbacks`; missing non-critical tools do not falsely claim `available: true`. | `MEDIUM` |
| `env_setup_queue_hygiene` | Unsatisfied `setup_needs[]` are queued in `DecisionQueueStore` gated on their consuming stage (`05-jira`, `09-deployment`, `10-summary`), never over-blocking `01-transcript`. | `MEDIUM` |
| `env_brownfield_provenance` | On adopted runs, baseline `source`/`adopted_at` provenance is preserved and refined (not overwritten with empty/fabricated fields). | `HIGH` |

## Automatic Fail Triggers

- Any literal secret value or token string appears in `environment_report.json` -> `CRITICAL` (`block`).
- Claiming a tool is installed without a sealed probe command output -> `HIGH` (`retry_builder`).
- Missing or malformed `environment_report.json` -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL` and zero `HIGH` failures; all mandatory checks executed (none `UNAVAILABLE`).
- **FAIL:** Any `CRITICAL` -> `retry_recommendation: "block"`; any `HIGH` -> `retry_recommendation: "retry_builder"`.
