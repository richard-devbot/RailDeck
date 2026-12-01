---
id: 06-architecture
kind: rubric
version: "2.1.0"
stage_ids: [06-architecture]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 06: System Architecture Design

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `06-architecture` | **Artifact:** `system_design.json` + `HLD.md` | **Gate:** Feeds `G2`

## Grading Summary

Independently audit `system_design.json` and `HLD.md` before `G2`. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, diff `HLD.md` vs `system_design.json` datastores/services, require measurable numeric `reversal_trigger` thresholds on every ADR, and verify `4xx`/`5xx` error shapes and auth on 100% of API contracts. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.06-architecture` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `system_design.json`, `HLD.md`, and upstream `00-environment`/`02-requirements`.
3. `get_evidence` / `inspect_evidence_view` — load `system_design.json`, `HLD.md`, `requirements.json`, and `environment_report.json`.
4. `run_summary` — verify run mode (`greenfield`, `brownfield`, `feature`) for brownfield stack checks.
5. `check_policy` — confirm read-only review boundaries and zero unauthorized external calls.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | `system_design.json` + `HLD.md` exist; JSON carries `summary`, `evidence_refs[]`, `stage_id == "06-architecture"`, `tech_stack`, `services[]`, `database`, `api_contracts[]`, `security`, `deployment_topology`, `decisions[]`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `arch_fr_mapping` | 100% of `must`/`should` `FR-*` IDs map to `>= 1` concrete service, API contract, or database entity. | `HIGH` |
| `arch_adr_rigor` | 100% of `decisions[]` ADRs state choice, `alternatives_considered[]`, `why_rejected`, and a measurable numeric/event `reversal_trigger`. | `HIGH` |
| `arch_service_api_coherence` | Every `api_contracts[].service` exists in `services[]`, service graph is acyclic, and every endpoint defines method, path, auth, shapes, and `4xx`/`5xx` error payloads. | `HIGH` |
| `arch_schema_migration_ready` | `database` defines entities, keys, indexes, and `migration_and_rollback` (or justified `null` if stateless) matching `HLD.md` datastore engine. | `HIGH` |
| `arch_security_and_integrations` | `security` covers auth, RBAC/tenant isolation, secrets, and audit logging; external integrations specify auth pattern, timeout, and failure fallback. | `CRITICAL` |
| `arch_env_compatibility` | `tech_stack` versions align with `00-environment` probed versions (or cite explicit provisioning). | `MEDIUM` |
| `arch_brownfield_accuracy` | On adopted runs, design matches actual repo stack inspected on disk rather than inventing a conflicting stack. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **`HLD.md` vs JSON Datastore Diff Trap:** Extract component names and database engines from `HLD.md` and diff against `system_design.json`; fail `HIGH` if `HLD.md` names Postgres while JSON declares SQLite or omits services.
- **Fake `reversal_trigger` Trap:** Audit 100% of ADRs; reject non-measurable triggers like `"if requirements change"` — require numeric scale, latency, cost, or compliance thresholds (`HIGH`).
- **Missing `4xx`/`5xx` Error-Shape Trap:** Inspect 100% of `api_contracts[]`; fail `HIGH` on missing `4xx`/`5xx` error shapes, omitted auth, or dangling service names.
- **Environment Version Fantasy Trap:** Compare `tech_stack` against `00-environment` via `get_evidence`; flag incompatible runtimes lacking provisioning plans (`MEDIUM`).

## Automatic Fail Triggers

- Empty `security` controls, undocumented external-integration auth, or tampered `evidence_refs[]` -> `CRITICAL` (`block`).
- Missing/malformed `system_design.json` or `HLD.md` -> `CRITICAL` (`block`).
- `HLD.md` vs JSON datastore mismatch, unmapped `must` `FR-*`, dangling service refs, or missing `4xx`/`5xx` error shapes -> `HIGH` (`retry_builder`).
- ADR lacking rejected alternatives or numeric `reversal_trigger` -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; irreconcilable trade-offs -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "06-architecture",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/06-architecture",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["arch_adr_rigor: ADR-02 reversal_trigger lacks measurable numeric threshold"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
