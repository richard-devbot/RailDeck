# Validator Rubric — Stage 06: System Architecture Design

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `06-architecture` | **Artifact:** `system_design.json` + `HLD.md` | **Gate:** Feeds `G2`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `arch_artifact_schema` | `system_design.json` and `HLD.md` exist, valid JSON, `stage_id == "06-architecture"`, populated `tech_stack`, `services[]`, `database`, `api_contracts[]`, `security`, `deployment_topology`, `decisions[]`. | `CRITICAL` |
| `arch_fr_mapping` | Every `must` and `should` `FR-*` from `02-requirements` maps to at least one concrete service, API contract, or database entity (zero unarchitected requirements). | `HIGH` |
| `arch_adr_rigor` | Every major decision in `decisions[]` documents (1) the choice, (2) concrete `alternatives_considered[]`, (3) `why_rejected`, and (4) an explicit `reversal_trigger`. | `HIGH` |
| `arch_service_api_coherence` | Every `service` referenced in `api_contracts[]` exists in `services[]`; service dependency graph is acyclic; API contracts specify method, path, shapes, and error handling. | `HIGH` |
| `arch_schema_migration_ready` | `database` defines concrete entities, keys, indexes, and `migration_and_rollback` plan sufficient to write migrations immediately (or justified `null` if stateless). | `HIGH` |
| `arch_security_and_integrations` | `security` section is non-empty (auth, authz/RBAC/tenant isolation, secrets, audit); every external integration names its exact auth pattern and failure/timeout behavior. | `CRITICAL` |
| `arch_env_compatibility` | Chosen `tech_stack` is compatible with probed realities in `00-environment` (or explicitly documents required provisioning). | `MEDIUM` |
| `arch_brownfield_accuracy` | On adopted runs, design agrees with actual repository code (verified against real files, refining baseline rather than inventing a conflicting stack). | `HIGH` |

## Automatic Fail Triggers

- Empty `security` controls or external integrations with undocumented auth -> `CRITICAL` (`block`).
- Any `must` FR unmapped to services/APIs/schema -> `HIGH` (`retry_builder`).
- ADRs lacking rejected alternatives or reversal triggers -> `HIGH` (`retry_builder`).
- `api_contracts[]` referencing non-existent services -> `HIGH` (`retry_builder`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; `system_design.json` and `HLD.md` mutually consistent.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
