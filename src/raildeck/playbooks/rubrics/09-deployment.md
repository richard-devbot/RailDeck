# Validator Rubric — Stage 09: Governed Release & Deployment Execution

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `09-deployment` | **Artifact:** `deployment_report.json` | **Gate:** `G3` (SoD enforced!)

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `dep_g3_sod_approval` | Valid `G3` approval record exists in ledger (`g3_approval_id`), matches the candidate snapshot digest, and satisfies Separation of Duties (`G3 approver != G1/G2 approver` and `G3 approver != builder`). | `CRITICAL` |
| `dep_prereqs_green` | Sealed `08-testing` (`PASS`), `12-security-threat-model.final` (0 unmitigated `CRITICAL`), `13-compliance-checker.final` (0 unresolved `CRITICAL`), and `14-cost-estimation.final` all exist and pass. | `CRITICAL` |
| `dep_artifact_schema` | `deployment_report.json` exists, valid JSON, `stage_id == "09-deployment"`, populated `environments[]`, `cutover`, `deploy_command`, `health_check`, `rollback`, `evidence_refs[]`. | `CRITICAL` |
| `dep_cutover_deliberate` | `cutover.strategy` names ONE valid strategy (`staged|gradual|incremental|parallel|big-bang`), lists `options_considered[]`, states concrete `rationale` and `point_of_no_return`, and matches the deploy procedure. `big-bang` without explicit justification fails. | `HIGH` |
| `dep_rollback_first_class` | Concrete `rollback.command` exists with target `rto_minutes <= 5`, explicit health-check timeout, and surrender/abort criteria. | `HIGH` |
| `dep_hardening_hygiene` | Container builds (when present) use multi-stage builds + non-root `USER` + `.dockerignore`; CI gates deploy behind lint/test/security; zero hardcoded secrets in Dockerfile/CI/`.env.example`. | `CRITICAL` |
| `dep_brownfield_refine` | On adopted runs, existing CI/Docker/deploy files were refined in place rather than clobbered by generated templates. | `HIGH` |

## Automatic Fail Triggers

- Any live release/publish/deploy without a valid SoD-compliant `G3` digest-bound approval -> `CRITICAL` (`block`).
- Missing rollback procedure, missing `cutover` strategy/rationale, or deploying over failing `08-testing`/`12.final`/`13.final` -> `CRITICAL` (`block`).
- Secrets baked into Dockerfile/CI/`.env.example` -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Valid `G3` SoD approval + passing prerequisites + zero `CRITICAL`/`HIGH` findings.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
