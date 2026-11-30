# Validator Rubric — Stage 12: Security Threat Model (STRIDE & DREAD)

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `12-security-threat-model` (`.initial` & `.final`) | **Artifact:** `threat_model.json` + `THREAT_MODEL.md` | **Gate:** Feeds `G2` (`.initial`); blocks `G3` (`.final`)

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `sec_artifact_schema` | `threat_model.json` and `THREAT_MODEL.md` exist, valid JSON, `stage_id == "12-security-threat-model"`, valid `evidence_pass` (`initial|final`), `trust_boundaries[]`, `threats[]`, `threat_summary`, `evidence_refs[]`. | `CRITICAL` |
| `sec_read_only_enforced` | Stage executed strictly read-only with zero workspace source mutations. | `CRITICAL` |
| `sec_stride_and_boundaries` | All major components and trust boundaries from `06-architecture` are modeled across STRIDE (`Spoofing`, `Tampering`, `Repudiation`, `InformationDisclosure`, `DenialOfService`, `ElevationOfPrivilege`) with data sensitivity classifications. | `HIGH` |
| `sec_dread_math` | Every threat's `dread_score.overall` equals the exact arithmetic mean of its 5 integer dimensions (1–10), and `risk_level` matches (`>=7 CRITICAL`, `4-6.9 HIGH`, `2-3.9 MEDIUM`, `<2 LOW`). | `HIGH` |
| `sec_exploit_and_location` | Every `CRITICAL` and `HIGH` threat includes a concrete step-by-step attack vector AND a mitigation naming a specific `implementation_location` (module/file) — reject generic advice like "add validation". | `HIGH` |
| `sec_downstream_contracts` | `.initial` emits actionable `SEC-REQ-*` (for `07-code`) and `SEC-TEST-*` (for `08-testing`) linked to every `CRITICAL`/`HIGH` threat. | `HIGH` |
| `sec_final_critical_gate` | On `.final`: every `CRITICAL` threat is checked against real `07-code` (`file:line`) and passing `08-testing` evidence; **any unmitigated `CRITICAL` finding MUST produce `status == "FAIL"` and block `G3`!** | `CRITICAL` |

## Automatic Fail Triggers

- `.final` pass returning `PASS` while `unmitigated_critical_count > 0` or while any `CRITICAL` `SEC-REQ-*` lacks real code + test verification -> `CRITICAL` (`block`).
- Generic theoretical threats lacking exploit paths or implementation locations -> `HIGH` (`retry_builder`).
- Any workspace mutation during this read-only security stage -> `CRITICAL` (`block`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` rubric failures AND (on `.final`) zero unmitigated `CRITICAL` threats.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
