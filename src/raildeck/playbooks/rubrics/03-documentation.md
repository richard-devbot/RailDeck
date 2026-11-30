# Validator Rubric — Stage 03: Project Documentation & Spec Anchor

> **VISIBILITY: VALIDATOR-ONLY (`#483` ANTI-LEAK ISOLATION)**
> Authorized roles: `validator`, `adjudicator`, `redteam`. NEVER expose to builders.

**Stage:** `03-documentation` | **Artifact:** `documentation.json` | **Gate:** Bundled into `G2`

## Mandatory Pass/Fail Checks

| Check ID | Criterion | Fail Severity |
|---|---|---|
| `doc_artifact_schema` | `documentation.json` exists, valid JSON, `stage_id == "03-documentation"`, lists all created docs, requirement counts, `estimated_complexity`, and `evidence_refs[]`. | `CRITICAL` |
| `doc_spec_anchor` | `spec-anchor.md` exists, stays concise (`<= 250` tokens / `~1,200` chars), and accurately matches `02-requirements` top FRs, stack, and non-goals. | `HIGH` |
| `doc_id_traceability` | 100% of `FR-*`/`NFR-*` IDs cited in `FRD.md` and `documentation.json` exist verbatim in `02-requirements`, and zero `must` requirements are silently omitted. | `HIGH` |
| `doc_deliverable_quality` | `BRD.md` (executive summary, KPIs, scope, risks), `FRD.md` (roles matrix, module FRs, traceability table), and `SOW.md` (deliverables with testable criteria, change-control via Raildeck gates) are complete without placeholder stubs. | `HIGH` |
| `doc_write_scope` | All generated files sit strictly within declared writable doc paths; zero unauthorized external publish calls (Confluence/Notion/SharePoint) without `G-action`. | `CRITICAL` |
| `doc_brownfield_refine` | On adopted runs, existing repo docs were inspected and preserved rather than overwritten with generic templates. | `HIGH` |

## Automatic Fail Triggers

- Invented requirement IDs in `FRD.md` not present in `02-requirements`, or dropped `must` requirements -> `HIGH` (`retry_builder`).
- Unauthorized file writes outside declared documentation paths or unapproved external API publish -> `CRITICAL` (`block`).
- Missing `spec-anchor.md` or empty/template-only BRD/FRD/SOW -> `HIGH` (`retry_builder`).

## Verdict Rules

- **PASS:** Zero `CRITICAL`/`HIGH` failures; exact ID match against `02-requirements` verified.
- **FAIL:** `CRITICAL` -> `block`; `HIGH` -> `retry_builder`.
