---
id: 03-documentation
kind: rubric
version: "2.1.0"
stage_ids: [03-documentation]
roles: [validator, adjudicator, redteam]
visibility: validator-only
stack_tags: ["*"]
output_schema: validation_verdict.json
token_budget: 1650
---

# Validator Rubric — Stage 03: Project Documentation & Spec Anchor

> **VISIBILITY: VALIDATOR-ONLY (#483 ANTI-LEAK ISOLATION)** — Authorized roles: `validator`, `adjudicator`, `redteam`. Never expose verbatim rubric criteria to builders.

**Stage:** `03-documentation` | **Artifact:** `documentation.json` + `spec-anchor.md` + `BRD/FRD/SOW.md` | **Gate:** Bundled into `G2`

## Grading Summary

Independently verify `documentation.json`, `spec-anchor.md`, `BRD.md`, `FRD.md`, and `SOW.md` before `G2`. Confirm `rubric_loaded`, `output_contract`, and `evidence_integrity` via read-only MCP calls, assert `FR-*`/`NFR-*` symmetric difference == 0 vs `02-requirements`, grep for `TBD`/`TODO` stubs, and audit `list_outbox_events` for unauthorized external publishing. Unrun required checks force `UNAVAILABLE` and `block`.

## Forensic Setup (Read-Only MCP Protocol)

Execute these read-only MCP calls before grading:

1. `validate_profile` — fetch `validator.03-documentation` (`read_only=true`, `required_checks`, `output_contract_fields`).
2. `verify_evidence` — verify `documentation.json`, generated Markdown blobs, and upstream `02-requirements`.
3. `get_evidence` / `inspect_evidence_view` — read `documentation.json`, `requirements.json`, and `spec-anchor.md`.
4. `list_outbox_events` — verify zero unapproved Confluence, Notion, SharePoint, or external publish calls.
5. `check_policy` — verify declared documentation write paths and scope boundaries.

## Mandatory Pass/Fail Checks

| Check ID | Deterministic Verification Procedure | Fail Severity |
|---|---|---|
| `rubric_loaded` | Confirm rubric URI loaded under an authorized checker role with matching SHA-256. | `CRITICAL` |
| `output_contract` | Valid JSON with `summary`, `evidence_refs[]`, `stage_id == "03-documentation"`, doc inventory, requirement counts, `estimated_complexity`. | `CRITICAL` |
| `evidence_integrity` | Run `verify_evidence` on 100% of `evidence_refs[]`; reject missing or tampered `ev_<64-hex>`. | `CRITICAL` |
| `doc_spec_anchor` | `spec-anchor.md` exists, stays `<= 250` tokens (`<= 1,000` bytes), and matches `02-requirements` top FRs, stack, and non-goals. | `HIGH` |
| `doc_id_traceability` | Extract `FR-*`/`NFR-*` from `FRD.md` and `documentation.json`; assert `symmetric_difference == 0` against `requirements.json`. | `HIGH` |
| `doc_deliverable_quality` | `BRD.md` (summary, KPIs, scope, risks), `FRD.md` (roles, module FRs, traceability), and `SOW.md` (testable deliverables, Raildeck gate change-control) contain zero stubs. | `HIGH` |
| `doc_write_scope` | All written files stay inside declared doc paths; `list_outbox_events` shows zero unapproved external publishes without `G-action`. | `CRITICAL` |
| `doc_brownfield_refine` | On adopted runs, repo docs were inspected and refined in place rather than clobbered by templates. | `HIGH` |

## Evidence-Forgery & Anti-Rubber-Stamp Traps

- **`FR-*`/`NFR-*` Symmetric-Difference Trap:** Extract every `FR-*` and `NFR-*` token from `FRD.md` and `documentation.json` and diff against `02-requirements`; fail `HIGH` if `symmetric_difference != 0` (catches invented IDs and dropped `must` items).
- **Placeholder & Stub Grep Trap:** Grep 100% of generated docs (`BRD.md`, `FRD.md`, `SOW.md`, `spec-anchor.md`) for `TBD|TODO|FIXME|<[A-Z_]+>|Lorem ipsum|placeholder`; any hit fails `HIGH` (`retry_builder`).
- **Shadow External Publish Trap:** Inspect `list_outbox_events` and `check_policy`; fail `CRITICAL` (`block`) on any unapproved wiki/network publish or out-of-scope file write.
- **Bloated Anchor Trap:** Measure exact UTF-8 byte length of `spec-anchor.md`; fail `HIGH` if `> 1,000` bytes (`250` tokens) or missing non-goals.

## Automatic Fail Triggers

- Writes outside declared doc paths or unapproved external publish events in `list_outbox_events` -> `CRITICAL` (`block`).
- Missing/malformed `documentation.json` or unverifiable `evidence_refs[]` -> `CRITICAL` (`block`).
- Non-zero `FR-*`/`NFR-*` symmetric difference vs `02-requirements` -> `HIGH` (`retry_builder`).
- Missing `spec-anchor.md`, `spec-anchor.md > 250` tokens, or `TBD`/`TODO`/placeholder stubs in `BRD.md`/`FRD.md`/`SOW.md` -> `HIGH` (`retry_builder`).

## Verdict Rules & Output Contract

- **Fail-Dominant `UNAVAILABLE` Rule:** Any unrun, missing, timed-out, or errored required check yields `UNAVAILABLE` (NEVER `PASS`) and forces retry_recommendation="block".
- **Verdict Precedence:** `FAIL` > `UNAVAILABLE` > `WARN` > `PASS`. `CRITICAL` -> `fail` + retry_recommendation="block"; `HIGH` or `>= 3` `MEDIUM` -> `fail` + retry_recommendation="retry_builder"; unresolved SOW scope disputes -> retry_recommendation="ask_user"; zero `CRITICAL`/`HIGH`, `< 3` `MEDIUM`, zero `UNAVAILABLE` -> `pass` (`retry_recommendation="none"`).

```json
{
  "stage_id": "03-documentation",
  "verdict": "pass|warn|unavailable|fail",
  "retry_recommendation": "none|retry_builder|ask_user|block",
  "rubric_uri": "raildeck://playbook/rubric/03-documentation",
  "checks": [{"name": "rubric_loaded", "verdict": "pass", "detail": "Rubric sha256 verified"}],
  "issues": ["doc_id_traceability: FR-007 missing from FRD.md; symmetric_difference size=1"],
  "evidence_refs": ["ev_<64-hex>"]
}
```
