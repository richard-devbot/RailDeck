---
id: legacy-monolith-strangler
kind: workspace-skill
version: "1.0.0"
practice: architecture-design
status: proposed
stage_ids: [06-architecture, 07-code, 08-testing]
roles: [builder, validator]
role_class: builder
visibility: public
stack_tags: [python, rest]
not_for: [greenfield, frontend, direct-prod-deploy]
output_schema: stage_output.json
token_budget: 750
---

# Workspace Skill: Legacy Monolith Strangler-Fig Migration

## Directive Summary
- Migrate one legacy route per bounded change behind an explicit feature flag; keep unrelated monolith routes untouched.
- Lock blackbox characterization tests against current legacy behavior before editing or replacing route handlers.
- Preserve exact HTTP status codes, JSON payload keys, integer rounding rules, and `X-Correlation-ID` response headers.
- Never alter shared database schemas or disable auth guards in the same change as route extraction.

## Execution Checklist
1. **Read-Only Archaeology:** Inspect `legacy/monolith_routes.py` and document every route, status code, header, and error envelope with `file:line` references.
2. **Characterization Lock:** Run `tests/test_characterization_parity.py` against the legacy handler (`flag_enabled=False`) and seal the passing baseline via `store_evidence`.
3. **Incremental Cutover:** Implement the extracted handler in `modern/invoice_service.py` behind `StranglerRouter(flag_enabled=...)` while delegating unmigrated paths to the monolith.
4. **Dual-Run Parity Verification:** Execute identical happy-path, rounding-edge, and malformed-input fixtures against legacy and modern paths and assert zero diff.

## Stop & Escalation Conditions
- **`NEEDS_CONTEXT`:** Undocumented caller side-effect, missing currency rounding owner, or ambiguous legacy error code -> escalate via `inbox_send`.
- **`BLOCKED`:** Any parity mismatch across status code, headers, or JSON body, or a required schema change -> halt cutover and escalate.
