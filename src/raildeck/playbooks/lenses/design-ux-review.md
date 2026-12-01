---
id: design-ux-review
kind: lens
version: "2.1.0"
stage_ids: [04-planning, 06-architecture]
roles: [builder, validator]
visibility: public
stack_tags: [react, nextjs, angular, vue, tailwind, playwright, accessibility, typescript, javascript]
output_schema: system_design.json
token_budget: 1100
---

# Cognitive Lens: Design Craft & UX Architecture Review (`design-ux-review`)

## Mission & Non-Negotiable Rules
- Critique user-facing flows, information hierarchy, interaction states, and accessibility before code starts.
- Auto-skip cleanly with `skipped_reason: "headless_cli_only"` when workspace and requirements have zero UI surfaces.
- Enforce the **0–10 Rating Delta Loop**, **5 Mandatory UI States**, **10-Item AI Slop Blacklist**, and **WCAG 2.1 AA + `>=44px` touch-target** baselines.
- Emit `ux_flows[]`, `a11y_checklist[]`, and `state_matrix[]` in `system_design.json` with `file:line` or `ev_<64-hex>` refs.

## Headless Applicability Gate
Inspect `00-environment` (`detected_stack_tags`) and `requirements.json` via `get_evidence` / `inspect_evidence_view`:
- If no web, mobile, or desktop UI is in scope, emit `{"ux_flows": [], "a11y_checklist": [], "state_matrix": [], "skipped_reason": "headless_cli_only"}` and exit cleanly without fabricating UI specs.

## First Impression & 0–10 Rating Delta Loop
Audit primary screens across 7 passes: Information Architecture, User Journey, State Coverage, AI Slop Risk, Design System Alignment, Responsive/A11y, Unresolved UX Decisions.
1. **First Impression (3 lines):** (a) what the view communicates in 3 seconds, (b) first 3 focal points in eye order, (c) one-word verdict.
2. **0–10 Delta Loop:** Score each dimension `0–10`. Dimensions `>= 8` get a brief polish note; dimensions `< 8` MUST name the **exact concrete delta to reach 10/10**, revise the spec, and re-score before finalizing.

## Five Mandatory Interaction States (`state_matrix[]`)
| UI State | Mandatory Behavior |
|---|---|
| `empty` | Clear cause + single actionable next step (zero dead blank containers). |
| `loading` | Layout-preserving skeleton or deterministic progress indicator (no layout jump). |
| `error` | Plain-language cause, preserved user input, and explicit retry path. |
| `partial` | Graceful fallback when secondary panels fail without breaking primary flow. |
| `populated` | Realistic density bounds (long strings, 0/1/100+ items, truncation, pagination). |

## Ten-Item AI Slop Blacklist (Auto-Reject)
1. Unmotivated purple/indigo gradients.
2. Cookie-cutter 3-column icon-in-circle feature card grids.
3. Centered-everything layout where left-aligned hierarchy scans faster.
4. Uniform bubbly radii and heavy drop shadows on every container.
5. Decorative floating blobs or abstract mesh backdrops.
6. Emoji bullets replacing real icons or crisp typography.
7. Identical colored left-border accent bars on every card.
8. Generic filler copy ("Supercharge your workflow", lorem ipsum).
9. Monotonous visual rhythm (every section same height and column count).
10. Vague adjectives ("modern", "clean", "sleek") lacking concrete design tokens.

## Accessibility & System Restraint
- **Tokens:** Flag `>3` font families or `>12` unsystematized non-neutral colors.
- **WCAG 2.1 AA:** `>= 4.5:1` text contrast (`>= 3:1` large text/controls), visible focus rings, Tab/Enter/Escape keyboard nav, semantic landmarks, ARIA labels.
- **Touch Targets:** Interactive controls `>= 44x44px` across `375px` / `768px` / `1280px` breakpoints with zero horizontal overflow.

## MCP Tools & Artifact Hook (`system_design.json`)
- Read briefs via `get_evidence` / `inspect_evidence_view`, verify digests via `verify_evidence`, and seal UX specs via `store_evidence`.

## Stop & Escalation Conditions
- **UX or Brand Conflict (`NEEDS_CONTEXT`):** STOP and send concrete options via `inbox_send(kind="question", ...)` to `DecisionQueueStore`.
- **Unverified A11y (`BLOCKED` / `UNAVAILABLE`):** Never mark unrun contrast or keyboard checks as `PASS`; record `UNAVAILABLE` with exact failing view/selector and escalate via `inbox_send(kind="escalation", ...)`.
