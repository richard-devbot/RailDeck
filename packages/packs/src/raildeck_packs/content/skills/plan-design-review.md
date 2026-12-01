---
id: plan-design-review
kind: skill
version: "2.1.0"
name: plan-design-review
stage_ids: [04-planning, 06-architecture]
roles: [builder, validator]
visibility: all
stack_tags: [react, nextjs, angular, vue, tailwind, accessibility]
routing_tier: daily
output_schema: system_design.json
token_budget: 1400
license: MIT
collection: general
description: "Use PROACTIVELY before frontend implementation to score UI/UX plans 0-10 across 7 design passes, reject the 10-item AI Slop Blacklist, and verify all 5 interaction states and WCAG 2.1 AA accessibility."
---

# Design Plan Review (Pre-Implementation UI/UX Audit)

## Mission & Activation
- Use during `04-planning` and `06-architecture` for any product with a web, mobile, or rich interactive UI to catch visual, IA, state-coverage, and accessibility defects *before* a single component is coded.
- Apply the iterative **0–10 Rating Method**, reject every pattern on the **10-Item AI Slop Blacklist**, and enforce all 5 UI states plus WCAG 2.1 AA & `>= 44px` touch targets. Auto-skip cleanly on pure headless/CLI repos.
- Seal design audit ratings and UX contracts in `EvidenceStore` via `store_evidence`.

## 1. The 0–10 Iterative Rating Method

For each of the 7 audit passes below:
1. Assign an honest integer score `0–10` based solely on what is explicitly specified in the plan (unmentioned states = `<= 4/10`).
2. State the **exact delta required to reach `10/10`** (concrete specs, not vague adjectives).
3. Sections scoring `>= 8/10` pass with minor notes; sections `< 8/10` MUST be tightened in the plan before implementation approval.

## 2. The 7-Pass Design Plan Audit

| Pass | What to Interrogate | Concrete Pass Bar (`>= 8/10`) |
|---|---|---|
| **1. Information Architecture** | Navigation hierarchy, primary CTA prominence, focal point per screen | User identifies primary action within 3 seconds; `<= 2` nav levels |
| **2. End-to-End User Journey** | Entry -> core task -> confirmation -> error recovery -> return visit | Every transition mapped with zero dead-end screens |
| **3. Five Interaction States** | `empty`, `loading`, `error`, `partial`, `populated` (plus `overflow` / long strings) | All 5 states explicitly specified for every async view and list |
| **4. AI Slop Risk** | Check against the 10-Item AI Slop Blacklist below | Zero blacklisted tropes; deliberate domain-specific visual hierarchy |
| **5. Design System Alignment** | Typography scale (`<= 3` font families), semantic color tokens, spacing grid | References `DESIGN.md` / existing tokens; zero ad-hoc hex sprawl |
| **6. Responsive & Accessibility** | Mobile/tablet/desktop breakpoints, keyboard tab order, ARIA, contrast | WCAG 2.1 AA (`4.5:1` text, `3:1` UI), `>= 44x44px` touch targets, full keyboard operability |
| **7. Unresolved Design Decisions** | Open layout, copy, or interaction ambiguities | Every open UX trade-off logged in `DecisionQueueStore` (`inbox_send`) |

## 3. The 10-Item AI Slop Blacklist (Hard Reject)

Flag and replace any plan relying on these generic clichés:
1. Unmotivated purple/indigo-to-cyan gradients on dark backgrounds.
2. Cookie-cutter 3-column feature grids with centered circular gradient icons.
3. Centered-everything layouts lacking scannable left-aligned editorial rhythm.
4. Uniform bubbly `rounded-2xl` cards wrapped around every text block.
5. Decorative floating glassmorphic blobs or stock abstract 3D swirls.
6. Emoji bullets substituting for crisp typographic hierarchy or semantic icons.
7. Colored vertical left-border stripes slapped onto every summary card.
8. Generic hero copy (*"Supercharge your workflow with AI-powered insights"*).
9. Monotonous identical-height section rhythm from top to bottom.
10. Meaningless design adjectives in specs (*"clean, modern, intuitive UI"*) instead of exact layout, token, and behavior rules.

## 4. Required Plan Artifacts (`system_design.json` / Design Spec)

- `ux_flows[]`: primary screens, entry/exit transitions, and primary CTA per view.
- `state_matrix[]`: explicit rendering behavior for `empty`, `loading`, `error`, `partial`, and `populated` states per data-backed component.
- `a11y_checklist[]`: landmark structure, keyboard focus traps/escapes (modals/drawers), contrast tokens, reduced-motion behavior, and `>= 44px` touch target verification.

## Stop & Escalation Conditions

- **Headless / non-UI repo:** If the project exposes only CLI/library/API surfaces, mark N/A and skip cleanly without fabricating UI specs.
- **Unresolved brand or UX direction:** If target user workflows, breakpoints, or brand/design system constraints are missing, STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Blocked accessibility or state gaps:** If any core workflow scores `< 7/10` on states or WCAG AA after 3 revision cycles, mark `BLOCKED` and seal the 7-pass scorecard in `EvidenceStore`.
