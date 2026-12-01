---
id: design-consultation
kind: skill
version: "2.1.0"
name: design-consultation
stage_ids: [04-planning, 06-architecture]
roles: [builder, orchestrator]
visibility: all
stack_tags: [react, nextjs, angular, vue, tailwind, accessibility]
routing_tier: library
output_schema: system_design.json
token_budget: 1200
license: MIT
collection: general
description: "Use PROACTIVELY when establishing a project's visual design system from scratch, authoring a coherent DESIGN.md token contract (typography, color, spacing, elevation, motion), and validating accessibility contrast."
---

# Design System Consultation & `DESIGN.md` Contract

## Mission & Activation
- Use before building new UI components to define a cohesive, domain-appropriate design system and write a single source-of-truth `DESIGN.md` (color tokens, typography scale, spacing grid, component states, and motion rules).
- Separate **safe defaults** (WCAG AA contrast, clear hierarchy, readable body size) from **intentional bold choices** (distinctive typeface pairing, restrained accent color, editorial density); reject generic AI gradient/card templates.
- Seal finalized `DESIGN.md` and token audits in `EvidenceStore` via `store_evidence`.

## 1. Context & Product Aesthetic Alignment

Before proposing tokens, inspect existing repository styles (`tailwind.config.*`, `globals.css`, `tokens.json`) and anchor four product inputs:
1. **Product archetype:** Dense workbench/IDE, financial/analytics dashboard, consumer editorial, developer docs, or mobile utility.
2. **Primary visual mood:** Calm utility, crisp technical precision, warm editorial, or high-contrast dark console.
3. **Device priority:** Desktop-first data density vs mobile-first thumb reach (`>= 44px` touch targets).
4. **Hard brand/compliance constraints:** Existing logo palette, dark/light theme requirement, WCAG 2.1 AA (or AAA) mandate.

## 2. Coherence Validation Matrix

Every proposed design system must pass all 6 coherence checks before freezing `DESIGN.md`:

| Dimension | Hard Coherence Rule |
|---|---|
| **Typography** | `<= 2` primary font families (+ optional monospace); explicit type scale (`12 / 14 / 16 / 20 / 24 / 32px`), line-heights (`1.4–1.6` body), and font-weight roles |
| **Color Palette** | Semantic tokens (`bg-canvas`, `bg-surface`, `text-primary`, `text-muted`, `border-subtle`, `accent-primary`, `status-ok/warn/danger`); `<= 1` primary accent; every text/background pair verified `>= 4.5:1` (`>= 3:1` UI) |
| **Spacing & Grid** | Strict `4px` or `8px` base unit; max content width (`1200–1440px`), explicit page gutters and card padding |
| **Elevation & Borders** | Choose one depth language (crisp `1px` borders OR subtle layered shadows) — never heavy shadows + thick neon borders together |
| **States & Motion** | Explicit tokens for `hover`, `active`, `focus-visible` (high-contrast outline), `disabled`, `loading`, and `@media (prefers-reduced-motion: reduce)` |
| **Anti-Slop Check** | Zero unmotivated purple-cyan gradients, zero decorative floating blobs, zero emoji bullet lists |

## 3. Canonical `DESIGN.md` Output Structure

```markdown
# Design System Contract (`DESIGN.md`)
## 1. Aesthetic Direction & Non-Goals
## 2. Color Tokens (Light / Dark + Verified WCAG Contrast Ratios)
## 3. Typography Scale & Font Loading (`font-display: swap`)
## 4. Spacing, Layout Grid & Responsive Breakpoints
## 5. Core Components & 5 Interaction States (empty / loading / error / partial / populated)
## 6. Accessibility & Reduced-Motion Invariants
```

## Stop & Escalation Conditions

- **Existing brand guidelines conflict:** If the repo already has an active design system or brand tokens that conflict with requested changes, STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")` before overwriting tokens.
- **Unreachable contrast target:** If requested brand colors fail WCAG 2.1 AA (`< 4.5:1`), mark `BLOCKED` and propose compliant shade adjustments via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed coherence revisions, STOP and seal the token comparison table in `EvidenceStore`.
