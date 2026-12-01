---
id: design-review
kind: skill
version: "2.1.0"
name: design-review
stage_ids: [07-code, 08-testing]
roles: [builder, validator]
visibility: all
stack_tags: [react, nextjs, angular, vue, tailwind, playwright, accessibility]
routing_tier: library
output_schema: test_report.json
token_budget: 1200
license: MIT
collection: general
description: "Use PROACTIVELY after frontend implementation to audit live or diffed UI for visual craft, First Impression clarity, inferred design-system sprawl (>3 fonts, >12 colors, <44px targets), and WCAG 2.1 AA regressions."
---

# Live & Diff-Aware Design Review

## Mission & Activation
- Use during `07-code` or `08-testing` to audit rendered web/UI surfaces (or diff-scoped UI components) for visual hierarchy, design-system coherence, interaction states, and responsive/accessibility defects.
- Report evidence-backed findings (`file:line`, DOM selector, viewport size, measured contrast/dimensions) and respect role boundaries: in `validator` mode, emit read-only findings without mutating application code.
- Seal visual/DOM inspection outputs and axe/Playwright logs in `EvidenceStore` via `store_evidence`.

## 1. Review Modes

- **Diff-Aware Mode (default on feature branches):** Inspect only routes/components touched by `git diff origin/main...HEAD` plus shared layout shells affected by CSS/token edits.
- **Full Audit Mode:** Audit primary entry, core workflow, settings, and error/empty states across desktop (`1440x900`), tablet (`768x1024`), and mobile (`390x844`).
- **Regression Mode:** Compare current DOM metrics, console errors, and computed styles against the prior baseline report.

## 2. Phase 1 — Structured First Impression Critique

Before diving into CSS details, capture an honest 5-second gut check on each primary screen:
1. **Communicated purpose:** *"This screen communicates [X] within 3 seconds."* (Flag if ambiguous.)
2. **Visual focal order:** List the exact first 3 elements the eye lands on; verify the #1 focal point matches the primary user action.
3. **One-word verdict & top friction:** Name the single highest-impact visual or usability flaw (e.g., cluttered density, broken alignment, competing primary buttons, generic AI slop).

## 3. Phase 2 — Inferred Design System & Quantitative DOM Audit

Inspect computed styles and DOM geometry (via Playwright/DevTools/CSS audit) against hard quantitative thresholds:

| Check | Hard Pass Threshold | Failure Severity |
|---|---|---|
| **Font family sprawl** | `<= 3` distinct font families rendered | `MEDIUM` |
| **Non-neutral color sprawl** | `<= 12` distinct non-gray/accent hex values | `MEDIUM` |
| **Touch target size** | Interactive buttons/links `>= 44x44px` on mobile | `HIGH` |
| **Color contrast (WCAG AA)** | `>= 4.5:1` normal text, `>= 3.0:1` large text & UI controls | `HIGH` |
| **Horizontal overflow** | Zero unintended horizontal scroll at `390px`, `768px`, `1440px` | `HIGH` |
| **Console & asset integrity** | `0` uncaught JS errors, `0` broken images (`naturalWidth === 0`), `0` 404 fonts | `CRITICAL` |
| **5 UI states rendered** | `empty`, `loading`, `error`, `partial`, `populated` verified without layout jump | `HIGH` |
| **Keyboard & focus** | Visible focus ring on every interactive control; `Escape` closes modals; zero focus traps | `HIGH` |

## 4. Structured Finding Output Format

```markdown
## Design Review Report
- **Mode:** Diff-Aware | Full | Regression
- **Viewports Tested:** 1440x900, 768x1024, 390x844
- **First Impression:** [Communicated purpose | Top 3 focal items | Verdict]
- **System Metrics:** Fonts=N, AccentColors=M, ConsoleErrors=0, AxeCritical=0

| ID | Severity | Location (`file:line` / Selector) | Category | Evidence & Required Fix |
|---|---|---|---|---|
| UX-01 | HIGH | `src/Header.tsx:48` (`button.menu`) | Touch Target | Measured `28x28px` on `390px` viewport; expand hit area to `>= 44x44px`. |
```

## Stop & Escalation Conditions

- **No running UI or browser harness available:** Record `UNAVAILABLE` (never fabricate visual `PASS`) and escalate via `inbox_send(kind="question")` (`NEEDS_CONTEXT`) for preview URL or static DOM review fallback.
- **Read-only validator boundary:** Never edit application source files when operating under `validator`/`reviewer` role; emit prioritized findings for the builder to remediate.
- **3-strike rule:** After 3 failed visual-regression or layout-fix attempts on the same viewport defect, STOP (`BLOCKED`) and seal traces/metrics in `EvidenceStore`.
