# Skill: Report-Only Exploratory QA (`qa-only`)

- **URI:** `raildeck://skill/qa-only`
- **Best For:** Stage `08-testing` black-box system/UI verification and independent QA audits
- **Role Compatibility:** Validator, QA Reviewer (**STRICTLY REPORT-ONLY — NEVER FIXES CODE**)

Systematically test a running application like a real user — exercise routes, forms, interactive flows, error states, console logs, and responsive viewports — and produce an evidence-backed QA report with a weighted health score. **Never modify source code.**

Follow `raildeck://playbook/operating-standard`. If a live browser/runtime cannot be launched in the current environment, report `UNAVAILABLE` with exact reason — never fabricate passing UI checks.

## Operating Modes

- **Diff-Aware (default on feature branch):** Inspect `git diff <base>...HEAD --name-only` and commit intent, map modified routes/components/API endpoints, and test every affected flow plus adjacent regressions. Fall back to Quick mode if changes are backend/config-only.
- **Full:** Systematic exploration across all reachable routes/views, documenting 5–10 high-signal evidenced issues and computing a full health score.
- **Quick:** Fast smoke pass over landing route + top 5 navigation targets (page load, console errors, broken links/requests, core controls).
- **Regression:** Compare current findings and weighted health score against a prior sealed `baseline.json` (fixed issues, new regressions, score delta).

## Execution Workflow

1. **Load Test Plan Context:** Check sealed upstream `02-requirements` acceptance criteria, `plan-eng-review` test plans, and branch diff before exploring.
2. **Authenticate Safely (if required):** Use test accounts only; NEVER write real passwords, tokens, or session cookies into reports (always `[REDACTED]`). If blocked by 2FA or a CAPTCHA/anti-bot challenge, STOP immediately and escalate to the human operator — never attempt to bypass it.
3. **Orient & Detect Framework:**
   - Check landing page render, navigation map, network failures (4xx/5xx), and console errors.
   - Apply framework-specific checks: Next.js (hydration mismatches, `_next/data` 404s, CLS), SPA/React/Vue (client-side back/forward history, stale state on re-entry), REST/API (status codes, validation errors, CORS).
4. **Explore Every Target Route (7-Point Checklist):**
   1. **Visual layout:** Clipping, overlap, broken images, unreadable contrast.
   2. **Interactive controls:** Buttons, links, tabs, modals, filters actually trigger expected state transitions.
   3. **Forms & validation:** Valid submit, empty submit, invalid inputs, double-click/rapid resubmit, boundary lengths.
   4. **Navigation & history:** In/out links, browser back/forward, deep-link reload.
   5. **Edge states:** Empty state, loading spinner, error recovery, overflow/long strings.
   6. **Console & network:** Re-check console errors and failed XHR/fetch after EVERY interaction.
   7. **Responsiveness:** Check desktop (`1280x720`) and mobile (`375x812`) viewports where relevant.
5. **Document Incrementally with Proof:**
   - Retry each defect once to confirm reproducibility (distinguish deterministic vs intermittent).
   - Capture concrete repro steps, before/after state or screenshot references, and exact console/network errors sealed in `EvidenceStore`.
   - Prioritize depth over volume: 5–10 crisply evidenced issues beat 25 vague notes.

## Weighted Health Score Rubric (0–100)

Compute each category score (0–100, floor 0) and sum `category_score * weight`:
- **Console (15%):** `0` errors = `100`, `1–3` = `70`, `4–10` = `40`, `>10` = `10`.
- **Links / Network (10%):** `100 - 15 * broken_count`.
- **Functional (20%), UX (15%), Accessibility (15%), Visual (10%), Performance (10%), Content (5%):** Start at `100`; deduct `CRITICAL: -25`, `HIGH: -15`, `MEDIUM: -8`, `LOW: -3`.

## Strict Rules & Report Output

- **Never edit source code or suggest speculative code patches** — act strictly as an independent user-perspective auditor.
- Output structured report: Metadata (target, mode, routes tested, framework), Weighted Health Score table, Top 3 Highest-Severity Issues, Console/Network Error Summary, Numbered Repro Issues (with sealed `evidence_id` refs), Regression Delta (if baseline exists), and `STATUS: DONE | DONE_WITH_CONCERNS | BLOCKED`.
