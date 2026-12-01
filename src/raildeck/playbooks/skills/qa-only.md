---
id: qa-only
kind: skill
version: "2.1.0"
stage_ids: [08-testing]
roles: [validator, adjudicator, redteam]
visibility: all
stack_tags: [playwright, accessibility]
output_schema: qa_report.json
token_budget: 1850
---

# Skill: Report-Only Exploratory QA (`qa-only`)

## Mission & Non-Negotiable Rules

- Exercise a running application from a real user perspective — routes, forms, controls, error states, console/network logs, and viewports — while remaining **STRICTLY REPORT-ONLY** (never mutate source code or propose speculative patches).
- If the target runtime or browser cannot launch in the active sandbox, emit `UNAVAILABLE` with exact command/stderr — NEVER fabricate passing UI checks.
- Retry every discovered defect once to separate deterministic bugs from intermittent flakes, and seal concrete repro evidence via `store_evidence`.
- If authentication hits 2FA or a CAPTCHA/anti-bot challenge, STOP immediately and escalate via `inbox_send(kind="question", ...)` — never attempt to bypass it.

Follow `raildeck://playbook/operating-standard`. Load upstream acceptance criteria (`02-requirements`) and prior QA baselines via `get_evidence` / `inspect_evidence_view`, and verify baseline digests with `verify_evidence`.

## Operating Modes

| Mode | Trigger Condition | Scope |
|---|---|---|
| **Diff-Aware (default)** | Active feature branch diff | Inspect `git diff <base>...HEAD --name-only`, map modified routes/components/endpoints, test affected flows + adjacent regressions (fall back to Quick for backend/config-only diffs) |
| **Full** | Release candidate or full UI audit | Walk all reachable routes/views, capture 5–10 high-signal evidenced issues, compute full weighted health score |
| **Quick** | Fast smoke verification | Landing route + top 5 navigation targets (page load, console errors, failed requests, core controls) |
| **Regression** | Prior sealed `baseline.json` exists | Re-test baseline routes and compute fixed issues, new regressions, and health-score delta |

## Execution Workflow

1. **Load Context:** Pull `02-requirements` acceptance criteria and any `plan-eng-review` coverage map via `get_evidence`.
2. **Authenticate Safely:** Use dedicated test credentials only; redact every password, token, and cookie as `[REDACTED]` in reports and evidence. Stop and escalate on 2FA or CAPTCHA gates.
3. **Orient & Detect Framework:** Check initial render, navigation map, 4xx/5xx requests, and console errors. Apply framework checks: Next.js (hydration mismatch, `_next/data` 404s, CLS), SPA/React/Vue (back/forward history, stale state on re-entry), REST/API (HTTP status codes, validation error payloads, CORS headers).
4. **Execute 7-Point Route Checklist:**
   1. **Visual layout:** Clipping, overlap, broken images, unreadable contrast (WCAG AA).
   2. **Interactive controls:** Buttons, links, tabs, modals, and filters trigger expected state changes.
   3. **Forms & validation:** Valid submit, empty submit, invalid formats, double-click resubmit, boundary lengths.
   4. **Navigation & history:** Internal/external links, browser back/forward, deep-link refresh.
   5. **UI states:** Empty, loading, error recovery, partial data, and long-string overflow.
   6. **Console & network:** Re-inspect console errors and failed XHR/fetch after EVERY interaction.
   7. **Responsiveness:** Verify desktop (`1280x720`) and mobile (`375x812`) viewports plus `>= 44px` touch targets.
5. **Seal Repro Proof:** Retry each defect once (`deterministic | intermittent`), capture exact repro steps, observed vs expected state, and console/network excerpts via `store_evidence`.

## Weighted Health Score Rubric (0–100)

Compute each category score (`0–100`, floor `0`) and sum `category_score * weight`:
- **Console (15%):** `0` errors = `100`, `1–3` = `70`, `4–10` = `40`, `> 10` = `10`.
- **Links / Network (10%):** `100 - 15 * broken_count`.
- **Functional (20%), UX (15%), Accessibility (15%), Visual (10%), Performance (10%), Content (5%):** Start at `100`; deduct `CRITICAL: -25`, `HIGH: -15`, `MEDIUM: -8`, `LOW: -3`.

## Output Contract & `baseline.json` Regression Schema

```json
{
  "skill_id": "qa-only",
  "mode": "diff_aware|full|quick|regression",
  "target_url": "http://127.0.0.1:3000",
  "framework": "nextjs|react|fastapi",
  "routes_tested": ["/", "/login", "/dashboard"],
  "health_score": {
    "total": 82,
    "categories": {"console": 100, "network": 85, "functional": 75, "ux": 85, "accessibility": 85, "visual": 90, "performance": 80, "content": 100}
  },
  "regression_delta": {"baseline_evidence_id": null, "score_delta": null, "fixed_issues": [], "new_regressions": []},
  "top_3_issues": ["QA-001"],
  "issues": [
    {
      "id": "QA-001",
      "severity": "HIGH",
      "reproducibility": "deterministic|intermittent",
      "route": "/dashboard",
      "steps": ["1. Submit empty filter form.", "2. Observe uncaught TypeError in console."],
      "expected": "Inline validation message with HTTP 400",
      "observed": "Blank screen and TypeError: Cannot read properties of undefined",
      "evidence_id": "ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    }
  ],
  "evidence_refs": ["ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **`BLOCKED`:** Target server fails to start after 3 attempts, browser runtime is missing (`UNAVAILABLE`), or a `CRITICAL` security/crash bug blocks core flows. Escalate via `inbox_send(kind="escalation", ...)`.
- **`NEEDS_CONTEXT`:** Target requires 2FA, CAPTCHA completion, or non-seeded credentials. Queue via `inbox_send(kind="question", ...)`.
