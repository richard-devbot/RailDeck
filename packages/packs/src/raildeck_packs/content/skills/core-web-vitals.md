---
id: core-web-vitals
kind: skill
version: "2.1.0"
name: core-web-vitals
stage_ids: [06-architecture, 07-code, 08-testing, 09-deployment]
roles: [builder, validator]
visibility: all
stack_tags: [javascript, typescript, react, nextjs, angular, vue]
routing_tier: library
output_schema: test_report.json
token_budget: 1400
license: MIT
collection: performance-monitoring
description: "Use PROACTIVELY when measuring, diagnosing, or optimizing Largest Contentful Paint (LCP), Interaction to Next Paint (INP), and Cumulative Layout Shift (CLS) on web frontends."
---

# Core Web Vitals Optimization (LCP, INP, CLS)

## Mission & Activation
- Use when auditing frontend performance, diagnosing slow page loads, fixing layout shifts, or enforcing Core Web Vitals budgets before deployment.
- Measure real lab/field metrics before optimizing; target concrete root causes (`TTFB`, LCP resource priority, long main-thread tasks, missing aspect-ratio reservations) and seal before/after measurements in `EvidenceStore` via `store_evidence`.

## 1. Core Web Vitals Thresholds (p75)

| Metric | Good | Needs Improvement | Poor | Primary Bottleneck |
|---|---|---|---|---|
| **LCP** (Largest Contentful Paint) | `<= 2.5 s` | `2.5 – 4.0 s` | `> 4.0 s` | Slow TTFB, unpreloaded hero image, render-blocking CSS/JS |
| **INP** (Interaction to Next Paint) | `<= 200 ms` | `200 – 500 ms` | `> 500 ms` | Long JS tasks (`> 50 ms`), heavy hydration, layout thrashing |
| **CLS** (Cumulative Layout Shift) | `<= 0.1` | `0.1 – 0.25` | `> 0.25` | Unsized images/embeds, webfont swap shift, late-injected banners |
| **TTFB** (Supporting) | `<= 800 ms` | `800 – 1800 ms` | `> 1800 ms` | Uncached SSR queries, missing CDN/edge caching |

## 2. LCP Optimization Playbook (4 Sub-Parts)

1. **TTFB (`< 800 ms`):** Cache static/public routes at CDN edge (`Cache-Control: s-maxage=60, stale-while-revalidate=300`), eliminate N+1 DB calls on SSR routes, and send `103 Early Hints` where supported.
2. **Resource Load Delay & Duration:**
   - Never apply `loading="lazy"` to the above-the-fold LCP image!
   - Mark the hero image with `fetchpriority="high"`, responsive `srcset`/`sizes`, modern AVIF/WebP formats, and explicit `width`/`height`.
   - Use `<link rel="preload" as="image" ... fetchpriority="high">` when the LCP asset is discovered late (e.g., CSS background).
3. **Render-Blocking Resources:**
   - Inline minimal above-the-fold critical CSS (`< 14 KB`) and defer non-critical stylesheets.
   - Add `defer` or `type="module"` to scripts; eliminate synchronous third-party `<script>` tags in `<head>`.
4. **SSR / SSG vs CSR:** Render primary hero content in initial HTML (SSR/SSG) rather than waiting for client JS bundle download + API waterfall.

## 3. INP Optimization Playbook

- **Break up long tasks (`> 50 ms`):** Yield back to the main thread (`scheduler.yield()` or `setTimeout(0)`) during heavy list filtering, parsing, or batch DOM updates.
- **Reduce JS execution & hydration cost:** Code-split non-critical routes/modals via dynamic `import()`, virtualize large tables/lists, and debounce high-frequency input handlers.
- **Avoid forced synchronous layout (thrashing):** Batch DOM reads (`getBoundingClientRect`, `offsetHeight`) before DOM writes; animate only compositor-friendly properties (`transform`, `opacity`).

## 4. CLS Optimization Playbook

- Set explicit `width` and `height` (or CSS `aspect-ratio`) on every `<img>`, `<video>`, `<iframe>`, and ad/chart container.
- Reserve fixed skeleton heights for asynchronously loaded cards, banners, and cookie/notification bars; never prepend content above already-rendered text.
- Prevent webfont FOUT/FOIT jumps with `font-display: swap` (or `optional`) plus metric-matched fallback fonts (`size-adjust`, `ascent-override`).

## 5. Verification Protocol

- Capture Lighthouse / Playwright performance traces (mobile CPU 4x throttle + 4G) before and after changes.
- Verify bundle budgets: initial JS `< 500 KB` uncompressed (`< 170 KB` gzipped), CSS `< 100 KB`, zero console errors.

## Stop & Escalation Conditions

- **Missing runtime/staging target:** If no runnable build or preview URL is available to measure metrics, record `UNAVAILABLE` (never fabricate scores) and escalate via `inbox_send(kind="question")` (`NEEDS_CONTEXT`).
- **Third-party script blocker:** If >50% of LCP/INP regression originates from mandatory third-party analytics/tag scripts outside repo control, mark `BLOCKED` and escalate via `DecisionQueueStore`.
- **3-strike rule:** After 3 failed optimization passes that fail to move p75 metrics toward budget, STOP and attach traces in `EvidenceStore`.
