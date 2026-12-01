---
id: design-shotgun
kind: skill
version: "2.1.0"
name: design-shotgun
stage_ids: [04-planning, 06-architecture]
roles: [builder, orchestrator]
visibility: all
stack_tags: [react, nextjs, tailwind, accessibility]
routing_tier: library
output_schema: system_design.json
token_budget: 1000
license: MIT
collection: general
description: "Use PROACTIVELY when exploring divergent UI layout and aesthetic directions by generating 3 genuinely distinct wireframe/prototype options (A/B/C) with explicit trade-offs and structured taste selection."
---

# Divergent UI Design Exploration (A/B/C Concept Selection)

## Mission & Activation
- Use when a key screen, landing page, or core workflow lacks visual clarity and the operator benefits from comparing **3 genuinely distinct structural concepts** rather than tweaking a single mediocre layout.
- Force real divergence across information architecture, density, and visual hierarchy (not 3 color swaps of the same grid); record chosen preferences into `DESIGN.md` and route selection via `DecisionQueueStore` (`inbox_send(kind="question")`).
- Seal selected concept rationale and wireframe specs in `EvidenceStore` via `store_evidence`.

## 1. Three-Concept Divergence Protocol

Generate exactly **3 distinct design directions** for the target screen/flow, each differing on layout structure, focal hierarchy, and interaction model:

| Concept | Axis of Divergence | Example Differentiator |
|---|---|---|
| **Option A — Focused Utility** | High signal-to-noise, compact single-column or split-pane workbench | Minimal chrome, keyboard-first actions, dense scannable tables |
| **Option B — Guided Progressive Flow** | Step-by-step spatial clarity, generous whitespace, clear primary CTA | Task-oriented cards with progressive disclosure and inline help |
| **Option C — Editorial / Bold Signature** | Strong typographic contrast, asymmetric split layout, memorable anchor | High-impact hero metric or live interactive preview above the fold |

### Divergence Rules (Anti-Clone Check)
- Reject superficial variations (changing only accent hue or border-radius while keeping identical wireframe blocks).
- Every option MUST specify: (1) ASCII/Mermaid wireframe of desktop (`1440px`) + mobile (`390px`), (2) primary CTA & 3-second visual focal path, (3) typography & color token direction, (4) how `empty`, `loading`, and `error` states appear, and (5) explicit trade-offs.
- Apply the **10-Item AI Slop Blacklist** to every option — zero purple-cyan default gradients, zero 3-column icon-circle filler grids, zero lorem ipsum.

## 2. Structured Taste Selection & Decision Capture

Present the 3 options cleanly to the operator via `inbox_send(kind="question")` asking for:
- Selected base direction (`A`, `B`, `C`, or explicit hybrid: e.g., *"A's navigation + C's typography"*).
- Concrete likes/dislikes to lock as durable taste constraints in `DESIGN.md` (e.g., *"prefer 1px borders over drop shadows; keep table row height <= 40px"*).
- Never auto-select a subjective aesthetic direction without operator confirmation.

## Stop & Escalation Conditions

- **Missing core user task or content inventory:** If the primary screen job, real data fields, or target user persona are undefined, STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")` before sketching wireframes.
- **No operator selection:** Do not proceed to full UI implementation on an unapproved concept; pause (`BLOCKED`) until the operator selects a direction in `DecisionQueueStore`.
- **3-strike rule:** After 3 concept rounds without convergence, STOP and seal the preference summary in `EvidenceStore`.
