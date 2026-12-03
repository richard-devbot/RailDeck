---
id: jobs-to-be-done-discovery
kind: skill
version: "2.2.0"
name: jobs-to-be-done-discovery
practice: product-delivery
status: approved
role_class: planner
stage_ids: [01-transcript, 02-requirements]
roles: [orchestrator, builder]
visibility: all
stack_tags: ["*"]
not_for: [code-refactoring, infrastructure-deploy, incident-response]
routing_tier: library
output_schema: requirements.json
token_budget: 1100
license: MIT
description: "Use when extracting customer Jobs-to-be-Done, pain points, switching triggers, and hypothesis-driven experiment criteria from discovery transcripts."
---

# Skill: Jobs-to-be-Done Discovery

## Mission & Activation
- Extract functional, operational, and risk-reduction Jobs-to-be-Done (JTBD) from stakeholder interviews and user logs before designing solutions.
- Separate verified user struggles from solution speculation; rank opportunities by frequency and severity.
- Seal the structured JTBD matrix via `store_evidence` to ground stage `02-requirements`.

## 1. JTBD Extraction Format
Frame each core job strictly as:
`When <triggering situation>, I want to <progress sought>, so I can <measurable outcome> without <primary friction or risk>.`

## 2. Opportunity & Evidence Scoring
| Field | What to Capture | Verification Rule |
|---|---|---|
| **Trigger event** | Exact workflow step that initiates the job | Cite transcript quote or log artifact |
| **Current workaround** | Spreadsheets, manual scripts, brittle glue | Measure time or error rate |
| **Switching barrier** | Migration cost, compliance review, habit | Name concrete adoption wedge |
| **Success signal** | Quantifiable outcome after adoption | Numeric threshold + timeframe |

## 3. Discovery Discipline
- List top 3 falsifiable assumptions whose failure would invalidate the feature; propose the cheapest check for each.
- Pair with `raildeck://playbook/lens/office-hours` when problem framing is still fluid.

## Stop & Escalation Conditions
- **Zero primary user evidence (only internal guesses):** STOP (`NEEDS_CONTEXT`) and request stakeholder interviews via `inbox_send(kind="question")`.
- **Contradictory target persona goals:** Escalate scope arbitration via `DecisionQueueStore` (`BLOCKED`).
- **3-strike rule:** After 3 incomplete discovery passes without verifiable triggers, STOP and seal open questions via `store_evidence`.
