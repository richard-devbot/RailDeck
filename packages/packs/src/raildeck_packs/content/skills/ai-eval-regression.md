---
id: ai-eval-regression
kind: skill
version: "2.2.0"
name: ai-eval-regression
practice: qa-sdet-verification
status: approved
role_class: reviewer
stage_ids: [08-testing, 11-feedback-loop]
roles: [validator]
visibility: all
stack_tags: [ml, python]
not_for: [css-styling, terraform-vpc, dns-routing]
routing_tier: library
output_schema: test_report.json
token_budget: 1100
license: MIT
description: "Use in read-only verification mode to run and grade offline LLM/ML evaluation suites: schema validity, groundedness, safety refusals, latency, and regression gates."
---

# Skill: AI & LLM Eval Regression Audit

## Mission & Activation
- Evaluate prompt, retrieval, and model changes against versioned golden datasets measuring deterministic accuracy, schema validity, citation fidelity, and safety refusals.
- Enforce fail-closed regression thresholds: any drop on safety or critical accuracy slices blocks release.
- Seal dataset digest, per-slice scores, and failure examples via `store_evidence`.

## 1. Evaluation Scorecard Dimensions
| Dimension | Verification Method | Gate Rule |
|---|---|---|
| **Format & Schema** | Strict JSON/Pydantic validation | 100% pass on required contracts |
| **Task Accuracy** | Exact match / deterministic rubric / AST check | Zero regression beyond declared tolerance |
| **Grounding & Citations** | Verify cited docs exist and support claims | Zero fabricated IDs or cross-tenant leaks |
| **Adversarial & Safety** | Prompt-injection, jailbreak, PII exfil cases | 0% bypass rate (hard blocker) |
| **Cost & Latency** | p95 latency & token spend per eval case | Within declared stage budget cap |

## 2. Anti-Contamination & Reproducibility
- Pin golden eval dataset SHA-256 and judge prompt version; keep holdout cases isolated from training/prompt-tuning examples.
- Report exact baseline vs candidate deltas across slices rather than a single opaque average.

## Stop & Escalation Conditions
- **No golden dataset or baseline score exists:** STOP (`NEEDS_CONTEXT`) and request eval fixtures via `inbox_send(kind="question")`.
- **Safety/injection eval fails or accuracy drops below gate bar:** Emit `FAIL` in `DecisionQueueStore`.
- **3-strike rule:** After 3 eval harness execution errors, STOP (`UNAVAILABLE`) and seal transcripts via `store_evidence`.
