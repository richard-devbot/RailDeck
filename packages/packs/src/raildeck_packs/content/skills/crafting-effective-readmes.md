---
id: crafting-effective-readmes
kind: skill
version: "2.1.0"
name: crafting-effective-readmes
stage_ids: [03-documentation, 10-summary]
roles: [builder, validator]
visibility: all
stack_tags: ["*"]
routing_tier: library
output_schema: documentation.json
token_budget: 1000
license: MIT
collection: documentation-writing
description: "Use PROACTIVELY when writing or auditing a repository README.md so developers can understand purpose, install, run, and verify the project in under 2 minutes."
---

# Crafting Effective READMEs

## Mission & Activation
- Use when creating a new `README.md` or auditing an existing README for accuracy, scannability, working commands, and missing operational context.
- Optimize for the reader's first 60 seconds: clear one-sentence value proposition, copy-pasteable quickstart verified against the real repo, exact prerequisites, and zero marketing filler.
- Seal command verification logs in `EvidenceStore` via `store_evidence`.

## 1. Section Checklist by Project Type

| Section | Open Source | Internal Service | Personal / Tool | Config Repo |
|---|---|---|---|---|
| **Title + 1-line summary** | Required | Required | Required | Required |
| **Quickstart / Usage example** | Required | Required | Required | Brief |
| **Prerequisites & Install** | Required | Required | Required | No |
| **Configuration / Env Vars** | If applicable | Required | Optional | Required |
| **Architecture / Layout** | Optional | Required | Optional | Required (`What's Here`) |
| **Testing & Verification** | Required | Required | Optional | Optional |
| **Troubleshooting / Gotchas** | Optional | Required | Optional | Required |
| **Contributing & License** | Required | Internal link | Optional | No |

## 2. Standard-README Structure & Rules

1. **Opening (Above the Fold):** Project name + 1–2 concrete sentences stating *what it does*, *who it is for*, and *what problem it solves*. Skip generic hype adjectives.
2. **Working Quickstart:** Provide the shortest exact sequence of commands to install, configure, and run a verifiable smoke check. Test every command directly in the repo before committing.
3. **Configuration Table:** Document every required/optional environment variable (`Name | Required | Default | Purpose`) without ever pasting real secrets.
4. **Development & Tests:** State exact test, lint, and build commands matching `pyproject.toml`, `package.json`, or `Makefile`.
5. **Links & Maintenance:** Every relative link (`docs/...`) must resolve to an existing file in the repository; avoid duplicating fast-changing API internals that belong in generated docs.

## 3. Anti-Patterns to Reject

- Outdated install commands referencing renamed packages, deleted scripts, or wrong Node/Python versions.
- Wall-of-text paragraphs before the first code block or usage example.
- Dead badges, broken local image paths, or `TBD` / `Coming soon` placeholder sections.
- Copy-pasting internal agent instructions or secret `.env` values into public READMEs.

## Stop & Escalation Conditions

- **Failing quickstart command:** If documented install or test commands fail in the current workspace, STOP and fix or escalate (`BLOCKED`) rather than publishing unverified commands.
- **Ambiguous license or distribution scope:** If license terms or public/internal visibility are undecided, mark `NEEDS_CONTEXT` and ask via `inbox_send(kind="question")`.
- **3-strike rule:** After 3 failed link/command verification attempts, STOP and seal exact stderr in `EvidenceStore`.
