---
id: document-release
kind: skill
version: "2.1.0"
stage_ids: [03-documentation, 10-summary]
roles: [builder]
visibility: all
stack_tags: ["*"]
output_schema: doc_sync_report.json
token_budget: 1850
---

# Skill: Post-Ship Documentation Sync (`document-release`)

## Mission & Non-Negotiable Rules

- Audit every project Markdown document against the active branch diff so `README.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CHANGELOG.md`, and `TODOS.md` match shipped reality.
- Auto-update verified factual drift inside declared `writable_paths[]`; escalate narrative rewrites (`> 10` lines), section deletions, security-model prose edits, and version bumps via `inbox_send(kind="question", ...)`.
- Never clobber `CHANGELOG.md` history and never silently bump `VERSION` or package versions.
- Run repository doc-budget and generated-catalog `--check` commands and seal outputs via `store_evidence`.

Follow `raildeck://playbook/operating-standard`. Load upstream stage summaries via `get_evidence` / `inspect_evidence_view` and verify protected doc writes via `propose_action`.

## Four Hard Guardrails

1. **Read full file before editing:** Inspect the entire Markdown file before making any targeted edit.
2. **Preserve `CHANGELOG.md` history:** Polish wording in place with minimal edits only; never delete, reorder, or regenerate past release entries.
3. **Zero silent version bumps:** Route every `VERSION` / `pyproject.toml` / `package.json` version choice to `DecisionQueueStore` via `inbox_send(kind="question", ...)`.
4. **Zero silent narrative rewrites:** Escalate philosophy rewrites, security-model prose changes, or whole-section removals before editing.

## Execution Workflow

### Step 1: Diff & Documentation Inventory
1. Run `git diff <base>...HEAD --stat`, `git diff <base>...HEAD --name-only`, and `git log <base>..HEAD --oneline`.
2. Inventory tracked Markdown docs (excluding `.git`, `.venv`, `node_modules`, `dist`, build outputs).
3. Classify diff changes: new features/CLI flags/MCP tools, modified behavior, removed paths, and CI/build changes.

### Step 2: Per-File Factual Audit & Classification

| Target File | Concrete Checks Against Diff |
|---|---|
| `README.md` | Feature list, install/setup commands, CLI/MCP tool examples, troubleshooting steps |
| `ARCHITECTURE.md` | Layer diagrams, module paths, component responsibilities (update factual contradictions only) |
| `CONTRIBUTING.md` | Verify every setup, lint, type-check, and test command runs cleanly; flag stale commands |
| `AGENTS.md` | Repo layout, verification commands, generated-catalog checks, byte-cap compliance |
| `CHANGELOG.md` | Confirm shipped user-visible changes appear; move contributor-only notes to `### For contributors` |
| `TODOS.md` | Mark verified completed items done; surface new `TODO`/`FIXME` items referencing unimplemented behavior or open defects |

Classify every required change before editing:
- **Auto-update (factual drift):** Proven file paths, command flags, tool/file counts, table rows, broken links, verified completed TODOs.
- **Escalate (`inbox_send(kind="question", ...)`):** Narrative rewrites (`> 10` lines), section removals, security-model changes, or version bumps.

### Step 3: Apply Factual Updates & Polish `CHANGELOG.md`
- Apply minimal factual edits within `writable_paths[]`, checking `propose_action` if a file sits near a protected path.
- Polish modified `CHANGELOG.md` entries toward concrete user outcomes (`"You can now..."`) without altering historical facts or dates.

### Step 4: Cross-Doc Consistency & Discoverability
1. Verify `README.md`, `AGENTS.md`, `ARCHITECTURE.md`, and `CONTRIBUTING.md` agree on exact commands, counts, and version numbers.
2. **Discoverability check:** Verify every top-level doc is linked from `README.md` or `AGENTS.md` with zero broken relative links.
3. Verify zero legacy harness tokens, broken placeholders, or unrun command claims appear in edited docs.

### Step 5: Verify & Seal Evidence
Run repository documentation budgets, link checkers, or generated-catalog checks (`--check`), sealing stdout and exit codes via `store_evidence`. Mark any missing checker `UNAVAILABLE`, never `PASS`.

## Output Contract

```json
{
  "skill_id": "document-release",
  "base_ref": "main",
  "files_audited": [
    {"path": "README.md", "action": "Updated|Current|Voice_Polished|Skipped|Escalated", "detail": "Updated CLI flag list to match adopt_cmd.py"},
    {"path": "CHANGELOG.md", "action": "Voice_Polished", "detail": "Clarified user outcome for 2.1.0 entry"}
  ],
  "escalated_items": [],
  "checks_run": [{"command": "python scripts/verify/verify_playbooks.py", "status": "PASS", "evidence_id": "ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"}],
  "evidence_refs": ["ev_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"],
  "status": "DONE"
}
```

## Stop & Escalation Conditions

- **`NEEDS_CONTEXT`:** Version bump decision, narrative rewrite (`> 10` lines), section deletion, or security-model prose edit required. Queue via `inbox_send(kind="question", ...)`.
- **`BLOCKED`:** Required doc file lies outside declared `writable_paths[]`, `propose_action` denies the write, or doc-budget/catalog `--check` fails after 3 fix attempts. Escalate via `inbox_send(kind="escalation", ...)`.
