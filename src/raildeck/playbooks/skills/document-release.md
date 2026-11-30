# Skill: Post-Ship Documentation Sync (`document-release`)

- **URI:** `raildeck://skill/document-release`
- **Best For:** Stages `03-documentation`, `10-summary`, and post-implementation/pre-merge release sync
- **Role Compatibility:** Builder (within writable doc paths)

Audit every project documentation file against the actual branch diff so `README.md`, `ARCHITECTURE.md`, `CONTRIBUTING.md`, `AGENTS.md`, `CHANGELOG.md`, and `TODOS.md` accurately match what shipped — without clobbering history or silently bumping versions.

Follow `raildeck://playbook/operating-standard`. Respect declared writable paths and `DecisionQueueStore` for subjective or risky documentation decisions.

## Hard Guardrails (Never Violate)

1. **Read before editing:** Always inspect the full document before making any change.
2. **Never clobber `CHANGELOG.md`:** Polish wording in place with targeted edits ONLY; never delete, reorder, or regenerate historical entries from scratch.
3. **Never bump `VERSION` / package version silently:** Always route version bump choices to `DecisionQueueStore` / human confirmation — even if already bumped, check whether new substantial changes are uncovered.
4. **Never silently rewrite philosophy, security models, or delete whole sections:** Route narrative/risky changes for human approval.

## Workflow

### Step 1: Diff & Doc Inventory
1. Inspect `git diff <base>...HEAD --stat`, `--name-only`, and `git log <base>..HEAD --oneline`.
2. Discover all project Markdown documentation files (excluding `.git`, `.venv`, `node_modules`, build outputs).
3. Classify diff impact: New features/commands/APIs, Changed behavior, Removed functionality, and Build/Test/CI infrastructure.

### Step 2: Per-File Factual Audit
Cross-reference each doc against the diff:
- **`README.md`:** Feature list, install/setup steps, CLI/MCP commands, examples, troubleshooting.
- **`ARCHITECTURE.md`:** Diagrams, component/layer descriptions, module paths (be conservative — update only clear factual contradictions).
- **`CONTRIBUTING.md`:** Smoke-test every setup, lint, type-check, and test command as a brand-new contributor; flag any broken command or stale test tier.
- **`AGENTS.md`:** Repo layout, commands, generated-catalog checks, and size cap (`<= 8 KiB` where enforced).
- Classify each needed edit:
  - **Auto-update:** Clear factual drift proven by diff (file paths, counts, CLI flags, tables, stale cross-refs, marking verified completed TODOs).
  - **Escalate (`DecisionQueueStore`):** Narrative rewrites (`> ~10` lines), section removals, security-model prose changes, or version bumps.

### Step 3: Apply Factual Updates & Polish `CHANGELOG.md`
- Apply verified factual edits cleanly; record a one-line summary of each specific change.
- For modified `CHANGELOG.md` entries, polish voice toward user outcomes ("You can now..." instead of internal commit chatter) while preserving every factual entry intact. Move purely internal contributor notes to a `### For contributors` subsection when helpful.

### Step 4: Cross-Doc Consistency, Discoverability & `TODOS.md`
1. Verify `README.md`, `AGENTS.md`, `ARCHITECTURE.md`, and `CONTRIBUTING.md` agree on commands, counts, and versions.
2. **Discoverability check:** Ensure every top-level doc is linked from `README.md` or `AGENTS.md`.
3. **`TODOS.md` cleanup (if present):** Mark items clearly completed by this diff (with conservative evidence); surface meaningful new `TODO`/`FIXME` items from the diff for human triage.

### Step 5: Verify & Emit Documentation Health Summary
Run any repository doc-budget or registry checks (e.g. doc byte caps, generated catalog `--check`) and seal outputs in `EvidenceStore`.

Output scannable health summary:
- Per-file status (`Updated | Current | Voice polished | Skipped | Escalated`) + concrete one-line detail
- Sealed `evidence_id` references for checks run
- `STATUS: DONE | DONE_WITH_CONCERNS | NEEDS_CONTEXT`
