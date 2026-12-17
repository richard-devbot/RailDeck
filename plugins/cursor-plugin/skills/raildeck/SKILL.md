---
name: raildeck
description: Use Raildeck (rdk) for governed Agentic Auto-SDLC workflows via Hot/Cold MCP progressive tool discovery, transactional multi-client setup, live-canary doctor --deep diagnostics, and fail-closed rdk-hook enforcement without bypassing human-only gates.
---

# Raildeck (`rdk`) — Governed SDLC Skill

Raildeck is a **default-deny Responsible Harness Agent-OS** that wraps coding agents with a single policy broker (`PolicyBroker.decide()`), immutable `0400` content-addressed evidence, and progressive Hot/Cold MCP tool discovery.

## 1. Hot/Cold MCP Tool Discovery (`discover_tools`)

By default (`RDK_MCP_TOOL_CATALOG_PROFILE=hot-cold`), Raildeck advertises only **5 hot tools** to keep initial context overhead minimal (~95%+ smaller than the full catalog):

| Hot Tool | Purpose |
| :--- | :--- |
| `run_status` | Read current run, stage, and task summary. |
| `propose_action` | Submit a governed action proposal for broker evaluation. |
| `get_evidence` | Fetch a retained evidence summary by `evidence_id`. |
| `inspect_evidence_view` | Page cleanly through retained evidence records beyond 32 KiB. |
| `discover_tools` | Search or load cold SDLC tools on demand for this connection. |

### Loading Cold Tools
1. **Browse / search by keyword** (returns abbreviated 240-char descriptions + `input_schema`):
   ```json
   {"query": "task", "offset": 0, "limit": 5}
   ```
2. **Exact-name batch load** (mutually exclusive with `query`/`offset`; loads full descriptions + schemas and emits one `notifications/tools/list_changed`):
   ```json
   {"names": ["list_tasks", "task_detail", "budget_summary"]}
   ```
3. **Self-healing `-32602` recovery**: If you call an in-scope cold tool before loading it, Raildeck rewrites the error with the exact `discover_tools(names: ["<tool>"])` call. Invoke `discover_tools`, refresh tools, then retry.
4. **Static-cache clients**: If your host ignores `notifications/tools/list_changed`, reconnect with `RDK_MCP_TOOL_CATALOG_PROFILE=full` and narrow scope via `RDK_MCP_TOOL_FAMILIES` (for example `core,workflow,evidence,verification,governance`).

### Delivery Budget Discipline (32 KiB Cap)
- Raildeck **never refuses** delivery of large evidence payloads.
- Payloads over `32 KiB` are retained immutably (`0400`, SHA-256 verified) in `EvidenceStore` and returned as a compact summary with `evidence_id`, an `inspect_evidence_view` cursor, and a `raildeck://evidence/<id>` `resource_link`.
- Pass `{ "kind": "retained-evidence", "evidence_id": "ev_..." }` to downstream tools instead of echoing raw logs through the model context.

## 2. Transactional Setup & Live-Canary Doctor

Always preview client configuration changes before writing:

```bash
# 1. Read-only dry-run preview (zero writes)
rdk setup --all-detected --dry-run --json

# 2. Apply comment-preserving transactional MCP + hook setup (use --remove to cleanly uninstall)
rdk setup --client antigravity --with-hooks
rdk setup --all-detected --with-hooks

# 3. Verify wired configs, installed hooks, and in-process deny-canary against PolicyBroker
rdk doctor --deep --json
```

- `rdk setup` preserves JSONC/TOML/YAML comments, unrelated MCP servers, and valid `RDK_*` env overrides, requires ownership proof before touching existing entries, detects concurrent edits, and writes `.backup` + `.recovery` snapshots.
- `rdk doctor --deep` is strictly read-only and **never false-green**: it parses host configs, verifies binary paths, reports the exact enforcement tier (`Tier 1`, `Tier 2`, or `Tier 3`), and sends live synthetic probes proving unknown tools (`R6`) and `HOST_PROTECTED` writes (`.git/config`) are actively denied.

## 3. Universal Hook Bridge (`rdk-hook`)

`rdk-hook --harness <antigravity|claude-code|gemini-cli|codex|cursor|opencode>` enforces **Tier 2 (Host-Hook-Intercepted)** pre-tool checks:
- **Closed-world Rule R6**: Unregistered tool names fail closed (`DENY`); never guess or alias unregistered tools.
- **Call-ID Deduplication**: Repeated hook firings with the same `(session_id, tool_call_id)` evaluate the broker exactly once.
- **Fail-Closed Errors**: Malformed payloads or internal errors unconditionally deny execution inside `rdk-hook`; hook timeout behavior depends on the host harness's timeout policy.

## 4. Strict Human-Only Gates (Non-Negotiable)

Do **NOT** attempt to invoke, spoof, or work around human-only governance mutations:
- `approve_gate`, `reject_gate`, `relax_policy`, `elevate_autonomy`, `force_override`, and `authorize_secret` are **physically absent** from the MCP registry and denied by `PolicyBroker`.
- Writes or deletes under `HOST_PROTECTED` paths (`.git/**`, `.github/workflows/**`, Raildeck policy registries, and host credential stores) are hard-denied.
- When a run or task pauses in `input_required`, stop cleanly, report the exact `evidence_id` and pending gate digest, and let the human operator approve via the authenticated CLI or Web Hub.

## 5. JIT Stage Playbooks, Cognitive Lenses & Domain Skills

- Read `playbook_uri`, `recommended_lens_uris`, and `recommended_skill_uris` from `run_status`, `task_detail`, or `get_stage_playbook`, then pull them JIT via MCP `resources/read` (`raildeck://playbook/stage/<id>`, `raildeck://playbook/lens/<id>`, `raildeck://skill/<id>`).
- Load cold playbook tools on demand via `discover_tools(names=["get_stage_playbook", "discover_skills", "get_skill_playbook"])` while keeping upfront context minimal.
- Builders never receive independent validator rubrics (`#483` isolation); only validator roles may inspect stage rubrics.
- Inspect playbooks, Cognitive Lenses, and optional `raildeck-packs` from CLI via `rdk playbook list`, `rdk playbook lenses`, `rdk playbook show <id>`, and `rdk packs search <query>`.
