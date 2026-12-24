# RailDeck Client Enforcement Matrix

This document is derived directly from RailDeck's source-of-truth registries and hook bridge:

- Hook adapters & output formatters: `src/raildeck/surfaces/hooks/adapters.py`
- Native hook manifests & event maps: `src/raildeck/surfaces/hooks/manifests.py`
- Client setup registry & enforcement tiers: `src/raildeck/surfaces/setup/clients.py`
- Global hook installer: `src/raildeck/surfaces/setup/hook_installer.py`

> **Enforcement-Tier Honesty:** Host hooks (`tier_2_host_hook`) enforce RailDeck's default-deny `PolicyBroker` (`R6`, `R8`, `HOST_PROTECTED`, shell obfuscation scan) inside the host client's hook lifecycle, not at the OS kernel boundary. For hard containment of untrusted code, combine host hooks with OS/container sandboxing (`DockerValidatorBackend`) and offline CI PR gating (`rdk guard check` + `.github/actions/verify-attestation`).

---

## Summary Matrix

| Client | `clients.py` Tier | `rdk setup --with-hooks` | Pre-Tool Blocking (`allow`/`ask`/`deny`) | Installed Native Events | Primary Known Gaps | Recommended Containment Fallback |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **Antigravity** (`antigravity`) | `tier_2_host_hook` | **Yes** (`~/.gemini/config/plugins/raildeck/hooks.json`) | **Yes** — exit `2` on `deny`, exit `0` on `allow`/`ask`; JSON `{"decision", "reason"}` | **6 events:** `SessionStart`, `PreToolUse` (`*`), `PostToolUse` (`*`), `PreInvocation`, `PostInvocation`, `Stop` | No native `SubagentStart`/`SubagentStop`, `PermissionRequest`, `PostToolUseFailure`, or `PreCompact` in manifest; Tier-2 depends on host hook honoring exit code `2`. | `rdk guard check` + `.github/workflows/raildeck-pr-gate.yml` + container validator for untrusted exec. |
| **Claude Code** (`claude-code`) | `tier_2_host_hook` | **Yes** (`~/.claude/settings.json`) | **Yes** — exit `2` on `deny` (`continue: false`), exit `0` on `allow`/`ask` (`hookSpecificOutput.permissionDecision`) | **12 events:** `SessionStart`, `UserPromptSubmit`, `PreToolUse` (`*`), `PermissionRequest` (`*`), `PostToolUse` (`*`), `PostToolUseFailure` (`*`), `Notification`, `SubagentStart`, `SubagentStop`, `PreCompact`, `Stop`, `SessionEnd` | Broadest native lifecycle coverage, but still Tier-2 host-level; subprocesses spawned outside hook mediation are not OS-sandboxed by hooks alone. | `rdk guard check` + CI DSSE gate + OS/Docker sandbox for untrusted commands. |
| **Codex** (`codex`) | `tier_2_host_hook` | **Yes** (`~/.codex/hooks.json`) | **Yes** — exit `2` on `deny` (`continue: false`), exit `0` on `allow`/`ask`; JSON `{"decision", "continue", "hookSpecificOutput"}` | **10 events:** `SessionStart`, `UserPromptSubmit`, `PreToolUse` (`*`), `PermissionRequest` (`*`), `PostToolUse` (`*`), `PreCompact`, `SubagentStart`, `SubagentStop`, `Stop`, `SessionEnd` | Manifest omits `PostToolUseFailure` and `Notification`; relies on Codex CLI honoring `~/.codex/hooks.json`. | Pair Codex's OS sandbox with `rdk guard check --receipt` + CI PR gate. |
| **Cursor** (`cursor`) | `tier_2_host_hook` | **Yes** (`~/.cursor/hooks.json`, schema `version: 1`) | **Partial (JSON-only)** — exit `0` with `{"permission": "allow"\|"ask"\|"deny", "decision", "reason", "userMessage"}` | **12 events:** `sessionStart`, `beforeSubmitPrompt`, `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, `afterFileEdit`, `afterShellExecution`, `afterMCPExecution`, `subagentStart`, `subagentStop`, `stop`, `sessionEnd` | **Pre-write file gap:** `beforeWriteFile`/`beforeEditFile` are recognized in `PRE_TOOL_EVENTS`, but `_CURSOR_EVENTS` only installs `beforeShellExecution`, `beforeMCPExecution`, `beforeReadFile`, and post-hoc `afterFileEdit`. Static `full` MCP catalog only. | Always gate diffs pre-PR with `rdk guard check --allow-path ...` and enforce `.github/workflows/raildeck-pr-gate.yml` in CI. |
| **Gemini CLI** (`gemini-cli`) | `tier_2_host_hook` | **Yes** (`~/.gemini/settings.json`) | **Yes** — exit `2` on `deny`, exit `0` on `allow`/`ask`; JSON `{"decision", "reason"}` | **8 events:** `SessionStart`, `BeforeAgent`, `BeforeTool` (`*`), `AfterTool` (`*`), `PreCompress`, `Notification`, `AfterAgent`, `SessionEnd` | Manifest omits `PermissionRequest`, `PostToolUseFailure`, `SubagentStart`, and `SubagentStop`; shares `~/.gemini/settings.json` for MCP and hooks; static `full` MCP catalog. | `rdk guard check` + CI DSSE gate + containerized validation for untrusted runs. |
| **OpenCode** (`opencode`) | `tier_3_advisory` | **No** (`hooks_path_template=None`, `hook_harness=None`; returns `unsupported`) | **Adapter-only (manual wiring)** — `adapters.py` supports `rdk-hook --harness opencode` returning exit `0` with `{"allow": true\|false, "decision", "reason"}` | **0 installed via `rdk setup`** (`opencode` is absent from `manifests.py:SUPPORTED_HOOK_HARNESSES`; adapter recognizes `tool.execute`, `tool.execute.before`, `tool.execute.after`, `session.start`, `session.stop`, `session.end`) | **Registry gap:** `HARNESS_ADAPTERS` implements the `opencode` parser/formatter, but `manifests.py` and `clients.py` do not register a native hook manifest path, so `rdk setup --with-hooks` cannot auto-wire hooks. | Manually wire `rdk-hook --harness opencode` in a host wrapper, or enforce `rdk guard check` + CI PR gate + container isolation. |
| **Generic MCP** (`rdk mcp` / `vscode` / `windsurf`) | `tier_3_advisory` | **No** (`vscode` and `windsurf` have `hooks_path_template=None`; arbitrary MCP hosts have no hook manifest) | **MCP-surface only** — RailDeck MCP tools pass through `PolicyBroker`; host-native shell/file tools are **not** intercepted unless manually wrapped with `rdk-hook` | **0 installed** | Host-native tools bypass RailDeck entirely unless the host orchestrator invokes `rdk-hook` or executes inside an isolated runner. | Run agents in an isolated worktree/container, require `rdk guard check --allow-path ... --receipt ...`, and pin `.github/actions/verify-attestation` in CI. |

---

## Key Architecture Details Verified in Code

1. **Closed-World Tool Mapping (`adapters.py:map_host_tool`):**
   - Known aliases map to canonical `(read, write, exec, network, gui)` effects.
   - `browser_*` maps to `gui`, which is excluded from `DEFAULT_HOOK_REGISTERED_TOOLS` (`{"read", "write", "exec"}`) and denied by `R6_UNREGISTERED_TOOL`.
   - Unrecognized tool names never default to `read` or `allow`; they remain unregistered (`ToolEffect.EXEC`) and fail-closed under Rule `R6`.
2. **Lifecycle Phase Normalization (`manifests.py:LIFECYCLE_EVENT_MAP` & `adapters.py:_classify_phase`):**
   - All six adapters normalize native events into canonical phases (`pre_tool`, `post_tool`, `post_tool_failure`, `session_start`, `user_prompt_submit`, `permission_request`, `post_invocation`, `notification`, `subagent_start`, `subagent_stop`, `pre_compact`, `stop`, `session_end`).
   - Any unrecognized `post_tool` payload carrying an error indicator (`is_error`, `error`, `tool_error`, or error inside `tool_response`) is automatically reclassified as `post_tool_failure`.
3. **Zero-Ceremony Single-PR Fallback (`rdk guard`):**
   - For clients with partial pre-write hook coverage (Cursor) or `tier_3_advisory` setups (OpenCode, VS Code, Windsurf, Generic MCP), `rdk guard check` evaluates the full git diff through `PolicyBroker.decide()` (`R6`/`R8` + `HOST_PROTECTED`), scans added lines and untracked files with `SecretRedactor`, optionally runs `--test-cmd` under `run_process_tree` with scrubbed env, and emits an offline-verifiable Ed25519 DSSE PR Guard Receipt (`rdk guard verify`).
