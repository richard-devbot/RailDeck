---
id: shell-automation-safety
kind: skill
version: "2.2.0"
name: shell-automation-safety
practice: platform-infra-netsec
status: approved
role_class: builder
stage_ids: [00-environment, 07-code, 09-deployment]
roles: [builder, validator]
visibility: all
stack_tags: [bash, docker, github-actions]
not_for: [frontend-css, compliance-clause-mapping, ux-research]
routing_tier: library
output_schema: code_report.json
token_budget: 1100
license: MIT
description: "Use when writing or reviewing POSIX/Bash automation scripts with strict error handling, safe quoting, temp-file cleanup, dry-run flags, and ShellCheck compliance."
---

# Skill: Safe Shell & Automation Scripting

## Mission & Activation
- Write defensive, deterministic Bash/POSIX scripts with `set -euo pipefail`, strict variable quoting, `trap` cleanup, and `--dry-run` support for mutating steps.
- Reject command injection (`eval`), unquoted expansions, `rm -rf` on unchecked variables, and remote piped script execution.
- Seal `bash -n` and `shellcheck` outputs via `store_evidence`.

## 1. Mandatory Script Safety Header
Start every Bash script with:
```bash
#!/usr/bin/env bash
set -euo pipefail
IFS=$'
	'
```
- Always double-quote expansions (`"$var"`, `"${arr[@]}"`) and use `--` before variable path arguments (`rm -f -- "$tmp_file"`).
- Create temporary files/dirs with `mktemp` and register `trap 'rm -rf -- "$tmp_dir"' EXIT` immediately.

## 2. Prohibited Patterns & Verification
| Unsafe Pattern | Safe Replacement |
|---|---|
| `eval "$user_input"` | Explicit `case` allowlist or array command invocation |
| `rm -rf "$DIR/"*` (unchecked `$DIR`) | Guard `${DIR:?must be set}` and assert path prefix |
| Hardcoded credentials in CLI args (`ps` leak) | Read from env/file descriptor (`--password-stdin`) |
| Silent destructive mutations | Require `--dry-run` default or explicit confirmation flag |

- Run `bash -n <script>` and `shellcheck <script>` (zero errors/warnings) before sealing.

## Stop & Escalation Conditions
- **Unclear target shell (POSIX `sh` vs Bash 5) or OS portability (macOS BSD vs GNU):** STOP (`NEEDS_CONTEXT`) and ask via `inbox_send(kind="question")`.
- **Script introduces unguarded destructive deletion or secret echo to stdout:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed `shellcheck`/syntax verification runs, STOP and seal diagnostics via `store_evidence`.
