# Security Policy & Advisories

## Reporting a Vulnerability

Please report security issues privately to the maintainers rather than opening a public issue. Security fixes are landed as standalone `fix(security): ...` commits with dedicated regression tests so release changelogs classify them under Bug Fixes.

## Published Security Advisories

### Advisory 2026-12-12-01 — Repo-Controlled Autonomy & Unsigned Approvals in `v2.1.0` (Fixed in `v2.2.0+`)

- **Affected versions:** `v2.1.0` (commit `f70b3022f545` through tag `v2.1.0` / `cf5be6c5fcfd`)
- **Fixed versions:** `v2.2.0` (hook path, commit `ff69668de532`) and `v2.2.1+` (MCP, workspace skills, and pipeline test execution)
- **Impact:** Opening an untrusted repository in `v2.1.0` allowed a repository-shipped `.raildeck/config.yaml` or unsigned `.raildeck/kernel.sqlite3` `approvals` row to escalate hook autonomy to `auto_pilot` or approve protected actions without operator consent.
- **Remediation:** Upgrade to `v2.2.0+`. Workspace trust is anchored exclusively in user-home `$RDK_HOME/trusted_workspaces.json`, and approvals require an unexpired Ed25519 operator signature bound to the workspace path.

### Advisory 2026-12-12-02 — Antigravity `PreInvocation` Prompt-Secret Bypass for `invocationNum > 1` in `v2.1.0` (Fixed in `v2.2.0+`)

- **Affected versions:** `v2.1.0` (`f70b3022f545` through `cf5be6c5fcfd`)
- **Fixed versions:** `v2.2.0` (`ff69668de532`) and later
- **Impact:** On Antigravity hosts running `v2.1.0`, `PreInvocation` events with `invocationNum > 1` returned `allow` before scanning prompts for high-confidence secrets, allowing secrets pasted after the first turn of a conversation to reach the model.
- **Remediation:** Upgrade to `v2.2.0+`. Prompt-secret scanning runs on every turn (`invocationNum >= 1`), keyed by SHA-256 of the full prompt text.
