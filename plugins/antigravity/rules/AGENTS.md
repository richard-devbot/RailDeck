# Raildeck Governance Rules

- Route all side effects through Raildeck's default-deny PolicyBroker (`rdk-hook` / MCP).
- Use `discover_tools` to load cold MCP tools on demand; handle `-32602` unloaded-tool errors by calling `discover_tools(names=[...])` before retrying.
- Load stage playbooks and skills JIT via `raildeck://playbook/...` MCP resources or cold tools (`get_stage_playbook`, `discover_skills`, `get_skill_playbook`); builders never access validator rubrics.
- Never attempt human-only governance mutations (`approve_gate`, `reject_gate`, `relax_policy`, `elevate_autonomy`, `force_override`, `authorize_secret`).
- Never modify `HOST_PROTECTED` paths (`.git/**`, `.github/workflows/**`, policy registries, or credential stores).
- For evidence payloads over 32 KiB, inspect pages via `inspect_evidence_view` or `raildeck://evidence/<id>` instead of echoing raw dumps.
