# Raildeck Quickstart: 6-Harness Setup & Studio 3D GLB Drop-In

This guide provides copy-paste setup snippets for all 6 primary Raildeck harnesses (**Antigravity**, **Claude Code**, **Codex**, **Cursor**, **Gemini CLI**, and **`sh` / generic MCP**), plus the **Option A** local GLB drop-in workflow for `rdk deck` Studio 3D.

---

## Fast Path (Automated & Reversible)

`rdk setup` edits client configs surgically while preserving JSONC/TOML/YAML comments:

```bash
# 1. Install Raildeck (Python >= 3.12)
pip install raildeck

# 2. Preview planned MCP & hook config edits without writing to disk
rdk setup --all-detected --dry-run

# 3. Apply MCP + lifecycle hook wiring to detected clients (use --remove to cleanly uninstall)
rdk setup --all-detected --with-hooks

# 4. Run read-only config + hook audit and in-process broker deny-canary (R6 + HOST_PROTECTED)
rdk doctor --deep
```

To target a single client, pass `--client <name>` (e.g., `rdk setup --client claude-code`).

---

## 1. Antigravity

- **Plugin bundle:** `plugins/antigravity/` (`plugin.json`, `mcp_config.json`, `hooks.json`, `rules/`, `skills/`)
- **Config path:** `~/.gemini/antigravity/mcp_config.json`
- **Catalog profile:** `hot-cold` (5 hot tools upfront + `discover_tools` with `notifications/tools/list_changed`)

### MCP Config (`~/.gemini/antigravity/mcp_config.json`)

```json
{
  "mcpServers": {
    "raildeck-mcp": {
      "command": "rdk",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold",
        "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off"
      }
    }
  }
}
```

### Lifecycle Hook (`plugins/antigravity/hooks.json`)

```json
{
  "raildeck-policy-gate": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "rdk-hook --harness antigravity", "timeout": 15 }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "rdk-hook --harness antigravity", "timeout": 15 }
        ]
      }
    ]
  }
}
```

Verify:

```bash
rdk doctor --client antigravity --deep
```

---

## 2. Claude Code

- **Plugin bundle:** `plugins/claude-plugin/` (`.claude-plugin/`, `.mcp.json`, `hooks/hooks.json`, `skills/`)
- **Config path:** `~/.claude.json`
- **Catalog profile:** `hot-cold`

### MCP Config (`~/.claude.json` or project `.mcp.json`)

```json
{
  "mcpServers": {
    "raildeck": {
      "command": "rdk",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold",
        "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off"
      }
    }
  }
}
```

### Lifecycle Hook (`hooks/hooks.json`)

```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "rdk-hook --harness claude-code", "timeout": 15 }
        ]
      }
    ],
    "PostToolUse": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "rdk-hook --harness claude-code", "timeout": 15 }
        ]
      }
    ]
  }
}
```

Verify:

```bash
rdk doctor --client claude-code --deep
```

---

## 3. Codex

- **Plugin bundle:** `plugins/codex-plugin/` (`.codex-plugin/plugin.json`, `.codex-plugin/mcp.json`, `skills/`)
- **Config path:** `~/.codex/config.toml`
- **Catalog profile:** `hot-cold`

### MCP Config (`~/.codex/config.toml`)

```toml
[mcp_servers.raildeck]
command = "rdk"
args = ["mcp", "--transport", "stdio"]
startup_timeout_sec = 30

[mcp_servers.raildeck.env]
RDK_MCP_TOOL_CATALOG_PROFILE = "hot-cold"
RDK_MCP_OUTPUT_SCHEMA_PROFILE = "off"
```

Verify:

```bash
rdk doctor --client codex --deep
```

---

## 4. Cursor

- **Plugin bundle:** `plugins/cursor-plugin/` (`.cursor-plugin/`, `mcp.json`, `hooks.json`, `skills/`)
- **Config path:** `~/.cursor/mcp.json`
- **Catalog profile:** `full` scoped to `core,workflow,evidence,verification` (for clients that cache `tools/list` statically)

### MCP Config (`~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "raildeck": {
      "command": "rdk",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "RDK_MCP_TOOL_CATALOG_PROFILE": "full",
        "RDK_MCP_TOOL_FAMILIES": "core,workflow,evidence,verification",
        "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off"
      }
    }
  }
}
```

### Lifecycle Hook (`hooks.json`)

```json
{
  "version": 1,
  "hooks": {
    "beforeShellExecution": [{ "command": "rdk-hook --harness cursor" }],
    "beforeMCPExecution": [{ "command": "rdk-hook --harness cursor" }],
    "afterFileEdit": [{ "command": "rdk-hook --harness cursor" }]
  }
}
```

Verify:

```bash
rdk doctor --client cursor --deep
```

---

## 5. Gemini CLI

- **Plugin bundle:** `plugins/gemini-cli/` (`gemini-extension.json`, `hooks/hooks.json`)
- **Config path:** `~/.gemini/settings.json`
- **Catalog profile:** `full` scoped to `core,workflow,evidence,verification`

### MCP Config (`~/.gemini/settings.json`)

```json
{
  "mcpServers": {
    "raildeck": {
      "command": "rdk",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "RDK_MCP_TOOL_CATALOG_PROFILE": "full",
        "RDK_MCP_TOOL_FAMILIES": "core,workflow,evidence,verification",
        "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off"
      }
    }
  }
}
```

### Lifecycle Hook (`hooks/hooks.json`)

```json
{
  "hooks": {
    "BeforeTool": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "rdk-hook --harness gemini-cli", "timeout": 15 }
        ]
      }
    ],
    "AfterTool": [
      {
        "matcher": "*",
        "hooks": [
          { "type": "command", "command": "rdk-hook --harness gemini-cli", "timeout": 15 }
        ]
      }
    ]
  }
}
```

Verify:

```bash
rdk doctor --client gemini-cli --deep
```

---

## 6. `sh` / Generic MCP

For POSIX shells, CI runners, custom orchestrators, or any MCP-compatible host (see also `server.json` and `plugins/agent-plugin/mcp.json`):

### POSIX Installer (`install.sh`)

```sh
# Syntax-check with system /bin/sh and preview plan without modifying the host
/bin/sh -n ./install.sh
/bin/sh ./install.sh --dry-run

# Install via uv or pipx
/bin/sh ./install.sh
```

### Stdio or Streamable HTTP MCP Server

```sh
# Ephemeral stdio via uvx (zero global install)
uvx raildeck mcp

# Direct stdio with hot-cold progressive discovery (5 hot tools)
rdk mcp --transport stdio --profile hot-cold

# Loopback Streamable HTTP transport (http://127.0.0.1:8765/mcp)
rdk mcp --transport http --host 127.0.0.1 --port 8765
```

### Generic `mcp.json` (`plugins/agent-plugin/mcp.json`)

```json
{
  "mcpServers": {
    "raildeck": {
      "command": "rdk",
      "args": ["mcp", "--transport", "stdio"],
      "env": {
        "RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold",
        "RDK_MCP_OUTPUT_SCHEMA_PROFILE": "off"
      }
    }
  }
}
```

### Direct Hook Evaluation from Shell

```sh
# Hooks invoke the rdk-hook binary directly (no `sh -c` wrapper needed)
rdk-hook --harness antigravity --workspace . < hook_event.json
```

> **Note:** `rdk setup` also supports `--client vscode`, `--client windsurf`, and `--client opencode`. Pass `--config-override CLIENT=PATH` to write to a custom config file.

---

## Verifying `rdk doctor --deep`

`rdk doctor --deep` executes a live broker deny-canary in addition to reading host configs:

- **`unknown_tool_denied=True`** — proves Rule `R6` blocks unregistered tool invocations fail-closed.
- **`host_protected_denied=True`** — proves protected host paths stay blocked.
- Exit code `0` means every checked client and live canary passed with zero false-greens.

---

## `rdk deck` & Studio 3D GLB Drop-In Guide (Option A)

### Launch the Zero-Node Command Deck

```bash
rdk deck --host 127.0.0.1 --port 8770
```

Built-in views (zero Node build required):
- **6 Core Pages:** Overview (`/`), Approvals & Alerts (`/inbox`), Agents (`/agents`), Workspace (`/workspace`), Evidence & Audit (`/audit`), Spend & Telemetry (`/spend`)
- **Command Palette (`Cmd+K`) Deep Views:** Time-Travel (`/timeline`), Arena (`/arena`), Live PiP (`/pip`)
- **Optional Spatial View:** Studio 3D (`/studio3d`) when `raildeck[studio3d]` is installed

### Embed the Deck in another local page (opt-in)

By default every Hub page forbids framing (`frame-ancestors 'none'`, `X-Frame-Options: DENY`). To show the Deck and Studio 3D inside another app on this machine, such as `sh`'s Home, name that app's exact origin:

```bash
rdk deck --frame-ancestor http://127.0.0.1:8700 --frame-ancestor http://localhost:8700
```

Hub pages then send `frame-ancestors 'self' <origins>` and no `X-Frame-Options`. Only exact loopback origins are accepted (`127.0.0.1`, `[::1]`, `localhost`, with a port and no path); anything else is refused. Framing relaxes the Deck's clickjacking protection for those origins, so name only apps you run yourself. Approvals still require a principal to sign in.
### Install `raildeck[studio3d]`

```bash
pip install "raildeck[studio3d]"
```

The `raildeck-studio3d` wheel contains **0 bytes of `.glb` binaries** (`verify_licenses.py` enforces this in CI). Out of the box, `/studio3d` renders procedural WebGL2/2D office geometry.

### Drop In Local `.glb` Assets (Option A)

Place any subset of the 6 canonical binary glTF 2.0 (`.glb`) files — plus an optional `ATTRIBUTIONS.md` — in a local folder and import them into Raildeck's local cache (`~/.raildeck/studio3d/assets` by default, or override with `RAILDECK_STUDIO3D_ASSETS`):

| Slot | Filename | Role | Office Room | License | Author |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `manager` | `manager.glb` | Orchestrator | `orchestrator_hq` | CC-BY-4.0 | Jolie Morris (`jolie-g`) |
| `worker` | `worker.glb` | Builder / Validator session pod | `builder_bullpen` | CC-BY-4.0 | `Agor_2012` (`Agor_`) |
| `librarian` | `librarian.glb` | Skills Library attendant | `skills_library` | CC-BY-4.0 | `yanix` (`yanix`) |
| `manager-desk` | `manager-desk.glb` | Orchestrator HQ battlestation | `orchestrator_hq` | CC-BY-4.0 | `sugaa` (`sugaa`) |
| `manager-chair` | `manager-chair.glb` | Orchestrator HQ chair | `orchestrator_hq` | Apache-2.0 | Richardson Gunde (`FurniMesh`) |
| `human-approver` | `human-approver.glb` | Human approver at strategy table | `orchestrator_hq` | CC-BY-4.0 | `crimsongcat` (`crimsongcat`) |

Import, verify, and manage local GLB assets:

```bash
# Validate glTF 2.0 headers (<= 64 MiB each, no symlinks/traversal), compute SHA-256, and cache atomically
rdk studio3d assets import /path/to/my-glbs

# Inspect cache mode (`local_glb` vs `procedural`) and verified SHA-256 slots
rdk studio3d assets status
rdk studio3d assets status --json

# Launch Command Deck and open http://127.0.0.1:8770/studio3d
rdk deck

# Revert to procedural WebGL2 geometry and remove cached local GLBs
rdk studio3d assets clear
```

If any cached `.glb` is modified, truncated, or missing on disk, Raildeck detects the SHA-256 mismatch and falls back to procedural geometry automatically without crashing `/studio3d`.
