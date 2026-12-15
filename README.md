# Raildeck (`rdk`)

> Guardrails on the tracks. Full command on the deck.

**Raildeck is the Responsible Harness Agent-OS for Agentic Auto-SDLC.** It runs as a drop-in governance, evidence, context, and visual observability control plane for **Antigravity, Claude Code, Codex, Cursor, Gemini CLI, and `sh` / generic MCP** — plus an optional unattended autonomous runner (`rdk run`).

---

## Verified Engineering Footprint

Measured on the `2.2.0` release wheel and live repository CI:

| Metric | Verified Value |
| :--- | :--- |
| **Core Python wheel** | `< 950 KiB` CI budget (`0 B` of bundled GLBs or JS bundlers) |
| **Runtime dependencies** | **2** (`pydantic`, `filelock`) · **0** Node runtime · `< 150 ms` CLI cold-start CI budget |
| **Upfront MCP byte cut** | **95.10%** (`1,283 B` hot vs `26,183 B` full, build-recorded in `mcp_catalog.json`; **5** hot tools + **24** cold tools + JIT `raildeck://playbook/...`, `raildeck://skill/...` & `raildeck://skill/workspace/{id}` resources) |
| **SDLC & enterprise depth** | **15** canonical SDLC stages · **15** `#483`-isolated validator rubrics · **7** `gstack`/`ECC` Cognitive Lenses · **6** core workflow skills · **8** enterprise practices / **54** canonical pack playbooks · governed `SkillSynthesizer` & `DomainSkillRouter` |
| **Static & test verification** | **11/11** CI Iron-Law gates (`PB-001`..`PB-014` + CSO Phase-8 across **101** MDs) · deterministic unit & integration suites (agent-task eval benchmarks tracked separately) · **0** vendor telemetry (local-only unless you explicitly configure OTel or a remote LLM/A2A endpoint) |

---

## Architecture

Raildeck enforces **5 strictly unidirectional Python layers** (`verify_boundaries.py` blocks upward imports and cycles). External coding-agent harnesses connect over MCP (`stdio` or Streamable HTTP) and lifecycle hooks (`rdk-hook`), while optional extensions (`packs`, `studio3d`, `otel`) stay outside the core wheel.

```mermaid
flowchart LR
    subgraph Harnesses["External Coding-Agent Harnesses"]
        H1["Antigravity"]
        H2["Claude Code"]
        H3["Codex"]
        H4["Cursor"]
        H5["Gemini CLI"]
        H6["sh / Generic MCP"]
    end

    subgraph Core["Raildeck Core (5 Unidirectional Layers)"]
        L5["L5 Surfaces: rdk CLI, Hot/Cold MCP, rdk-hook, Zero-Node Hub"]
        L4["L4 Runtime: TaskGroup DAG, Validator, ContextCompiler, Arenas, Sandboxes"]
        L3["L3 Kernel: SQLite STRICT WAL, 0400 EvidenceStore, DSSE Attestations"]
        L2["L2 Governance: Default-Deny Broker (R6/R8), Cedar, Redactor, python -I"]
        L1["L1 Contracts: Frozen Pydantic v2 Models, Limits, JSON Schemas"]
        L5 --> L4 --> L3 --> L2 --> L1
    end

    subgraph Extras["Optional Extras (0 B in Core Wheel)"]
        E1["raildeck[packs] (Domain & Compliance Playbooks)"]
        E2["raildeck[studio3d] (WebGL2 Cutaway Office + 6 GLB Slots)"]
        E3["raildeck[otel] (Content-Filtered OTel Exporter)"]
    end

    Harnesses -->|"MCP + rdk-hook"| L5
    Extras -.->|"Optional Entrypoints"| L5
```

### Enforcement Boundaries

- **Policy decision gate vs. OS containment:** `rdk-hook` shell, path, and URL inspection is a **policy decision gate**, not OS-level containment (especially under `auto_pilot`). For adversarial or untrusted repositories, **Tier-2 container/sandbox isolation** (a container/VM or `rdk run start --docker-image <image>`) is the hard security boundary.
- **Host test execution gating:** `rdk run` skips host-executed test commands on untrusted workspaces and in `--mode llm` (marking `08-testing` `UNAVAILABLE`) unless Docker validation is configured or the workspace is explicitly trusted (and `--allow-host-tests` is passed for `--mode llm`).
- **Telemetry:** Zero vendor telemetry by default; outbound network calls occur only when you explicitly configure OpenTelemetry (`raildeck[otel]`), a remote LLM base URL (`RDK_LLM_BASE_URL` / `OPENAI_BASE_URL`), or a remote A2A peer.

---

## Why Raildeck Stands Out

| Capability | How Raildeck Implements It |
| :--- | :--- |
| **Responsible Default-Deny (`R6`/`R8`) & Cedar Crystallizer** | Every side effect passes through `broker.decide()`. Unknown tools deny fail-closed (`R6`), scopes never widen (`R8`), host-critical paths stay blocked (`HOST_PROTECTED`), approved operator patterns crystallize into Cedar policies, and `governance.extensions` provides a `python -I` subprocess helper for future out-of-process extensions. |
| **Cryptographic Ed25519 DSSE Flight Recorder** | Runs emit RFC 8032 Ed25519-signed DSSE / in-toto attestations (`rdk attest export` / `verify`) backed by an append-only `0400` SHA-256 `EvidenceStore` with `fsync` before SQLite commit. |
| **Context Management & Progressive Compaction** | `ContextCompiler` routes playbooks and `DomainSkillRouter` skills in Tier-2/Tier-1/URI stages, enforces a 32 KiB delivery budget with `0400` `EvidenceRef` pointers, and isolates `#483` validator rubrics from builder sessions. |
| **Self-Hardening `/goal` Loop** | `rdk goal verify` evaluates deterministic outer-loop predicates and emits sealed receipts; `SelfHardeningLoop` records lessons and policy proposals with `auto_enforced=False` so humans approve every policy change. |
| **Honest Metering & Offline Entitlements** | Separates `human_wait_ms` from `agent_exec_ms` and `infra_retry_count` from `content_attempt_count`, records unpriced events explicitly (`unpriced != $0.00`), and verifies Ed25519 entitlements offline (`rdk meter`). |
| **CoW Time-Travel Replay & Mutation Arenas** | `rdk replay` snapshots and forks workspace timelines without mutating active state; `rdk race` runs Speculative Parallel Arenas with diff-scoped mutation oracles. |
| **Zero-Node Command Deck & Optional Studio 3D** | `rdk deck` serves a 6-page local Web UI (`/`, `/inbox`, `/agents`, `/workspace`, `/audit`, `/spend`) plus `Cmd+K` deep views (`/timeline`, `/arena`, `/pip`) with zero Node build step; `raildeck[studio3d]` adds a WebGL2 cutaway office with 6 SHA-256-verified Option A local GLB drop-in slots and procedural fallback. |
| **Legacy `.rstack` Migration** | `rdk import rstack ./.rstack --shadow` imports quiescent legacy state into an isolated non-live SQLite database and runs a read-only shadow audit against Raildeck invariants. |

---

## 60-Second Quickstart

Requires **Python 3.12+** (Linux, macOS, or Windows).

### 1. Install

```bash
pip install raildeck
# Or install as an isolated CLI tool with uv:
uv tool install raildeck
# Or inspect the POSIX-safe truncation-guarded installer before running:
/bin/sh ./install.sh --dry-run
```

### 2. Initialize a Workspace, Pick a Practice & Govern Workspace Skills

```bash
# 60-second golden onboarding: auto-detects greenfield/brownfield, initializes .raildeck/, prints next steps
rdk init . --dry-run
rdk init . --skip-setup

# 2-second Enterprise Practice Picker (8 F5/Infosys practices, core spine, packs & workspace skills)
rdk roles
rdk packs list --practice security-appsec-redteam

# Governed dynamic workspace skills (PB-001..PB-014 + CSO Phase-8 + human-only Gate 4 promotion)
rdk skill propose org-strangler-rules --title "Org Strangler Rules" --practice architecture-design
rdk skill approve org-strangler-rules --approved-by alice --expected-sha256 <sha256-from-propose>
rdk skill export org-strangler-rules --format agentskills --output-dir .claude/skills
```

**3 Runnable 3-Minute Examples (offline, zero extra deps):**
- [examples/greenfield-fastapi-api/](examples/greenfield-fastapi-api/README.md) — `SPEC.md` -> `rdk init --mode greenfield` -> express pipeline -> TDD verification -> offline DSSE attestation.
- [examples/brownfield-feature-pr/](examples/brownfield-feature-pr/README.md) — `rdk init` + `rdk adopt` -> monotonic `allowed_paths` delta PR proving `PolicyBroker` protects unrelated auth & `.env`.
- [examples/legacy-migration-strangler/](examples/legacy-migration-strangler/README.md) — read-only archaeology -> `.raildeck/skills/` template -> characterization test lock & dual-run parity cutover.

### 3. Wire Your Coding-Agent Harnesses & Verify the Live Broker

```bash
# Preview comment-preserving MCP & lifecycle hook edits across all detected clients (read-only)
rdk setup --all-detected --dry-run

# Apply MCP + lifecycle hook wiring (use --no-hooks to skip hooks; --remove to cleanly uninstall)
rdk setup --all-detected --with-hooks

# Verify MCP wiring, installed hooks, and in-process default-deny canary (R6 & HOST_PROTECTED)
rdk doctor --deep
```

### 4. Scan a Brownfield Repository Read-Only

```bash
rdk adopt .
```

### 5. Register a Named Human Approver Principal (for Hub Tier-2 Actions)

```bash
# Register a human reviewer/releaser (stores only scrypt salt + hash; never prints secrets)
export RDK_ALICE_SECRET="choose-a-strong-passphrase"
rdk principal add alice \
  --display-name "Alice Reviewer" \
  --roles reviewer,release_manager \
  --secret-env RDK_ALICE_SECRET
```

### 6. Run an Express Governed Dry-Run Pipeline

```bash
rdk run start \
  --objective "Audit authentication middleware and verify regression tests" \
  --express \
  --mode dry-run

# Inspect persisted run state, tasks, and honest metering
rdk run status
```

### 7. Launch the Zero-Node Command Deck

```bash
rdk deck
# Open the one-time http://127.0.0.1:8770/auth/launch?code=... URL printed to stdout
# (Bare http://127.0.0.1:8770 fails closed with HTTP 401 until the launch code is redeemed.)
```

### 8. Optional Packs & Studio 3D Local GLB Import (Option A)

```bash
pip install "raildeck[packs,studio3d]"

# Import local .glb assets into ~/.raildeck/studio3d/assets (SHA-256 verified, 0 B in wheels)
rdk studio3d assets import /path/to/glbs
rdk studio3d assets status
```

### 9. Shadow-Audit a Legacy `.rstack` Directory

```bash
rdk import rstack ./.rstack --shadow
```

---

## 6-Harness Compatibility

Raildeck ships first-class plugin manifests, hook bridges, and comment-preserving `rdk setup` adapters for all 6 primary harnesses (plus `vscode`, `windsurf`, and `opencode`). See [docs/QUICKSTART-HARNESSES.md](docs/QUICKSTART-HARNESSES.md) for copy-paste configs, hook wiring, and Studio 3D GLB drop-in setup.

| Harness | Config File | Default MCP Profile | Lifecycle Hook Bridge | Enforcement Tier | Setup Guide |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Antigravity** | `~/.gemini/antigravity/mcp_config.json` | `hot-cold` (5 hot / 24 cold) | `rdk-hook --harness antigravity` (`PreToolUse`, `PostToolUse`) | `tier_2_host_hook` | [Antigravity](docs/QUICKSTART-HARNESSES.md#1-antigravity) |
| **Claude Code** | `~/.claude.json` | `hot-cold` (5 hot / 24 cold) | `rdk-hook --harness claude-code` (`PreToolUse`, `PostToolUse`) | `tier_2_host_hook` | [Claude Code](docs/QUICKSTART-HARNESSES.md#2-claude-code) |
| **Codex** | `~/.codex/config.toml` | `hot-cold` (5 hot / 24 cold) | `rdk-hook --harness codex` | `tier_2_host_hook` | [Codex](docs/QUICKSTART-HARNESSES.md#3-codex) |
| **Cursor** | `~/.cursor/mcp.json` | `full` (`core,workflow,evidence,verification`) | `rdk-hook --harness cursor` (`beforeShellExecution`, `beforeMCPExecution`, `afterFileEdit`) | `tier_2_host_hook` | [Cursor](docs/QUICKSTART-HARNESSES.md#4-cursor) |
| **Gemini CLI** | `~/.gemini/settings.json` | `full` (`core,workflow,evidence,verification`) | `rdk-hook --harness gemini-cli` (`BeforeTool`, `AfterTool`) | `tier_2_host_hook` | [Gemini CLI](docs/QUICKSTART-HARNESSES.md#5-gemini-cli) |
| **`sh` / Generic MCP** | `server.json` / `plugins/agent-plugin/mcp.json` | `hot-cold` (stdio or Streamable HTTP) | `rdk hook --harness <name>` | `tier_1_kernel` / `tier_2_host_hook` | [sh / Generic MCP](docs/QUICKSTART-HARNESSES.md#6-sh--generic-mcp) |

---

## Optional Packages & Extras

Core Raildeck stays minimal by keeping domain packs, 3D visuals, and OTel SDK bindings in optional extras:

| Extra | Package(s) | Purpose |
| :--- | :--- | :--- |
| `raildeck[packs]` | `raildeck-packs>=2.2.0,<3` | SPDX-clean domain skill packs, specialist playbooks, and compliance catalogs (`rdk packs`). |
| `raildeck[studio3d]` | `raildeck-studio3d>=2.2.0,<3` | Cutaway isometric WebGL2/2D Studio 3D renderer (`/studio3d`) + Option A local GLB asset loader (`rdk studio3d`). |
| `raildeck[otel]` | `opentelemetry-api`, `opentelemetry-sdk` | Content-filtered OpenTelemetry outbox exporter (`rdk otel`). |

---

## Verification & Development

Engineering invariants and the 10 Iron Laws live in [AGENTS.md](AGENTS.md). Run the full local verification suite from the repository root:

```bash
# All 11 static Iron-Law gates (architecture, boundaries, guards, ceilings, limits, clones, licenses, playbooks, schemas, ruff, mypy)
uv run python scripts/ci/static_check_report.py

# Prompt quality linter (PB-001..PB-014 + CSO Phase-8) across core + optional packs (101 MDs)
uv run python scripts/verify/verify_playbooks.py --include-packs

# Registry, schema, MCP catalog, and generated plugin drift checks
uv run python scripts/generate_schemas.py --check
uv run python scripts/record_mcp_catalog.py --check
uv run python scripts/generate_skills.py --check
uv run python scripts/verify_registry.py

# Fast unit suite
uv run pytest -m unit

# Build core + optional wheels and enforce <3 MiB + SPDX allowlist
uv run python scripts/run_exclusive.py --lock build -- uv run python -m build --wheel --outdir dist
uv run python scripts/verify/verify_licenses.py --wheel dist
```

---

## License

Licensed under **Apache-2.0**. Direct runtime dependencies and allowlisted SPDX metadata are checked in CI via [LICENSES.json](LICENSES.json) and `scripts/verify/verify_licenses.py`.
