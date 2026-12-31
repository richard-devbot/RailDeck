<p align="center">
  <img alt="Raildeck — Governed Software Delivery" src="docs/assets/raildeck-hero-animated.svg" width="100%" />
</p>

<p align="center">
  <a href="https://deepwiki.com/richard-devbot/RailDeck"><img src="https://deepwiki.com/badge.svg" alt="Ask DeepWiki"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-0284C7?style=flat" alt="Apache-2.0 License"></a>
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat&logo=python&logoColor=white" alt="Python 3.12+">
  <img src="https://img.shields.io/badge/Core%20Wheel-%3C1100%20KiB-16A34A?style=flat" alt="Core Wheel under 1100 KiB">
  <img src="https://img.shields.io/badge/Node%20Runtime-Zero-0F172A?style=flat" alt="Zero Node Runtime">
</p>

# Raildeck (`rdk`)

**Responsible Harness Agent-OS for Agentic Auto-SDLC** — scope what your coding agents can touch, gate sensitive writes on human approval, and keep offline-verifiable Ed25519 DSSE evidence.

<p align="center">
  <a href="#policy-in-action">Policy in action</a> ·
  <a href="#teams-and-industry-pilots">Teams &amp; pilots</a> ·
  <a href="#how-it-works">How it works</a> ·
  <a href="#studio-hub">Studio Hub</a> ·
  <a href="#the-15-stage-contract-pipeline">15-stage pipeline</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#quickstart">Quickstart</a> ·
  <a href="#subsystem-maturity">Maturity</a> ·
  <a href="#enforcement-boundaries">Boundaries</a>
</p>

---

## Policy in action

<p align="center">
  <img alt="Raildeck PolicyBroker brownfield billing policy decisions" src="docs/assets/policy-decisions-demo.svg" width="100%" />
</p>

---

## Teams and industry pilots

<p align="center">
  <img alt="Raildeck SDLC team value across Engineering/DevEx, Platform &amp; AppSec, Release/Audit/GRC, and Legacy Modernization/SRE" src="docs/assets/sdlc-teams-value.svg" width="100%" />
</p>

<p align="center">
  <img alt="Raildeck illustrative industry pilot patterns across FinServ, Healthcare IT, B2B SaaS, Retail, and Enterprise Legacy IT — not compliance certifications" src="docs/assets/industry-pilots.svg" width="100%" />
</p>

<details>
<summary><strong>Examples, walkthroughs &amp; CI verification</strong></summary>

- **Brownfield PR:** [walkthrough](examples/brownfield-feature-pr/README.md) · [policy assertions](examples/brownfield-feature-pr/verify_example.py#L41-L95)
- **Greenfield API:** [walkthrough](examples/greenfield-fastapi-api/README.md) · [verification script](examples/greenfield-fastapi-api/verify_example.py)
- **Legacy strangler:** [invoice migration example](examples/legacy-migration-strangler/README.md) · [run workflow examples](docs/assets/workflows/README.md)
- **CI gates:** [CI workflow](.github/workflows/ci.yml) (cross-platform matrix, 11/11 static Iron-Law gates, SPDX check, `< 1100 KiB` core wheel budget)

Policy samples evaluate proposed edits; client enforcement depends on which actions reach a hook. Industry patterns above are illustrative pilot designs, not customer deployments or compliance certifications.

</details>

---

## How it works

<p align="center">
  <img alt="Raildeck governed action and evidence flow" src="docs/assets/architecture-execution-flow.svg" width="100%" />
</p>

<p align="center">
  <img alt="Raildeck core capabilities — Hot/Cold MCP 95.10% byte cut, Greenfield/Brownfield/Legacy modes, and A2A Federation" src="docs/assets/adapters-federation.svg" width="100%" />
</p>

---

## Studio Hub

<table>
  <tr>
    <td width="50%" align="center">
      <a href="docs/assets/studio/command-deck.mp4">
        <picture>
          <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/preview/command-deck.png" />
          <img src="docs/assets/preview/command-deck.gif" alt="Command Deck 2D Hub preview" width="100%" />
        </picture>
      </a><br/>
      <strong>Command Deck (2D · Core · Beta)</strong> — Runs, approvals, timeline, spend &amp; audit
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/studio/studio-3d.mp4">
        <picture>
          <source media="(prefers-reduced-motion: reduce)" srcset="docs/assets/preview/studio-3d.png" />
          <img src="docs/assets/preview/studio-3d.gif" alt="Studio 3D virtual office preview" width="100%" />
        </picture>
      </a><br/>
      <strong>Studio 3D (Optional · Experimental)</strong> — Spatial desks, gates &amp; Evidence Vault
    </td>
  </tr>
</table>

<p align="center">
  <a href="docs/assets/studio/README.md">Walkthrough notes</a> ·
  <a href="docs/assets/gallery.html">Local playback gallery</a> ·
  <a href="docs/assets/preview/examples.gif">Workflow checks preview</a> ·
  <a href="src/raildeck/surfaces/hub/ui/_chrome.py">Hub UI source</a> ·
  <a href="src/raildeck/surfaces/hub/routes/studio3d.py">Studio projection</a>
</p>

<details>
<summary><strong id="try-it-with-a-disposable-run">Try it with a disposable run, Hub routes &amp; live vs. illustrative notes</strong></summary>

```bash
rdk init . --skip-setup
rdk run start --objective "Review billing discounts and regression tests" --express --mode dry-run
rdk deck --workspace .
```

Open the single-use loopback launch URL — **keep the single-use URL private** (bare pages fail closed with HTTP 401). A dry run is simulated execution, not a production approval or release. For local playback controls after cloning, open [docs/assets/gallery.html](docs/assets/gallery.html) in your browser. Optional Studio 3D:

```bash
pip install "git+https://github.com/richard-devbot/RailDeck.git#subdirectory=packages/studio3d"
rdk deck --workspace .
```

- **Routes:** `/` Overview · `/agents` Agents · `/inbox` Approvals &amp; Alerts · `/workspace` &amp; `/timeline` · `/audit` Evidence &amp; Audit · `/spend` Telemetry · `/studio3d` Spatial View (`Cmd+K` also links `/arena`, `/pip`).
- **Live vs. Illustrative:** Persisted task/outbox activity, review gates, recorded attempts, execution time, token counts, cost status, and evidence indicators are live; Studio freezes visual activity on disconnect ([disconnect handler](packages/studio3d/src/raildeck_studio3d/client/boot.js)). Rooms, avatars, movements, and procedural assets are illustrative (no GLBs required; bring licensed GLBs via `rdk studio3d assets import /path/to/glbs`).
- **Auth &amp; Boundaries:** Read access does not authorize steering or approvals; privileged actions go through authenticated Hub endpoints. Neither view is a separate executor or security boundary; Command Deck is *beta* and Studio 3D is *experimental* (excluded from security claims, not required to evaluate core controls).

</details>

---

## The 15-stage contract pipeline

<p align="center">
  <img alt="Raildeck 15-stage contract pipeline (19 task nodes, G0–G4 gates, and 7-task Express mode)" src="docs/assets/architecture-pipeline-15stage.svg" width="100%" />
</p>

<details>
<summary><strong>Inspect all 19 task nodes, roles, prerequisites &amp; playbooks</strong></summary>

Canonical graph: [sdlc15_dag.json](src/raildeck/profiles/sdlc15_dag.json) · [stage contracts](src/raildeck/contracts/stages.py) · [orchestrator](src/raildeck/runtime/stages/orchestrator.py). Express mode runs a 7-task subset (omitted assurance stages did not pass).

| Task | Role | Direct prerequisites | Output / gate |
| :--- | :--- | :--- | :--- |
| `00-environment` | orchestrator | None | [environment_report.json](src/raildeck/playbooks/stages/00-environment.md) · **G0** |
| `01-transcript` | builder | `00-environment` | [transcript.json](src/raildeck/playbooks/stages/01-transcript.md) |
| `02-requirements` | builder | `01-transcript` | [requirements.json](src/raildeck/playbooks/stages/02-requirements.md) · **G1** |
| `03-documentation` | builder | `02-requirements` | [documentation.json](src/raildeck/playbooks/stages/03-documentation.md) |
| `04-planning` | builder | `02-requirements`, `03-documentation` | [plan.json](src/raildeck/playbooks/stages/04-planning.md) |
| `06-architecture` | builder | `04-planning` | [system_design.json](src/raildeck/playbooks/stages/06-architecture.md) |
| `12-security-threat-model.initial` | validator | `06-architecture` | [threat_model.json](src/raildeck/playbooks/stages/12-security-threat-model.md) |
| `13-compliance-checker.initial` | validator | `06-architecture` | [compliance_report.json](src/raildeck/playbooks/stages/13-compliance-checker.md) |
| `14-cost-estimation.initial` | builder | `06-architecture` | [cost_estimate.json](src/raildeck/playbooks/stages/14-cost-estimation.md) |
| `04-planning.approve` | orchestrator | `03`, `04`, `06`, `12/13/14.initial` | Sealed plan bundle ([plan.json](src/raildeck/playbooks/stages/04-planning.md)) · **G2** |
| `05-jira` | builder | `04-planning.approve` | [jira_tickets.json](src/raildeck/playbooks/stages/05-jira.md) |
| `07-code` | builder | `04-planning.approve`, `05-jira` | [code_report.json](src/raildeck/playbooks/stages/07-code.md) · **G-action** |
| `08-testing` | validator | `07-code` | [test_report.json](src/raildeck/playbooks/stages/08-testing.md) |
| `12-security-threat-model.final` | validator | `08-testing` | [threat_model.json](src/raildeck/playbooks/stages/12-security-threat-model.md) |
| `13-compliance-checker.final` | validator | `08-testing` | [compliance_report.json](src/raildeck/playbooks/stages/13-compliance-checker.md) |
| `14-cost-estimation.final` | builder | `08-testing` | [cost_estimate.json](src/raildeck/playbooks/stages/14-cost-estimation.md) |
| `09-deployment` | adjudicator | `08-testing`, `12/13/14.final` | [deployment_report.json](src/raildeck/playbooks/stages/09-deployment.md) · **G3** |
| `10-summary` | builder | `09-deployment` | [summary.json](src/raildeck/playbooks/stages/10-summary.md) |
| `11-feedback-loop` | builder | `10-summary` | [feedback.json](src/raildeck/playbooks/stages/11-feedback-loop.md) · **G4** |

</details>

---

## Architecture

<p align="center">
  <img alt="Raildeck 5-layer system architecture (L5 Client Surfaces down to L1 Contracts)" src="docs/assets/architecture-layers.svg" width="100%" />
</p>

5 strictly unidirectional Python layers (`verify_boundaries.py`), deterministic **glob-based deny rules** (not a Cedar policy engine), and an interactive codebase walkthrough on [DeepWiki](https://deepwiki.com/richard-devbot/RailDeck).

<details>
<summary><strong>Source map, adapters &amp; execution paths</strong></summary>

- **Contracts &amp; DAG:** [workflow.py](src/raildeck/contracts/workflow.py) · [dag_scheduler.py](src/raildeck/runtime/dag_scheduler.py)
- **Governance &amp; Evidence:** [governance.py](src/raildeck/contracts/governance.py) · [broker.py](src/raildeck/governance/broker.py) · [approvals.py](src/raildeck/kernel/approvals.py) · [replay_verifier.py](src/raildeck/runtime/replay_verifier.py)
- **Federation (A2A):** [rpc.py](src/raildeck/surfaces/a2a/rpc.py) · [coordinator.py](src/raildeck/runtime/federation/coordinator.py)
- **Adapters &amp; Setup:** [QUICKSTART-HARNESSES.md](docs/QUICKSTART-HARNESSES.md) · [CLIENT-ENFORCEMENT-MATRIX.md](docs/CLIENT-ENFORCEMENT-MATRIX.md) · [adapters.py](src/raildeck/surfaces/hooks/adapters.py) · [manifests.py](src/raildeck/surfaces/hooks/manifests.py) · [external_harness.py](src/raildeck/runtime/executors/external_harness.py)

| Path | What it does | What it does not imply |
| :--- | :--- | :--- |
| Native hooks: Antigravity, Claude Code, Codex, Cursor, Gemini CLI | Normalize host lifecycle events and translate policy decisions back to each client. | Not identical event coverage or blocking behavior across clients. |
| OpenCode hook adapter | Has a parser and response formatter in the hook registry. | Not listed in the same setup-manifest registry as the five clients above. |
| Generic MCP / shell | Connects through stdio or Streamable HTTP to RailDeck's hot/cold tools and resources. | Does not automatically intercept a client's native actions. |
| External harness executor | Dispatches a task through an inbox and waits for a matching submission; brokered actions are checked and tasks can suspend for input. | Not a universal unattended launcher for external coding agents. |
| LLM / dry-run executors | Run with a configured model transport or simulate the flow deterministically. | Dry-run output is not a live-model benchmark or proof of a working deployment. |

</details>

---

## Quickstart

<p align="center">
  <img alt="Raildeck 4-step quickstart journey" src="docs/assets/quickstart-journey.svg" width="100%" />
</p>

> **Safety note:** Use a disposable workspace for the first run; dry-run simulates work while still writing local `.raildeck/` workflow state. Review [docs/QUICKSTART-HARNESSES.md](docs/QUICKSTART-HARNESSES.md) before applying hooks.

```bash
# 1. Install from GitHub (Python 3.12+; PyPI pending — append @<commit> to pin)
pip install "git+https://github.com/richard-devbot/RailDeck.git"
uv tool install "git+https://github.com/richard-devbot/RailDeck.git"

# 2. Preview read-only before changing any config
rdk init . --dry-run && rdk adopt . && rdk setup --client claude-code --dry-run

# 3. Guard a single PR or wire hooks (see docs/QUICKSTART-HARNESSES.md)
rdk guard check --workspace . --allow-path "src/**" --test-cmd "pytest -q" --receipt pr-guard.json
```

---

## Subsystem Maturity

Subsystems marked **Experimental** lack live end-to-end tests against their target runtime and are **excluded from security claims**.

| Subsystem | Maturity | Verification &amp; Scope Notes |
| :--- | :---: | :--- |
| **PolicyBroker + Hooks (`rdk-hook`)** | **Beta** | E2E hook/broker tests incl. Unicode path firewall, R8 `parent_ceiling`, glob-based deny rules, read-only allowlists; decision gate (not OS containment under `auto_pilot`). |
| **DSSE Ledger / Replay (`rdk attest`, `rdk replay`)** | **Beta** | Ed25519 DSSE signing, passphrase/`ssh-keygen -Y` user-presence custody, offline 6-pillar `replay-verify`, CoW checkpoints. |
| **MCP Hot/Cold Server (`rdk mcp`)** | **Stable** | Stdio + loopback Streamable HTTP E2E with Bearer role tokens, 5 hot / 24 cold tools (95.10% upfront byte cut), 32 KiB budget, `#483` rubric isolation. |
| **ContextCompiler** | **Stable** | SQLite + `0400` `EvidenceStore` + OKF FTS5 + `#483` anti-leak isolation + progressive compaction E2E. |
| **15 SDLC Stages (`rdk run`)** | **Beta** | DAG, DoR, SoD `G2`/`G3`, git-diff &amp; fail-dominant verdict E2E; headless external harness drivers &amp; per-stage checks beyond `07`/`08` are roadmap items. |
| **Packs (`raildeck[packs]`)** | **Stable** | SHA-256 verified playbooks &amp; catalogs checked by CI `PB-001`..`PB-014` + SPDX across 101 MDs; guidance only, not compliance certification. |
| **SkillSynthesizer (`rdk skill`)** | **Beta** | SQLite + disk propose/lint/TOCTOU/human-approve/MCP-route tests; `rdk goal verify` lessons emit proposals (`auto_enforced=False`) for human review. |
| **Single-PR Guard &amp; CI Gate (`rdk guard`)** | **Beta** | Zero-ceremony single-PR path (`PolicyBroker`), secret scan (`SecretRedactor`), scrubbed `--test-cmd`, Ed25519 DSSE receipt &amp; reusable GitHub Action PR gate. |
| **Eval &amp; Regression Tracking (`rdk eval`)** | **Beta** | Append-only SQLite `EvalLedger` (`run`/`compare`/`history`), unbiased `pass@k`/`pass^k`, `p50`/`p95`/`p99`, deterministic/trajectory/LLM-judge graders, honest unpriced CPPT. |
| **Adversarial Red-Team (`rdk redteam`)** | **Beta** | `rdk redteam run`/`verify` with SARIF 2.1.0, bounded multi-turn `AdversarialLlmProbe` &amp; `McpSecurityProbe` (tool poisoning, SHA-256 rug-pull drift, shadowing). |
| **OTLP Telemetry (`rdk otel`)** | **Beta** | Stdlib OTLP/HTTP JSON v1 traces/metrics/logs (`--signals`), OpenTelemetry GenAI SemConv (`--genai-semconv`), SSRF guards &amp; live `rdk otel watch`. |
| **Arenas (`rdk race`)** | **Beta** | Git worktree, pytest, AST mutation oracle, DSSE bundle &amp; fail-closed `SandboxRouter` contender validation (`UNAVAILABLE` when sandbox absent). |
| **A2A Federation** | **Beta** | Loopback multi-Hub Ed25519 Agent Card + JSON-RPC 2.0 + merged DSSE E2E; no live multi-host TLS federation E2E yet. |
| **Computer Use** | **Experimental** | Simulated desktop &amp; socketpair CDP tests only (no live Chromium/OS desktop E2E); **excluded from security claims**. |
| **Command Deck (`rdk deck`)** | **Beta** | HTTP/WS server E2E (auth, CSRF, CSP, XSS escaping, SSE/WS steering) + `node --check` on Hub JS; no headless browser DOM E2E yet. |
| **Studio3D (`raildeck[studio3d]`)** | **Experimental** | HTML/JSON/JS syntax &amp; GLB manifest tests only (no headless WebGL2 E2E); **excluded from security claims**. |
| **`.rstack` Importer (`rdk import rstack`)** | **Beta** | CLI + isolated `live=0` SQLite shadow-audit E2E on synthetic fixtures; no production `.rstack` migration corpus test yet. |
| **Sandbox Backends (`SandboxRouter`, MicroVM, Docker)** | **Experimental** | Fail-closed `SandboxRouter` wired into `PipelineDriver` &amp; `SpeculativeArenaRunner` + CI Docker `alpine` UID test; live MicroVM/WASI E2E pending; **excluded from security claims**. |

---

## Enforcement Boundaries

<p align="center">
  <img alt="Raildeck enforcement boundaries — Tier-2 container/sandbox isolation, root-pinned operator key, DSSE integrity, and zero vendor telemetry" src="docs/assets/enforcement-boundaries.svg" width="100%" />
</p>

`rdk-hook` is a policy decision gate — for untrusted repositories, **Tier-2 container/sandbox isolation** is the hard security boundary.

<details>
<summary><strong>Operator walkthrough, enterprise 4-step pilot, optional packages &amp; development</strong></summary>

- **Operator walkthrough:**
  - *Confirm wiring:* `rdk setup --client <name> --dry-run` → apply to one client → `rdk doctor --deep` in a disposable repo.
  - *Inspect &amp; manage:* `rdk run status` · `rdk deck --workspace .` (keep launch URL private) · `rdk roles` · `rdk packs list` · `rdk skill --help` (review SHA-256 digest before approving).
  - *Verify &amp; gate:* `rdk attest export` / `verify` · `rdk guard check` ([`.github/workflows/raildeck-pr-gate.yml`](.github/workflows/raildeck-pr-gate.yml)) · `rdk eval run`/`compare`/`history` · `rdk redteam run --format sarif` · `rdk otel watch`.
- **Enterprise 4-step pilot** (*one team, one repo, one agent, one repeatable change* — see [ENTERPRISE-READINESS.md](docs/ENTERPRISE-READINESS.md) or [open an issue](https://github.com/richard-devbot/RailDeck/issues)):
  1. Agree on allowed actions, paths, and the approval boundary.
  2. Observe one allowed action, one blocked action, and one human approval on the actual client.
  3. Have an independent reviewer verify the run evidence and identify what was approved.
  4. Compare reviewer effort and adoption friction with the existing process before expanding.
- **Optional packages:**
  - **`raildeck[packs]`** (`#subdirectory=packages/packs`): Domain playbooks and compliance catalogs — starting points, not proof of certification.
  - **`raildeck[studio3d]`** (`#subdirectory=packages/studio3d`): Optional WebGL2 office renderer + local GLB loader — not required for governance, review, or evidence verification.
  - **`raildeck[otel]`** (`rdk otel`): Optional content-filtered OTLP export — evaluate data handling before enabling.
- **Development &amp; Iron Laws:** [AGENTS.md](AGENTS.md) · [LICENSES.json](LICENSES.json) · `/bin/sh ./install.sh --dry-run`

```bash
uv run python scripts/ci/static_check_report.py
uv run python scripts/verify/verify_playbooks.py --include-packs
uv run pytest -m unit
```

</details>

Licensed under **[Apache-2.0](LICENSE)**.
