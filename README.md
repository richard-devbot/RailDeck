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

<details>
<summary><strong>Examples, walkthroughs &amp; industry pilot designs</strong></summary>

- **Brownfield PR:** [walkthrough](examples/brownfield-feature-pr/README.md) · [policy assertions](examples/brownfield-feature-pr/verify_example.py#L41-L95)
- **Greenfield API:** [walkthrough](examples/greenfield-fastapi-api/README.md) · [verification script](examples/greenfield-fastapi-api/verify_example.py)
- **Legacy strangler:** [invoice migration example](examples/legacy-migration-strangler/README.md) · [CI workflow](.github/workflows/ci.yml)

| Industry (illustrative pilots, not compliance claims) | First bounded change | Practical control |
| :--- | :--- | :--- |
| **Financial services** | Non-prod fee calculation | Scope to pricing + tests; digest-bound approval |
| **Healthcare software** | Synthetic API contract update | Exclude patient-data paths (not HIPAA certification) |
| **SaaS** | Narrow billing / entitlement PR | Single repo first; bounded peer ceiling for multi-repo |
| **Retail &amp; commerce** | Promotion rule update | Exclude payment/account paths; human approval on exceptions |
| **Legacy enterprise IT** | Feature-flagged invoice slice | Parity checks behind flag; existing release approval |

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
      <a href="docs/assets/studio/command-deck.mp4"><img src="docs/assets/preview/command-deck.gif" alt="Command Deck 2D Hub preview" width="100%" /></a><br/>
      <strong>Command Deck (2D · Core · Beta)</strong> — Runs, approvals, timeline, spend &amp; audit
    </td>
    <td width="50%" align="center">
      <a href="docs/assets/studio/studio-3d.mp4"><img src="docs/assets/preview/studio-3d.gif" alt="Studio 3D virtual office preview" width="100%" /></a><br/>
      <strong>Studio 3D (Optional · Experimental)</strong> — Spatial desks, gates &amp; Evidence Vault
    </td>
  </tr>
</table>

<p align="center">
  <a href="docs/assets/studio/README.md">Walkthrough notes</a> ·
  <a href="docs/assets/preview/examples.gif">Workflow checks preview</a> ·
  <a href="src/raildeck/surfaces/hub/ui/_chrome.py">Hub UI source</a> ·
  <a href="src/raildeck/surfaces/hub/routes/studio3d.py">Studio projection</a>
</p>

<details>
<summary><strong id="try-it-with-a-disposable-run">Try it with a disposable run &amp; inspect Hub routes</strong></summary>

```bash
rdk init . --skip-setup
rdk run start --objective "Review billing discounts and regression tests" --express --mode dry-run
rdk deck --workspace .
```

Open the single-use loopback launch URL (bare pages fail closed with HTTP 401). Optional Studio 3D:

```bash
pip install "git+https://github.com/richard-devbot/RailDeck.git#subdirectory=packages/studio3d"
rdk deck --workspace .
```

- **Routes:** `/` Overview · `/agents` Agents · `/inbox` Approvals &amp; Alerts · `/workspace` &amp; `/timeline` · `/audit` Evidence &amp; Audit · `/spend` Telemetry · `/studio3d` Spatial View (`Cmd+K` also links `/arena`, `/pip`).
- Neither view is a separate executor or security boundary; Studio 3D is *experimental* (excluded from security claims). Bring licensed GLBs via `rdk studio3d assets import /path/to/glbs`.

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
<summary><strong>Source map &amp; client adapter matrix</strong></summary>

- **Contracts &amp; DAG:** [workflow.py](src/raildeck/contracts/workflow.py) · [dag_scheduler.py](src/raildeck/runtime/dag_scheduler.py)
- **Governance &amp; Evidence:** [governance.py](src/raildeck/contracts/governance.py) · [broker.py](src/raildeck/governance/broker.py) · [approvals.py](src/raildeck/kernel/approvals.py) · [replay_verifier.py](src/raildeck/runtime/replay_verifier.py)
- **Federation (A2A):** [rpc.py](src/raildeck/surfaces/a2a/rpc.py) · [coordinator.py](src/raildeck/runtime/federation/coordinator.py)
- **Adapters &amp; Setup:** [QUICKSTART-HARNESSES.md](docs/QUICKSTART-HARNESSES.md) · [CLIENT-ENFORCEMENT-MATRIX.md](docs/CLIENT-ENFORCEMENT-MATRIX.md) · [adapters.py](src/raildeck/surfaces/hooks/adapters.py) · [manifests.py](src/raildeck/surfaces/hooks/manifests.py)

</details>

---

## Quickstart

<p align="center">
  <img alt="Raildeck 4-step quickstart journey" src="docs/assets/quickstart-journey.svg" width="100%" />
</p>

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
<summary><strong>Operator commands, enterprise pilot checklist, optional packages &amp; development</strong></summary>

- **Operator cheat-sheet:** `rdk doctor --deep` · `rdk run status` · `rdk roles` · `rdk packs list` · `rdk skill --help` · `rdk attest export` / `verify` · `rdk eval run` · `rdk redteam run --format sarif` · `rdk otel watch`.
- **Enterprise pilot:** Start with one team, one repo, one agent, one bounded change — see [ENTERPRISE-READINESS.md](docs/ENTERPRISE-READINESS.md) or [open an issue](https://github.com/richard-devbot/RailDeck/issues).
- **Optional packages:** `raildeck[packs]` (`#subdirectory=packages/packs`) · `raildeck[studio3d]` (`#subdirectory=packages/studio3d`) · `raildeck[otel]` (`rdk otel`).
- **Development &amp; Iron Laws:** [AGENTS.md](AGENTS.md) · [LICENSES.json](LICENSES.json) · `/bin/sh ./install.sh --dry-run`

```bash
uv run python scripts/ci/static_check_report.py
uv run python scripts/verify/verify_playbooks.py --include-packs
uv run pytest -m unit
```

</details>

Licensed under **[Apache-2.0](LICENSE)**.
