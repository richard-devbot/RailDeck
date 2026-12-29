<p align="center">
  <img alt="Raildeck — Governed Software Delivery" src="https://cdn.jsdelivr.net/gh/richard-devbot/RailDeck@main/docs/assets/raildeck-logo.png" width="460" />
</p>

# Raildeck (`rdk`)

**Give coding agents guardrails and a flight recorder.**

RailDeck is a **Responsible Harness Agent-OS for Agentic Auto-SDLC** that governs the coding agents your team already uses (**Antigravity, Claude Code, Codex, Cursor, Gemini CLI, and `sh` / generic MCP**). Define what an agent can touch, require approval for sensitive changes, and retain evidence a reviewer can verify without sitting through the agent session.

It runs alongside your existing repositories, coding agents, and review process. Start with one team and one kind of change. No full SDLC rollout is required.

[See a change before installing](#see-raildeck-before-installing) · [Industry examples](#same-controls-different-industries) · [Studio Hub](#studio-hub-see-the-run-not-just-the-logs) · [15-stage pipeline](#the-15-stage-contract-pipeline) · [Architecture](#what-happens-under-the-hood) · [Maturity](#subsystem-maturity) · [Quickstart](#quickstart)

## See RailDeck before installing

### A brownfield change: update billing discounts without touching authentication

A team asks its coding agent to change how an existing service applies discounts. It wants the agent to work in billing and update the relevant regression test, but not modify authentication or environment secrets.

![Policy broker decisions for billing, authentication and protected paths](docs/assets/rdk-policy.svg)

| Proposed action | Expected decision in the sample | Why |
| --- | --- | --- |
| Edit `src/billing/discounts.py` | Allow in the configured autopilot policy | Billing is in scope. |
| Edit the same file in supervised-write mode | Ask for approval | This mode requires a person to approve writes. |
| Edit `src/auth/middleware.py` | Deny | Authentication is outside the task's path scope. |
| Write to `.env` | Deny | The broker treats it as a protected path. |

These are the outcomes asserted by the sample against the production broker. This is **not** a recording of an autonomous production run.

1. **Read the [brownfield walkthrough](examples/brownfield-feature-pr/README.md)** and [inspect the exact policy inputs and outcomes](examples/brownfield-feature-pr/verify_example.py#L41-L95).
2. **Follow the [greenfield API walkthrough](examples/greenfield-fastapi-api/README.md)** to see workspace setup, a governed dry run, local API checks, and offline attestation verification. [Read the verification script](examples/greenfield-fastapi-api/verify_example.py).
3. **Compare the [legacy invoice example](examples/legacy-migration-strangler/README.md)**, which illustrates routing one endpoint to a replacement implementation while the rest of the monolith stays in place.
4. **Inspect the [CI workflow](.github/workflows/ci.yml)** for the cross-platform test matrix, 11/11 static Iron-Law gates, SPDX license verification, and `< 1100 KiB` core wheel budget (`< 3 MB` hard limit).

The billing example demonstrates action decisions; the separate greenfield example demonstrates the evidence path. Together they show what to evaluate in a pilot. They do not establish that every client exposes the same hooks or that RailDeck wrote and deployed an application autonomously.

## Studio Hub: see the run, not just the logs

**Command Deck** is the local zero-Node 2D dashboard in core. **Studio 3D** is an optional, interactive view of the same workflow: the run occupies a virtual office, task desks show their status, review gates show where a person is needed, and an Evidence Vault links the view back to attestations. Neither view is a separate executor or security boundary.

### Watch a dry run stop at deployment

Five of seven tasks completed. Compare the failed deployment in the Agents table with the warning in the 3D office. Select a preview to open its MP4.

| [Command Deck and Agents](docs/assets/studio/command-deck.mp4) | [Studio 3D](docs/assets/studio/studio-3d.mp4) |
| --- | --- |
| [![Command Deck showing 71% completion](docs/assets/studio/command-deck.jpg)](docs/assets/studio/command-deck.mp4) | [![Studio office showing a deployment warning](docs/assets/studio/studio-3d.jpg)](docs/assets/studio/studio-3d.mp4) |

[Read the walkthrough and see how both views get their data](docs/assets/studio/README.md)

### Explore the Hub

| Start here | What you can inspect |
| --- | --- |
| **Overview** `/` and **Agents** `/agents` | Selected run, tasks and stage progression, agent attempts and traces. |
| **Approvals & Alerts** `/inbox` | Pending decisions, approvals and where work is blocked. |
| **Workspace** `/workspace` and **Timeline** `/timeline` | Project context, checkpoints and the recorded event sequence. |
| **Evidence & Audit** `/audit` | Evidence and attestation views; verify important records independently. |
| **Spend & Telemetry** `/spend` | Metering, pricing status and telemetry. |
| **Studio 3D** `/studio3d` | The office view, desk inspector, review gates, and Evidence Vault. |

The command palette (`Cmd+K`) also links Arena (`/arena`) and Live PiP (`/pip`). [Inspect the Hub navigation](src/raildeck/surfaces/hub/ui/_chrome.py) · [Inspect Studio's server projection](src/raildeck/surfaces/hub/routes/studio3d.py) · [Inspect live event and disconnect handling](packages/studio3d/src/raildeck_studio3d/client/boot.js).

### Try it with a disposable run

1. Install core as shown in the quickstart and initialize a disposable workspace. Run the express dry run there to create something to inspect.
2. From that workspace, run `rdk deck --workspace .` and open the single-use launch URL in your browser. It binds to loopback by default. Keep the URL private; the bare page fails closed with HTTP 401 until the launch code is redeemed.
3. Open **Overview**, select the run, then inspect **Approvals & Alerts**, **Evidence & Audit**, and **Timeline**. A dry run is simulated execution, not a production approval or release.
4. For the spatial view, install the Studio subpackage from the same revision as core, restart the Deck, redeem the new launch URL, and open **Studio 3D** or `/studio3d`.

```bash
pip install "git+https://github.com/richard-devbot/RailDeck.git#subdirectory=packages/studio3d"
rdk deck --workspace .
```

**Live:** persisted task and outbox activity, review gates, recorded attempts, execution time, token counts, priced or unpriced cost, and evidence indicators when available. When the event stream disconnects, Studio freezes visual activity.

**Illustrative:** the rooms, avatars, movements and procedural assets. No GLBs are required. If you have compatible, licensed models, use `rdk studio3d assets import /path/to/glbs` and `rdk studio3d assets status`; GLBs are not bundled with the wheel. Read access does not authorize steering or approvals; privileged actions go through authenticated Hub endpoints.

**Maturity:** Command Deck is beta and Studio 3D is experimental (excluded from security claims). The source links above are an inspectable, no-install path, not a hosted demo. The renderer is not required to evaluate RailDeck's core controls.

## What teams get

| Team | What RailDeck gives them | What to verify in a pilot |
| --- | --- | --- |
| Engineering | A bounded job for an agent without replacing the team's coding tools or PR process. | Can a developer complete a real change without expanding its scope? |
| Platform and security | Policy over supported actions, an approval path for sensitive work, and separation of builder and approver where configured. | Do the selected adapter and policy intercept the actions you expect? |
| Release and audit | A way to associate a run with approvals, validation outcomes, and signed evidence. | Can an independent reviewer verify the record and identify exactly what was approved? |
| Modernization | A way to introduce controls one component at a time while retaining existing build and release processes. | Can you compare behavior on one slice before broadening rollout? |

## Same controls, different industries

These are **illustrative pilot designs**, not customer deployments or compliance claims. Use synthetic or approved data and keep the enterprise's existing release and audit controls.

| Industry | First change | Practical control and evidence |
| --- | --- | --- |
| Financial services | Update fee calculation in a non-production service. | Scope changes to pricing and its tests, keep identity and settlement out of scope, bind reviewer approval to the artifact, and retain the regression verdict. |
| Healthcare software | Update an API contract using synthetic patient-shaped data. | Scope edits to the API and fixtures, exclude patient-data locations and unrelated services, and attach the validation result to review. RailDeck does not establish HIPAA compliance. |
| SaaS | Add a billing or entitlement feature across existing repositories. | Keep the first PR narrow. For a second repo, evaluate a registered peer with a narrower budget and require verifiable child evidence before relying on its result. |
| Retail and commerce | Change a promotion rule without touching payment or account code. | Limit edits to the promotion module and tests, route exceptions to a reviewer, and inspect the policy decisions for the run. |
| Industrial or legacy enterprise IT | Replace one internal invoice endpoint behind a feature flag. | Keep the rest of the application on its existing path, compare old and new behavior, and leave cutover under existing release approval. |

## Greenfield, brownfield, and legacy

[Watch the 24-second example recap](docs/assets/workflows/examples.mp4) · [Reproduce the checks and read the results](docs/assets/workflows/README.md)

```mermaid
flowchart LR
    A[Existing billing service] --> B[Check edit scope] --> C[Regression tests]
    D[New inventory API] --> E[Governed dry run] --> F{Operator signing}
    F -->|Unavailable| G[Stop at deployment]
    F -->|Run succeeds| H[API checks and attestation]
    I[Legacy invoices] --> J[Characterize behavior] --> K[Compare old and new routes]
```

- **Greenfield:** Start with explicit task dependencies, validation, and approval gates. The sample is a governed **dry run** plus local checks, not proof of unattended delivery.
- **Brownfield:** Use `rdk adopt .` (read-only) to identify the workspace stack, existing test commands, CI markers and a suggested profile. Then define one job's allowed paths and keep the team's normal review flow. The scan recommends; it does not prove that every discovered command is safe or supported.
- **Legacy:** Start with read-only discovery and characterization of one slice. The strangler example illustrates a feature-flagged cutover with parity checks. Separately, `rdk import rstack ./.rstack --shadow` imports quiescent **legacy workflow records** into non-live storage and reports stage, approval, and quarantine blockers. It does not migrate application code or turn historical runs into live work.

## The 15-stage contract pipeline

The [canonical graph](src/raildeck/profiles/sdlc15_dag.json) has **15 distinct stages and 19 task nodes**. A stage is a kind of work; a task is one occurrence. Stage numbers are not run order.

```mermaid
flowchart TD
    Environment --> Transcript --> Requirements
    Requirements --> Documentation --> Planning --> Architecture
    Architecture --> Initial["Initial security, compliance and cost"]
    Documentation --> G2["G2: planning approval"]
    Architecture --> G2
    Initial --> G2
    G2 --> Ticketing --> Code --> Testing
    Testing --> Final["Final security, compliance and cost"]
    Testing --> Release["G3: deployment"]
    Final --> Release --> Summary --> Feedback
```

| Task | Role | Direct prerequisites | Expected output or decision |
| --- | --- | --- | --- |
| `00-environment` | orchestrator | None | Verify host tools, git state, runtimes, and capability grant before work starts. See [environment_report.json](src/raildeck/playbooks/stages/00-environment.md). **G0** |
| `01-transcript` | builder | `00-environment` | Capture goals, stakeholders, constraints, decisions, and open questions with source refs. See [transcript.json](src/raildeck/playbooks/stages/01-transcript.md). |
| `02-requirements` | builder | `01-transcript` | Produce requirement IDs, acceptance criteria, and exclusions for owner review. See [requirements.json](src/raildeck/playbooks/stages/02-requirements.md). **G1** |
| `03-documentation` | builder | `02-requirements` | Produce documentation report and candidate docs within planned documentation paths. See [documentation.json](src/raildeck/playbooks/stages/03-documentation.md). |
| `04-planning` | builder | `02-requirements`, `03-documentation` | Propose tasks, dependencies, risks, and budget forecast for compilation. See [plan.json](src/raildeck/playbooks/stages/04-planning.md). |
| `06-architecture` | builder | `04-planning` | Produce system design: stack, schema, API contracts, ADRs, and rollback plan. See [system_design.json](src/raildeck/playbooks/stages/06-architecture.md). |
| `12-security-threat-model.initial` | validator | `06-architecture` | Produce initial threat model over the design: assets, threats, mitigations. See [threat_model.json](src/raildeck/playbooks/stages/12-security-threat-model.md). |
| `13-compliance-checker.initial` | validator | `06-architecture` | Produce initial compliance report over applicable controls and evidence map. See [compliance_report.json](src/raildeck/playbooks/stages/13-compliance-checker.md). |
| `14-cost-estimation.initial` | builder | `06-architecture` | Produce initial cost range, uncertainty, caps, and host-measured utilization. See [cost_estimate.json](src/raildeck/playbooks/stages/14-cost-estimation.md). |
| `04-planning.approve` | orchestrator | `03-documentation`, `04-planning`, `06-architecture`, `12-security-threat-model.initial`, `13-compliance-checker.initial`, `14-cost-estimation.initial` | Seal docs, plan, architecture, and initial assurance receipts into one G2 bundle. See [plan.json](src/raildeck/playbooks/stages/04-planning.md). **G2** |
| `05-jira` | builder | `04-planning.approve` | Map approved plan items to trackable tickets and acceptance criteria. See [jira_tickets.json](src/raildeck/playbooks/stages/05-jira.md). |
| `07-code` | builder | `04-planning.approve`, `05-jira` | Implement approved plan within writable paths as a validated candidate snapshot. See [code_report.json](src/raildeck/playbooks/stages/07-code.md). **G-action** |
| `08-testing` | validator | `07-code` | Execute host test suite over candidate snapshot and capture verifiable logs. See [test_report.json](src/raildeck/playbooks/stages/08-testing.md). |
| `12-security-threat-model.final` | validator | `08-testing` | Refresh threat model over tested snapshot; any critical finding fails. See [threat_model.json](src/raildeck/playbooks/stages/12-security-threat-model.md). |
| `13-compliance-checker.final` | validator | `08-testing` | Refresh compliance report over tested snapshot and final evidence bundle. See [compliance_report.json](src/raildeck/playbooks/stages/13-compliance-checker.md). |
| `14-cost-estimation.final` | builder | `08-testing` | Refresh cost estimate over tested snapshot and measured host utilization. See [cost_estimate.json](src/raildeck/playbooks/stages/14-cost-estimation.md). |
| `09-deployment` | adjudicator | `08-testing`, `12-security-threat-model.final`, `13-compliance-checker.final`, `14-cost-estimation.final` | Execute SoD-approved release with rollout, health, and rollback receipts. See [deployment_report.json](src/raildeck/playbooks/stages/09-deployment.md). **G3** |
| `10-summary` | builder | `09-deployment` | Write requirement-to-release traceability, rationale, risks, and defect summary. See [summary.json](src/raildeck/playbooks/stages/10-summary.md). |
| `11-feedback-loop` | builder | `10-summary` | Record incidents, outcomes, and follow-up scope or policy changes for owners. See [feedback.json](src/raildeck/playbooks/stages/11-feedback-loop.md). **G4** |

**Express mode is a different, seven-task graph:** `00-environment` → `02-requirements` → `04-planning` → `07-code` → `08-testing` → `09-deployment` → `10-summary`. An omitted assurance stage did not pass. The full graph runs initial security, compliance and cost checks before planning approval and final checks before deployment.

[Stage contracts](src/raildeck/contracts/stages.py) define the readiness questions, environment report, digest-bound artifacts, missions, governance packs and release receipts. The [orchestrator](src/raildeck/runtime/stages/orchestrator.py) pauses on unanswered blocking decisions, loads bounded context for each role and resumes eligible tasks from persisted state. Gate labels show where the workflow calls for decisions; a label alone is not proof of enforcement in every profile or client.

## What happens under the hood

```mermaid
flowchart LR
    Client["Coding agent or CLI"] --> Surface["Native hook / MCP / external handoff"]
    Surface --> Broker["Policy decision: allow, ask, deny"]
    Broker --> Worker["Governed task execution"]
    Broker --> Review["Human approval where required"]
    Review --> Worker
    Worker --> Validate["Validation verdict"]
    Validate --> Record["Run record and signed evidence"]
    Record --> Verify["Independent offline verification"]
```

The diagram shows the governed run concept. Enforcement depends on the client surface and actions routed through it.

| Contract | What it represents | Production code |
| --- | --- | --- |
| Workflow | A run and its spec; tasks with roles, dependencies and revisions; attempts separating `human_wait_ms` from `agent_exec_ms` and `infra_retry_count` from `content_attempt_count`; approvals tied to artifact digests. | [Workflow contracts](src/raildeck/contracts/workflow.py) · [DAG scheduler](src/raildeck/runtime/dag_scheduler.py) |
| Action and policy | Default-deny `broker.decide()` (`R6` fail-closed, `R8` monotonic scope ceilings) plus deterministic **glob-based deny rules** (validated `forbid(...)` syntax matched on tool/role/path-glob/host-glob — not a Cedar policy engine). | [Governance contracts](src/raildeck/contracts/governance.py) · [Policy broker](src/raildeck/governance/broker.py) |
| Review and evidence | Separation of duties across roles and gates, append-only `0400` SHA-256 `EvidenceStore`, Ed25519 DSSE attestations, and offline 6-pillar replay verification. | [Approval store](src/raildeck/kernel/approvals.py) · [Replay verifier](src/raildeck/runtime/replay_verifier.py) |
| Federation | Cross-repo requests carrying a contract digest and parent/child ceilings; the coordinator authorizes delegation and verifies signed child attestations against the registered peer key. | [Federation protocol](src/raildeck/runtime/federation/protocol.py) · [Coordinator](src/raildeck/runtime/federation/coordinator.py) |

The scheduler separates work that failed from validation that was unavailable (`UNAVAILABLE` is not a pass). The [context compiler](src/raildeck/runtime/context/compiler.py) enforces a 32 KiB delivery budget with progressive compaction and isolates `#483` validator rubrics from builder sessions.

![Five RailDeck layers from agent interfaces to contracts, with Command Deck and optional Studio 3D](docs/assets/rdk-overview.svg)

RailDeck enforces **5 strictly unidirectional Python layers** (`verify_boundaries.py` blocks upward imports and cycles): **L1 contracts → L2 governance → L3 kernel → L4 runtime → L5 client surfaces**. Optional domain playbooks (`packs`), `studio3d`, and `otel` stay outside the core wheel (`< 1100 KiB` CI budget / `< 3 MB` hard limit, 2 runtime deps: `pydantic` and `filelock`, 0 Node runtime, 95.10% upfront MCP byte cut via 5 hot / 24 cold tools).

### Peer-to-peer and A2A

Peer-to-peer is the delegation model; A2A is a transport surface for it. A registered peer can receive a bounded task without inheriting broader authority. The coordinator checks the requested scope against its applicable ceilings, then verifies signed child evidence before accepting the result.

See the [A2A dispatcher](src/raildeck/surfaces/a2a/rpc.py) and [federation coordinator](src/raildeck/runtime/federation/coordinator.py). Treat federation as **beta** — this is not a claim of production-tested multi-host TLS operation, broad interoperability, or independent containment at each peer.

### Adapters and execution paths

| Path | What it does | What it does not imply |
| --- | --- | --- |
| Native hooks: Antigravity, Claude Code, Codex, Cursor, Gemini CLI | Normalize host lifecycle events and translate policy decisions back to each client. | Not identical event coverage or blocking behavior across clients. |
| OpenCode hook adapter | Has a parser and response formatter in the hook registry. | Not listed in the same setup-manifest registry as the five clients above. |
| Generic MCP / shell | Connects through stdio or Streamable HTTP to RailDeck's hot/cold tools and resources. | Does not automatically intercept a client's native actions. |
| External harness executor | Dispatches a task through an inbox and waits for a matching submission; brokered actions are checked and tasks can suspend for input. | Not a universal unattended launcher for external coding agents. |
| LLM / dry-run executors | Run with a configured model transport or simulate the flow deterministically. | Dry-run output is not a live-model benchmark or proof of a working deployment. |

[Client setup guide](docs/QUICKSTART-HARNESSES.md) · [Client enforcement matrix](docs/CLIENT-ENFORCEMENT-MATRIX.md) · [Hook adapter registry](src/raildeck/surfaces/hooks/adapters.py) · [Setup manifests](src/raildeck/surfaces/hooks/manifests.py) · [External harness executor](src/raildeck/runtime/executors/external_harness.py)

---

## Subsystem Maturity

Subsystems marked **Experimental** lack live end-to-end tests against their target runtime and are **excluded from security claims**.

| Subsystem | Maturity | Verification & Scope Notes |
| :--- | :---: | :--- |
| **PolicyBroker + Hooks (`rdk-hook`)** | **Beta** | Real E2E hook/broker tests incl. Unicode path firewall, R8 `parent_ceiling`, glob-based deny rules, and read-only allowlists; policy decision gate (not OS containment under `auto_pilot`). |
| **DSSE Ledger / Replay (`rdk attest`, `rdk replay`)** | **Beta** | Real Ed25519 DSSE signing, passphrase/`ssh-keygen -Y` user-presence custody, offline 6-pillar `replay-verify`, and CoW checkpoints. |
| **MCP Hot/Cold Server (`rdk mcp`)** | **Stable** | Real stdio + loopback Streamable HTTP E2E tests with Bearer role tokens, 5 hot / 24 cold tools (95.10% upfront byte cut), 32 KiB budget, and `#483` rubric isolation. |
| **ContextCompiler** | **Stable** | Real SQLite + `0400` `EvidenceStore` + OKF FTS5 + `#483` anti-leak isolation + progressive compaction E2E tests. |
| **15 SDLC Stages (`rdk run`)** | **Beta** | Real DAG, DoR, SoD `G2`/`G3`, git-diff & fail-dominant verdict E2E; headless external harness drivers and per-stage executable checks beyond `07-code`/`08-testing` are roadmap items. |
| **Packs (`raildeck[packs]`)** | **Stable** | SHA-256 verified playbook & catalog package checked by CI `PB-001`..`PB-014` and SPDX gates across 101 MDs; guidance only, not compliance certification. |
| **SkillSynthesizer (`rdk skill`)** | **Beta** | Real SQLite + disk propose/lint/TOCTOU/human-approve/MCP-route integration tests; `rdk goal verify` lessons emit proposals (`auto_enforced=False`) for human review. |
| **Single-PR Guard & CI Gate (`rdk guard`)** | **Beta** | Zero-ceremony single-PR path (`PolicyBroker`), diff/untracked secret scan (`SecretRedactor`), scrubbed `--test-cmd`, Ed25519 DSSE receipt (`rdk guard verify`), and reusable GitHub Action PR gate (`.github/actions/verify-attestation`, `.github/workflows/raildeck-pr-gate.yml`). |
| **Eval & Regression Tracking (`rdk eval`)** | **Beta** | Append-only SQLite `EvalLedger` (`run`/`compare`/`history`), unbiased `pass@k`/`pass^k`, R-7 `p50`/`p95`/`p99`, deterministic/trajectory/LLM-judge graders, honest unpriced CPPT, and CI regression gates. |
| **Adversarial Red-Team (`rdk redteam`)** | **Beta** | `rdk redteam run`/`verify` with SARIF 2.1.0 output, bounded multi-turn `AdversarialLlmProbe`, and `McpSecurityProbe` (tool poisoning, SHA-256 rug-pull drift, cross-server shadowing). |
| **OTLP Telemetry (`rdk otel`)** | **Beta** | Pure-stdlib OTLP/HTTP JSON v1 traces, metrics, and logs (`--signals`), OpenTelemetry GenAI SemConv (`--genai-semconv`), opt-in redacted content capture, SSRF endpoint guards, and live async `rdk otel watch`. |
| **Arenas (`rdk race`)** | **Beta** | Real git worktree, pytest, AST mutation oracle, DSSE bundle, and fail-closed `SandboxRouter` contender validation (`UNAVAILABLE` when required sandbox is absent); contenders are deterministic callables in CI. |
| **A2A Federation** | **Beta** | Loopback multi-Hub Ed25519 Agent Card + JSON-RPC 2.0 + merged DSSE E2E; no live multi-host network/TLS federation E2E yet. |
| **Computer Use** | **Experimental** | Simulated desktop & socketpair CDP tests only (no live Chromium/OS desktop E2E); **excluded from security claims**. |
| **Command Deck (`rdk deck`)** | **Beta** | Real HTTP/WS server E2E (auth, CSRF, CSP, XSS escaping, SSE/WS steering) + `node --check` on Hub JS; no headless browser DOM E2E yet. |
| **Studio3D (`raildeck[studio3d]`)** | **Experimental** | HTML/JSON/JS syntax & GLB manifest tests only (no headless browser WebGL2 E2E); **excluded from security claims**. |
| **`.rstack` Importer (`rdk import rstack`)** | **Beta** | Real CLI + isolated `live=0` SQLite shadow-audit E2E on synthetic fixtures; no production `.rstack` migration corpus test yet. |
| **Sandbox Backends (`SandboxRouter`, MicroVM, Docker)** | **Experimental** | Fail-closed `SandboxRouter` wired into `PipelineDriver` and `SpeculativeArenaRunner` (`PolicyBroker` + `scrub_env`, `UNAVAILABLE` on missing backend) plus CI Docker `alpine` UID test; live MicroVM/WASI E2E remains pending; **excluded from security claims**. |

---

### Operator walkthrough

| Goal | Starting point |
| --- | --- |
| Confirm wiring | Review `rdk setup --client <name> --dry-run`, apply to one client, then run `rdk doctor --deep` and exercise that client in a disposable repo. |
| Inspect the run | Use `rdk run status` and `rdk deck --workspace .`. Treat the one-time launch URL as private. |
| Manage team practices | Start with `rdk roles`, then `rdk packs list` and `rdk skill --help`. Review the exact skill SHA-256 digest before approving. |
| Check evidence independently | Follow [examples/greenfield-fastapi-api/verify_example.py](examples/greenfield-fastapi-api/verify_example.py) and inspect `rdk attest export` / `rdk attest verify`. |
| Check a single PR quickly | Run `rdk guard check --workspace . --allow-path "src/**" --test-cmd "pytest -q" --receipt pr-guard.json` and gate PRs in CI with `.github/workflows/raildeck-pr-gate.yml`. |
| Run evals, red-team, or live OTLP | Use `rdk eval run`/`compare`/`history`, `rdk redteam run --format sarif`, or `rdk otel export --signals traces,metrics,logs --genai-semconv` / `rdk otel watch`. |
| Move toward production | Keep protected Git refs, independent CI and existing release controls in place. Test rollback and reconciliation for the actual deployment target. |

## Enforcement Boundaries

- **Policy decision gate vs. OS containment:** `rdk-hook` shell, path, and URL inspection is a **policy decision gate**, not OS-level containment (especially under `auto_pilot`). For adversarial or untrusted repositories, **Tier-2 container/sandbox isolation** (a separately configured container/VM or `rdk run start --docker-image <image>`) is the hard security boundary.
- **Scoped approvals & `auto_pilot` root key pin:** Verify which gate, principal, and artifact were approved. Enabling `auto_pilot` or verifying operator-signed approvals/trust entries requires a one-time root-owned operator public key pin via `sudo rdk trust pin-key` (elevated Administrator shell on Windows) after configuring a human-presence signer (`RDK_OPERATOR_SIGNER_CMD`, `RDK_OPERATOR_SSH_KEY`, or `rdk trust init-key`).
- **A signature is not a correctness claim:** Ed25519 DSSE signatures support independent verification of recorded evidence, not code correctness, capture completeness across unhooked tools, or compliance certification.
- **Host test execution gating:** `rdk run` restricts host-executed test commands on untrusted workspaces and in `--mode llm` (marking `08-testing` `UNAVAILABLE`) unless Docker validation is configured or the workspace is explicitly trusted (and `--allow-host-tests` is passed for `--mode llm`).
- **Telemetry & data flows:** Zero vendor telemetry by default; outbound network calls occur only when you explicitly configure OpenTelemetry (`raildeck[otel]`), a remote LLM endpoint (`RDK_LLM_BASE_URL` / `OPENAI_BASE_URL`), or a remote A2A peer.

## Quickstart

Requires **Python 3.12+** (Linux, macOS, or Windows). Use a disposable workspace for the first run. Install directly from GitHub today (PyPI publication pending; append `@<commit>` to pin a specific revision):

```bash
pip install "git+https://github.com/richard-devbot/RailDeck.git"
# Or install as an isolated CLI tool with uv:
uv tool install "git+https://github.com/richard-devbot/RailDeck.git"
# Or inspect the POSIX-safe truncation-guarded installer before running:
/bin/sh ./install.sh --dry-run
```

Inspect a workspace read-only and preview client wiring before editing any config:

```bash
rdk init . --dry-run
rdk adopt .
rdk setup --client claude-code --dry-run
```

Review the [client setup guide](docs/QUICKSTART-HARNESSES.md) before applying hooks (`rdk setup --all-detected --with-hooks`, then `rdk doctor --deep`). To initialize without wiring a client and run an express dry-run pipeline:

```bash
rdk init . --skip-setup
rdk run start --objective "Audit authentication middleware and verify regression tests" --express --mode dry-run
rdk run status
```

Dry-run execution simulates work; initializing and running RailDeck still writes local `.raildeck/` workflow state. Use the [brownfield verification script](examples/brownfield-feature-pr/verify_example.py) if you want to inspect the policy broker flow in code first.

## Enterprise evaluation

See the [enterprise readiness checklist](docs/ENTERPRISE-READINESS.md) for single-team pilot, shared rollout, and high-assurance evaluation criteria.

Start with **one team, one repo, one agent, one repeatable change**:

1. Agree on allowed actions, paths and the approval boundary.
2. Observe one legitimate action, one blocked action, and one human approval on the actual client.
3. Have someone who was not in the session verify the run evidence and identify what was approved.
4. Compare reviewer effort and adoption friction with the existing process. Expand only after client and isolation boundaries are clear.

[Discuss an evaluation or report a gap](https://github.com/richard-devbot/RailDeck/issues). For sensitive deployment details, use a private channel rather than a public issue.

## Optional packages and development

- **Packs (`raildeck[packs]`):** Domain playbooks and compliance reference catalogs (`pip install "git+https://github.com/richard-devbot/RailDeck.git#subdirectory=packages/packs"`). Starting points, not proof of certification.
- **Studio 3D (`raildeck[studio3d]`):** Optional WebGL2 cutaway office renderer + Option A local GLB loader. Not required for governance, review, or evidence verification.
- **OpenTelemetry (`raildeck[otel]`):** Optional, content-filtered export (`rdk otel`). Evaluate data handling before enabling.
- **Engineering reference & verification:** Engineering invariants and the 10 Iron Laws live in [AGENTS.md](AGENTS.md). See also the [CI workflow](.github/workflows/ci.yml), [license inventory](LICENSES.json), and [examples/](examples/). Local checks:

```bash
uv run python scripts/ci/static_check_report.py
uv run python scripts/verify/verify_playbooks.py --include-packs
uv run pytest -m unit
```

Licensed under **[Apache-2.0](LICENSE)**.
