# Raildeck (`rdk`) — Agent Engineering Map

> Guardrails on the tracks. Full command on the deck.
> **Hard size budget:** This file MUST stay `<= 8 KB` (CI-enforced). Never turn it into a diary or changelog.

## Architecture (5 Strictly Unidirectional Layers)

Dependencies flow strictly downward (`verify_boundaries.py` blocks upward imports and cycles):

| Layer | Package | Allowed Internal Imports | Responsibility |
| :---: | :--- | :--- | :--- |
| **L1** | `src/raildeck/contracts/` | `contracts` only (0 external internal deps) | Single Pydantic v2 source of truth (`frozen=True`, `extra="forbid"`), `ParameterBudget`, `NumericLimitRegistry`, generated JSON Schemas (`generated/`). |
| **L2** | `src/raildeck/governance/` | `contracts`, `governance` | Pure default-deny `broker.decide()` (R6 unknown=deny, R8 never-widen, `HOST_PROTECTED`), Cedar policy, blast-door secret scrubbing, SRE breakers, `python -I` extension isolation. |
| **L3** | `src/raildeck/kernel/` | `contracts`, `governance`, `kernel` | Cross-platform SQLite `STRICT` WAL (`db`, `os_compat`, `tasks`, `approvals`, `budgets`, `inbox`, `outbox`), `0400` SHA-256 `EvidenceStore` (Admission vs 32 KiB Delivery), DSSE attestations. |
| **L4** | `src/raildeck/runtime/` | `contracts`, `governance`, `kernel`, `runtime` | Parallel `asyncio.TaskGroup` DAG scheduler, worker, fail-dominant validator, cross-platform process tree, arenas, sandboxes. |
| **L5** | `src/raildeck/surfaces/` | All lower layers | Lazy-imported CLI (`rdk`), Hot/Cold MCP server, universal hook bridge, transactional setup/`doctor --deep`, zero-Node Web Hub. |

**Startup Isolation:** `raildeck/__init__.py` and `surfaces/cli/app.py` MUST NOT eagerly import `kernel`, `runtime`, `surfaces.mcp`, `surfaces.hub`, or `pydantic` at module top level.

## The 10 Iron Engineering Laws (Blocking CI From Commit 1)

1. **No God Files:** Source files `<= 400` LOC soft / `<= 600` LOC hard (`generated/` excluded); functions `<= 80` LOC; `<= 15` internal imports; `<= 4` params; `<= 4` nesting depth; cyclomatic complexity `<= 20`.
2. **Strict Layers & Zero Barrels:** Unidirectional L1→L5, zero cycles, zero re-export barrel shims outside `__init__.py`.
3. **Single Contract Source:** All boundary models & `ParameterBudget` live once in `contracts/`; schemas generated via `scripts/generate_schemas.py --check`.
4. **Default-Deny Single Broker:** Every side effect hits `broker.decide()`. Unknown = deny (`R6`); never widen (`R8`); fail-closed on exception/timeout; third-party code runs out-of-process (`python -I`).
5. **Thin Core Wheel & SPDX:** Wheel `< 3 MB`, 0 duplicate files `> 1 KB` in `src/`, all direct deps/assets in `LICENSES.json` against strict SPDX allowlist.
6. **Zero Mock-Only Claims / Zero Inherited Failures:** `pytest -m unit` is 100% green (`< 30 s`); real integration/live proofs for OS/sandbox claims.
7. **Cross-Platform Parity:** Linux, macOS, Windows supported from Commit 1 via unified OS protocols (no `os.name != "posix"` rejections in core).
8. **Single Python Runtime & Async Hygiene:** Python `>= 3.12`, zero Node in core, zero blocking `time.sleep` in async modules (`ruff ASYNC251`).
9. **Atomic State & Honest Telemetry:** State + validation + retry + budget + outbox commit in one SQLite transaction; evidence `fsync` before DB commit; separate `infra_retry_count`/`content_attempt_count`, `human_wait_ms`/`agent_exec_ms`, `None` as `unpriced`.
10. **Lean Docs, Ratcheting Anti-Rot & Self-Auditing Limits:** `AGENTS.md <= 8 KB`, `SKILL.md <= 12 KB`, clones `<= 4%`, shrink-only baselines (`scripts/verify/baselines/`), all hardcoded ceilings in `fixed_ceiling_registry.json`, all `RDK_*` numeric env vars in `contracts/limits.py`.

## Ponytail Discipline (Mandatory)

Solve the whole task with the smallest complete change:
1. Skip unrequested features, wrappers, and "for later" abstractions.
2. Prefer existing repo code, then Python stdlib, then already-installed deps.
3. Never cut trust-boundary validation, crash-safe error handling, security, or tests for non-trivial logic.
4. Comment only non-obvious *why* in one line; mark known limits with `shortcut: <limit>, <when to upgrade>`.

## Exact CI & Verification Commands

```bash
# Run all static Iron-Law gates (compact <=10-line stdout; JSON at .cache/static-checks/report.json)
uv run python scripts/ci/static_check_report.py

# Fast unit suite (must be 100% green, 0 inherited failures)
uv run pytest -m unit

# Build wheel under exclusive agent lock & verify <3 MB + SPDX hygiene
uv run python scripts/run_exclusive.py --lock build -- uv run python -m build --wheel --outdir dist
uv run python scripts/verify/verify_licenses.py --wheel dist

# Individual gates & baseline ratcheting
uv run python scripts/check_architecture.py
uv run python scripts/verify_boundaries.py
uv run python scripts/verify/architecture_guards.py --shrink-baselines
uv run python scripts/verify/fixed_ceilings.py
uv run python scripts/verify/numeric_limits.py
uv run python scripts/verify/check_clones.py
uv run ruff check src scripts tests
uv run mypy
```
