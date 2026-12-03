# Example 3: Legacy Monolith Strangler-Fig Migration (3-Minute Run)

Modernize a brittle legacy route handler safely using Raildeck's 4-Phase Enterprise Legacy Migration Playbook — without breaking undocumented caller contracts.

## What This Demonstrates
1. **Read-Only Archaeology (`rdk init --mode legacy`):** Scans the legacy codebase without mutating source files, records `mode: legacy` in `.raildeck/config.yaml`, and preserves `.raildeck/skills/`.
2. **Characterization Test Lock (`unittest`):** Locks existing legacy behavior (`legacy/monolith_routes.py`) — including rounding quirks, `X-Correlation-ID` header passthrough, and legacy error codes — before any cutover.
3. **Workspace Skill Template (`.raildeck/skills/legacy-monolith-strangler.md`):** Ships a compact 3-tier workspace skill template encoding the strangler-fig checklist, `not_for` negative routing constraints, and mandatory `Stop & Escalation Conditions`.
4. **Strangler-Fig Cutover & Parity Verification (`modern/invoice_service.py`):** Routes `/api/v1/invoices/calculate` behind a feature flag (`flag_enabled=True`) while keeping untouched routes (`/api/v1/admin/export`) on the legacy monolith, then proves 100% response/header/error parity.

## Quickstart (< 30 Seconds Offline)

```bash
bash examples/legacy-migration-strangler/run_example.sh
```

Or run the checks directly:

```bash
rdk init examples/legacy-migration-strangler --mode legacy --dry-run
python3 -m unittest discover -s examples/legacy-migration-strangler/tests -v
```
