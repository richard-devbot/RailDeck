# Example 1: Greenfield FastAPI-Style API (3-Minute Run)

Turn a greenfield API specification (`SPEC.md`) into a governed, TDD-verified, cryptographically attested service without vibe-coding drift.

## What This Demonstrates
1. **60-Second Onboarding (`rdk init --mode greenfield`):** Initializes `.raildeck/config.yaml` (`autonomy_profile: supervised_writes`) and `.raildeck/skills/` in a clean workspace.
2. **Express Governed Pipeline (`G1`/`G2` dry-run):** Runs `rdk run start --express --mode dry-run` to persist the governed DAG (`00-environment` -> `02-requirements` -> `04-planning` -> `07-code` -> `08-testing`) in `.raildeck/kernel.sqlite3`.
3. **TDD Verification (`unittest`):** Executes the zero-network contract tests in `tests/test_api.py` against `app/api.py` (Pydantic v2 request/response validation + FastAPI-compatible route semantics).
4. **Offline DSSE/in-toto Attestation (`rdk attest export` + `rdk attest verify`):** Seals the completed run into a signed `.attest.json` Flight Recorder bundle and verifies the Ed25519 signature offline.

## Before you run

The express dry run can reach a deployment gate that requires a human operator to sign. If the run reports `OperatorCustodyError`, the verifier stops before its API tests and attestation steps. Keep the gate enabled. To check the sample API independently, run the following from the repository root with the RailDeck environment activated.

```bash
cd examples/greenfield-fastapi-api
python -m unittest discover -s tests -v
```

Passing these tests establishes API behavior only. A successful governed run and offline attestation verification are separate checks.

## Quickstart

```bash
bash examples/greenfield-fastapi-api/run_example.sh
```

Or run the individual steps against a fresh workspace copy:

```bash
rdk init /path/to/workspace --mode greenfield --skip-setup
rdk run start --workspace /path/to/workspace \
  --objective "Implement Inventory Orders API per SPEC.md" \
  --express --mode dry-run --json
python3 -m unittest discover -s examples/greenfield-fastapi-api/tests -v
rdk attest export --run-id <RUN_ID> --db /path/to/workspace/.raildeck/kernel.sqlite3 \
  --evidence-dir /path/to/workspace/.raildeck/evidence \
  --out /tmp/order-api.attest.json --key /tmp/signing-key.json
rdk attest verify /tmp/order-api.attest.json --pubkey-file /tmp/signing-key.json --json
```
