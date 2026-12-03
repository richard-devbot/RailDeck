# Example 2: Brownfield Feature PR with Bounded `allowed_paths` (3-Minute Run)

Safely ship a scoped feature PR in an existing production Python repository without letting an agent wander into unrelated authentication code or secrets.

## What This Demonstrates
1. **Brownfield Detection & Archaeology (`rdk init --mode brownfield` & `rdk adopt .`):** Probes languages, stack tags, test runners, and recommended governance packs read-only.
2. **Monotonic `allowed_paths` Scoping (`PolicyBroker`):** Constrains a `builder` agent working on a billing discount feature to `src/billing` and `tests/test_discounts.py` only.
3. **Deterministic Fail-Closed Protection:**
   - Editing `src/billing/discounts.py` -> permitted within scope (`POLICY_ALLOW` / `AUTONOMY_SUPERVISED_ASK`).
   - Attempting to refactor unrelated `src/auth/middleware.py` -> **DENIED** (`PATH_OUT_OF_SCOPE`).
   - Attempting to modify `.env` -> **DENIED** (`HOST_PROTECTED_PATH`).
4. **Feature & Regression Tests (`unittest`):** Verifies the scoped billing feature passes while unrelated auth behavior stays untouched.

## Quickstart (< 30 Seconds Offline)

```bash
bash examples/brownfield-feature-pr/run_example.sh
```

Or run the CLI inspection steps directly:

```bash
rdk init examples/brownfield-feature-pr --mode brownfield --dry-run
rdk adopt examples/brownfield-feature-pr --json
python3 -m unittest discover -s examples/brownfield-feature-pr/tests -v
```
