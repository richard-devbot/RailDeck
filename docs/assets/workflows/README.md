# Choose a workflow by the question you need to answer

[Watch the illustrated recap](examples.mp4). These results came from [571b32e](https://github.com/richard-devbot/RailDeck/commit/571b32ef692b2f3b5e17200dc8205d92de98a699) on Linux with Python 3.12. Run each command separately from an activated RailDeck environment at the repository root.

## 00:00 · Brownfield — can we limit a change to billing?

`python examples/brownfield-feature-pr/verify_example.py`

All four checks passed. The [billing sample](../../../examples/brownfield-feature-pr/) detected Python, recommended a profile, checked the broker and ran the regression suite. The broker allowed an in-scope write in autopilot, asked for approval under supervised writes and denied authentication and secret-file edits. These are proposed actions. Verify pre-write enforcement in the target client separately.

## 00:08 · Greenfield — can a new API reach release?

`python examples/greenfield-fastapi-api/verify_example.py`

Initialization passed. The dry run stopped at deployment. Repeating the run with the same specification and objective produced an operator signing error requiring human presence. The verifier did not reach attestation export or verification. The four [API contract tests](../../../examples/greenfield-fastapi-api/README.md#before-you-run) passed independently. Repeat the governed run with an authorized operator before claiming release evidence.

## 00:16 · Legacy — can we move one invoice route?

`python examples/legacy-migration-strangler/verify_example.py`

All three checks passed. The [migration example](../../../examples/legacy-migration-strangler/) initialized the legacy workspace, imported a proposed skill and compared the old and new invoice paths. Review rounding, correlation headers and error responses before expanding the rollout. Keep the original path available for rollback. Parity covers the supplied fixtures only.
