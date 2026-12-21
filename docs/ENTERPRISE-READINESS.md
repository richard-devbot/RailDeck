# Enterprise readiness checklist

This checklist describes how to evaluate RailDeck. It is not a certification, a claim of production readiness, or guidance to replace existing security and release controls.

| Deployment level | Start here | Evidence before expanding |
| --- | --- | --- |
| Single-team pilot | One repo, one coding agent, supervised writes. Keep the existing PR and protected release process. | Show allowed and denied actions, review a real change, verify evidence independently, and recover from an unavailable check or restart. |
| Shared internal rollout | Separate workspaces and credentials by trust boundary. Use approved identities and independently retained audit records. | Verify access revocation and cross-team denial, exercise backup and restore, and test protected publication against the approved subject. |
| High-assurance rollout | Use independently operated isolation and key custody. Keep artifacts and audit records subject to separate organizational controls. | Demonstrate rollback, retention and deletion, key rotation, trusted build provenance, and independent control review. |

## Work to validate

- [ ] **Release:** Tie approval to the exact commit, artifact digest and destination. Produce verified intent before publication, and reconcile uncertain publication results before retrying.
- [ ] **Validation:** Preserve the independently approved acceptance baseline across restarts and define a review path for intentional changes to it.
- [ ] **Identity and federation:** Exercise access revocation, authorize peer identities individually, require protected transport, and test revocation and recovery in the deployed topology.
- [ ] **Evidence operations:** Verify records after restore. Exercise independent retention, evidence export, and key rotation.
- [ ] **Studio Hub:** Confirm authenticated access, clearly distinguish measured and unavailable states, and exercise the browser and WebGL interaction path on supported platforms.

## Review notes

The reader-facing README walks through the 15-stage pipeline, the seven-task express path, the client adapters, and Command Deck and Studio 3D. The [examples](../examples/) show evaluation paths, not live customer deployments. Code hardening and its verification belong in separate review changes. This document does not land those patches.

Before expanding a pilot, agree on who owns approval, evidence, operations and recovery. No checklist item should be counted as complete solely because a dry run, a signed record, or a local check exists.
