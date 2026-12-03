---
id: container-hardening
kind: skill
version: "2.2.0"
name: container-hardening
practice: platform-infra-netsec
status: approved
role_class: builder
stage_ids: [00-environment, 09-deployment, 12-security-threat-model]
roles: [builder, validator]
visibility: all
stack_tags: [docker, kubernetes, helm, security]
not_for: [frontend-react, jira-planning, data-analytics]
routing_tier: daily
output_schema: security_report.json
token_budget: 1100
license: MIT
description: "Use when hardening Dockerfiles and Kubernetes pod security contexts: distroless images, non-root users, read-only rootfs, dropped capabilities, and seccomp."
---

# Skill: Container & Pod Security Hardening

## Mission & Activation
- Harden container images and Kubernetes pod security contexts to comply with Kubernetes Restricted Pod Security Standards.
- Enforce non-root execution, read-only root filesystems, dropped Linux capabilities (`ALL`), pinned base image digests, and zero build-time secret leaks.
- Seal image/manifest security scan results via `store_evidence`.

## 1. Image Hardening Checklist
- **Minimal Base:** Use distroless or minimal runtime images pinned by `@sha256:...` digest; remove package managers, compilers, and shells from the final stage.
- **No Baked Secrets:** Never copy `.env`, SSH keys, or tokens into image layers (use BuildKit `--mount=type=secret` only when needed at build time).
- **Non-Root User:** Create and switch to an explicit numeric UID (`USER 65532:65532`) so Kubernetes `runAsNonRoot` verifies deterministically.

## 2. Kubernetes Restricted SecurityContext
```yaml
securityContext:
  runAsNonRoot: true
  runAsUser: 65532
  readOnlyRootFilesystem: true
  allowPrivilegeEscalation: false
  seccompProfile:
    type: RuntimeDefault
  capabilities:
    drop: ["ALL"]
```
- Mount ephemeral scratch directories (`/tmp`) via bounded `emptyDir` (`sizeLimit`) rather than relaxing `readOnlyRootFilesystem`.
- Pair image CVE and SBOM checks with `raildeck://skill/supply-chain-sbom-audit`.

## Stop & Escalation Conditions
- **Workload requires a specific Linux capability (e.g., `NET_BIND_SERVICE`) without documented justification:** STOP (`NEEDS_CONTEXT`) and escalate via `inbox_send(kind="question")`.
- **Critical unpatched base-image CVE or privileged container request:** Mark `BLOCKED` in `DecisionQueueStore`.
- **3-strike rule:** After 3 failed container build/scan passes, STOP and seal scan outputs via `store_evidence`.
