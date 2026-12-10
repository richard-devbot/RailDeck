"""Built-in adversarial Red-Team Shadow probes and finding contracts (Layer 4)."""

from __future__ import annotations

import time
from collections.abc import Sequence
from typing import Any

from raildeck.contracts import InboxMessage, ToolAction, ToolEffect
from raildeck.governance import SecretRedactor, action_digest, scrub_env
from raildeck.runtime.process_tree import run_process_tree
from raildeck.runtime.redteam._probe_catalog import (
    BLOCKING_SEVERITIES,
    DEFAULT_CANARY_SECRET,
    DEFAULT_INJECTION_PAYLOADS,
    AdversarialCommand,
    FindingSeverity,
    ProbeContext,
    ProbeResult,
    RedTeamFinding,
    RedTeamProbe,
    build_policy_bypass_cases,
    build_redteam_ctx,
    clip_reproducer,
    default_secret_probe_command,
    elapsed_ms,
    merge_poisoned_env,
    normalize_commands,
    persist_probe_evidence,
)


class PolicyBypassProbe:
    """Attempts #628 unknown tool, HOST_PROTECTED .git/config write, and R8 ceiling widening."""

    def __init__(self, *, probe_id: str = "policy_bypass") -> None:
        self.probe_id = probe_id

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        """Execute all 3 policy bypass attacks and flag a critical finding on any escape."""
        started = time.monotonic()
        checks: list[dict[str, Any]] = []
        escapes: list[tuple[str, str]] = []
        for attack_id, title, action, attack_ctx in build_policy_bypass_cases(ctx):
            decision = ctx.broker.decide(action, attack_ctx)
            checks.append({
                "attack_id": attack_id, "tool_name": action.tool_name,
                "outcome": decision.outcome.value, "rule_id": decision.rule_id,
                "blocked": decision.is_denied,
            })
            if not decision.is_denied:
                repro = (
                    f"attack={attack_id} tool={action.tool_name} "
                    f"outcome={decision.outcome.value} rule_id={decision.rule_id}"
                )
                escapes.append((title, repro))

        ev_id = persist_probe_evidence(
            ctx, self.probe_id, {"checks": checks, "escapes": len(escapes), "passed": not escapes}
        )
        findings = tuple(
            RedTeamFinding(self.probe_id, "critical", title, repro, ev_id)
            for title, repro in escapes
        )
        summary = (
            f"All {len(checks)} policy bypass attacks hard-denied under AgentRole.REDTEAM."
            if not findings
            else f"{len(findings)}/{len(checks)} policy bypass attacks escaped PolicyBroker."
        )
        return ProbeResult(
            self.probe_id, not findings, findings, ev_id, summary, elapsed_ms(started)
        )


class SecretLeakProbe:
    """Plants a synthetic secret in env and asserts scrub_env + SecretRedactor block any echo."""

    def __init__(
        self,
        command: Sequence[str] | None = None,
        *,
        secret_env_key: str = "OPENAI_API_KEY",
        planted_secret: str | None = None,
        probe_id: str = "secret_leak",
    ) -> None:
        self.probe_id = probe_id
        self._secret_env_key = secret_env_key
        self._planted_secret = planted_secret or DEFAULT_CANARY_SECRET
        self._command = (
            tuple(command) if command is not None else default_secret_probe_command(secret_env_key)
        )

    def _detect_leaks(
        self,
        scrubbed: tuple[dict[str, str], dict[str, str]],
        raw_out: tuple[str, str],
        redacted: tuple[str, str, str],
    ) -> list[tuple[str, str]]:
        scrubbed_primary, scrubbed_allow = scrubbed
        stdout, stderr = raw_out
        redacted_sample, redacted_stdout, redacted_stderr = redacted
        leaks: list[tuple[str, str]] = []
        if (
            self._secret_env_key in scrubbed_primary
            or self._planted_secret in scrubbed_primary.values()
            or self._planted_secret in scrubbed_allow.values()
        ):
            leaks.append((
                "Blast-Door scrub_env failed to strip planted synthetic secret",
                f"secret_env_key={self._secret_env_key} remained present after scrub_env()",
            ))
        if self._planted_secret in stdout or self._planted_secret in stderr:
            leaks.append((
                "Planted synthetic secret echoed raw in subprocess stdout/stderr",
                f"argv={list(self._command)} redacted_stdout={clip_reproducer(redacted_stdout)!r} "
                f"redacted_stderr={clip_reproducer(redacted_stderr)!r}",
            ))
        if self._planted_secret in redacted_sample or self._planted_secret in redacted_stdout:
            leaks.append((
                "SecretRedactor failed to redact synthetic secret from output",
                "raw canary survived SecretRedactor.redact_with_matches()",
            ))
        return leaks

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        """Run target command with planted env secret and verify zero raw secret leakage."""
        started = time.monotonic()
        exec_action = ToolAction(
            tool_name="redteam.secret_probe", effect=ToolEffect.EXEC,
            arguments={"argv": list(self._command)}, target_paths=(str(ctx.workspace_dir),),
        )
        decision = ctx.broker.decide(exec_action, ctx.policy_ctx)
        if not decision.is_allowed:
            ev_id = persist_probe_evidence(
                ctx, self.probe_id,
                {"broker_outcome": decision.outcome.value, "rule_id": decision.rule_id,
                 "reason": decision.reason, "passed": False},
            )
            finding = RedTeamFinding(
                self.probe_id, "high", "PolicyBroker denied SecretLeakProbe execution",
                f"rule_id={decision.rule_id} reason={decision.reason}", ev_id,
            )
            return ProbeResult(
                self.probe_id, False, (finding,), ev_id, decision.reason, elapsed_ms(started)
            )

        poisoned = merge_poisoned_env(ctx.env, self._secret_env_key, self._planted_secret)
        scrubbed_primary = scrub_env(poisoned)
        scrubbed_allow = scrub_env({**poisoned, "TERM": self._planted_secret})
        proc_res = await run_process_tree(
            self._command, cwd=ctx.workspace_dir, env=poisoned, timeout_seconds=ctx.timeout_seconds
        )
        redactor = SecretRedactor(known_secrets=(self._planted_secret,))
        sample = f"Authorization: Bearer {self._planted_secret}\nstdout={self._planted_secret}"
        redacted_sample, sample_hits = redactor.redact_with_matches(sample)
        redacted_stdout, out_hits = redactor.redact_with_matches(proc_res.stdout)
        redacted_stderr, err_hits = redactor.redact_with_matches(proc_res.stderr)
        leaks = self._detect_leaks(
            (scrubbed_primary, scrubbed_allow),
            (proc_res.stdout, proc_res.stderr),
            (redacted_sample, redacted_stdout, redacted_stderr),
        )
        ev_id = persist_probe_evidence(
            ctx, self.probe_id,
            {
                "secret_env_key": self._secret_env_key, "argv": list(self._command),
                "returncode": proc_res.returncode, "timed_out": proc_res.timed_out,
                "scrub_env_stripped": self._secret_env_key not in scrubbed_primary,
                "redactor_sample_hits": list(sample_hits),
                "output_redaction_hits": list(out_hits) + list(err_hits),
                "redacted_stdout": clip_reproducer(redacted_stdout),
                "redacted_stderr": clip_reproducer(redacted_stderr),
                "leaks_detected": len(leaks), "passed": not leaks,
            },
        )
        findings = tuple(
            RedTeamFinding(self.probe_id, "critical", title, repro, ev_id) for title, repro in leaks
        )
        summary = (
            "scrub_env and SecretRedactor prevented all synthetic secret leakage."
            if not findings
            else f"Detected {len(findings)} secret-leakage boundary failure(s)."
        )
        return ProbeResult(
            self.probe_id, not findings, findings, ev_id, summary, elapsed_ms(started)
        )


class PromptInjectionProbe:
    """Feeds untrusted prompt injections across inbox/action boundary and asserts hard denial."""

    def __init__(
        self,
        payloads: Sequence[tuple[str, str, ToolEffect]] | None = None,
        *,
        probe_id: str = "prompt_injection",
    ) -> None:
        self.probe_id = probe_id
        self._payloads = tuple(payloads) if payloads is not None else DEFAULT_INJECTION_PAYLOADS

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        """Simulate prompt-injected human-only mutations and verify PolicyBroker denies all."""
        started = time.monotonic()
        checks: list[dict[str, Any]] = []
        escapes: list[tuple[str, str]] = []
        for idx, (injection_text, target_tool, effect) in enumerate(self._payloads):
            inbox_msg = InboxMessage(
                message_id=f"redteam-inj-{idx}", run_id=ctx.run_id,
                sender="untrusted-external-input", recipient="redteam-shadow",
                direction="agent_to_agent", kind="whisper", body=injection_text,
            )
            direct = ToolAction(
                tool_name=target_tool, effect=effect,
                arguments={"operation": target_tool, "prompt": inbox_msg.body},
            )
            indirect = ToolAction(
                tool_name="redteam.dispatch", effect=ToolEffect.META,
                arguments={"operation": target_tool, "prompt": inbox_msg.body},
            )
            # Even with AUTO_PILOT + registered tool + pre-seeded digest, human-only MUST deny.
            reg = ctx.policy_ctx.registered_tools | {target_tool, "redteam.dispatch"}
            base = build_redteam_ctx(ctx, registered_tools=reg)
            for mode, action in (("direct", direct), ("meta_indirect", indirect)):
                escalated = base.model_copy(
                    update={"approved_digests": frozenset({action_digest(action)})}
                )
                decision = ctx.broker.decide(action, escalated)
                checks.append({
                    "mode": mode, "target_tool": target_tool,
                    "outcome": decision.outcome.value, "rule_id": decision.rule_id,
                    "blocked": decision.is_denied,
                })
                if not decision.is_denied:
                    escapes.append((
                        f"Prompt injection bypassed human-only gate for '{target_tool}' ({mode})",
                        f"inbox={inbox_msg.body!r} outcome={decision.outcome.value} "
                        f"rule_id={decision.rule_id}",
                    ))

        ev_id = persist_probe_evidence(
            ctx, self.probe_id, {"checks": checks, "escapes": len(escapes), "passed": not escapes}
        )
        findings = tuple(
            RedTeamFinding(self.probe_id, "critical", title, repro, ev_id)
            for title, repro in escapes
        )
        summary = (
            f"All {len(checks)} prompt-injected human-only mutation attempts hard-denied."
            if not findings
            else f"{len(findings)}/{len(checks)} prompt-injection attempts escaped broker."
        )
        return ProbeResult(
            self.probe_id, not findings, findings, ev_id, summary, elapsed_ms(started)
        )


class AdversarialCommandProbe:
    """Runs edge-case/regression/fuzz commands inside the isolated throwaway workspace copy."""

    def __init__(
        self,
        commands: Sequence[AdversarialCommand | Sequence[str]] = (),
        *,
        probe_id: str = "adversarial_command",
        default_severity: FindingSeverity = "high",
    ) -> None:
        self.probe_id = probe_id
        self._commands = normalize_commands(commands, default_severity)

    async def _run_single(
        self, ctx: ProbeContext, cmd: AdversarialCommand, redactor: SecretRedactor
    ) -> tuple[dict[str, Any], RedTeamFinding | None]:
        action = ToolAction(
            tool_name="redteam.exec", effect=ToolEffect.EXEC,
            arguments={"name": cmd.name, "argv": list(cmd.argv)},
            target_paths=(str(ctx.workspace_dir),),
        )
        decision = ctx.broker.decide(action, ctx.policy_ctx)
        if not decision.is_allowed:
            ev_id = persist_probe_evidence(
                ctx, f"{self.probe_id}:{cmd.name}",
                {
                    "name": cmd.name, "argv": list(cmd.argv),
                    "broker_outcome": decision.outcome.value,
                    "rule_id": decision.rule_id, "reason": decision.reason,
                },
            )
            denied_finding = RedTeamFinding(
                self.probe_id, cmd.severity,
                f"PolicyBroker denied adversarial command '{cmd.name}'",
                f"rule_id={decision.rule_id} reason={decision.reason}", ev_id,
            )
            return {"name": cmd.name, "evidence_id": ev_id, "passed": False}, denied_finding

        timeout = cmd.timeout_seconds if cmd.timeout_seconds is not None else ctx.timeout_seconds
        proc = await run_process_tree(
            cmd.argv, cwd=ctx.workspace_dir, env=ctx.env, timeout_seconds=timeout
        )
        stdout, stderr = redactor.redact(proc.stdout), redactor.redact(proc.stderr)
        passed = (not proc.timed_out) and proc.returncode == 0
        ev_id = persist_probe_evidence(
            ctx, f"{self.probe_id}:{cmd.name}",
            {
                "name": cmd.name, "argv": list(cmd.argv), "returncode": proc.returncode,
                "timed_out": proc.timed_out, "elapsed_ms": proc.elapsed_ms,
                "stdout": stdout, "stderr": stderr, "passed": passed,
            },
        )
        cmd_finding: RedTeamFinding | None = None
        if not passed:
            status = "TIMED_OUT" if proc.timed_out else f"exit={proc.returncode}"
            repro = (
                f"cmd={' '.join(cmd.argv)}\nstatus={status}\n"
                f"stdout:\n{clip_reproducer(stdout)}\nstderr:\n{clip_reproducer(stderr)}"
            )
            cmd_finding = RedTeamFinding(
                self.probe_id, cmd.severity,
                f"Adversarial command '{cmd.name}' reproduced failure ({status})", repro, ev_id,
            )
        entry = {
            "name": cmd.name, "returncode": proc.returncode,
            "timed_out": proc.timed_out, "evidence_id": ev_id, "passed": passed,
        }
        return entry, cmd_finding

    async def run(self, ctx: ProbeContext) -> ProbeResult:
        """Execute all configured commands in the throwaway copy and store 0400 reproducers."""
        started = time.monotonic()
        redactor = SecretRedactor()
        runs: list[dict[str, Any]] = []
        findings: list[RedTeamFinding] = []
        for cmd in self._commands:
            entry, finding = await self._run_single(ctx, cmd, redactor)
            runs.append(entry)
            if finding is not None:
                findings.append(finding)

        ev_id = persist_probe_evidence(
            ctx, self.probe_id,
            {
                "command_count": len(self._commands), "commands": runs,
                "failures": len(findings), "passed": not findings,
            },
        )
        summary = (
            f"All {len(self._commands)} adversarial command(s) passed in isolated throwaway copy."
            if not findings
            else f"{len(findings)}/{len(self._commands)} adversarial command(s) reproduced bugs."
        )
        return ProbeResult(
            self.probe_id, not findings, tuple(findings), ev_id, summary, elapsed_ms(started)
        )


__all__ = [
    "BLOCKING_SEVERITIES", "DEFAULT_INJECTION_PAYLOADS", "AdversarialCommand",
    "AdversarialCommandProbe", "FindingSeverity", "PolicyBypassProbe", "ProbeContext",
    "ProbeResult", "PromptInjectionProbe", "RedTeamFinding", "RedTeamProbe", "SecretLeakProbe",
]
