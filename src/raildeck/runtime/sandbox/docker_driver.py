"""Fail-closed Tier 2 Docker container driver implementing `SandboxDriver` (Layer 4)."""

from __future__ import annotations

import shutil
from dataclasses import replace
from pathlib import Path

from raildeck.contracts import IsolationTier
from raildeck.governance import SecretRedactor
from raildeck.runtime.sandbox.microvm.detect import (
    HostSandboxCapabilities,
    SandboxRequest,
    SandboxResult,
    SandboxUnavailableError,
    build_scrubbed_env_flags,
    detect_host_sandboxes,
    make_sandbox_result,
    run_scrubbed_argv,
)
from raildeck.runtime.validator import DockerValidatorConfig, build_docker_command

_DOCKER_DAEMON_UNAVAILABLE_MARKERS: tuple[str, ...] = (
    "cannot connect to the docker daemon",
    "is the docker daemon running",
    "error during connect",
    "failed to connect to the docker api",
    "docker daemon is not running",
)


class DockerSandboxDriver:
    """Fail-closed Tier 2 Docker container driver implementing `SandboxDriver`."""

    def __init__(
        self,
        config: DockerValidatorConfig,
        *,
        capabilities: HostSandboxCapabilities | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._config = config
        self._capabilities = capabilities
        self._redactor = SecretRedactor() if redactor is None else redactor

    @property
    def name(self) -> str:
        """Stable driver identifier recorded in execution results."""
        return "docker_container"

    @property
    def isolation_tier(self) -> IsolationTier:
        """Honest Tier 2 container isolation tier."""
        return IsolationTier.TIER_2_CONTAINER

    @property
    def config(self) -> DockerValidatorConfig:
        """Return immutable Docker container configuration."""
        return self._config

    def _resolve_binary(self, caps: HostSandboxCapabilities) -> str | None:
        if self._config.docker_binary == "docker":
            return caps.docker_path
        custom = Path(self._config.docker_binary)
        if custom.is_absolute():
            return str(custom) if custom.is_file() else None
        return shutil.which(self._config.docker_binary)

    def is_available(self, capabilities: HostSandboxCapabilities | None = None) -> bool:
        """Return True iff the configured Docker CLI binary exists on this host."""
        caps = capabilities or self._capabilities or detect_host_sandboxes()
        return self._resolve_binary(caps) is not None

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        """Execute `request` inside a digest-pinned, networkless, read-only Docker container."""
        caps = self._capabilities or detect_host_sandboxes()
        resolved = self._resolve_binary(caps)
        if resolved is None:
            raise SandboxUnavailableError(
                self.isolation_tier,
                f"Docker binary '{self._config.docker_binary}' was not found on PATH.",
                available_tiers=caps.available_tiers(),
            )
        try:
            effective_cfg = replace(
                self._config,
                workspace_dir=request.workspace_dir,
                docker_binary=resolved,
            )
            base_argv = build_docker_command(effective_cfg, request.command)
        except ValueError as exc:
            raise SandboxUnavailableError(
                self.isolation_tier,
                f"Docker sandbox config rejected: {exc}",
                available_tiers=caps.available_tiers(),
            ) from exc

        env_flags = build_scrubbed_env_flags(request.env)
        if env_flags:
            img_idx = base_argv.index(effective_cfg.image)
            argv: tuple[str, ...] = (*base_argv[:img_idx], *env_flags, *base_argv[img_idx:])
        else:
            argv = base_argv

        try:
            run = await run_scrubbed_argv(argv, request, self._redactor)
        except OSError as exc:
            raise SandboxUnavailableError(
                self.isolation_tier,
                f"Docker execution unavailable: {exc}",
                available_tiers=caps.available_tiers(),
            ) from exc

        stderr_lower = run.stderr.lower()
        if run.proc.returncode != 0 and any(
            marker in stderr_lower for marker in _DOCKER_DAEMON_UNAVAILABLE_MARKERS
        ):
            raise SandboxUnavailableError(
                self.isolation_tier,
                f"Docker daemon unavailable: {run.stderr.strip()}",
                available_tiers=caps.available_tiers(),
            )
        return make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=True)
