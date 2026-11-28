"""Fail-closed Apple Containerization Tier 1 local microVM driver (Layer 4)."""

from __future__ import annotations

import shutil
from dataclasses import dataclass, replace
from pathlib import Path

from raildeck.contracts.governance import IsolationTier
from raildeck.governance.secrets import SecretRedactor
from raildeck.runtime.sandbox.microvm.detect import (
    HostSandboxCapabilities,
    OciMicroVmSpec,
    SandboxRequest,
    SandboxResult,
    SandboxUnavailableError,
    build_oci_microvm_argv,
    detect_host_sandboxes,
    make_sandbox_result,
    run_scrubbed_argv,
)
from raildeck.runtime.validator import validate_immutable_image

_DEFAULT_CPUS = 2
_DEFAULT_MEMORY_MB = 1024
_MIN_MEMORY_MB = 64


@dataclass(frozen=True)
class AppleContainerConfig:
    """Immutable-digest configuration for Apple Containerization (`container` CLI on arm64)."""

    image: str
    container_binary: str = "container"
    container_workdir: str = "/workspace"
    cpus: int = _DEFAULT_CPUS
    memory_mb: int = _DEFAULT_MEMORY_MB
    read_only_workspace: bool = True
    network_enabled: bool = False

    def __post_init__(self) -> None:
        validate_immutable_image(self.image)
        if not self.container_binary.strip():
            raise ValueError("container_binary must not be empty")
        if not self.container_workdir.startswith("/"):
            raise ValueError("container_workdir must be an absolute POSIX path")
        if self.cpus < 1:
            raise ValueError("cpus must be >= 1")
        if self.memory_mb < _MIN_MEMORY_MB:
            raise ValueError(f"memory_mb must be >= {_MIN_MEMORY_MB}")


def build_apple_container_command(
    config: AppleContainerConfig,
    request: SandboxRequest,
) -> tuple[str, ...]:
    """Build a fail-closed `container run` argv enforcing digest pin, network-none, and caps."""
    spec = OciMicroVmSpec(
        binary=config.container_binary,
        pinned_image=validate_immutable_image(config.image),
        workdir=config.container_workdir,
        cpus=config.cpus,
        memory_mb=config.memory_mb,
        read_only_workspace=config.read_only_workspace,
        network_enabled=config.network_enabled,
    )
    return build_oci_microvm_argv(spec, request)


class AppleContainerDriver:
    """Tier 1 local microVM driver backed by macOS Apple Containerization."""

    def __init__(
        self,
        config: AppleContainerConfig,
        *,
        capabilities: HostSandboxCapabilities | None = None,
        redactor: SecretRedactor | None = None,
    ) -> None:
        self._config = config
        self._capabilities = capabilities
        self._redactor = SecretRedactor() if redactor is None else redactor

    @property
    def name(self) -> str:
        """Stable driver identifier."""
        return "apple_container"

    @property
    def isolation_tier(self) -> IsolationTier:
        """Honest Tier 1 local microVM isolation tier."""
        return IsolationTier.TIER_1_LOCAL_MICROVM

    @property
    def config(self) -> AppleContainerConfig:
        """Return immutable Apple Containerization config."""
        return self._config

    def _resolve_binary(self, caps: HostSandboxCapabilities) -> str | None:
        if not (caps.is_macos and caps.is_arm64):
            return None
        if self._config.container_binary == "container":
            return caps.apple_container_path
        custom = Path(self._config.container_binary)
        if custom.is_absolute():
            return str(custom) if custom.is_file() else None
        return shutil.which(self._config.container_binary)

    def _unavailable_reason(self, caps: HostSandboxCapabilities) -> str:
        if not caps.is_macos:
            return f"Apple Containerization requires macOS (detected os={caps.os_name})."
        if not caps.is_arm64:
            return (
                "Apple Containerization requires Apple Silicon arm64 "
                f"(detected arch={caps.arch})."
            )
        return (
            f"Apple Containerization binary '{self._config.container_binary}' "
            "was not found on PATH."
        )

    def is_available(self, capabilities: HostSandboxCapabilities | None = None) -> bool:
        """Return True iff host is macOS arm64 with an executable `container` CLI."""
        caps = capabilities or self._capabilities or detect_host_sandboxes()
        return self._resolve_binary(caps) is not None

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        """Check availability fail-closed and run inside an Apple Containerization microVM."""
        caps = self._capabilities or detect_host_sandboxes()
        resolved = self._resolve_binary(caps)
        if resolved is None:
            raise SandboxUnavailableError(
                self.isolation_tier,
                self._unavailable_reason(caps),
                available_tiers=caps.available_tiers(),
            )
        argv = build_apple_container_command(
            replace(self._config, container_binary=resolved),
            request,
        )
        run = await run_scrubbed_argv(argv, request, self._redactor)
        return make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=True)
