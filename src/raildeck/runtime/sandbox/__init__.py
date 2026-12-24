"""Raildeck Layer 4 pluggable execution sandboxes (Tier 0 worktree + Tier 1-2 microVMs)."""

from raildeck.runtime.sandbox import microvm
from raildeck.runtime.sandbox.docker_driver import DockerSandboxDriver
from raildeck.runtime.sandbox.execution import (
    SandboxExecutionPolicy,
    SandboxExecutionSpec,
    SandboxValidatorBackend,
    SandboxWiringConfig,
    StageSandboxValidatorBackend,
    build_sandbox_router,
    build_sandbox_validator_backend,
    run_in_sandbox,
)
from raildeck.runtime.sandbox.microvm.apple import AppleContainerConfig, AppleContainerDriver
from raildeck.runtime.sandbox.microvm.detect import (
    HostProbeOverrides,
    HostSandboxCapabilities,
    SandboxRequest,
    SandboxResult,
    SandboxUnavailableError,
    detect_host_sandboxes,
)
from raildeck.runtime.sandbox.microvm.driver import (
    LocalWorktreeSandboxDriver,
    SandboxDriver,
    SandboxRouter,
    SandboxSelection,
)
from raildeck.runtime.sandbox.microvm.linux_vm import (
    LinuxMicroVmConfig,
    LinuxMicroVmDriver,
    LinuxVmBackend,
)

__all__ = [
    "AppleContainerConfig",
    "AppleContainerDriver",
    "DockerSandboxDriver",
    "HostProbeOverrides",
    "HostSandboxCapabilities",
    "LinuxMicroVmConfig",
    "LinuxMicroVmDriver",
    "LinuxVmBackend",
    "LocalWorktreeSandboxDriver",
    "SandboxDriver",
    "SandboxExecutionPolicy",
    "SandboxExecutionSpec",
    "SandboxRequest",
    "SandboxResult",
    "SandboxRouter",
    "SandboxSelection",
    "SandboxUnavailableError",
    "SandboxValidatorBackend",
    "SandboxWiringConfig",
    "StageSandboxValidatorBackend",
    "build_sandbox_router",
    "build_sandbox_validator_backend",
    "detect_host_sandboxes",
    "microvm",
    "run_in_sandbox",
]
