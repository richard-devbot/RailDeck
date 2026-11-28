"""Fail-closed Linux microVM driver supporting Boxlite, krunvm, and Firecracker (Layer 4)."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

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
_VALID_TIERS = frozenset({IsolationTier.TIER_1_LOCAL_MICROVM, IsolationTier.TIER_2_CONTAINER})


class LinuxVmBackend(StrEnum):
    """Supported Linux KVM microVM hypervisor backends."""

    BOXLITE = "boxlite"
    KRUNVM = "krunvm"
    FIRECRACKER = "firecracker"


@dataclass(frozen=True)
class LinuxMicroVmConfig:
    """Fail-closed configuration for Linux microVM execution (Tier 1 or Tier 2)."""

    backend: LinuxVmBackend = LinuxVmBackend.BOXLITE
    image: str | None = None
    kernel_image_path: Path | None = None
    rootfs_image_path: Path | None = None
    tier: IsolationTier = IsolationTier.TIER_1_LOCAL_MICROVM
    container_workdir: str = "/workspace"
    cpus: int = _DEFAULT_CPUS
    memory_mb: int = _DEFAULT_MEMORY_MB
    read_only_rootfs: bool = True
    network_enabled: bool = False

    def __post_init__(self) -> None:
        if self.tier not in _VALID_TIERS:
            raise ValueError(
                f"LinuxMicroVmConfig.tier must be TIER_1_LOCAL_MICROVM or TIER_2_CONTAINER, "
                f"got {self.tier.value!r}"
            )
        if not self.container_workdir.startswith("/"):
            raise ValueError("container_workdir must be an absolute POSIX path")
        if self.cpus < 1:
            raise ValueError("cpus must be >= 1")
        if self.memory_mb < _MIN_MEMORY_MB:
            raise ValueError(f"memory_mb must be >= {_MIN_MEMORY_MB}")
        if self.image is not None:
            validate_immutable_image(self.image)
        if self.backend in {LinuxVmBackend.BOXLITE, LinuxVmBackend.KRUNVM} and self.image is None:
            raise ValueError(f"Backend '{self.backend.value}' requires an immutable @sha256: image")


def build_firecracker_config(
    config: LinuxMicroVmConfig,
    request: SandboxRequest,
) -> dict[str, Any]:
    """Generate a fail-closed Firecracker VM config dict (RO rootfs, no network by default)."""
    if config.kernel_image_path is None or config.rootfs_image_path is None:
        raise ValueError("Firecracker requires both kernel_image_path and rootfs_image_path")
    vcpu_count = min(config.cpus, request.cpus)
    mem_size_mib = min(config.memory_mb, request.memory_mb)
    is_read_only = config.read_only_rootfs or request.read_only_workspace
    network_enabled = config.network_enabled and request.network_enabled

    payload: dict[str, Any] = {
        "boot-source": {
            "kernel_image_path": str(config.kernel_image_path),
            "boot_args": "console=ttyS0 reboot=k panic=1 pci=off",
        },
        "drives": [
            {
                "drive_id": "rootfs",
                "path_on_host": str(config.rootfs_image_path),
                "is_root_device": True,
                "is_read_only": is_read_only,
            }
        ],
        "machine-config": {
            "vcpu_count": vcpu_count,
            "mem_size_mib": mem_size_mib,
            "smt": False,
        },
        "network-interfaces": [],
    }
    if network_enabled:
        # shortcut: explicit tap device wiring deferred until cloud host network pool exists.
        payload["network-interfaces"] = []
    return payload


def build_linux_vm_command(
    config: LinuxMicroVmConfig,
    request: SandboxRequest,
    *,
    config_file: Path | None = None,
) -> tuple[str, ...]:
    """Build a fail-closed Linux microVM CLI command for boxlite, krunvm, or firecracker."""
    if config.backend is LinuxVmBackend.FIRECRACKER:
        if config_file is None:
            raise ValueError("Firecracker command requires a materialized config_file path")
        return ("firecracker", "--no-api", "--config-file", str(config_file))

    if config.image is None:
        raise ValueError(f"Backend '{config.backend.value}' requires an immutable @sha256: image")
    spec = OciMicroVmSpec(
        binary=config.backend.value,
        pinned_image=validate_immutable_image(config.image),
        workdir=config.container_workdir,
        cpus=config.cpus,
        memory_mb=config.memory_mb,
        read_only_workspace=config.read_only_rootfs,
        network_enabled=config.network_enabled,
    )
    return build_oci_microvm_argv(spec, request)


class LinuxMicroVmDriver:
    """Fail-closed Linux microVM driver for Boxlite, krunvm, and Firecracker with /dev/kvm."""

    def __init__(
        self,
        config: LinuxMicroVmConfig,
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
        return f"linux_{self._config.backend.value}"

    @property
    def isolation_tier(self) -> IsolationTier:
        """Honest Tier 1 or Tier 2 microVM isolation tier."""
        return self._config.tier

    @property
    def config(self) -> LinuxMicroVmConfig:
        """Return immutable Linux microVM config."""
        return self._config

    def _backend_binary(self, caps: HostSandboxCapabilities) -> str | None:
        if self._config.backend is LinuxVmBackend.BOXLITE:
            return caps.boxlite_path
        if self._config.backend is LinuxVmBackend.KRUNVM:
            return caps.krunvm_path
        return caps.firecracker_path

    def _availability_error(self, caps: HostSandboxCapabilities) -> str | None:
        if not caps.is_linux:
            return f"Linux microVM driver requires Linux (detected os={caps.os_name})."
        if not caps.kvm_device_exists:
            return "Hardware virtualization device /dev/kvm does not exist on this host."
        if not caps.kvm_accessible:
            return "Current user lacks read/write access to /dev/kvm."
        if self._backend_binary(caps) is None:
            return f"Linux microVM binary '{self._config.backend.value}' was not found on PATH."
        return None

    def is_available(self, capabilities: HostSandboxCapabilities | None = None) -> bool:
        """Return True iff Linux host has R/W /dev/kvm and the selected hypervisor binary."""
        caps = capabilities or self._capabilities or detect_host_sandboxes()
        return self._availability_error(caps) is None

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        """Verify Linux KVM + hypervisor availability fail-closed and execute."""
        caps = self._capabilities or detect_host_sandboxes()
        err = self._availability_error(caps)
        if err is not None:
            raise SandboxUnavailableError(
                self.isolation_tier,
                err,
                available_tiers=caps.available_tiers(),
            )
        binary = self._backend_binary(caps)
        assert binary is not None

        if self._config.backend is LinuxVmBackend.FIRECRACKER:
            return await self._execute_firecracker(binary, request)

        argv = build_linux_vm_command(self._config, request)
        run = await run_scrubbed_argv((binary, *argv[1:]), request, self._redactor)
        return make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=True)

    async def _execute_firecracker(
        self,
        binary: str,
        request: SandboxRequest,
    ) -> SandboxResult:
        fc_cfg = build_firecracker_config(self._config, request)
        with tempfile.TemporaryDirectory(prefix="rdk-fc-") as tmp_dir:
            cfg_path = Path(tmp_dir) / "vm_config.json"
            cfg_path.write_text(json.dumps(fc_cfg, indent=2, sort_keys=True), encoding="utf-8")
            argv = build_linux_vm_command(self._config, request, config_file=cfg_path)
            run = await run_scrubbed_argv((binary, *argv[1:]), request, self._redactor)
        return make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=True)
