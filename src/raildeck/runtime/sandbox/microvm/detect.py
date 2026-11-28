"""Read-only host sandbox capability probe and shared fail-closed execution primitives (Layer 4)."""

from __future__ import annotations

import os
import platform
import shutil
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from raildeck.contracts.governance import IsolationTier
from raildeck.governance.secrets import SecretRedactor, scrub_env
from raildeck.runtime.process_tree import ProcessEnvSpec, ProcessTreeResult, run_process_tree

_DEFAULT_KVM_PATH = Path("/dev/kvm")
_DEFAULT_CPUS = 2
_DEFAULT_MEMORY_MB = 1024
_MIN_MEMORY_MB = 64
_DEFAULT_TIMEOUT_SECONDS = 60.0


class SandboxUnavailableError(RuntimeError):
    """Raised fail-closed when a requested IsolationTier cannot be enforced on this host."""

    def __init__(
        self,
        requested_tier: IsolationTier,
        reason: str,
        *,
        available_tiers: tuple[IsolationTier, ...] = (),
    ) -> None:
        self.requested_tier = requested_tier
        self.reason = reason
        self.available_tiers = available_tiers
        super().__init__(f"Sandbox tier '{requested_tier.value}' unavailable: {reason}")


@dataclass(frozen=True)
class HostProbeOverrides:
    """Optional injection hooks for deterministic capability testing without fake claims."""

    os_name: str | None = None
    arch: str | None = None
    which: Callable[[str], str | None] | None = None
    kvm_path: Path = _DEFAULT_KVM_PATH
    check_access: Callable[[Path, int], bool] | None = None


@dataclass(frozen=True)
class HostSandboxCapabilities:
    """Honest, read-only snapshot of sandbox and microVM runtimes available on this host."""

    os_name: str
    arch: str
    sandbox_exec_path: str | None = None
    bwrap_path: str | None = None
    apple_container_path: str | None = None
    boxlite_path: str | None = None
    krunvm_path: str | None = None
    firecracker_path: str | None = None
    kvm_device_exists: bool = False
    kvm_accessible: bool = False
    docker_path: str | None = None
    wasmtime_path: str | None = None

    @property
    def is_macos(self) -> bool:
        """Return True when running on macOS (Darwin)."""
        return self.os_name.lower() == "darwin"

    @property
    def is_linux(self) -> bool:
        """Return True when running on Linux."""
        return self.os_name.lower() == "linux"

    @property
    def is_arm64(self) -> bool:
        """Return True on Apple Silicon / 64-bit ARM hosts."""
        return self.arch.lower() in {"arm64", "aarch64"}

    @property
    def tier_0_os_sandbox_available(self) -> bool:
        """Return True when a native OS sandbox binary (sandbox-exec or bwrap) is present."""
        return (self.is_macos and self.sandbox_exec_path is not None) or (
            self.is_linux and self.bwrap_path is not None
        )

    @property
    def apple_container_available(self) -> bool:
        """Return True iff macOS arm64 host has Apple Containerization `container` CLI."""
        return self.is_macos and self.is_arm64 and self.apple_container_path is not None

    @property
    def linux_microvm_available(self) -> bool:
        """Return True iff Linux host has R/W /dev/kvm and boxlite, krunvm, or firecracker."""
        has_vmm = any(
            binary is not None
            for binary in (self.boxlite_path, self.krunvm_path, self.firecracker_path)
        )
        return self.is_linux and self.kvm_accessible and has_vmm

    @property
    def tier_1_available(self) -> bool:
        """Return True iff a native local microVM runtime is available on this host."""
        return self.apple_container_available or self.linux_microvm_available

    @property
    def tier_2_available(self) -> bool:
        """Return True iff Docker or Linux Firecracker+KVM is available on this host."""
        fc_ready = self.is_linux and self.kvm_accessible and self.firecracker_path is not None
        return self.docker_path is not None or fc_ready

    @property
    def tier_3_available(self) -> bool:
        """Return True iff Wasmtime is installed for WASI sandboxing."""
        return self.wasmtime_path is not None

    def available_tiers(self) -> tuple[IsolationTier, ...]:
        """Return all isolation tiers genuinely supported by this host's current binaries."""
        tiers: list[IsolationTier] = []
        if self.tier_0_os_sandbox_available:
            tiers.append(IsolationTier.TIER_0_WORKTREE)
        if self.tier_1_available:
            tiers.append(IsolationTier.TIER_1_LOCAL_MICROVM)
        if self.tier_2_available:
            tiers.append(IsolationTier.TIER_2_CONTAINER)
        if self.tier_3_available:
            tiers.append(IsolationTier.TIER_3_WASI)
        return tuple(tiers)

    def to_dict(self) -> dict[str, object]:
        """Return a JSON-serializable capability report for doctor and attestations."""
        return {
            "os_name": self.os_name,
            "arch": self.arch,
            "sandbox_exec_path": self.sandbox_exec_path,
            "bwrap_path": self.bwrap_path,
            "apple_container_path": self.apple_container_path,
            "boxlite_path": self.boxlite_path,
            "krunvm_path": self.krunvm_path,
            "firecracker_path": self.firecracker_path,
            "kvm_device_exists": self.kvm_device_exists,
            "kvm_accessible": self.kvm_accessible,
            "docker_path": self.docker_path,
            "wasmtime_path": self.wasmtime_path,
            "available_tiers": [tier.value for tier in self.available_tiers()],
        }


def _default_check_access(path: Path, mode: int) -> bool:
    return os.access(path, mode)


def detect_host_sandboxes(
    overrides: HostProbeOverrides | None = None,
) -> HostSandboxCapabilities:
    """Probe real host binaries and /dev/kvm (read-only, zero network, <50 ms)."""
    opts = HostProbeOverrides() if overrides is None else overrides
    os_name = platform.system() if opts.os_name is None else opts.os_name
    arch = platform.machine() if opts.arch is None else opts.arch
    which = shutil.which if opts.which is None else opts.which
    check_access = _default_check_access if opts.check_access is None else opts.check_access

    is_macos = os_name.lower() == "darwin"
    is_linux = os_name.lower() == "linux"
    is_arm64 = arch.lower() in {"arm64", "aarch64"}

    kvm_exists = is_linux and opts.kvm_path.exists()
    kvm_rw = kvm_exists and check_access(opts.kvm_path, os.R_OK | os.W_OK)

    return HostSandboxCapabilities(
        os_name=os_name,
        arch=arch,
        sandbox_exec_path=which("sandbox-exec") if is_macos else None,
        bwrap_path=which("bwrap") if is_linux else None,
        apple_container_path=which("container") if (is_macos and is_arm64) else None,
        boxlite_path=which("boxlite") if is_linux else None,
        krunvm_path=which("krunvm") if is_linux else None,
        firecracker_path=which("firecracker") if is_linux else None,
        kvm_device_exists=kvm_exists,
        kvm_accessible=kvm_rw,
        docker_path=which("docker"),
        wasmtime_path=which("wasmtime"),
    )


@dataclass(frozen=True)
class SandboxRequest:
    """Command and isolation parameters submitted to a SandboxDriver."""

    command: tuple[str, ...]
    workspace_dir: Path
    timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS
    env: Mapping[str, str] | ProcessEnvSpec | None = None
    read_only_workspace: bool = True
    network_enabled: bool = False
    cpus: int = _DEFAULT_CPUS
    memory_mb: int = _DEFAULT_MEMORY_MB
    allow_unsandboxed_fallback: bool = False

    def __post_init__(self) -> None:
        if not self.command:
            raise ValueError("SandboxRequest.command must not be empty")
        if self.timeout_seconds <= 0:
            raise ValueError("SandboxRequest.timeout_seconds must be > 0")
        if self.cpus < 1:
            raise ValueError("SandboxRequest.cpus must be >= 1")
        if self.memory_mb < _MIN_MEMORY_MB:
            raise ValueError(f"SandboxRequest.memory_mb must be >= {_MIN_MEMORY_MB}")


@dataclass(frozen=True)
class SandboxResult:
    """Honest execution result reporting exact requested vs effective isolation tier."""

    driver_name: str
    requested_tier: IsolationTier
    effective_tier: IsolationTier
    argv: tuple[str, ...]
    stdout: str
    stderr: str
    returncode: int | None
    timed_out: bool
    elapsed_ms: int
    downgraded: bool = False
    os_sandbox_applied: bool = False
    redacted_fields: tuple[str, ...] = ()
    limitations: tuple[str, ...] = ()


def build_scrubbed_env_flags(
    env: Mapping[str, str] | ProcessEnvSpec | None,
) -> tuple[str, ...]:
    """Convert explicitly supplied env vars into `-e KEY=VALUE` flags after secret scrubbing."""
    if env is None:
        return ()
    if isinstance(env, ProcessEnvSpec):
        cleaned = scrub_env(env.env, allowlist=env.allowlist)
    else:
        cleaned = scrub_env(env)
    flags: list[str] = []
    for key in sorted(cleaned):
        flags.extend(("-e", f"{key}={cleaned[key]}"))
    return tuple(flags)


@dataclass(frozen=True)
class ScrubbedProcessRun:
    """Redacted output bundle returned by `run_scrubbed_argv`."""

    proc: ProcessTreeResult
    stdout: str
    stderr: str
    redacted_fields: tuple[str, ...]


@dataclass(frozen=True)
class OciMicroVmSpec:
    """Shared fail-closed OCI microVM runtime arguments for Apple Container and Boxlite/krunvm."""

    binary: str
    pinned_image: str
    workdir: str
    cpus: int
    memory_mb: int
    read_only_workspace: bool
    network_enabled: bool


def build_oci_microvm_argv(
    spec: OciMicroVmSpec,
    request: SandboxRequest,
) -> tuple[str, ...]:
    """Build a fail-closed `<binary> run --rm` command enforcing monotonic caps and network=none."""
    workspace = str(Path(request.workspace_dir).resolve())
    cpus = min(spec.cpus, request.cpus)
    memory_mb = min(spec.memory_mb, request.memory_mb)
    read_only = spec.read_only_workspace or request.read_only_workspace
    network_enabled = spec.network_enabled and request.network_enabled
    mount_mode = "ro" if read_only else "rw"

    argv: list[str] = [
        spec.binary,
        "run",
        "--rm",
        "--cpus",
        str(cpus),
        "--memory",
        f"{memory_mb}M",
    ]
    if not network_enabled:
        argv.extend(("--network", "none"))
    argv.extend(
        (
            "--volume",
            f"{workspace}:{spec.workdir}:{mount_mode}",
            "--workdir",
            spec.workdir,
            *build_scrubbed_env_flags(request.env),
            spec.pinned_image,
            *request.command,
        )
    )
    return tuple(argv)


def make_sandbox_result(
    driver_name: str,
    tier: IsolationTier,
    run: ScrubbedProcessRun,
    *,
    os_sandbox_applied: bool = True,
) -> SandboxResult:
    """Assemble an honest `SandboxResult` from a completed `ScrubbedProcessRun`."""
    return SandboxResult(
        driver_name=driver_name,
        requested_tier=tier,
        effective_tier=tier,
        argv=run.proc.argv,
        stdout=run.stdout,
        stderr=run.stderr,
        returncode=run.proc.returncode,
        timed_out=run.proc.timed_out,
        elapsed_ms=run.proc.elapsed_ms,
        downgraded=False,
        os_sandbox_applied=os_sandbox_applied,
        redacted_fields=run.redacted_fields,
    )


async def run_scrubbed_argv(
    argv: Sequence[str],
    request: SandboxRequest,
    redactor: SecretRedactor | None = None,
) -> ScrubbedProcessRun:
    """Execute `argv` via `run_process_tree` with scrubbed env and SecretRedactor output."""
    active_redactor = SecretRedactor() if redactor is None else redactor
    proc = await run_process_tree(
        argv,
        cwd=request.workspace_dir,
        env=request.env,
        timeout_seconds=request.timeout_seconds,
    )
    red_out, out_hits = active_redactor.redact_with_matches(proc.stdout)
    red_err, err_hits = active_redactor.redact_with_matches(proc.stderr)
    return ScrubbedProcessRun(
        proc=proc,
        stdout=red_out,
        stderr=red_err,
        redacted_fields=tuple(dict.fromkeys((*out_hits, *err_hits))),
    )
