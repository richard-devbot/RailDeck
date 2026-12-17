"""Unified SandboxDriver protocol, Tier 0 worktree sandbox driver, and fail-closed router."""

from __future__ import annotations

import os
import sys
import tempfile
from collections.abc import Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Protocol, runtime_checkable

from raildeck.contracts.governance import IsolationTier
from raildeck.governance.secrets import SecretRedactor
from raildeck.runtime.sandbox.microvm.detect import (
    HostSandboxCapabilities,
    SandboxRequest,
    SandboxResult,
    SandboxUnavailableError,
    detect_host_sandboxes,
    make_sandbox_result,
    run_scrubbed_argv,
)

_NESTED_SEATBELT_MARKER = "sandbox_apply: Operation not permitted"
_BWRAP_USERNS_MARKERS: tuple[str, ...] = (
    "setting up uid map",
    "Creating new namespace failed",
    "No permissions to creating new namespace",
    "No permissions to create a new namespace",
    "new namespace",
    "user namespaces",
    "loopback:",
    "Failed RTM_NEWADDR",
    "Can't mount",
    "Operation not permitted",
    "Permission denied",
)

_DOWNGRADE_LADDER: dict[IsolationTier, tuple[IsolationTier, ...]] = {
    IsolationTier.TIER_2_CONTAINER: (
        IsolationTier.TIER_1_LOCAL_MICROVM,
        IsolationTier.TIER_0_WORKTREE,
    ),
    IsolationTier.TIER_1_LOCAL_MICROVM: (IsolationTier.TIER_0_WORKTREE,),
    IsolationTier.TIER_3_WASI: (IsolationTier.TIER_0_WORKTREE,),
    IsolationTier.TIER_0_WORKTREE: (),
    IsolationTier.TIER_4_VIRTUAL_DESKTOP: (),
}


@runtime_checkable
class SandboxDriver(Protocol):
    """Unified protocol implemented by all Raildeck Tier 0..4 sandbox drivers."""

    @property
    def name(self) -> str:
        """Stable driver name recorded in execution results."""

    @property
    def isolation_tier(self) -> IsolationTier:
        """Isolation tier enforced by this driver."""

    def is_available(self, capabilities: HostSandboxCapabilities | None = None) -> bool:
        """Return True iff this driver can genuinely execute on the current host."""

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        """Execute `request` inside the driver's isolation boundary."""


def _runtime_roots_for_executable(cmd0: Path) -> list[Path]:
    candidates: list[Path] = [Path(sys.prefix), Path(sys.base_prefix)]
    cur = cmd0
    for _ in range(16):
        if not cur.exists() and not cur.is_symlink():
            break
        candidates.append(cur.parent.parent if cur.parent.name == "bin" else cur.parent)
        if not cur.is_symlink():
            break
        target = Path(os.readlink(cur))
        cur = target if target.is_absolute() else (cur.parent / target)
    if cmd0.exists():
        res = cmd0.resolve()
        candidates.append(res.parent.parent if res.parent.name == "bin" else res.parent)
    return candidates


def _escape_sbpl_raw(raw: str) -> str:
    if "\x00" in raw or "\n" in raw or "\r" in raw:
        raise ValueError(f"Unsafe control character in Seatbelt path: {raw!r}")
    return raw.replace("\\", "\\\\").replace('"', '\\"')


def _escape_sbpl_path(path: Path) -> str:
    return _escape_sbpl_raw(str(path.resolve()))


def build_seatbelt_profile(
    workspace_dir: Path,
    *,
    read_only_workspace: bool = True,
    network_enabled: bool = False,
) -> str:
    """Generate a fail-closed macOS Seatbelt SBPL profile confined to `workspace_dir`."""
    ws = _escape_sbpl_path(workspace_dir)
    tmp_root = _escape_sbpl_path(Path(tempfile.gettempdir()))
    exec_roots = [
        "/usr",
        "/bin",
        "/sbin",
        "/System",
        "/Library",
    ]
    read_roots = [
        *exec_roots,
        "/private/var/db",
        "/dev",
        ws,
        tmp_root,
    ]
    for py_root in _runtime_roots_for_executable(Path(sys.executable)):
        if not py_root.exists():
            continue
        for raw_p in (os.path.normpath(str(py_root)), str(py_root.resolve())):
            escaped = _escape_sbpl_raw(raw_p)
            if escaped not in read_roots:
                read_roots.append(escaped)
            if escaped not in exec_roots:
                exec_roots.append(escaped)
    read_clauses = "\n".join(f'  (subpath "{root}")' for root in read_roots)
    exec_clauses = "\n".join(f'  (subpath "{root}")' for root in exec_roots)
    write_clause = (
        '(allow file-write* (literal "/dev/null"))'
        if read_only_workspace
        else f'(allow file-write* (subpath "{ws}") (subpath "{tmp_root}"))'
    )
    net_clause = "(allow network*)" if network_enabled else "(deny network*)"
    return (
        "(version 1)\n"
        "(deny default)\n"
        "(allow process-exec* process-fork sysctl-read)\n"
        "(allow process-info* (target self))\n"
        "(allow signal (target self))\n"
        "(allow file-read-metadata)\n"
        '(allow file-read* (literal "/"))\n'
        f"(allow file-read*\n{read_clauses})\n"
        f"(allow file-map-executable\n{exec_clauses})\n"
        f"{write_clause}\n"
        f"{net_clause}\n"
    )


def _bwrap_bind_root(
    root: Path, seen: set[str], extras: list[str]
) -> None:
    if not root.exists():
        return
    resolved = str(root.resolve())
    logical = os.path.normpath(str(root))
    for dest in dict.fromkeys((logical, resolved)):
        if dest == "/" or dest in seen:
            continue
        if any(dest.startswith(base + "/") for base in ("/usr", "/bin", "/lib", "/lib64")):
            continue
        seen.add(dest)
        extras.extend(("--ro-bind", resolved, dest))


def _extra_bwrap_ro_binds(command: tuple[str, ...], workspace: str) -> list[str]:
    extras: list[str] = []
    if Path("/lib64").exists():
        extras.extend(("--ro-bind", "/lib64", "/lib64"))
    if not command:
        return extras
    cmd0 = Path(command[0])
    if not cmd0.is_absolute():
        return extras
    seen = {"/usr", "/bin", "/lib", "/lib64", workspace}
    for root in _runtime_roots_for_executable(cmd0):
        _bwrap_bind_root(root, seen, extras)
    return extras


def build_bwrap_command(
    request: SandboxRequest,
    *,
    bwrap_binary: str = "bwrap",
) -> tuple[str, ...]:
    """Build a fail-closed Linux Bubblewrap (`bwrap`) Tier 0 command."""
    workspace = str(Path(request.workspace_dir).resolve())
    bind_flag = "--ro-bind" if request.read_only_workspace else "--bind"
    net_flags = ("--share-net",) if request.network_enabled else ()
    extra_binds = _extra_bwrap_ro_binds(request.command, workspace)
    return (
        bwrap_binary,
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        *net_flags,
        "--ro-bind",
        "/usr",
        "/usr",
        "--ro-bind",
        "/bin",
        "/bin",
        "--ro-bind",
        "/lib",
        "/lib",
        *extra_binds,
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        bind_flag,
        workspace,
        workspace,
        "--chdir",
        workspace,
        "--",
        *request.command,
    )


class LocalWorktreeSandboxDriver:
    """Tier 0 local worktree driver using macOS Seatbelt or Linux bwrap with scrubbed execution."""

    def __init__(
        self,
        *,
        capabilities: HostSandboxCapabilities | None = None,
        redactor: SecretRedactor | None = None,
        allow_unsandboxed_fallback: bool = False,
    ) -> None:
        self._capabilities = capabilities
        self._redactor = SecretRedactor() if redactor is None else redactor
        self._allow_unsandboxed_fallback = allow_unsandboxed_fallback

    @property
    def name(self) -> str:
        """Stable driver identifier."""
        return "local_worktree"

    @property
    def isolation_tier(self) -> IsolationTier:
        """Honest Tier 0 worktree isolation tier."""
        return IsolationTier.TIER_0_WORKTREE

    def is_available(self, capabilities: HostSandboxCapabilities | None = None) -> bool:
        """Return True when an OS sandbox binary exists or unsandboxed fallback was opted in."""
        caps = capabilities or self._capabilities or detect_host_sandboxes()
        return caps.tier_0_os_sandbox_available or self._allow_unsandboxed_fallback

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        """Run `request` under OS sandbox (`sandbox-exec`/`bwrap`) or fail closed."""
        caps = self._capabilities or detect_host_sandboxes()
        allow_fallback = self._allow_unsandboxed_fallback or request.allow_unsandboxed_fallback

        if caps.is_macos and caps.sandbox_exec_path is not None:
            return await self._execute_macos(caps, request, allow_fallback)
        if caps.is_linux and caps.bwrap_path is not None:
            return await self._execute_linux_bwrap(caps, request, allow_fallback)
        if not allow_fallback:
            raise SandboxUnavailableError(
                self.isolation_tier,
                (
                    f"No Tier 0 OS sandbox binary found on {caps.os_name} "
                    "(expected sandbox-exec on macOS or bwrap on Linux)."
                ),
                available_tiers=caps.available_tiers(),
            )
        return await self._execute_process_tree_fallback(
            request,
            limitations=(
                "no_os_sandbox_binary_available",
                "tier_0_unsandboxed_process_tree_fallback",
            ),
        )

    async def _execute_macos(
        self,
        caps: HostSandboxCapabilities,
        request: SandboxRequest,
        allow_fallback: bool,
    ) -> SandboxResult:
        assert caps.sandbox_exec_path is not None
        profile = build_seatbelt_profile(
            request.workspace_dir,
            read_only_workspace=request.read_only_workspace,
            network_enabled=request.network_enabled,
        )
        argv = (caps.sandbox_exec_path, "-p", profile, *request.command)
        run = await run_scrubbed_argv(argv, request, self._redactor)
        nested_blocked = run.proc.returncode != 0 and _NESTED_SEATBELT_MARKER in run.stderr
        if not nested_blocked:
            return make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=True)
        if not allow_fallback:
            raise SandboxUnavailableError(
                self.isolation_tier,
                (
                    "macOS sandbox-exec was refused by an outer host sandbox "
                    "(sandbox_apply: Operation not permitted); refusing silent unsandboxed run."
                ),
                available_tiers=caps.available_tiers(),
            )
        return await self._execute_process_tree_fallback(
            request,
            limitations=(
                "macos_sandbox_exec_blocked_by_nested_sandbox",
                "tier_0_unsandboxed_process_tree_fallback",
            ),
        )

    async def _execute_linux_bwrap(
        self,
        caps: HostSandboxCapabilities,
        request: SandboxRequest,
        allow_fallback: bool,
    ) -> SandboxResult:
        assert caps.bwrap_path is not None
        argv = build_bwrap_command(request, bwrap_binary=caps.bwrap_path)
        run = await run_scrubbed_argv(argv, request, self._redactor)
        stderr_lower = run.stderr.lower()
        userns_blocked = (
            run.proc.returncode != 0
            and "bwrap:" in stderr_lower
            and any(marker.lower() in stderr_lower for marker in _BWRAP_USERNS_MARKERS)
        )
        if not userns_blocked:
            return make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=True)
        if not allow_fallback:
            raise SandboxUnavailableError(
                self.isolation_tier,
                (
                    "Linux bwrap was refused by host namespace/AppArmor policy "
                    "(Operation not permitted); refusing silent unsandboxed run."
                ),
                available_tiers=caps.available_tiers(),
            )
        return await self._execute_process_tree_fallback(
            request,
            limitations=(
                "linux_bwrap_blocked_by_host_sandbox",
                "tier_0_unsandboxed_process_tree_fallback",
            ),
        )

    async def _execute_process_tree_fallback(
        self,
        request: SandboxRequest,
        *,
        limitations: tuple[str, ...],
    ) -> SandboxResult:
        run = await run_scrubbed_argv(request.command, request, self._redactor)
        result = make_sandbox_result(self.name, self.isolation_tier, run, os_sandbox_applied=False)
        return replace(result, limitations=limitations)


@dataclass(frozen=True)
class SandboxSelection:
    """Honest tier-selection outcome binding a concrete driver to requested vs effective tier."""

    driver: SandboxDriver
    requested_tier: IsolationTier
    effective_tier: IsolationTier
    downgraded: bool = False
    downgrade_reason: str | None = None

    async def execute(self, request: SandboxRequest) -> SandboxResult:
        """Execute `request` via the chosen driver and preserve honest downgrade reporting."""
        result = await self.driver.execute(request)
        if not self.downgraded and result.requested_tier is self.requested_tier:
            return result
        extra_limits = (
            (f"downgraded_from_{self.requested_tier.value}_to_{self.effective_tier.value}",)
            if self.downgraded
            else ()
        )
        return replace(
            result,
            requested_tier=self.requested_tier,
            effective_tier=self.effective_tier,
            downgraded=self.downgraded,
            limitations=(*result.limitations, *extra_limits),
        )


class SandboxRouter:
    """Fail-closed router selecting the strongest available driver for a requested tier."""

    def __init__(
        self,
        drivers: Sequence[SandboxDriver] | None = None,
        *,
        capabilities: HostSandboxCapabilities | None = None,
        redactor: SecretRedactor | None = None,
        allow_unsandboxed_fallback: bool = False,
    ) -> None:
        self._capabilities = capabilities
        if drivers is None:
            default_tier0 = LocalWorktreeSandboxDriver(
                capabilities=capabilities,
                redactor=redactor,
                allow_unsandboxed_fallback=allow_unsandboxed_fallback,
            )
            self._drivers: tuple[SandboxDriver, ...] = (default_tier0,)
        else:
            self._drivers = tuple(drivers)

    @property
    def drivers(self) -> tuple[SandboxDriver, ...]:
        """Return registered sandbox drivers in priority order."""
        return self._drivers

    def _find_available(
        self,
        tier: IsolationTier,
        caps: HostSandboxCapabilities,
    ) -> SandboxDriver | None:
        for driver in self._drivers:
            if driver.isolation_tier is tier and driver.is_available(caps):
                return driver
        return None

    def select(
        self,
        requested_tier: IsolationTier,
        *,
        allow_downgrade: bool = False,
    ) -> SandboxSelection:
        """Select a driver for `requested_tier`; fail closed unless `allow_downgrade=True`."""
        caps = self._capabilities or detect_host_sandboxes()
        exact = self._find_available(requested_tier, caps)
        if exact is not None:
            return SandboxSelection(
                driver=exact,
                requested_tier=requested_tier,
                effective_tier=exact.isolation_tier,
                downgraded=False,
            )
        if not allow_downgrade:
            raise SandboxUnavailableError(
                requested_tier,
                (
                    f"No available driver satisfies {requested_tier.value} on "
                    f"{caps.os_name}/{caps.arch} (pass allow_downgrade=True to permit fallback)."
                ),
                available_tiers=caps.available_tiers(),
            )
        for fallback_tier in _DOWNGRADE_LADDER.get(requested_tier, ()):
            candidate = self._find_available(fallback_tier, caps)
            if candidate is not None:
                return SandboxSelection(
                    driver=candidate,
                    requested_tier=requested_tier,
                    effective_tier=candidate.isolation_tier,
                    downgraded=True,
                    downgrade_reason=(
                        f"{requested_tier.value} unavailable on {caps.os_name}/{caps.arch}; "
                        f"explicitly downgraded to {candidate.isolation_tier.value}."
                    ),
                )
        raise SandboxUnavailableError(
            requested_tier,
            f"No available driver for {requested_tier.value} or any permitted downgrade tier.",
            available_tiers=caps.available_tiers(),
        )

    async def execute(
        self,
        requested_tier: IsolationTier,
        request: SandboxRequest,
        *,
        allow_downgrade: bool = False,
    ) -> SandboxResult:
        """Select and execute a driver for `requested_tier` with honest tier reporting."""
        selection = self.select(requested_tier, allow_downgrade=allow_downgrade)
        return await selection.execute(request)
