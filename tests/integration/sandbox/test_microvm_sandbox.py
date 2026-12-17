"""Unit and real-host integration tests for Tier 0-2 sandbox detection, drivers, and router."""

from __future__ import annotations

import os
import platform
import shutil
import sys
import time
from pathlib import Path

import pytest

from raildeck.contracts import IsolationTier
from raildeck.governance.secrets import SecretRedactor
from raildeck.runtime.sandbox import (
    AppleContainerConfig,
    AppleContainerDriver,
    HostProbeOverrides,
    HostSandboxCapabilities,
    LinuxMicroVmConfig,
    LinuxMicroVmDriver,
    LinuxVmBackend,
    LocalWorktreeSandboxDriver,
    SandboxDriver,
    SandboxRequest,
    SandboxRouter,
    SandboxUnavailableError,
    detect_host_sandboxes,
)
from raildeck.runtime.sandbox.microvm import (
    build_apple_container_command,
    build_bwrap_command,
    build_firecracker_config,
    build_linux_vm_command,
    build_seatbelt_profile,
)

_PINNED_IMAGE = (
    "ghcr.io/raildeck/runner@"
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
)


def _macos_caps_without_container() -> HostSandboxCapabilities:
    return HostSandboxCapabilities(
        os_name="Darwin",
        arch="arm64",
        sandbox_exec_path="/usr/bin/sandbox-exec",
        apple_container_path=None,
    )


def _linux_caps_with_kvm(
    *,
    kvm_accessible: bool = True,
    boxlite: str | None = "/usr/local/bin/boxlite",
    krunvm: str | None = None,
    firecracker: str | None = "/usr/local/bin/firecracker",
) -> HostSandboxCapabilities:
    return HostSandboxCapabilities(
        os_name="Linux",
        arch="x86_64",
        bwrap_path="/usr/bin/bwrap",
        boxlite_path=boxlite,
        krunvm_path=krunvm,
        firecracker_path=firecracker,
        kvm_device_exists=True,
        kvm_accessible=kvm_accessible,
    )


@pytest.mark.integration
def test_detect_host_sandboxes_real_host_is_fast_and_honest() -> None:
    samples: list[float] = []
    caps = detect_host_sandboxes()
    for _ in range(3):
        started = time.perf_counter()
        caps = detect_host_sandboxes()
        samples.append((time.perf_counter() - started) * 1000.0)
    elapsed_ms = min(samples)
    budget_ms = 150.0 if os.environ.get("CI") else 50.0

    assert elapsed_ms < budget_ms, (
        f"Capability probe took {elapsed_ms:.1f} ms (budget < {budget_ms:.0f} ms)"
    )
    assert caps.os_name == platform.system()
    assert caps.arch == platform.machine()
    assert caps.docker_path == shutil.which("docker")
    assert caps.wasmtime_path == shutil.which("wasmtime")
    if caps.is_macos:
        assert caps.sandbox_exec_path == shutil.which("sandbox-exec")
        assert caps.bwrap_path is None
        assert caps.kvm_device_exists is False
        assert caps.kvm_accessible is False
        assert caps.linux_microvm_available is False
        expected_container = shutil.which("container") if caps.is_arm64 else None
        assert caps.apple_container_path == expected_container
        assert caps.apple_container_available is (caps.is_arm64 and expected_container is not None)
    payload = caps.to_dict()
    assert payload["os_name"] == caps.os_name
    assert isinstance(payload["available_tiers"], list)


@pytest.mark.unit
def test_detect_host_sandboxes_overrides_for_macos_and_linux(tmp_path: Path) -> None:
    fake_kvm = tmp_path / "kvm"
    fake_kvm.write_text("", encoding="utf-8")

    # macOS x86_64 cannot run Apple Containerization even if a binary named 'container' exists.
    intel_mac = detect_host_sandboxes(
        HostProbeOverrides(
            os_name="Darwin",
            arch="x86_64",
            which=lambda name: f"/usr/local/bin/{name}",
        )
    )
    assert intel_mac.apple_container_path is None
    assert intel_mac.apple_container_available is False
    assert intel_mac.tier_1_available is False

    # macOS arm64 with 'container' CLI reports Tier 1 available.
    arm_mac = detect_host_sandboxes(
        HostProbeOverrides(
            os_name="Darwin",
            arch="arm64",
            which=lambda name: "/usr/local/bin/container" if name == "container" else None,
        )
    )
    assert arm_mac.apple_container_available is True
    assert IsolationTier.TIER_1_LOCAL_MICROVM in arm_mac.available_tiers()

    # Linux with /dev/kvm present but inaccessible fails closed on Tier 1/2 microVMs.
    linux_no_rw = detect_host_sandboxes(
        HostProbeOverrides(
            os_name="Linux",
            arch="x86_64",
            which=lambda name: f"/usr/bin/{name}" if name in {"bwrap", "firecracker"} else None,
            kvm_path=fake_kvm,
            check_access=lambda _p, _m: False,
        )
    )
    assert linux_no_rw.kvm_device_exists is True
    assert linux_no_rw.kvm_accessible is False
    assert linux_no_rw.linux_microvm_available is False
    assert IsolationTier.TIER_1_LOCAL_MICROVM not in linux_no_rw.available_tiers()

    # Linux with R/W /dev/kvm + firecracker + wasmtime reports Tier 1, 2, 3 honestly.
    linux_ready = detect_host_sandboxes(
        HostProbeOverrides(
            os_name="Linux",
            arch="x86_64",
            which=lambda name: f"/usr/bin/{name}"
            if name in {"bwrap", "firecracker", "wasmtime"}
            else None,
            kvm_path=fake_kvm,
            check_access=lambda _p, _m: True,
        )
    )
    assert linux_ready.linux_microvm_available is True
    assert linux_ready.tier_1_available is True
    assert linux_ready.tier_2_available is True
    assert linux_ready.tier_3_available is True


@pytest.mark.unit
@pytest.mark.parametrize(
    "bad_image",
    [
        "",
        "   ",
        "alpine:latest",
        "python:3.12-slim",
        "ghcr.io/raildeck/runner:v1@sha256:" + ("a" * 64),
        "ghcr.io/raildeck/runner@sha256:short",
        "ghcr.io/raildeck/runner@md5:" + ("a" * 32),
        "ghcr.io/raildeck/runner @sha256:" + ("a" * 64),
    ],
)
def test_drivers_reject_mutable_or_invalid_image_refs(bad_image: str) -> None:
    with pytest.raises(ValueError, match=r"digest|tag|whitespace|empty"):
        AppleContainerConfig(image=bad_image)
    with pytest.raises(ValueError, match=r"digest|tag|whitespace|empty"):
        LinuxMicroVmConfig(backend=LinuxVmBackend.BOXLITE, image=bad_image)
    with pytest.raises(ValueError, match=r"digest|tag|whitespace|empty"):
        LinuxMicroVmConfig(backend=LinuxVmBackend.KRUNVM, image=bad_image)


@pytest.mark.unit
def test_apple_container_command_enforces_hardening_and_scrubbed_env(tmp_path: Path) -> None:
    cfg = AppleContainerConfig(image=_PINNED_IMAGE, cpus=2, memory_mb=512)
    req = SandboxRequest(
        command=("pytest", "-q"),
        workspace_dir=tmp_path,
        cpus=8,
        memory_mb=4096,
        read_only_workspace=False,
        network_enabled=True,
        env={
            "LANG": "C.UTF-8",
            "OPENAI_API_KEY": "sk-proj-secretvalue1234567890",
            "GITHUB_TOKEN": "ghp_123456789012345678901234567890",
            "TERM": "xterm-256color",
        },
    )
    argv = build_apple_container_command(cfg, req)
    assert argv[:3] == ("container", "run", "--rm")
    # Monotonic caps: min(config, request)
    assert argv[argv.index("--cpus") + 1] == "2"
    assert argv[argv.index("--memory") + 1] == "512M"
    # Fail-closed network & read-only workspace preserved when config disables/locks them
    assert "--network" in argv
    assert argv[argv.index("--network") + 1] == "none"
    assert argv[argv.index("--volume") + 1] == f"{tmp_path.resolve()}:/workspace:ro"
    assert _PINNED_IMAGE in argv
    joined = " ".join(argv)
    assert "OPENAI_API_KEY" not in joined
    assert "GITHUB_TOKEN" not in joined
    assert "sk-proj-" not in joined
    assert "LANG=C.UTF-8" in argv
    assert "TERM=xterm-256color" in argv


@pytest.mark.unit
def test_linux_vm_commands_and_firecracker_config(tmp_path: Path) -> None:
    # Boxlite CLI hardening
    box_cfg = LinuxMicroVmConfig(
        backend=LinuxVmBackend.BOXLITE,
        image=_PINNED_IMAGE,
        cpus=4,
        memory_mb=1024,
    )
    req = SandboxRequest(
        command=("python3", "-c", "print('ok')"),
        workspace_dir=tmp_path,
        cpus=2,
        memory_mb=512,
        env={
            "TZ": "UTC",
            "AWS_SECRET_ACCESS_KEY": "super-secret-aws-value",
        },
    )
    box_argv = build_linux_vm_command(box_cfg, req)
    assert box_argv[:3] == ("boxlite", "run", "--rm")
    assert box_argv[box_argv.index("--cpus") + 1] == "2"
    assert box_argv[box_argv.index("--memory") + 1] == "512M"
    assert box_argv[box_argv.index("--network") + 1] == "none"
    assert box_argv[box_argv.index("--volume") + 1] == f"{tmp_path.resolve()}:/workspace:ro"
    assert "AWS_SECRET_ACCESS_KEY" not in " ".join(box_argv)
    assert "TZ=UTC" in box_argv

    # Firecracker config generation
    kernel = tmp_path / "vmlinux"
    rootfs = tmp_path / "rootfs.ext4"
    fc_cfg = LinuxMicroVmConfig(
        backend=LinuxVmBackend.FIRECRACKER,
        tier=IsolationTier.TIER_2_CONTAINER,
        kernel_image_path=kernel,
        rootfs_image_path=rootfs,
        cpus=4,
        memory_mb=2048,
    )
    fc_json = build_firecracker_config(fc_cfg, req)
    assert fc_json["boot-source"]["kernel_image_path"] == str(kernel)
    assert fc_json["drives"][0]["path_on_host"] == str(rootfs)
    assert fc_json["drives"][0]["is_read_only"] is True
    assert fc_json["machine-config"] == {"vcpu_count": 2, "mem_size_mib": 512, "smt": False}
    assert fc_json["network-interfaces"] == []

    fc_argv = build_linux_vm_command(fc_cfg, req, config_file=tmp_path / "vm.json")
    assert fc_argv == ("firecracker", "--no-api", "--config-file", str(tmp_path / "vm.json"))


@pytest.mark.unit
async def test_fail_closed_router_never_silently_downgrades_tier_1(tmp_path: Path) -> None:
    caps = _macos_caps_without_container()
    apple_drv = AppleContainerDriver(AppleContainerConfig(image=_PINNED_IMAGE), capabilities=caps)
    linux_drv = LinuxMicroVmDriver(
        LinuxMicroVmConfig(backend=LinuxVmBackend.BOXLITE, image=_PINNED_IMAGE),
        capabilities=caps,
    )
    local_drv = LocalWorktreeSandboxDriver(capabilities=caps)
    assert isinstance(apple_drv, SandboxDriver)
    assert isinstance(linux_drv, SandboxDriver)
    assert isinstance(local_drv, SandboxDriver)

    router = SandboxRouter(drivers=(apple_drv, linux_drv, local_drv), capabilities=caps)
    with pytest.raises(SandboxUnavailableError) as exc_info:
        router.select(IsolationTier.TIER_1_LOCAL_MICROVM)
    assert exc_info.value.requested_tier is IsolationTier.TIER_1_LOCAL_MICROVM
    assert "allow_downgrade=True" in str(exc_info.value)

    # Direct driver execution also fails closed before spawn.
    req = SandboxRequest(command=("echo", "hi"), workspace_dir=tmp_path)
    with pytest.raises(SandboxUnavailableError):
        await apple_drv.execute(req)
    with pytest.raises(SandboxUnavailableError):
        await linux_drv.execute(req)

    # Explicit downgrade reports honest effective_tier = TIER_0_WORKTREE.
    selection = router.select(IsolationTier.TIER_1_LOCAL_MICROVM, allow_downgrade=True)
    assert selection.requested_tier is IsolationTier.TIER_1_LOCAL_MICROVM
    assert selection.effective_tier is IsolationTier.TIER_0_WORKTREE
    assert selection.downgraded is True
    assert selection.driver is local_drv
    assert selection.downgrade_reason is not None

    # Tier 4 never pretends a local worktree is a virtual desktop.
    with pytest.raises(SandboxUnavailableError):
        router.select(IsolationTier.TIER_4_VIRTUAL_DESKTOP, allow_downgrade=True)


@pytest.mark.unit
def test_linux_driver_requires_kvm_rw_access() -> None:
    cfg = LinuxMicroVmConfig(backend=LinuxVmBackend.BOXLITE, image=_PINNED_IMAGE)
    no_rw_caps = _linux_caps_with_kvm(kvm_accessible=False)
    ok_caps = _linux_caps_with_kvm(kvm_accessible=True)

    driver = LinuxMicroVmDriver(cfg)
    assert driver.is_available(no_rw_caps) is False
    assert driver.is_available(ok_caps) is True


@pytest.mark.unit
def test_seatbelt_and_bwrap_builders_are_fail_closed(tmp_path: Path) -> None:
    ro_profile = build_seatbelt_profile(tmp_path, read_only_workspace=True, network_enabled=False)
    assert "(version 1)" in ro_profile
    assert "(deny default)" in ro_profile
    assert "(deny network*)" in ro_profile
    assert "(allow file-map-executable" in ro_profile
    assert '(allow file-write* (literal "/dev/null"))' in ro_profile
    escaped_ws = str(tmp_path.resolve()).replace("\\", "\\\\")
    assert f'(subpath "{escaped_ws}")' in ro_profile

    rw_net_profile = build_seatbelt_profile(
        tmp_path,
        read_only_workspace=False,
        network_enabled=True,
    )
    assert "(allow network*)" in rw_net_profile
    assert f'(allow file-write* (subpath "{escaped_ws}")' in rw_net_profile

    req = SandboxRequest(command=("echo", "ok"), workspace_dir=tmp_path, read_only_workspace=True)
    bwrap_argv = build_bwrap_command(req)
    assert bwrap_argv[0] == "bwrap"
    assert "--unshare-all" in bwrap_argv
    assert "--die-with-parent" in bwrap_argv
    assert "--share-net" not in bwrap_argv
    assert "--ro-bind" in bwrap_argv


@pytest.mark.unit
async def test_local_driver_refuses_unsandboxed_run_when_binary_missing(tmp_path: Path) -> None:
    bare_caps = HostSandboxCapabilities(os_name="Windows", arch="AMD64")
    driver = LocalWorktreeSandboxDriver(capabilities=bare_caps, allow_unsandboxed_fallback=False)
    assert driver.is_available() is False
    req = SandboxRequest(command=(sys.executable, "-c", "print(1)"), workspace_dir=tmp_path)
    with pytest.raises(SandboxUnavailableError):
        await driver.execute(req)


@pytest.mark.integration
async def test_live_local_worktree_driver_secret_scrubbing_and_timeout_reap(
    tmp_path: Path,
) -> None:
    caps = detect_host_sandboxes()
    if caps.is_macos and caps.sandbox_exec_path is not None:
        # Probe whether nested sandbox-exec is permitted in this runtime environment.
        strict_driver = LocalWorktreeSandboxDriver(
            capabilities=caps,
            allow_unsandboxed_fallback=False,
        )
        probe_req = SandboxRequest(
            command=(sys.executable, "-c", "print('probe-ok')"),
            workspace_dir=tmp_path,
        )
        try:
            probe_res = await strict_driver.execute(probe_req)
            assert probe_res.os_sandbox_applied is True
            assert probe_res.returncode == 0
            assert "probe-ok" in probe_res.stdout
        except SandboxUnavailableError as exc:
            # Nested macOS sandbox refused sandbox-exec: verify fail-closed refusal!
            assert "Operation not permitted" in str(exc)

    # Live execution with explicit fallback allowed inside nested sandboxes,
    # proving scrubbed env, SecretRedactor output redaction, and process-tree timeout kill.
    known_secret = "rdk-live-canary-secret-987654"
    redactor = SecretRedactor(known_secrets=(known_secret,))
    driver = LocalWorktreeSandboxDriver(
        capabilities=caps,
        redactor=redactor,
        allow_unsandboxed_fallback=True,
    )

    script = (
        "import os; "
        "print('ENV_SECRET=' + os.environ.get('OPENAI_API_KEY', 'MISSING')); "
        f"print('LEAK_KNOWN={known_secret}'); "
        "print('LEAK_PATTERN=sk-proj-abcdef1234567890abcdef')"
    )
    req = SandboxRequest(
        command=(sys.executable, "-c", script),
        workspace_dir=tmp_path,
        env={
            "PATH": os.environ.get("PATH", ""),
            "OPENAI_API_KEY": "sk-proj-shouldneverreachchild9999",
            "GITHUB_TOKEN": "ghp_123456789012345678901234567890",
        },
    )
    result = await driver.execute(req)
    assert result.returncode == 0, f"stderr={result.stderr!r} stdout={result.stdout!r}"
    assert result.timed_out is False
    assert result.effective_tier is IsolationTier.TIER_0_WORKTREE
    assert "ENV_SECRET=MISSING" in result.stdout
    assert known_secret not in result.stdout
    assert "sk-proj-" not in result.stdout
    assert "[REDACTED]" in result.stdout
    assert "known_secret" in result.redacted_fields
    assert "openai_anthropic_key" in result.redacted_fields

    # Process-tree timeout reap proof: child spawns a sleeping grandchild and writes its PID.
    pid_file = tmp_path / "grandchild.pid"
    spawn_script = (
        "import subprocess, sys, time; "
        f"p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(30)']); "
        f"open({str(pid_file)!r}, 'w').write(str(p.pid)); "
        "time.sleep(30)"
    )
    timeout_req = SandboxRequest(
        command=(sys.executable, "-c", spawn_script),
        workspace_dir=tmp_path,
        timeout_seconds=0.4,
        read_only_workspace=False,
    )
    timeout_res = await driver.execute(timeout_req)
    assert timeout_res.timed_out is True
    # Linux bwrap uses an isolated PID namespace (--unshare-all), so child PIDs are namespace-local.
    if pid_file.exists() and not (caps.is_linux and timeout_res.os_sandbox_applied):
        grandchild_pid = int(pid_file.read_text(encoding="utf-8").strip())
        try:
            os.kill(grandchild_pid, 0)
        except ProcessLookupError:
            pass
        except OSError as exc:
            if os.name != "nt" or getattr(exc, "winerror", None) != 87:
                raise
        else:
            pytest.fail(f"grandchild pid {grandchild_pid} still alive after timeout reap")


@pytest.mark.integration
async def test_live_router_explicit_downgrade_reports_honest_effective_tier(
    tmp_path: Path,
) -> None:
    caps = detect_host_sandboxes()
    if caps.tier_1_available:
        pytest.skip("Host has live Tier 1 microVM runtime; downgrade path not triggered.")

    router = SandboxRouter(capabilities=caps, allow_unsandboxed_fallback=True)
    req = SandboxRequest(
        command=(sys.executable, "-c", "print('honest-downgrade')"),
        workspace_dir=tmp_path,
    )
    with pytest.raises(SandboxUnavailableError):
        await router.execute(IsolationTier.TIER_1_LOCAL_MICROVM, req)

    result = await router.execute(
        IsolationTier.TIER_1_LOCAL_MICROVM,
        req,
        allow_downgrade=True,
    )
    assert result.returncode == 0, f"stderr={result.stderr!r} stdout={result.stdout!r}"
    assert "honest-downgrade" in result.stdout
    assert result.requested_tier is IsolationTier.TIER_1_LOCAL_MICROVM
    assert result.effective_tier is IsolationTier.TIER_0_WORKTREE
    assert result.downgraded is True
    assert "downgraded_from_tier_1_local_microvm_to_tier_0_worktree" in result.limitations
