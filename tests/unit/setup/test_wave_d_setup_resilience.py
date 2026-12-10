"""Wave D unit tests: per-client setup/hook resilience and `rdk init` command ordering."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from filelock import Timeout as FileLockTimeout

from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.setup.clients import get_client
from raildeck.surfaces.setup.hook_installer import apply_hook_setup, plan_hook_setup
from raildeck.surfaces.setup.installer import (
    ClientActionResult,
    SetupOptions,
    SetupReport,
    apply_setup,
    plan_setup,
)

pytestmark = pytest.mark.unit
_PY_RDK_ARGS = ("-m", "raildeck.surfaces.cli.app", "mcp")


def _opts(home: Path) -> SetupOptions:
    return SetupOptions(command=sys.executable, args=_PY_RDK_ARGS, home=home)


def test_non_utf8_client_config_is_isolated_from_healthy_sibling(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "bad_claude.json"
    bad_cfg.write_bytes(b"\xff\xfe\x80\x81{broken")
    good_cfg = tmp_path / "good_cursor.json"
    overrides = {"claude-code": bad_cfg, "cursor": good_cfg}

    plan = plan_setup(
        ["claude-code", "cursor"], options=_opts(tmp_path), config_overrides=overrides
    )
    assert plan.ok is False
    by_name = {r.client: r for r in plan.results}
    assert by_name["claude-code"].ok is False
    assert by_name["claude-code"].action == "error"
    assert "invalid_config:" in by_name["claude-code"].reason
    assert by_name["cursor"].ok is True
    assert by_name["cursor"].action == "create"

    applied = apply_setup(
        ["claude-code", "cursor"], options=_opts(tmp_path), config_overrides=overrides
    )
    assert applied.ok is False
    by_name_app = {r.client: r for r in applied.results}
    assert by_name_app["claude-code"].ok is False
    assert by_name_app["claude-code"].action == "error"
    assert "invalid_config:" in by_name_app["claude-code"].reason
    assert by_name_app["cursor"].ok is True
    assert by_name_app["cursor"].applied is True
    assert good_cfg.is_file()


def test_directory_and_symlink_targets_are_isolated_per_client(tmp_path: Path) -> None:
    dir_target = tmp_path / "dir_cfg.json"
    dir_target.mkdir()
    real_file = tmp_path / "real.json"
    real_file.write_text("{}", encoding="utf-8")
    sym_target = tmp_path / "sym_cfg.json"
    sym_target.symlink_to(real_file)
    good_cfg = tmp_path / "good_windsurf.json"

    overrides = {"claude-code": dir_target, "cursor": sym_target, "windsurf": good_cfg}
    plan = plan_setup(
        ["claude-code", "cursor", "windsurf"], options=_opts(tmp_path), config_overrides=overrides
    )
    assert plan.ok is False
    p_map = {r.client: r for r in plan.results}
    assert p_map["claude-code"].reason == "target_is_directory"
    assert p_map["cursor"].reason == "symlink_refused"
    assert p_map["windsurf"].ok is True

    applied = apply_setup(
        ["claude-code", "cursor", "windsurf"], options=_opts(tmp_path), config_overrides=overrides
    )
    assert applied.ok is False
    a_map = {r.client: r for r in applied.results}
    assert a_map["claude-code"].reason == "target_is_directory"
    assert a_map["cursor"].reason == "symlink_refused"
    assert a_map["windsurf"].ok is True
    assert a_map["windsurf"].applied is True
    assert good_cfg.is_file()


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="POSIX non-root chmod test")
def test_chmod_000_oserror_is_isolated_in_setup_and_hooks(tmp_path: Path) -> None:
    unreadable = tmp_path / "locked_claude.json"
    unreadable.write_text("{}", encoding="utf-8")
    good_cfg = tmp_path / "healthy_cursor.json"

    hook_home = tmp_path / "hook_home"
    claude_hooks = hook_home / ".claude" / "settings.json"
    claude_hooks.parent.mkdir(parents=True)
    claude_hooks.write_text("{}", encoding="utf-8")

    unreadable.chmod(0o000)
    claude_hooks.chmod(0o000)
    try:
        overrides = {"claude-code": unreadable, "cursor": good_cfg}
        plan = plan_setup(
            ["claude-code", "cursor"], options=_opts(tmp_path), config_overrides=overrides
        )
        assert plan.ok is False
        p_map = {r.client: r for r in plan.results}
        assert p_map["claude-code"].ok is False
        assert p_map["claude-code"].reason.startswith("io_error:")
        assert p_map["cursor"].ok is True

        applied = apply_setup(
            ["claude-code", "cursor"], options=_opts(tmp_path), config_overrides=overrides
        )
        assert applied.ok is False
        a_map = {r.client: r for r in applied.results}
        assert a_map["claude-code"].ok is False
        assert a_map["claude-code"].reason.startswith("io_error:")
        assert a_map["cursor"].ok is True
        assert a_map["cursor"].applied is True

        spec = get_client("claude-code")
        h_plan = plan_hook_setup(spec, home=hook_home)
        assert h_plan.ok is False
        assert h_plan.action == "error"
        assert h_plan.reason.startswith("io_error:")

        h_apply = apply_hook_setup(spec, home=hook_home)
        assert h_apply.ok is False
        assert h_apply.action == "error"
        assert h_apply.reason.startswith("io_error:")
    finally:
        unreadable.chmod(0o644)
        claude_hooks.chmod(0o644)


def test_filelock_timeout_is_isolated_in_setup_and_hooks(tmp_path: Path) -> None:
    bad_cfg = tmp_path / "locked_claude.json"
    good_cfg = tmp_path / "good_cursor.json"
    overrides = {"claude-code": bad_cfg, "cursor": good_cfg}

    class _SelectiveTimeoutLock:
        def __init__(self, lock_file: str, timeout: float = -1) -> None:
            self._lock_file = lock_file

        def __enter__(self) -> Any:
            if "locked_claude.json" in self._lock_file or "settings.json" in self._lock_file:
                raise FileLockTimeout(self._lock_file)
            return self

        def __exit__(self, *args: Any) -> None:
            return None

    with patch("raildeck.surfaces.setup.installer.FileLock", _SelectiveTimeoutLock):
        applied = apply_setup(
            ["claude-code", "cursor"], options=_opts(tmp_path), config_overrides=overrides
        )
    assert applied.ok is False
    a_map = {r.client: r for r in applied.results}
    assert a_map["claude-code"].ok is False
    assert a_map["claude-code"].action == "error"
    assert a_map["claude-code"].reason.startswith("lock_timeout:")
    assert a_map["cursor"].ok is True
    assert a_map["cursor"].applied is True
    assert good_cfg.is_file()

    with patch("raildeck.surfaces.setup.hook_installer.FileLock", _SelectiveTimeoutLock):
        h_res = apply_hook_setup(get_client("claude-code"), home=tmp_path)
    assert h_res.ok is False
    assert h_res.action == "error"
    assert h_res.reason.startswith("lock_timeout:")


@pytest.mark.parametrize("mode", ["greenfield", "brownfield", "legacy"])
@pytest.mark.parametrize("scenario", ["skip_setup", "dry_run", "no_harnesses", "setup_error"])
def test_init_puts_setup_before_doctor_across_all_modes_and_unconfigured_scenarios(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
    mode: str,
    scenario: str,
) -> None:
    ws = tmp_path / f"ws_{mode}_{scenario}"
    ws.mkdir()
    fake_client = get_client("claude-code")
    ok_plan = SetupReport(
        ok=True,
        dry_run=True,
        results=(
            ClientActionResult(
                client=fake_client.name,
                display_name=fake_client.display_name,
                config_path=str(tmp_path / "cfg.json"),
                config_format="json",
                server_key=fake_client.server_key,
                action="create",
                applied=False,
                ok=True,
                reason="planned",
                catalog_profile=fake_client.default_catalog_profile,
                enforcement_tier=fake_client.enforcement_tier,
            ),
        ),
    )
    err_apply = SetupReport(
        ok=False,
        dry_run=False,
        results=(
            ClientActionResult(
                client=fake_client.name,
                display_name=fake_client.display_name,
                config_path=str(tmp_path / "cfg.json"),
                config_format="json",
                server_key=fake_client.server_key,
                action="error",
                applied=False,
                ok=False,
                reason="io_error: denied",
                catalog_profile=fake_client.default_catalog_profile,
                enforcement_tier=fake_client.enforcement_tier,
            ),
        ),
    )

    argv = ["init", str(ws), "--mode", mode, "--json"]
    detected = [fake_client]
    expected_rc = 0
    if scenario == "skip_setup":
        argv.append("--skip-setup")
    elif scenario == "dry_run":
        argv.append("--dry-run")
    elif scenario == "no_harnesses":
        detected = []
    elif scenario == "setup_error":
        expected_rc = 1

    with (
        patch("raildeck.surfaces.setup.clients.detect_installed_clients", return_value=detected),
        patch("raildeck.surfaces.setup.installer.plan_setup", return_value=ok_plan),
        patch("raildeck.surfaces.setup.installer.apply_setup", return_value=err_apply),
    ):
        rc = cli_main(argv)
        payload = json.loads(capsys.readouterr().out)

    assert rc == expected_rc
    cmds = payload["next_commands"]
    assert cmds[0] == "rdk setup --all-detected --with-hooks"
    assert cmds[1] == "rdk doctor --deep"
    assert cmds[2] == "rdk deck"
    assert len(cmds) == 4
