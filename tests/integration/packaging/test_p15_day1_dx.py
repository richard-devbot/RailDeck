"""Phase 15 W4 integration tests: Day-1 DX, monorepo probe, CoW/arena, legacy, setup & Windows."""

from __future__ import annotations

import json
import os
import sqlite3
import stat
import subprocess
import sys
import time
from collections.abc import Iterator, Mapping
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from raildeck.kernel.os_compat import windows as win_compat
from raildeck.runtime.arena import ArenaWorkspaceManager
from raildeck.runtime.checkpoints.cow import (
    DEFAULT_EXCLUDED_DIRS,
    SymlinkEscapeError,
    compute_tree_digest,
    create_cow_snapshot,
)
from raildeck.runtime.legacy import (
    LegacyPathSecurityError,
    audit_legacy_db,
    import_and_shadow_audit,
    import_rstack_directory,
)
from raildeck.runtime.stages.env_adopt import probe_environment, scan_setup_needs
from raildeck.runtime.stages.stack_probe import probe_stack
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.setup.clients import get_client, resolve_config_path
from raildeck.surfaces.setup.doctor import run_doctor
from raildeck.surfaces.setup.installer import SetupOptions, apply_setup

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
_PY_RDK_ARGS = ("-m", "raildeck.surfaces.cli.app", "mcp", "--transport", "stdio")


class _PresenceOnlyEnv(Mapping[str, str]):
    """Mapping that permits `in` checks only and fails loudly if any value is ever read."""

    def __init__(self, keys: set[str]) -> None:
        self._keys = frozenset(keys)

    def __contains__(self, key: object) -> bool:
        return isinstance(key, str) and key in self._keys

    def __getitem__(self, key: str) -> str:
        raise AssertionError(f"Secret value for {key!r} must NEVER be read!")

    def __iter__(self) -> Iterator[str]:
        return iter(self._keys)

    def __len__(self) -> int:
        return len(self._keys)


def _write_json(path: Path, payload: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _make_clean_rstack(base: Path, run_id: str = "run-p15-01") -> Path:
    rstack = base / ".rstack"
    run_dir = rstack / "runs" / run_id
    _write_json(
        run_dir / "manifest.json",
        {
            "schema_version": 2,
            "run_id": run_id,
            "status": "DONE",
            "goal": "Idempotent legacy import",
            "profile": "business-flex",
            "mode": "interactive",
            "created_at": "2026-07-12T09:00:00Z",
            "updated_at": "2026-07-12T10:00:00Z",
        },
    )
    _write_json(
        run_dir / "stages" / "07-code.json",
        {
            "run_id": run_id,
            "stage_id": "07-code",
            "task_id": "t-code",
            "status": "PASS",
            "validation_status": "PASS",
            "artifact_digest": "sha256:" + "a" * 64,
            "checks": [{"name": "unit", "status": "PASS"}],
        },
    )
    _write_json(
        run_dir / "approvals.json",
        [
            {
                "id": "app-1",
                "run_id": run_id,
                "gate_id": "G1-plan",
                "principal_id": "alice",
                "decision": "APPROVED",
                "artifact_digest": "sha256:" + "a" * 64,
            },
            {
                "id": "app-2",
                "run_id": run_id,
                "gate_id": "G3-release",
                "principal_id": "bob",
                "decision": "APPROVED",
                "artifact_digest": "sha256:" + "b" * 64,
            },
        ],
    )
    return rstack


def test_adopt_positional_and_workspace_flag_on_greenfield_repo(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Both `rdk adopt .` (positional) and `rdk adopt --workspace .` succeed cleanly."""
    repo = tmp_path / "greenfield"
    repo.mkdir()
    subprocess.run(["git", "init", "-q"], cwd=repo, check=True)

    rc_pos = cli_main(["adopt", str(repo), "--json"])
    assert rc_pos == 0
    pos_data = json.loads(capsys.readouterr().out)
    assert pos_data["workspace_root"] == str(repo.resolve())
    assert pos_data["git_clean"] is True
    assert pos_data["recommended_profile"] == "lean-mvp"

    rc_flag = cli_main(["adopt", "--workspace", str(repo), "--json"])
    assert rc_flag == 0
    flag_data = json.loads(capsys.readouterr().out)
    assert flag_data["workspace_root"] == str(repo.resolve())

    rc_scan = cli_main(["env-scan", str(repo), "--json"])
    assert rc_scan == 0
    scan_data = json.loads(capsys.readouterr().out)
    assert scan_data["workspace_root"] == str(repo.resolve())


def test_monorepo_stack_probe_env_adopt_runners_and_dotenv_key_names_only(
    tmp_path: Path,
) -> None:
    """Monorepo depth-2 manifests, Java/C#/monorepo runners, and `.env` key-only DoR."""
    repo = tmp_path / "monorepo"
    repo.mkdir()
    (repo / "pnpm-workspace.yaml").write_text("packages:\n  - 'apps/*'\n", encoding="utf-8")
    (repo / "turbo.json").write_text('{"pipeline": {}}\n', encoding="utf-8")

    # Depth-2 child manifests across JS/TS, Python, Go, Java (Maven + Gradle), and C#.
    _write_json(
        repo / "apps" / "web" / "package.json",
        {
            "dependencies": {"react": "^18.0.0", "next": "^14.0.0"},
            "devDependencies": {"tailwindcss": "^3.0.0", "playwright": "^1.40.0", "vitest": "^2.0"},
        },
    )
    (repo / "packages" / "ui").mkdir(parents=True)
    (repo / "packages" / "ui" / "tsconfig.json").write_text("{}\n", encoding="utf-8")
    (repo / "services" / "api").mkdir(parents=True)
    (repo / "services" / "api" / "pyproject.toml").write_text(
        '[project]\nname = "api"\ndependencies = ["fastapi>=0.110", "psycopg"]\n'
        "[tool.pytest.ini_options]\n",
        encoding="utf-8",
    )
    (repo / "services" / "worker").mkdir(parents=True)
    (repo / "services" / "worker" / "go.mod").write_text("module worker\n", encoding="utf-8")
    (repo / "services" / "billing").mkdir(parents=True)
    (repo / "services" / "billing" / "pom.xml").write_text("<project/>\n", encoding="utf-8")
    (repo / "services" / "mobile").mkdir(parents=True)
    (repo / "services" / "mobile" / "build.gradle.kts").write_text("plugins {}\n", encoding="utf-8")
    (repo / "services" / "dotnet").mkdir(parents=True)
    (repo / "services" / "dotnet" / "Billing.csproj").write_text("<Project/>\n", encoding="utf-8")

    # Excluded directories MUST be ignored even if they contain manifests.
    _write_json(repo / "node_modules" / "ghost" / "package.json", {"dependencies": {"vue": "^3.0"}})
    (repo / ".venv" / "fake").mkdir(parents=True)
    (repo / ".venv" / "fake" / "pyproject.toml").write_text(
        '[project]\ndependencies = ["django"]\n', encoding="utf-8"
    )
    (repo / "target" / "generated").mkdir(parents=True)
    (repo / "target" / "generated" / "Cargo.toml").write_text("[package]\n", encoding="utf-8")

    t0 = time.perf_counter()
    res = probe_stack(repo)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0, f"Monorepo stack_probe too slow: {elapsed_ms:.2f}ms"
    assert {
        "react",
        "nextjs",
        "tailwind",
        "playwright",
        "typescript",
        "python",
        "fastapi",
        "postgres",
        "rest",
        "go",
        "java",
    } <= set(res.stack_tags)
    assert "vue" not in res.stack_tags
    assert "django" not in res.stack_tags
    assert "rust" not in res.stack_tags

    # Cached steady-state probe stays well under 15 ms.
    t1 = time.perf_counter()
    assert probe_stack(repo).stack_tags == res.stack_tags
    assert (time.perf_counter() - t1) * 1000.0 < 15.0

    env_rep = probe_environment(repo)
    assert {"python", "typescript", "go", "java", "csharp"} <= set(env_rep.detected_languages)
    assert {
        "pytest",
        "vitest",
        "pnpm -r test",
        "turbo run test",
        "go test",
        "mvn test",
        "./gradlew test",
        "dotnet test",
    } <= set(env_rep.test_commands)

    # `.env` key names ONLY satisfy `scan_setup_needs` alongside `os.environ`.
    _write_json(
        repo / ".raildeck" / "integrations.json",
        {
            "ticketing": {"provider": "github"},
            "notifications": {"channel": "slack"},
        },
    )
    (repo / ".env").write_text(
        "# Commented out var must not match\n"
        "# RDK_SLACK_WEBHOOK=https://example.invalid\n"
        "GITHUB_TOKEN=ghp_super_secret_never_read_12345\n",
        encoding="utf-8",
    )
    needs = scan_setup_needs(repo, env=_PresenceOnlyEnv(set()))
    by_kind = {n.kind: n for n in needs}
    assert by_kind["ticketing"].satisfied is True
    assert by_kind["notifications"].satisfied is False

    # Adding `export RDK_SLACK_WEBHOOK=...` in `.env` satisfies notifications too.
    (repo / ".env").write_text(
        "GITHUB_TOKEN=ghp_super_secret_never_read_12345\n"
        "export RDK_SLACK_WEBHOOK=https://hooks.slack.com/services/T0/B0/XX\n",
        encoding="utf-8",
    )
    needs2 = scan_setup_needs(repo, env=_PresenceOnlyEnv(set()))
    assert all(n.satisfied for n in needs2)


def test_cow_excludes_brownfield_venv_and_still_rejects_real_symlink_escape(
    tmp_path: Path,
) -> None:
    """CoW snapshot skips `.venv`/build/cache dirs with external symlinks without crashing."""
    expected_excluded = {
        ".git",
        ".raildeck",
        ".venv",
        "venv",
        "node_modules",
        "target",
        "dist",
        "build",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
    }
    assert expected_excluded <= DEFAULT_EXCLUDED_DIRS

    outside_bin = tmp_path / "external_python"
    outside_bin.write_text("#!/bin/sh\n", encoding="utf-8")

    ws = tmp_path / "brownfield"
    ws.mkdir()
    (ws / "app.py").write_text("print('ok')\n", encoding="utf-8")
    for rel_dir in (".venv/bin", "venv/bin", "node_modules/.bin", "services/api/.venv/bin"):
        d = ws / rel_dir
        d.mkdir(parents=True)
        (d / "python").symlink_to(outside_bin)

    snap_dst = tmp_path / "snapshots" / "step-0"
    res = create_cow_snapshot(ws, snap_dst)
    assert res.file_count == 1
    assert res.tree_digest == compute_tree_digest(snap_dst)
    assert not (snap_dst / ".venv").exists()
    assert not (snap_dst / "node_modules").exists()
    assert not (snap_dst / "services" / "api" / ".venv").exists()

    # Escaping symlink inside tracked workspace source STILL fails closed!
    leak = ws / "leak.py"
    leak.symlink_to(outside_bin)
    with pytest.raises(SymlinkEscapeError):
        create_cow_snapshot(ws, tmp_path / "snapshots" / "step-fail")


async def test_arena_worktree_skips_heavy_dirs_preserves_symlinks_and_propagates_deletions(
    tmp_path: Path,
) -> None:
    """Arena copytree skips heavy dirs, preserves symlinks, and applies file deletions cleanly."""
    repo = tmp_path / "plain_brownfield"
    repo.mkdir()
    (repo / "keep.py").write_text("A = 1\n", encoding="utf-8")
    (repo / "obsolete.py").write_text("OLD = True\n", encoding="utf-8")
    (repo / "node_modules" / "dep").mkdir(parents=True)
    (repo / "node_modules" / "dep" / "index.js").write_text("module.exports = 1;\n", "utf-8")
    (repo / "target").mkdir()
    (repo / "target" / "artifact.bin").write_bytes(b"123")
    (repo / ".venv" / "bin").mkdir(parents=True)
    (repo / ".venv" / "bin" / "python").symlink_to(tmp_path / "missing_python")
    # Dangling symlink in workspace root must not crash copytree when symlinks=True.
    (repo / "dangling_link").symlink_to(tmp_path / "does_not_exist_target")

    mgr = ArenaWorkspaceManager(repo)
    wt = await mgr.create_worktree("contender_del")
    try:
        assert wt.mode == "directory_copy"
        assert not (wt.path / "node_modules").exists()
        assert not (wt.path / "target").exists()
        assert not (wt.path / ".venv").exists()
        assert (wt.path / "dangling_link").is_symlink()

        (wt.path / "obsolete.py").unlink()
        (wt.path / "added.py").write_text("NEW = 2\n", encoding="utf-8")
        patch = await mgr.extract_patch(wt)
        assert "obsolete.py" in patch.changed_files
        assert "added.py" in patch.changed_files

        applied = await mgr.apply_worktree(wt, patch)
        assert "obsolete.py" in applied
        assert "added.py" in applied
        assert not (repo / "obsolete.py").exists()
        assert (repo / "added.py").read_text(encoding="utf-8") == "NEW = 2\n"
    finally:
        await mgr.remove_worktree(wt)
        await mgr.cleanup_root()


def test_rdk_race_demo_runs_with_stdlib_unittest(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """`rdk race demo` succeeds using stdlib unittest without requiring pytest."""
    rc = cli_main(
        [
            "race",
            "demo",
            "--arena-id",
            "p15-unittest-demo",
            "--state-dir",
            str(tmp_path / ".raildeck"),
            "--json",
        ]
    )
    assert rc == 0
    data = json.loads(capsys.readouterr().out)
    assert data["winner_id"] == "contender_b"
    by_id = {c["contender_id"]: c for c in data["contenders"]}
    assert by_id["contender_a"]["status"] == "rejected_mutation"
    assert by_id["contender_b"]["status"] == "promoted"


def test_legacy_rstack_guards_default_path_idempotency_and_special_uri_chars(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Legacy importer blocks kernel.sqlite3/kernel.db, isolates default path, and is idempotent."""
    repo = tmp_path / ("repo#1_q%20test" if os.name == "nt" else "repo#1?q%20test")
    rstack = _make_clean_rstack(repo)

    # 1. Refuses BOTH kernel.sqlite3 AND kernel.db!
    for bad_name in ("kernel.sqlite3", "kernel.db", "KERNEL.SQLITE3"):
        with pytest.raises(LegacyPathSecurityError):
            import_rstack_directory(rstack, repo / ".raildeck" / bad_name)

    # 2. Default output path goes to <repo>/.raildeck/legacy/rstack.db (not <repo>/legacy/).
    imp1, rep1 = import_and_shadow_audit(rstack)
    expected_db = (repo / ".raildeck" / "legacy" / "rstack.db").resolve()
    assert Path(imp1.db_path) == expected_db
    assert expected_db.is_file()
    assert not (repo / "legacy").exists()
    assert rep1.would_pass_here is True

    # 3. Special characters (#, ?, %) in DB path work cleanly with read-only SQLite URI!
    rep_direct = audit_legacy_db(expected_db)
    assert rep_direct.would_pass_here is True

    # 4. Repeated `rdk import rstack ./.rstack --shadow` is strictly idempotent (no IntegrityError).
    rc_first = cli_main(["import", "rstack", str(rstack), "--shadow", "--json"])
    assert rc_first == 0
    out_first = json.loads(capsys.readouterr().out)
    assert out_first["shadow"]["would_pass_here"] is True

    rc_second = cli_main(["import", "rstack", str(rstack), "--shadow", "--json"])
    assert rc_second == 0
    out_second = json.loads(capsys.readouterr().out)
    assert out_second["import"]["runs_imported"] == 1
    assert out_second["shadow"]["would_pass_here"] is True

    conn = sqlite3.connect(str(expected_db))
    try:
        assert conn.execute("SELECT COUNT(*) FROM legacy_runs").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM legacy_stages").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM legacy_approvals").fetchone()[0] == 2
        assert conn.execute("SELECT live FROM legacy_runs").fetchone()[0] == 0
    finally:
        conn.close()


def test_setup_antigravity_key_vscode_os_paths_and_windsurf_json(tmp_path: Path) -> None:
    """Antigravity writes `raildeck-mcp` (+ accepts legacy `raildeck`), VS Code OS & Windsurf."""
    # Antigravity fresh install writes `"raildeck-mcp"` matching plugins/antigravity/mcp_config.json
    ag_cfg = tmp_path / "ag_mcp_config.json"
    rep = apply_setup(
        ["antigravity"],
        options=SetupOptions(command=sys.executable, args=_PY_RDK_ARGS),
        config_overrides={"antigravity": ag_cfg},
    )
    assert rep.ok is True
    data = json.loads(ag_cfg.read_text(encoding="utf-8"))
    assert "raildeck-mcp" in data["mcpServers"]
    assert "raildeck" not in data["mcpServers"]
    assert run_doctor(["antigravity"], config_overrides={"antigravity": ag_cfg}).ok is True

    # Doctor also accepts legacy `"raildeck"` without false failure!
    legacy_ag = tmp_path / "legacy_ag.json"
    _write_json(
        legacy_ag,
        {
            "mcpServers": {
                "raildeck": {"command": sys.executable, "args": list(_PY_RDK_ARGS)},
            }
        },
    )
    assert run_doctor(["antigravity"], config_overrides={"antigravity": legacy_ag}).ok is True

    # VS Code OS-specific config paths (macOS, Windows, Linux).
    vscode = get_client("vscode")
    fake_home = tmp_path / "u"
    assert resolve_config_path(vscode, home=fake_home, platform="darwin") == (
        fake_home / "Library" / "Application Support" / "Code" / "User" / "mcp.json"
    )
    assert resolve_config_path(
        vscode, home=fake_home, platform="win32", appdata=str(tmp_path / "Roaming")
    ) == (tmp_path / "Roaming" / "Code" / "User" / "mcp.json")
    assert resolve_config_path(vscode, home=fake_home, platform="linux") == (
        fake_home / ".config" / "Code" / "User" / "mcp.json"
    )

    # Windsurf canonical JSON path and format.
    ws = get_client("windsurf")
    assert ws.config_format == "json"
    assert resolve_config_path(ws, home=fake_home) == (
        fake_home / ".codeium" / "windsurf" / "mcp_config.json"
    )


def test_windows_reparse_point_allows_onedrive_cloud_and_blocks_symlinks_junctions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Windows reparse guard allows OneDrive Cloud Files tags while rejecting symlinks/junctions."""
    target = tmp_path / "file.txt"
    target.write_text("hello", encoding="utf-8")

    def _fake_stat(tag: int | None) -> SimpleNamespace:
        return SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_file_attributes=0x0400,
            st_reparse_tag=tag,
        )

    # OneDrive Cloud Files reparse tags MUST be allowed.
    for cloud_tag in (0x9000001A, 0x9000101A, 0x9000201A):
        monkeypatch.setattr(os, "lstat", lambda _p, t=cloud_tag: _fake_stat(t))
        win_compat.reject_symlink_or_foreign_owner(target)

    # Symlink, junction/mount point, and unknown/0 tags MUST be rejected!
    for bad_tag in (
        win_compat.IO_REPARSE_TAG_SYMLINK,
        win_compat.IO_REPARSE_TAG_MOUNT_POINT,
        0,
        None,
    ):
        monkeypatch.setattr(os, "lstat", lambda _p, t=bad_tag: _fake_stat(t))
        with pytest.raises(PermissionError):
            win_compat.reject_symlink_or_foreign_owner(target)


@pytest.mark.skipif(os.name != "posix", reason="POSIX shell test for install.sh")
def test_install_sh_warns_on_shadowed_sh_and_validates_pipx_python(tmp_path: Path) -> None:
    """install.sh warns on shadowed `sh` without executing it and checks Python >=3.12 on pipx."""
    installer = REPO_ROOT / "install.sh"
    syn = subprocess.run(["/bin/sh", "-n", str(installer)], capture_output=True, text=True)
    assert syn.returncode == 0, syn.stderr

    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    poison_sh = fake_bin / "sh"
    poison_sh.write_text("#!/bin/sh\necho POISON_SH >&2\nexit 99\n", encoding="utf-8")
    poison_sh.chmod(0o755)
    env_shadow = {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"}

    res_shadow = subprocess.run(
        ["/bin/sh", str(installer), "--installer", "pipx", "--dry-run"],
        env=env_shadow,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_shadow.returncode == 0, res_shadow.stderr
    assert "POISON_SH" not in res_shadow.stderr
    assert "Warning:" in res_shadow.stderr and str(poison_sh) in res_shadow.stderr
    assert "pipx install --force --python " in res_shadow.stdout

    # With only Python 3.11 available on PATH and non-dry-run pipx, installer fails clearly.
    old_py_bin = tmp_path / "old-py-bin"
    old_py_bin.mkdir()
    fake_pipx = old_py_bin / "pipx"
    fake_pipx.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    fake_pipx.chmod(0o755)
    fake_py3 = old_py_bin / "python3"
    fake_py3.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    fake_py3.chmod(0o755)
    env_old = {"PATH": str(old_py_bin)}
    res_old = subprocess.run(
        ["/bin/sh", str(installer), "--installer", "pipx"],
        env=env_old,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res_old.returncode == 1
    assert "Python >=3.12" in res_old.stderr
