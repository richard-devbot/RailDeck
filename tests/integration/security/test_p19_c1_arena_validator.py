"""Phase 19 Wave C1 security tests: diff parser, arena worktree, mutation oracle & validator."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from ctypes import wintypes
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    BudgetCeiling,
    IsolationTier,
    PolicyContext,
    ToolEffect,
    ValidationVerdict,
)
from raildeck.kernel import EvidenceStore, KernelDatabase
from raildeck.kernel.attestation import verify_flight_recorder_bundle
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.runtime._diff_utils import parse_unified_diff_hunks, validate_safe_rel_path
from raildeck.runtime.arena import (
    ArenaConfig,
    ArenaPatch,
    ArenaWorkspaceManager,
    ContenderSpec,
    SpeculativeArenaRunner,
)
from raildeck.runtime.mutation_oracle import (
    MutationOracleConfig,
    _copy_isolated_workspace,
    discover_changed_python_lines,
    parse_unified_diff_lines,
    run_diff_mutation_oracle,
)
from raildeck.runtime.process_tree import ProcessTreeResult
from raildeck.runtime.validator import (
    DockerValidatorBackend,
    DockerValidatorConfig,
    ValidationRequest,
    _build_workspace_mount_args,
    _resolve_windows_short_path,
)

pytestmark = pytest.mark.integration

_VALID_DIGEST_IMAGE = "ghcr.io/raildeck/validator@sha256:" + "a" * 64


def _init_git_repo(repo: Path) -> None:
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "pricing.py").write_text(
        "def compute(x: int) -> int:\n    return x\n",
        encoding="utf-8",
    )
    (repo / "test_pricing.py").write_text(
        "from pricing import compute\n\ndef test_compute() -> None:\n    assert compute(2) == 2\n",
        encoding="utf-8",
    )
    for cmd in (
        ("git", "init", "-q"),
        ("git", "config", "user.email", "sec-test@raildeck.local"),
        ("git", "config", "user.name", "Raildeck Sec Test"),
        ("git", "add", "."),
        ("git", "commit", "-q", "-m", "init"),
    ):
        subprocess.run(cmd, cwd=repo, check=True, capture_output=True)


def _policy_ctx(workspace: Path) -> PolicyContext:
    return PolicyContext(
        run_id="run_c1_sec",
        task_id="task_c1_sec",
        stage="verify",
        actor_id="validator-1",
        role=AgentRole.VALIDATOR,
        autonomy_level=AutonomyLevel.AUTO_PILOT,
        budget_ceiling=BudgetCeiling(allowed_effects=frozenset({ToolEffect.READ})),
        workspace_root=str(workspace),
        registered_tools=frozenset({"validator.run"}),
    )


# ---------------------------------------------------------------------------
# 1. Shared Hunk-Counter Diff Parser & Spoofing Defense (P0-2)
# ---------------------------------------------------------------------------


def test_hunk_counter_defeats_spoofed_diff_headers_inside_hunk_content() -> None:
    spoofed_diff = (
        "diff --git a/pricing.py b/pricing.py\n"
        "--- a/pricing.py\n"
        "+++ b/pricing.py\n"
        "@@ -1,2 +1,5 @@\n"
        " def compute(x: int) -> int:\n"
        "+++ b/.git/hooks/pre-commit\n"
        "+@@ -1,1 +99,1 @@\n"
        "--- a/../escape.py\n"
        "+    return x + 1\n"
        "+    # done\n"
    )
    # Hunk has rem_old=2 (1 context + 1 removed "--- a/../escape.py"),
    # rem_new=5 (1 context + 4 added lines: lines 2, 3, 4, 5).
    added, removed, changed = parse_unified_diff_hunks(spoofed_diff)
    assert added == 4
    assert removed == 1
    assert set(changed.keys()) == {"pricing.py"}
    assert changed["pricing.py"] == {2, 3, 4, 5}
    assert ".git/hooks/pre-commit" not in changed
    assert "../escape.py" not in changed

    # mutation_oracle.parse_unified_diff_lines delegates to hunk parser and drops unsafe headers.
    parsed = parse_unified_diff_lines(
        spoofed_diff
        + "diff --git a/.git/config b/.git/config\n"
        + "--- a/.git/config\n"
        + "+++ b/.git/config\n"
        + "@@ -0,0 +1,1 @@\n"
        + "+evil = true\n"
        + "diff --git a/../escape.py b/../escape.py\n"
        + "--- /dev/null\n"
        + "+++ b/../escape.py\n"
        + "@@ -0,0 +1,1 @@\n"
        + "+x = 1\n"
        + "diff --git a/.raildeck/p.py b/.raildeck/p.py\n"
        + "--- /dev/null\n"
        + "+++ b/.raildeck/p.py\n"
        + "@@ -0,0 +1,1 @@\n"
        + "+y = 2\n"
    )
    assert parsed == {"pricing.py": {2, 3, 4, 5}}


@pytest.mark.parametrize(
    "bad_path",
    [
        "",
        "/etc/passwd",
        "../outside.py",
        "a/../../outside.py",
        ".git/hooks/pre-commit",
        "sub/.git/config",
        ".raildeck/kernel.sqlite3",
        "foo\x00bar.py",
        "C:\\Windows\\System32\\cmd.exe",
    ],
)
def test_validate_safe_rel_path_rejects_traversal_reserved_and_nul(
    tmp_path: Path,
    bad_path: str,
) -> None:
    with pytest.raises(ValueError):
        validate_safe_rel_path(bad_path, tmp_path, reject_symlinks=True)


# ---------------------------------------------------------------------------
# 2. Authoritative `git status --porcelain=v1 -z` & Symlink Rejection in Worktree
# ---------------------------------------------------------------------------


async def test_worktree_extract_patch_defeats_diff_header_spoofing_and_handles_renames(
    tmp_path: Path,
) -> None:
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    mgr = ArenaWorkspaceManager(repo)
    wt = await mgr.create_worktree("contender_spoof")
    try:
        # Write literal diff-header spoofing payload inside a normal Python file.
        (wt.path / "pricing.py").write_text(
            'def compute(x: int) -> int:\n'
            '    banner = """\n'
            '++ b/.git/hooks/pre-commit\n'
            '@@ -0,0 +1,1 @@\n'
            '"""\n'
            '    return x + 1\n',
            encoding="utf-8",
        )
        # Also stage a Git rename to verify R-pair handling in porcelain=v1 -z.
        (wt.path / "old_mod.py").write_text("VAL = 1\n", encoding="utf-8")
        subprocess.run(("git", "add", "old_mod.py"), cwd=wt.path, check=True, capture_output=True)
        subprocess.run(
            ("git", "commit", "-q", "-m", "add old_mod"),
            cwd=wt.path,
            check=True,
            capture_output=True,
        )
        subprocess.run(
            ("git", "mv", "old_mod.py", "new_mod.py"),
            cwd=wt.path,
            check=True,
            capture_output=True,
        )

        patch = await mgr.extract_patch(wt)
        assert "+++ b/.git/hooks/pre-commit" in patch.diff_text
        assert ".git/hooks/pre-commit" not in patch.changed_files
        assert "pricing.py" in patch.changed_files
        assert "new_mod.py" in patch.changed_files
        assert "old_mod.py" in patch.changed_files
    finally:
        await mgr.remove_worktree(wt)
        await mgr.cleanup_root()


async def test_worktree_rejects_symlinks_dot_git_and_dot_raildeck(tmp_path: Path) -> None:
    outside = tmp_path / "host_secret.txt"
    outside.write_text("TOP_SECRET", encoding="utf-8")
    repo = tmp_path / "repo"
    _init_git_repo(repo)
    mgr = ArenaWorkspaceManager(repo)

    # 1. Untracked symlink in git worktree rejected on extract_patch.
    wt1 = await mgr.create_worktree("contender_symlink")
    try:
        os.symlink(outside, wt1.path / "leak.py")
        with pytest.raises(ValueError, match="Symlink"):
            await mgr.extract_patch(wt1)
    finally:
        await mgr.remove_worktree(wt1)

    # 2. Untracked file inside .raildeck/ rejected on extract_patch.
    wt2 = await mgr.create_worktree("contender_raildeck")
    try:
        rd_dir = wt2.path / ".raildeck"
        rd_dir.mkdir()
        (rd_dir / "tamper.txt").write_text("bad", encoding="utf-8")
        with pytest.raises(ValueError, match="Forbidden path component"):
            await mgr.extract_patch(wt2)
    finally:
        await mgr.remove_worktree(wt2)

    # 3. apply_worktree rejects .git, symlink in worktree, and symlink in target repo.
    wt3 = await mgr.create_worktree("contender_apply")
    try:
        (wt3.path / "pricing.py").write_text("def compute(x: int) -> int:\n    return x\n")
        bad_git_patch = ArenaPatch("", "0" * 64, 0, 0, (".git/hooks/pre-commit",))
        with pytest.raises(ValueError, match="Forbidden path component"):
            await mgr.apply_worktree(wt3, bad_git_patch)

        # Symlink placed in target repo must NOT be overwritten.
        os.symlink(outside, repo / "target_link.py")
        (wt3.path / "target_link.py").write_text("OVERWRITTEN\n", encoding="utf-8")
        link_patch = ArenaPatch("", "0" * 64, 1, 0, ("target_link.py",))
        with pytest.raises(ValueError, match="Symlink"):
            await mgr.apply_worktree(wt3, link_patch)
        assert outside.read_text(encoding="utf-8") == "TOP_SECRET"
    finally:
        await mgr.remove_worktree(wt3)
        await mgr.cleanup_root()


# ---------------------------------------------------------------------------
# 3. Symlink-Safe Mutation Oracle (P1-9)
# ---------------------------------------------------------------------------


async def test_mutation_oracle_rejects_escaping_symlinks_and_preserves_contained(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "secret.py"
    outside.write_text("SECRET = 42\n", encoding="utf-8")

    # 1. discover_changed_python_lines ignores untracked symlink pointing outside workspace.
    repo = tmp_path / "mut_repo"
    _init_git_repo(repo)
    os.symlink(outside, repo / "link_outside.py")
    discovered = await discover_changed_python_lines(repo)
    assert "link_outside.py" not in discovered

    # 2. _copy_isolated_workspace raises ValueError on escaping file symlink.
    dst = tmp_path / "iso_bad"
    with pytest.raises(ValueError, match="Symlink escapes workspace root"):
        _copy_isolated_workspace(repo, dst)

    # 3. Escaping directory symlink also raises ValueError.
    (repo / "link_outside.py").unlink()
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    os.symlink(outside_dir, repo / "dir_escape")
    with pytest.raises(ValueError, match="Symlink escapes workspace root"):
        _copy_isolated_workspace(repo, tmp_path / "iso_bad_dir")
    (repo / "dir_escape").unlink()

    # 4. Contained internal symlink is preserved as a symlink (NEVER dereferenced!).
    os.symlink("pricing.py", repo / "alias_pricing.py")
    iso_ok = tmp_path / "iso_ok"
    _copy_isolated_workspace(repo, iso_ok)
    copied_link = iso_ok / "alias_pricing.py"
    assert copied_link.is_symlink()
    assert os.readlink(copied_link) == "pricing.py"

    # And running mutation oracle against real changed file succeeds with contained symlink present.
    (repo / "pricing.py").write_text(
        "def compute(x: int) -> int:\n    return x + 1 if x > 0 else 0\n",
        encoding="utf-8",
    )
    (repo / "test_pricing.py").write_text(
        "from pricing import compute\n\n"
        "def test_compute() -> None:\n"
        "    assert compute(2) == 3\n"
        "    assert compute(0) == 0\n"
        "    assert compute(-1) == 0\n",
        encoding="utf-8",
    )
    score = await run_diff_mutation_oracle(
        repo,
        MutationOracleConfig(test_command=(sys.executable, "-m", "pytest", "-q")),
        changed_lines={"pricing.py": {2}},
    )
    assert score.total_mutants > 0
    assert score.passed is True


# ---------------------------------------------------------------------------
# 4. Persisted Operator Key in SpeculativeArenaRunner
# ---------------------------------------------------------------------------


async def test_arena_runner_uses_persisted_operator_key_when_no_signing_key_injected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    op_key_path = tmp_path / "keys" / "operator.json"
    monkeypatch.setenv("RDK_OPERATOR_KEY_PATH", str(op_key_path))

    repo = tmp_path / "arena_repo"
    _init_git_repo(repo)

    def _builder(wt: Path) -> str:
        (wt / "pricing.py").write_text(
            "def compute(x: int) -> int:\n    return x + 1 if x > 0 else 0\n",
            encoding="utf-8",
        )
        (wt / "test_pricing.py").write_text(
            "from pricing import compute\n\n"
            "def test_compute() -> None:\n"
            "    assert compute(2) == 3\n"
            "    assert compute(0) == 0\n"
            "    assert compute(-1) == 0\n",
            encoding="utf-8",
        )
        return "built"

    runner = SpeculativeArenaRunner(repo)
    race = await runner.run_race(
        ArenaConfig(
            arena_id="arena-opkey-1",
            run_id="run-opkey-1",
            test_command=(sys.executable, "-m", "pytest", "-q"),
        ),
        (ContenderSpec("c1", "Contender 1", _builder),),
    )
    assert race.winner_id == "c1"
    assert race.attestation_verified is True
    assert race.attestation_path is not None
    assert op_key_path.is_file()

    persisted_kp = Ed25519KeyPair.load_private_key(op_key_path)
    bundle = json.loads(Path(race.attestation_path).read_text(encoding="utf-8"))
    verified = verify_flight_recorder_bundle(bundle, public_key_hex=persisted_kp.public_key_hex)
    assert verified.ok is True


# ---------------------------------------------------------------------------
# 5. Hardened Windows/Docker Validator (Issue #7 + CSV Injection)
# ---------------------------------------------------------------------------


async def test_docker_validator_honors_request_workspace_dir_and_seals_value_errors(
    tmp_path: Path,
) -> None:
    cfg_ws = tmp_path / "config_ws"
    req_ws = tmp_path / "request_ws"
    cfg_ws.mkdir()
    req_ws.mkdir()

    db = KernelDatabase(tmp_path / "kernel.sqlite3")
    try:
        evidence = EvidenceStore(tmp_path / "evidence", db=db)
        cfg = DockerValidatorConfig(image=_VALID_DIGEST_IMAGE, workspace_dir=cfg_ws)
        backend = DockerValidatorBackend(cfg, evidence_store=evidence)

        # 1. Verify DockerValidatorBackend mounts request.workspace_dir (NOT self._config's).
        captured_argv: list[tuple[str, ...]] = []

        async def _fake_run(argv: Any, **_kwargs: Any) -> ProcessTreeResult:
            captured_argv.append(tuple(argv))
            return ProcessTreeResult(tuple(argv), "ok\n", "", 0, False, 5)

        req_ok = ValidationRequest(
            run_id="run_c1_sec",
            task_id="task_c1_sec",
            check_name="ws_honor_check",
            command=("true",),
            workspace_dir=req_ws,
            policy_ctx=_policy_ctx(req_ws),
        )
        with patch("raildeck.runtime.validator.run_process_tree", side_effect=_fake_run):
            ok_out = await backend.validate(req_ok)
        assert ok_out.verdict is ValidationVerdict.PASS
        assert captured_argv
        mount_idx = captured_argv[0].index("--mount")
        assert str(req_ws.resolve()) in captured_argv[0][mount_idx + 1]
        assert str(cfg_ws.resolve()) not in captured_argv[0][mount_idx + 1]

        # 2. Double-quote CSV mount injection raises ValueError in helper, and backend returns
        #    UNAVAILABLE (is_infra_failure=True) sealed with AccessScope(validator_only).
        with pytest.raises(ValueError, match="quote"):
            _build_workspace_mount_args('/tmp/evil",readonly=false,dst=/pwn', "/workspace")

        bad_ws = tmp_path / 'evil"ws'
        req_bad = ValidationRequest(
            run_id="run_c1_sec",
            task_id="task_c1_sec",
            check_name="csv_injection_check",
            command=("true",),
            workspace_dir=bad_ws,
            policy_ctx=_policy_ctx(bad_ws),
        )
        bad_out = await backend.validate(req_bad)
        assert bad_out.verdict is ValidationVerdict.UNAVAILABLE
        assert bad_out.isolation_tier is IsolationTier.TIER_2_CONTAINER
        assert bad_out.is_infra_failure is True
        assert bad_out.evidence_id is not None

        # Verify AccessScope("validator_only", "validator") was preserved on sealed outcome.
        assert evidence.get_index_acl(bad_out.evidence_id) == ("validator_only", "validator")
        sealed = evidence.get_record(bad_out.evidence_id)
        assert sealed.subject["visibility"] == "validator_only"
        assert sealed.subject["role"] == "validator"
        assert sealed.normalized_result["verdict"] == ValidationVerdict.UNAVAILABLE.value
        assert sealed.normalized_result["is_infra_failure"] is True
    finally:
        db.close()


def test_resolve_windows_short_path_uses_windll_and_strips_extended_prefixes() -> None:
    calls: list[tuple[str, bool]] = []
    recorded_fn: list[Any] = []

    def _make_fake_windll(returned_value: str) -> Any:
        class _FakeGetShort:
            argtypes: Any = None
            restype: Any = None

            def __call__(self, _path: str, buf: Any, size: int) -> int:
                if buf is None or size == 0:
                    return len(returned_value) + 1
                buf.value = returned_value
                return len(returned_value)

        def _fake_windll(name: str, *, use_last_error: bool = False) -> Any:
            calls.append((name, use_last_error))
            fn = _FakeGetShort()
            recorded_fn.append(fn)
            return type("_Kernel32", (), {"GetShortPathNameW": fn})()

        return _fake_windll

    # 1. Strips \\?\ prefix and configures argtypes/restype on isolated WinDLL("kernel32").
    with (
        patch("raildeck.runtime.validator.os.name", "nt"),
        patch(
            "raildeck.runtime.validator.ctypes.WinDLL",
            _make_fake_windll(r"\\?\C:\Users\ONEDRI~1\repo"),
            create=True,
        ),
    ):
        resolved = _resolve_windows_short_path(r"C:\Users\OneDrive-F5,Inc.\repo")
    assert resolved == r"C:\Users\ONEDRI~1\repo"
    assert calls[-1] == ("kernel32", True)
    assert recorded_fn[-1].argtypes == [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
    assert recorded_fn[-1].restype == wintypes.DWORD

    # 2. Converts \\?\UNC\server\share\repo -> \\server\share\repo.
    with (
        patch("raildeck.runtime.validator.os.name", "nt"),
        patch(
            "raildeck.runtime.validator.ctypes.WinDLL",
            _make_fake_windll(r"\\?\UNC\fileserver\share\repo"),
            create=True,
        ),
    ):
        assert _resolve_windows_short_path(r"\\fileserver\share,1\repo") == (
            r"\\fileserver\share\repo"
        )

    # 3. Rejects (returns None) if \\?\ persists after stripping.
    with (
        patch("raildeck.runtime.validator.os.name", "nt"),
        patch(
            "raildeck.runtime.validator.ctypes.WinDLL",
            _make_fake_windll(r"\\?\\\?\C:\Users\ONEDRI~1\repo"),
            create=True,
        ),
    ):
        assert _resolve_windows_short_path(r"C:\Users\OneDrive-F5,Inc.\repo") is None
