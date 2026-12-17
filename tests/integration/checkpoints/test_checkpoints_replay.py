"""Phase 4 integration tests: CoW checkpoints, time-travel replay, CLI, and Hub forking."""

from __future__ import annotations

import json
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

from raildeck.contracts import AutonomyLevel, IsolationTier, Run, TaskState
from raildeck.kernel import ApprovalStore, InboxStore, KernelDatabase, PrincipalCreate, TaskStore
from raildeck.runtime.checkpoints import (
    CheckpointGraph,
    CheckpointIntegrityError,
    SymlinkEscapeError,
    compute_tree_digest,
    list_tree_files,
)
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    SESSION_COOKIE_NAME,
    HttpRequest,
    HubServer,
)

pytestmark = pytest.mark.integration


def _evolve_three_steps(
    workspace: Path,
    graph: CheckpointGraph,
    run_id: str,
) -> tuple[str, str, str]:
    """Create 3 distinct workspace evolution states and record checkpoints for Steps 0, 1, 2."""
    workspace.mkdir(parents=True, exist_ok=True)
    # .git internals must always be safely excluded from snapshot and tree digest.
    git_dir = workspace / ".git"
    git_dir.mkdir(exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")

    # Step 0: initial state
    (workspace / "app.py").write_text("VERSION = 0\nprint('init')\n", encoding="utf-8")
    (workspace / "README.md").write_text("# Demo\nStep 0\n", encoding="utf-8")
    cp0 = graph.record_checkpoint(run_id, 0, workspace, label="Step 0: initial scaffold")

    # Step 1: modify app.py and add utils.py
    (workspace / "app.py").write_text(
        "VERSION = 1\nfrom utils import greet\nprint(greet())\n", encoding="utf-8"
    )
    (workspace / "utils.py").write_text(
        "def greet() -> str:\n    return 'step-1'\n", encoding="utf-8"
    )
    cp1 = graph.record_checkpoint(run_id, 1, workspace, label="Step 1: add utils")

    # Step 2: modify app.py, delete README.md, add nested config.json
    (workspace / "app.py").write_text("VERSION = 2\nprint('broken regression')\n", encoding="utf-8")
    (workspace / "README.md").unlink()
    (workspace / "sub").mkdir(exist_ok=True)
    (workspace / "sub" / "config.json").write_text('{"mode": "v2"}\n', encoding="utf-8")
    cp2 = graph.record_checkpoint(run_id, 2, workspace, label="Step 2: regression")
    return cp0.checkpoint_id, cp1.checkpoint_id, cp2.checkpoint_id


def test_cow_snapshots_verification_scrubbing_and_symlink_safety(tmp_path: Path) -> None:
    """Verify CoW snapshotting across 3 steps, SHA-256 verification, scrub, and tamper rejection."""
    workspace = tmp_path / "workspace"
    state_dir = tmp_path / "state"

    with CheckpointGraph(state_dir) as graph:
        cp0_id, cp1_id, cp2_id = _evolve_three_steps(workspace, graph, "run-evo-1")
        timeline = graph.list_timeline("run-evo-1")
        assert [n.step_seq for n in timeline] == [0, 1, 2]
        assert timeline[0].parent_id is None
        assert timeline[1].parent_id == cp0_id
        assert timeline[2].parent_id == cp1_id

        # Distinct content-addressed SHA-256 tree digests; .git excluded.
        digests = {n.tree_digest for n in timeline}
        assert len(digests) == 3
        for node in timeline:
            assert node.tree_digest.startswith("sha256:")
            assert not (Path(node.snapshot_path) / ".git").exists()
            if sys.platform == "darwin":
                assert node.strategy in {"apfs_cow", "stdlib_copy"}

        # Scrubbing backward to Step 1 shows exact Step 1 contents & Step 0->1 diffs.
        insp1 = graph.inspect_checkpoint(cp1_id)
        assert insp1.verified is True
        assert insp1.files == ("README.md", "app.py", "utils.py")
        diff_map = {d.path: d for d in insp1.diffs}
        assert set(diff_map) == {"app.py", "utils.py"}
        assert diff_map["app.py"].status == "modified"
        assert "+VERSION = 1" in diff_map["app.py"].unified_diff
        assert diff_map["utils.py"].status == "added"
        assert "VERSION = 1" in graph.read_checkpoint_file(cp1_id, "app.py")

        # Symlink escaping workspace root is strictly rejected.
        outside = tmp_path / "secret.txt"
        outside.write_text("TOP_SECRET", encoding="utf-8")
        escape_link = workspace / "leak.txt"
        escape_link.symlink_to(outside)
        with pytest.raises(SymlinkEscapeError):
            graph.record_checkpoint("run-evo-1", 3, workspace, label="should-fail")
        escape_link.unlink()

        # 1-byte tamper in Step 2 snapshot fails verification AND blocks read & forking fail-closed.
        cp2_node = graph.get_checkpoint(cp2_id)
        tamper_target = Path(cp2_node.snapshot_path) / "app.py"
        if os.name == "posix":
            os.chmod(tamper_target, 0o644)
        tamper_target.write_text(tamper_target.read_text(encoding="utf-8") + "!", encoding="utf-8")
        insp2 = graph.inspect_checkpoint(cp2_id)
        assert insp2.verified is False
        assert insp2.error and "Digest mismatch" in insp2.error
        with pytest.raises(CheckpointIntegrityError):
            graph.read_checkpoint_file(cp2_id, "app.py")
        with pytest.raises(CheckpointIntegrityError):
            graph.fork_timeline(
                cp2_id,
                new_run_id="run-tampered-fork",
                fork_workspace_dir=tmp_path / "tampered-fork",
            )


def test_fork_timeline_isolates_workspace_and_delivers_whisper(tmp_path: Path) -> None:
    """Forking from Step 1 creates isolated CoW copy + Run + whisper without mutating originals."""
    workspace = tmp_path / "workspace"
    state_dir = tmp_path / "state"
    db_path = state_dir / "kernel.sqlite3"
    fork_dir = tmp_path / "forked-workspace"

    with KernelDatabase(db_path) as db, CheckpointGraph(state_dir) as graph:
        tasks = TaskStore(db)
        inbox = InboxStore(db)
        tasks.create_run(
            Run(
                run_id="run-main",
                workspace_root=str(workspace),
                spec_digest="sha256:spec-main",
                stage="build",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                isolation_tier=IsolationTier.TIER_0_WORKTREE,
                state=TaskState.RUNNING,
            )
        )
        cp0_id, cp1_id, cp2_id = _evolve_three_steps(workspace, graph, "run-main")
        original_live_digest = compute_tree_digest(workspace)

        fork = graph.fork_timeline(
            cp1_id,
            new_run_id="run-fork-1",
            fork_workspace_dir=fork_dir,
            whisper="Avoid global state; use pure function in utils.py",
            model_hint="gemini-2.5-pro",
            db=db,
            inbox=inbox,
        )
        assert fork.source_checkpoint_id == cp1_id
        assert fork.created_run_id == "run-fork-1"
        assert fork.whisper_message_id is not None
        cp1_node = graph.get_checkpoint(cp1_id)
        assert compute_tree_digest(fork_dir) == fork.tree_digest
        assert list_tree_files(fork_dir) == list_tree_files(cp1_node.snapshot_path)
        assert (fork_dir / "README.md").exists()
        assert "VERSION = 1" in (fork_dir / "app.py").read_text(encoding="utf-8")

        # Mutating the forked workspace must NEVER touch original workspace or Step 0/1/2 snapshots.
        (fork_dir / "app.py").write_text("VERSION = 999\n", encoding="utf-8")
        (fork_dir / "new_branch_only.txt").write_text("fork-only\n", encoding="utf-8")

        assert compute_tree_digest(workspace) == original_live_digest
        assert "VERSION = 2" in (workspace / "app.py").read_text(encoding="utf-8")
        assert not (workspace / "new_branch_only.txt").exists()
        for cp_id in (cp0_id, cp1_id, cp2_id):
            assert graph.inspect_checkpoint(cp_id).verified is True

        # Forked Run & Manager whisper persisted in KernelDatabase / InboxStore.
        forked_run = tasks.get_run("run-fork-1")
        assert forked_run.workspace_root == str(fork_dir.resolve())
        msgs = inbox.receive_unread("run-fork-1", "builder")
        assert len(msgs) == 1
        assert msgs[0].kind == "whisper"
        assert "pure function" in msgs[0].body
        assert msgs[0].payload["model_hint"] == "gemini-2.5-pro"
        assert msgs[0].payload["source_checkpoint_id"] == cp1_id


def test_cli_replay_roundtrip_and_cold_start_isolation(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Exercise `rdk replay snapshot/list/inspect/fork` round-trip and fast CLI cold-start."""
    workspace = tmp_path / "ws"
    state_dir = tmp_path / "state"
    fork_dir = tmp_path / "cli-fork"
    db_path = state_dir / "kernel.sqlite3"
    workspace.mkdir()
    (workspace / "hello.py").write_text("print('v1')\n", encoding="utf-8")

    rc = cli_main(
        [
            "replay", "snapshot",
            "--run-id", "run-cli-1",
            "--step", "1",
            "--workspace", str(workspace),
            "--state-dir", str(state_dir),
            "--label", "cli-step-1",
            "--json",
        ]
    )
    assert rc == 0
    snap_data = json.loads(capsys.readouterr().out)
    cp_id = str(snap_data["checkpoint_id"])

    rc = cli_main(
        ["replay", "list", "--run-id", "run-cli-1", "--state-dir", str(state_dir), "--json"]
    )
    assert rc == 0
    listed = json.loads(capsys.readouterr().out)
    assert len(listed["checkpoints"]) == 1
    assert listed["checkpoints"][0]["checkpoint_id"] == cp_id

    rc = cli_main(
        [
            "replay", "inspect", cp_id,
            "--state-dir", str(state_dir),
            "--file", "hello.py",
            "--json",
        ]
    )
    assert rc == 0
    inspected = json.loads(capsys.readouterr().out)
    assert inspected["verified"] is True
    assert inspected["file_content"] == "print('v1')\n"

    rc = cli_main(
        [
            "replay", "fork", cp_id,
            "--new-run-id", "run-cli-fork",
            "--fork-dir", str(fork_dir),
            "--state-dir", str(state_dir),
            "--db", str(db_path),
            "--whisper", "Try fast path",
            "--model-hint", "o3-mini",
            "--json",
        ]
    )
    assert rc == 0
    forked = json.loads(capsys.readouterr().out)
    assert forked["new_run_id"] == "run-cli-fork"
    assert (fork_dir / "hello.py").read_text(encoding="utf-8") == "print('v1')\n"

    # Cold-start check: `rdk replay --help` avoids eager runtime/sqlite3/pydantic imports.
    t0 = time.perf_counter()
    proc = subprocess.run(
        [
            sys.executable, "-c",
            "import sys; from raildeck.surfaces.cli.app import build_parser; "
            "build_parser(); "
            "assert 'raildeck.runtime.checkpoints' not in sys.modules; "
            "assert 'sqlite3' not in sys.modules; "
            "assert 'pydantic' not in sys.modules",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert proc.returncode == 0, proc.stderr
    assert elapsed_ms < 1500.0


def _seed_hub_timeline(hub: HubServer, tmp_path: Path) -> str:
    tasks = TaskStore(hub.db)
    approvals = ApprovalStore(hub.db)
    tasks.create_run(
        Run(
            run_id="run-hub-tl",
            workspace_root=str(tmp_path),
            spec_digest="sha256:spec-hub-tl",
            stage="build",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_0_WORKTREE,
            state=TaskState.RUNNING,
        )
    )
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Manager", ("reviewer", "adjudicator"), "alice-secret!")
    )
    (tmp_path / "src_file.py").write_text("X = 1\n", encoding="utf-8")
    with CheckpointGraph(hub.db.path.parent) as graph:
        cp0 = graph.record_checkpoint(
            "run-hub-tl", 0, tmp_path, label='<script>alert("xss")</script>'
        )
        (tmp_path / "src_file.py").write_text("X = 2\n", encoding="utf-8")
        graph.record_checkpoint("run-hub-tl", 1, tmp_path, label="Step 1: bump X")
    return cp0.checkpoint_id


async def _login_and_unlock(hub: HubServer) -> tuple[dict[str, str], dict[str, str]]:
    code = hub.issue_launch_code()
    login = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    read_hdrs = {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token}
    creds = json.dumps({"principal_id": "alice", "secret": "alice-secret!"}).encode("utf-8")
    tok_resp = await hub.handle_http_request(
        HttpRequest("POST", "/api/approver-session", read_hdrs, body=creds)
    )
    assert tok_resp.status_code == 200
    token = str(json.loads(tok_resp.body)["token"])
    return read_hdrs, {**read_hdrs, APPROVE_TOKEN_HEADER: token}


async def test_hub_timeline_routes_auth_xss_and_fork_execution(tmp_path: Path) -> None:
    """Verify Hub auto-discovery, 3-tier auth, XSS escaping, and POST /api/timeline/fork."""
    hub = HubServer(tmp_path)
    try:
        assert "raildeck.surfaces.hub.routes.timeline" in hub.discovered_route_modules
        cp0_id = _seed_hub_timeline(hub, tmp_path)

        # Tier 1: unauthenticated requests blocked with 401.
        for method, path in (
            ("GET", "/timeline"),
            ("GET", "/api/timeline"),
            ("POST", "/api/timeline/fork"),
        ):
            unauth = await hub.handle_http_request(
                HttpRequest(method, path, {"host": "127.0.0.1:8770"})
            )
            assert unauth.status_code == 401

        read_hdrs, approver_hdrs = await _login_and_unlock(hub)

        # GET /timeline renders scrubber, XSS-escaped label, and Fork Timeline Here form.
        page = await hub.handle_http_request(
            HttpRequest("GET", "/timeline", read_hdrs, query={"run_id": ["run-hub-tl"]})
        )
        assert page.status_code == 200
        html_doc = page.body.decode("utf-8")
        assert 'id="timeline-scrubber"' in html_doc
        assert "Fork Timeline Here" in html_doc
        assert '<script>alert("xss")</script>' not in html_doc
        assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_doc
        for stale_var in ("var(--bd)", "var(--fg)", "var(--mut)"):
            assert stale_var not in html_doc

        # GET /api/timeline returns JSON timeline & verified inspection.
        api_res = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/timeline",
                read_hdrs,
                query={"run_id": ["run-hub-tl"], "checkpoint_id": [cp0_id]},
            )
        )
        assert api_res.status_code == 200
        api_data = json.loads(api_res.body)
        assert api_data["run_id"] == "run-hub-tl"
        assert len(api_data["checkpoints"]) == 2
        assert api_data["selected"]["verified"] is True

        # POST /api/timeline/fork with read-only cookie MUST fail with 403 (approver required).
        fork_body = json.dumps(
            {
                "checkpoint_id": cp0_id,
                "new_run_id": "run-hub-fork-1",
                "whisper": "Retry Step 0 cleanly",
                "model_hint": "gemini-2.5-pro",
            }
        ).encode("utf-8")
        forbidden = await hub.handle_http_request(
            HttpRequest("POST", "/api/timeline/fork", read_hdrs, body=fork_body)
        )
        assert forbidden.status_code == 403

        # Approver-authenticated POST /api/timeline/fork materializes isolated CoW fork + whisper.
        fork_resp = await hub.handle_http_request(
            HttpRequest("POST", "/api/timeline/fork", approver_hdrs, body=fork_body)
        )
        assert fork_resp.status_code == 201
        fork_payload = json.loads(fork_resp.body)
        assert fork_payload["ok"] is True
        assert fork_payload["actor"] == "alice"
        fork_ws = Path(fork_payload["fork"]["fork_workspace_dir"])
        assert (fork_ws / "src_file.py").read_text(encoding="utf-8") == "X = 1\n"
        assert (tmp_path / "src_file.py").read_text(encoding="utf-8") == "X = 2\n"
        unread = hub.stores.inbox.receive_unread("run-hub-fork-1", "builder")
        assert len(unread) == 1
        assert unread[0].body == "Retry Step 0 cleanly"
    finally:
        hub.close()


async def test_hub_timeline_fork_confinement_and_fail_closed_approver(tmp_path: Path) -> None:
    """Reject HTTP fork_workspace_dir escapes with 400 and fail closed 403 when approver missing."""
    from raildeck.surfaces.hub.routes.timeline import _route_timeline_fork

    hub = HubServer(tmp_path)
    try:
        cp0_id = _seed_hub_timeline(hub, tmp_path)
        read_hdrs, approver_hdrs = await _login_and_unlock(hub)

        # Defense-in-depth: direct route invocation without approver token MUST fail closed (403).
        direct_body = json.dumps({"checkpoint_id": cp0_id, "new_run_id": "run-no-auth"}).encode()
        direct_resp = _route_timeline_fork(
            hub, HttpRequest("POST", "/api/timeline/fork", read_hdrs, body=direct_body)
        )
        assert direct_resp.status_code == 403

        # HTTP fork_workspace_dir escaping <state_dir>/forks MUST be rejected with 400.
        outside_abs = tmp_path / "escaped-host-dir"
        for bad_dir in (str(outside_abs), "../../escaped-rel-dir", "."):
            bad_body = json.dumps(
                {
                    "checkpoint_id": cp0_id,
                    "new_run_id": "run-escape-attempt",
                    "fork_workspace_dir": bad_dir,
                }
            ).encode("utf-8")
            bad_resp = await hub.handle_http_request(
                HttpRequest("POST", "/api/timeline/fork", approver_hdrs, body=bad_body)
            )
            assert bad_resp.status_code == 400, f"Expected 400 for bad_dir={bad_dir!r}"
        assert not outside_abs.exists()

        # Valid confined relative subdir inside <state_dir>/forks succeeds cleanly (201).
        ok_body = json.dumps(
            {
                "checkpoint_id": cp0_id,
                "new_run_id": "run-confined-ok",
                "fork_workspace_dir": "safe-branch-1",
            }
        ).encode("utf-8")
        ok_resp = await hub.handle_http_request(
            HttpRequest("POST", "/api/timeline/fork", approver_hdrs, body=ok_body)
        )
        assert ok_resp.status_code == 201
        fork_ws = Path(json.loads(ok_resp.body)["fork"]["fork_workspace_dir"]).resolve()
        forks_root = (hub.db.path.parent / "forks").resolve()
        assert fork_ws.is_relative_to(forks_root)
        assert (fork_ws / "src_file.py").read_text(encoding="utf-8") == "X = 1\n"
    finally:
        hub.close()


def _populate_hardened_workspace(workspace: Path) -> None:
    workspace.mkdir()
    for rel, content in (
        ("build/artifact.o", "root-build-drop\n"),
        ("dist/bundle.js", "root-dist-drop\n"),
        ("src/build/builder.py", "BUILD = True\n"),
        ("pkg/dist/distribute.py", "DIST = True\n"),
        ("app/target/target.py", "TARGET = True\n"),
        ("main.py", "MAIN = 1\n"),
    ):
        target = workspace / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
    (workspace / "src" / "__pycache__").mkdir(parents=True)
    (workspace / "src" / "__pycache__" / "builder.cpython-312.pyc").write_bytes(b"pyc")
    (workspace / "src" / "main_link.py").symlink_to((workspace / "main.py").resolve())
    if os.name == "posix" and hasattr(os, "mkfifo"):
        os.mkfifo(workspace / "ipc.pipe")


def test_cow_hardening_root_excludes_fifo_mode_tamper_abs_symlink_and_cli_fail_closed(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify root-scoped excludes, FIFO skip, chmod tamper, abs symlink rewrite, and CLI guard."""
    workspace = tmp_path / "ws_hardened"
    state_dir = tmp_path / "state_hardened"
    _populate_hardened_workspace(workspace)

    with CheckpointGraph(state_dir) as graph:
        cp = graph.record_checkpoint("run-hard-1", 0, workspace, label="hardened")
        snap_root = Path(cp.snapshot_path)

        files = list_tree_files(snap_root)
        assert "src/build/builder.py" in files
        assert "pkg/dist/distribute.py" in files
        assert "app/target/target.py" in files
        assert "build/artifact.o" not in files
        assert "dist/bundle.js" not in files
        assert "src/__pycache__/builder.cpython-312.pyc" not in files
        assert "ipc.pipe" not in files
        assert not (snap_root / "ipc.pipe").exists()

        # Contained absolute symlink rewritten to relative target.
        snap_link = snap_root / "src" / "main_link.py"
        assert snap_link.is_symlink()
        rewritten = os.readlink(snap_link)
        assert not os.path.isabs(rewritten)
        assert rewritten.replace("\\", "/") == "../main.py"

        # Immutable snapshot permissions + chmod u+w tamper detection (even with unchanged bytes).
        if os.name == "posix":
            snap_main = snap_root / "main.py"
            assert stat.S_IMODE(os.lstat(snap_main).st_mode) == 0o444
            assert stat.S_IMODE(os.lstat(snap_root / "src").st_mode) == 0o555
            assert graph.inspect_checkpoint(cp.checkpoint_id).verified is True

            os.chmod(snap_main, 0o644)
            tampered_insp = graph.inspect_checkpoint(cp.checkpoint_id)
            assert tampered_insp.verified is False
            assert tampered_insp.error and "Digest mismatch" in tampered_insp.error

            # `rdk replay inspect --file` MUST fail closed (exit 1) and refuse file content.
            rc = cli_main(
                [
                    "replay",
                    "inspect",
                    cp.checkpoint_id,
                    "--state-dir",
                    str(state_dir),
                    "--file",
                    "main.py",
                    "--json",
                ]
            )
            assert rc == 1
            out_data = json.loads(capsys.readouterr().out)
            assert out_data["verified"] is False
            assert "file_content" not in out_data
            assert "MAIN = 1" not in json.dumps(out_data)
