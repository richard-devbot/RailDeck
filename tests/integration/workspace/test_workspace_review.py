"""Integration tests for root-confined Workspace Files, Git Diff, and Inline Review -> Inbox."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    AutonomyLevel,
    IsolationTier,
    Run,
    Task,
    TaskState,
)
from raildeck.governance.broker import PolicyBroker
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel import ApprovalStore, EvidenceStore, InboxStore, PrincipalCreate, TaskStore
from raildeck.runtime.process_tree import run_process_tree
from raildeck.runtime.worker import StepResult, TaskWorker, WorkerDeps, WorkerStepContext
from raildeck.runtime.workspace import (
    DiffComment,
    WorkspacePathError,
    WorkspaceReviewStore,
    get_git_diff,
    get_git_status,
    list_recent_commits,
    list_tree,
    read_workspace_file,
)
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    HttpRequest,
    HubServer,
)
from raildeck.surfaces.hub.ui.workspace_view import render_workspace_html

pytestmark = pytest.mark.integration

_STATIC_JS = (
    Path(__file__).resolve().parents[3]
    / "src"
    / "raildeck"
    / "surfaces"
    / "hub"
    / "static"
    / "workspace-panel.js"
)


async def _git(repo: Path, *args: str) -> None:
    res = await run_process_tree(("git", *args), cwd=repo, timeout_seconds=10.0)
    assert res.returncode == 0, f"git {' '.join(args)} failed: {res.stderr}"


async def _create_temp_git_repo(tmp_path: Path) -> tuple[Path, Path]:
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("TOP_SECRET_OUTSIDE_CONTENT\n", encoding="utf-8")

    repo = tmp_path / "repo"
    repo.mkdir()
    await _git(repo, "init")
    await _git(repo, "config", "user.name", "Raildeck Tester")
    await _git(repo, "config", "user.email", "tester@raildeck.local")

    (repo / ".gitignore").write_text("*.log\nbuild/\n", encoding="utf-8")
    (repo / "README.md").write_text("# Demo Repo\nLine 2\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hello {name}'\n",
        encoding="utf-8",
    )
    (repo / "src" / "staged.py").write_text("VALUE = 1\n", encoding="utf-8")

    await _git(repo, "add", ".gitignore", "README.md", "src/app.py", "src/staged.py")
    await _git(repo, "commit", "-m", "Initial commit")

    # Ignored & hidden artifacts
    (repo / "debug.log").write_text("ignore me\n", encoding="utf-8")
    (repo / "build").mkdir()
    (repo / "build" / "bundle.js").write_text("ignored build\n", encoding="utf-8")
    (repo / "__pycache__").mkdir()
    (repo / "__pycache__" / "app.cpython-312.pyc").write_bytes(b"\x00\x01\x02")
    (repo / ".venv").mkdir()
    (repo / ".venv" / "pyvenv.cfg").write_text("venv\n", encoding="utf-8")
    (repo / "node_modules").mkdir()
    (repo / "node_modules" / "pkg.js").write_text("nm\n", encoding="utf-8")

    # Binary, secret-bearing, protected credential, and symlink-escape files
    (repo / "blob.bin").write_bytes(b"\x89PNG\r\n\x1a\n\x00\x00binary-payload")
    (repo / "src" / "secrets_sample.txt").write_text(
        "token=ghp_1234567890abcdefghij1234567890\n",
        encoding="utf-8",
    )
    (repo / ".ssh").mkdir()
    (repo / ".ssh" / "id_rsa").write_text("PRIVATE-KEY-DATA\n", encoding="utf-8")
    (repo / ".npmrc").write_text("//registry.npmjs.org/:_authToken=secret\n", encoding="utf-8")
    (repo / "escape_link.txt").symlink_to(outside)

    # Working-tree unstaged edit + staged edit + untracked file
    (repo / "src" / "app.py").write_text(
        "def greet(name: str) -> str:\n    return f'hi {name}!'\n",
        encoding="utf-8",
    )
    (repo / "src" / "staged.py").write_text("VALUE = 2\n", encoding="utf-8")
    await _git(repo, "add", "src/staged.py")
    (repo / "notes.txt").write_text("new untracked note\n", encoding="utf-8")

    return repo, outside


def _seed_run_and_approver(hub: HubServer) -> tuple[str, str]:
    tasks = TaskStore(hub.db)
    approvals = ApprovalStore(hub.db)
    run_id = "run-ws-1"
    tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(hub.workspace_root),
            spec_digest="sha256:ws-spec-1",
            stage="07-code",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_0_WORKTREE,
            state=TaskState.RUNNING,
        )
    )
    task = tasks.create_task(
        Task(
            task_id="task-builder-1",
            run_id=run_id,
            stage="07-code",
            role=AgentRole.BUILDER,
            title="Implement workspace panel",
            state=TaskState.QUEUED,
        )
    )
    tasks.lease_task(task.task_id, "worker-ws")
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Reviewer", ("reviewer", "adjudicator"), "alice-pass!")
    )
    return run_id, task.task_id


async def _login_cookie(hub: HubServer) -> str:
    code = hub.issue_launch_code()
    resp = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert resp.status_code == 302
    return resp.headers["Set-Cookie"].split(";", maxsplit=1)[0]


def _csrf(hub: HubServer, cookie: str) -> str:
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    return sess.csrf_token


async def _unlock_approver(hub: HubServer, cookie: str) -> str:
    resp = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approver-session",
            {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": _csrf(hub, cookie)},
            body=json.dumps({"principal_id": "alice", "secret": "alice-pass!"}).encode("utf-8"),
        )
    )
    assert resp.status_code == 200
    return str(json.loads(resp.body.decode("utf-8"))["token"])


class _CaptureInboxExecutor:
    """Minimal StepExecutor recording inbox whispers drained by TaskWorker."""

    def __init__(self) -> None:
        self.received_bodies: list[str] = []

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        self.received_bodies.extend(msg.body for msg in ctx.unread_messages)
        return StepResult(succeeded=True, summary="drained whispers")


async def test_disk_filtering_binary_sniff_redaction_and_confinement(tmp_path: Path) -> None:
    repo, _ = await _create_temp_git_repo(tmp_path)

    tree = list_tree(repo)
    paths = {entry.path for entry in tree.entries}
    assert "README.md" in paths
    assert "src/app.py" in paths
    assert "notes.txt" in paths
    # Ignored by .gitignore, hidden build dirs, symlinks outside root, and credentials
    for forbidden in (
        ".git",
        "debug.log",
        "build",
        "build/bundle.js",
        "__pycache__",
        ".venv",
        "node_modules",
        "escape_link.txt",
        ".ssh",
        ".ssh/id_rsa",
        ".npmrc",
    ):
        assert forbidden not in paths

    bounded = list_tree(repo, max_entries=2)
    assert len(bounded.entries) == 2
    assert bounded.truncated is True
    assert bounded.total_omitted > 0

    binary = read_workspace_file(repo, "blob.bin")
    assert binary.is_binary is True
    assert binary.content == ""
    assert binary.size > 0

    redacted = read_workspace_file(repo, "src/secrets_sample.txt", redactor=SecretRedactor())
    assert "[REDACTED]" in redacted.content
    assert "ghp_1234567890" not in redacted.content
    assert "github_token" in redacted.redacted_categories

    for bad_path in (
        "../outside_secret.txt",
        "src/../../outside_secret.txt",
        "/etc/passwd",
        "escape_link.txt",
        ".git/HEAD",
        ".ssh/id_rsa",
        ".npmrc",
        "bad\x00path.txt",
    ):
        with pytest.raises(WorkspacePathError):
            read_workspace_file(repo, bad_path)


async def test_git_status_diff_commits_and_non_git_fallback(tmp_path: Path) -> None:
    repo, _ = await _create_temp_git_repo(tmp_path)

    status = await get_git_status(repo)
    assert status.is_repo is True
    status_paths = {e.path: e.label for e in status.entries}
    assert status_paths["src/app.py"] == "modified"
    assert status_paths["src/staged.py"] == "modified"
    assert status_paths["notes.txt"] == "untracked"

    unstaged = await get_git_diff(repo, staged=False, path="src/app.py")
    assert unstaged.is_repo is True
    assert "-    return f'hello {name}'" in unstaged.diff_text
    assert "+    return f'hi {name}!'" in unstaged.diff_text

    staged = await get_git_diff(repo, staged=True, path="src/staged.py")
    assert "-VALUE = 1" in staged.diff_text
    assert "+VALUE = 2" in staged.diff_text

    untracked = await get_git_diff(repo, staged=False, path="notes.txt")
    assert "+new untracked note" in untracked.diff_text

    commits = await list_recent_commits(repo, limit=10)
    assert len(commits) == 1
    assert commits[0].subject == "Initial commit"
    assert commits[0].author == "Raildeck Tester"

    plain_dir = tmp_path / "not_a_repo"
    plain_dir.mkdir()
    (plain_dir / "hello.txt").write_text("plain\n", encoding="utf-8")
    assert (await get_git_status(plain_dir)).is_repo is False
    assert (await get_git_diff(plain_dir)).is_repo is False
    assert await list_recent_commits(plain_dir) == []


async def test_hub_workspace_read_routes_and_security(tmp_path: Path) -> None:
    repo, _ = await _create_temp_git_repo(tmp_path)
    hub = HubServer(repo, db_path=tmp_path / "state" / "kernel.sqlite3")
    try:
        _seed_run_and_approver(hub)
        cookie = await _login_cookie(hub)
        read_hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}

        tree_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/workspace/tree", read_hdrs)
        )
        assert tree_resp.status_code == 200
        tree_json = json.loads(tree_resp.body.decode("utf-8"))
        assert any(e["path"] == "src/app.py" for e in tree_json["entries"])
        assert tree_json["git"]["is_repo"] is True
        assert len(tree_json["commits"]) == 1

        for bad in ("../outside_secret.txt", "escape_link.txt", ".ssh/id_rsa", "/etc/passwd"):
            bad_resp = await hub.handle_http_request(
                HttpRequest("GET", "/api/workspace/file", read_hdrs, query={"path": [bad]})
            )
            assert bad_resp.status_code in {400, 403}

        file_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/workspace/file",
                read_hdrs,
                query={"path": ["src/secrets_sample.txt"]},
            )
        )
        assert file_resp.status_code == 200
        assert "[REDACTED]" in json.loads(file_resp.body.decode("utf-8"))["content"]

        diff_resp = await hub.handle_http_request(
            HttpRequest("GET", "/api/workspace/diff", read_hdrs, query={"path": ["src/app.py"]})
        )
        assert diff_resp.status_code == 200
        diff_body = json.loads(diff_resp.body.decode("utf-8"))["diff_text"]
        assert "+    return f'hi {name}!'" in diff_body
    finally:
        hub.close()


async def test_hub_workspace_approver_whisper_to_inbox_and_html_xss(tmp_path: Path) -> None:
    repo, _ = await _create_temp_git_repo(tmp_path)
    hub = HubServer(repo, db_path=tmp_path / "state" / "kernel.sqlite3")
    try:
        run_id, task_id = _seed_run_and_approver(hub)
        cookie = await _login_cookie(hub)
        token = await _unlock_approver(hub, cookie)
        read_hdrs = {"host": "127.0.0.1:8770", "cookie": cookie}
        approver_hdrs = {
            **read_hdrs,
            "x-raildeck-csrf": _csrf(hub, cookie),
            APPROVE_TOKEN_HEADER: token,
        }

        whisper_payload = json.dumps(
            {
                "run_id": run_id,
                "file_path": "src/app.py",
                "line_number": 2,
                "side": "new",
                "body": "Please keep greeting formal <script>alert(1)</script>",
                "action": "whisper",
            }
        ).encode("utf-8")
        no_auth = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/workspace/comment",
                {"host": "127.0.0.1:8770"},
                body=whisper_payload,
            )
        )
        assert no_auth.status_code == 401

        no_approver = await hub.handle_http_request(
            HttpRequest("POST", "/api/workspace/comment", read_hdrs, body=whisper_payload)
        )
        assert no_approver.status_code == 403

        posted = await hub.handle_http_request(
            HttpRequest("POST", "/api/workspace/comment", approver_hdrs, body=whisper_payload)
        )
        assert posted.status_code == 201
        posted_json: dict[str, Any] = json.loads(posted.body.decode("utf-8"))
        assert posted_json["ok"] is True
        assert posted_json["comment"]["author"] == "alice"
        assert posted_json["inbox_message_id"] is not None

        inbox = InboxStore(hub.db)
        unread = inbox.receive_unread(run_id, task_id)
        assert len(unread) == 1
        assert unread[0].direction == "manager_to_agent"
        assert unread[0].kind == "whisper"
        assert "src/app.py:2" in unread[0].body

        tasks_store = TaskStore(hub.db)
        executor = _CaptureInboxExecutor()
        worker = TaskWorker(
            WorkerDeps(
                task_store=tasks_store,
                broker=PolicyBroker(),
                evidence_store=EvidenceStore(tmp_path / "state" / "evidence", db=hub.db),
                inbox_store=inbox,
            ),
            worker_id="worker-ws",
        )
        worker_res = await worker.execute_task(
            tasks_store.get_run(run_id), tasks_store.get_task(task_id), executor
        )
        assert worker_res.succeeded is True
        assert any("src/app.py:2" in body for body in executor.received_bodies)
        assert inbox.receive_unread(run_id, task_id) == []

        events = hub.stores.outbox.list_events(run_id, after_seq=0, limit=50)
        assert any(evt.event_type == "workspace.comment" for evt in events)

        comments_resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/workspace/comments",
                read_hdrs,
                query={"run_id": [run_id], "file_path": ["src/app.py"]},
            )
        )
        assert comments_resp.status_code == 200
        comments_json = json.loads(comments_resp.body.decode("utf-8"))
        assert comments_json["count"] == 1
        assert comments_json["comments"][0]["action"] == "whisper"

        page_resp = await hub.handle_http_request(
            HttpRequest("GET", "/workspace", read_hdrs, query={"run_id": [run_id]})
        )
        assert page_resp.status_code == 200
        html = page_resp.body.decode("utf-8")
        assert "/static/workspace-panel.js" in html
        assert "<script>alert(1)</script>" not in html
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html
        assert page_resp.headers["X-Content-Type-Options"] == "nosniff"
    finally:
        hub.close()


async def test_hub_workspace_comment_duplicate_id_and_missing_run_errors(tmp_path: Path) -> None:
    repo, _ = await _create_temp_git_repo(tmp_path)
    hub = HubServer(repo, db_path=tmp_path / "state" / "kernel.sqlite3")
    try:
        run_id, _ = _seed_run_and_approver(hub)
        cookie = await _login_cookie(hub)
        token = await _unlock_approver(hub, cookie)
        approver_hdrs = {
            "host": "127.0.0.1:8770",
            "cookie": cookie,
            "x-raildeck-csrf": _csrf(hub, cookie),
            APPROVE_TOKEN_HEADER: token,
        }

        dup_payload = json.dumps(
            {
                "comment_id": "cmt-fixed-1",
                "run_id": run_id,
                "file_path": "src/app.py",
                "line_number": 1,
                "side": "new",
                "body": "First post",
                "action": "comment",
            }
        ).encode("utf-8")
        first = await hub.handle_http_request(
            HttpRequest("POST", "/api/workspace/comment", approver_hdrs, body=dup_payload)
        )
        assert first.status_code == 201
        second = await hub.handle_http_request(
            HttpRequest("POST", "/api/workspace/comment", approver_hdrs, body=dup_payload)
        )
        assert second.status_code == 409

        missing_run_payload = json.dumps(
            {
                "run_id": "run-does-not-exist",
                "file_path": "src/app.py",
                "line_number": 2,
                "side": "new",
                "body": "Whisper to unknown run",
                "action": "whisper",
            }
        ).encode("utf-8")
        missing = await hub.handle_http_request(
            HttpRequest("POST", "/api/workspace/comment", approver_hdrs, body=missing_run_payload)
        )
        assert missing.status_code == 404
    finally:
        hub.close()


def test_render_workspace_html_xss_and_static_island_budget(tmp_path: Path) -> None:
    comment = DiffComment(
        comment_id="cmt-xss-1",
        run_id="run<script>bad()</script>",
        file_path="src/<img onerror=alert(1)>.py",
        line_number=7,
        side="new",
        body="Fix </script><script>evil()</script>",
        author="<b>alice</b>",
        action="reject",
    )
    html = render_workspace_html(
        "run<script>bad()</script>",
        [{"name": "<b>bad.py</b>", "path": "src/<b>bad.py</b>", "is_dir": False, "size": 12}],
        "+++ b/app.py\n+<script>alert('diff')</script>\n",
        [comment],
    )
    assert "<script>bad()</script>" not in html
    assert "<script>evil()</script>" not in html
    assert "<script>alert('diff')</script>" not in html
    assert "<img onerror=alert(1)>" not in html
    assert "/static/workspace-panel.js" in html

    # Verify static JS island exists, respects <=350 LOC budget, and avoids innerHTML
    js_text = _STATIC_JS.read_text(encoding="utf-8")
    js_lines = js_text.splitlines()
    assert len(js_lines) <= 350
    assert "/api/workspace/file" in js_text
    assert "/api/workspace/diff" in js_text
    assert "/api/workspace/comment" in js_text
    assert "X-Raildeck-Approve-Token" in js_text
    assert ".innerHTML" not in js_text

    # Standalone WorkspaceReviewStore test without inbox whisper
    from raildeck.kernel.db import KernelDatabase

    with KernelDatabase(tmp_path / "solo.sqlite3") as db:
        store = WorkspaceReviewStore(db)
        saved = store.add_comment(
            DiffComment(
                comment_id="cmt-solo-1",
                run_id="run-solo",
                file_path="README.md",
                line_number=1,
                side="new",
                body="Looks good",
                author="alice",
                action="comment",
            )
        )
        assert saved.comment_id == "cmt-solo-1"
        assert len(store.list_comments("run-solo")) == 1
