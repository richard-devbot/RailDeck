"""Async git status, unified diff, and recent commit inspection via process_tree (Layer 4)."""

from __future__ import annotations

import difflib
from dataclasses import dataclass
from pathlib import Path

from raildeck.governance.secrets import SecretRedactor
from raildeck.runtime.process_tree import ProcessTreeResult, run_process_tree
from raildeck.runtime.workspace.disk import read_workspace_file, resolve_workspace_path

_GIT_TIMEOUT_SECONDS = 10.0
_FIELD_SEP = "\x1f"


@dataclass(frozen=True)
class GitStatusEntry:
    """Single porcelain status item from a git working tree."""

    status: str
    path: str
    label: str

    def to_dict(self) -> dict[str, str]:
        """Serialize status entry for Hub JSON responses."""
        return {"status": self.status, "path": self.path, "label": self.label}


@dataclass(frozen=True)
class GitStatusResult:
    """Working tree git status result with graceful non-git fallback."""

    is_repo: bool
    branch: str = ""
    entries: tuple[GitStatusEntry, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize git status for Hub JSON responses."""
        return {
            "is_repo": self.is_repo,
            "branch": self.branch,
            "entries": [entry.to_dict() for entry in self.entries],
            "error": self.error,
        }


@dataclass(frozen=True)
class GitDiffResult:
    """Unified diff result for staged or unstaged changes."""

    is_repo: bool
    staged: bool
    path: str | None
    diff_text: str
    error: str = ""

    def to_dict(self) -> dict[str, object]:
        """Serialize diff output for Hub JSON responses."""
        return {
            "is_repo": self.is_repo,
            "staged": self.staged,
            "path": self.path,
            "diff_text": self.diff_text,
            "error": self.error,
        }


@dataclass(frozen=True)
class GitCommit:
    """Summary metadata for one git commit."""

    sha: str
    short_sha: str
    subject: str
    author: str
    authored_at: str

    def to_dict(self) -> dict[str, str]:
        """Serialize commit metadata for Hub JSON responses."""
        return {
            "sha": self.sha,
            "short_sha": self.short_sha,
            "subject": self.subject,
            "author": self.author,
            "authored_at": self.authored_at,
        }


def _status_label(code: str) -> str:
    letters = code.strip()
    if letters == "??":
        return "untracked"
    for flag, word in (("U", "conflicted"), ("D", "deleted"), ("A", "added"), ("R", "renamed")):
        if flag in letters:
            return word
    return "modified"


async def _run_git(root: Path, *args: str) -> ProcessTreeResult | None:
    try:
        return await run_process_tree(
            ("git", "-c", "core.quotepath=off", *args),
            cwd=root,
            timeout_seconds=_GIT_TIMEOUT_SECONDS,
        )
    except OSError:
        return None


async def _is_git_repo(root: Path) -> bool:
    if not root.is_dir():
        return False
    probe = await _run_git(root, "rev-parse", "--is-inside-work-tree")
    return probe is not None and probe.returncode == 0 and probe.stdout.strip() == "true"


def _parse_porcelain_z(stdout: str) -> tuple[GitStatusEntry, ...]:
    entries: list[GitStatusEntry] = []
    fields = iter(stdout.split("\x00"))
    for item in fields:
        if len(item) < 4:
            continue
        code, rel_path = item[:2], item[3:]
        if "R" in code or "C" in code:
            next(fields, None)
        entries.append(GitStatusEntry(status=code, path=rel_path, label=_status_label(code)))
    return tuple(entries)


async def get_git_status(root: Path | str) -> GitStatusResult:
    """Return async git branch and working-tree status, falling back cleanly outside git."""
    base = Path(root).resolve()
    if not await _is_git_repo(base):
        return GitStatusResult(is_repo=False)
    branch_res = await _run_git(base, "rev-parse", "--abbrev-ref", "HEAD")
    branch = ""
    if branch_res is not None and branch_res.returncode == 0:
        branch = branch_res.stdout.strip()
    status_res = await _run_git(base, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    if status_res is None:
        return GitStatusResult(is_repo=True, branch=branch, error="git unavailable")
    if status_res.returncode != 0:
        return GitStatusResult(
            is_repo=True,
            branch=branch,
            error=status_res.stderr.strip() or "git status failed",
        )
    return GitStatusResult(
        is_repo=True,
        branch=branch,
        entries=_parse_porcelain_z(status_res.stdout),
    )


def _untracked_file_diff(base: Path, rel_path: str, redactor: SecretRedactor | None) -> str:
    try:
        file_obj = read_workspace_file(base, rel_path, redactor=redactor)
    except OSError:
        return ""
    if file_obj.is_binary:
        return f"Binary file {rel_path} ({file_obj.size} bytes)\n"
    lines = file_obj.content.splitlines(keepends=True)
    return "".join(
        difflib.unified_diff([], lines, fromfile="/dev/null", tofile=f"b/{file_obj.path}")
    )


async def get_git_diff(
    root: Path | str,
    *,
    staged: bool = False,
    path: str | None = None,
    redactor: SecretRedactor | None = None,
) -> GitDiffResult:
    """Return async unified git diff (staged or unstaged), confining optional `path` to `root`."""
    base = Path(root).resolve()
    clean_rel: str | None = None
    if path is not None and path.strip():
        resolved = resolve_workspace_path(base, path)
        clean_rel = resolved.relative_to(base).as_posix()
    if not await _is_git_repo(base):
        return GitDiffResult(is_repo=False, staged=staged, path=clean_rel, diff_text="")
    cmd: list[str] = ["diff", "--no-color"]
    if staged:
        cmd.append("--cached")
    if clean_rel is not None:
        cmd.extend(["--", clean_rel])
    res = await _run_git(base, *cmd)
    if res is None:
        return GitDiffResult(
            is_repo=True, staged=staged, path=clean_rel, diff_text="", error="git unavailable"
        )
    if res.returncode != 0:
        return GitDiffResult(
            is_repo=True,
            staged=staged,
            path=clean_rel,
            diff_text="",
            error=res.stderr.strip() or "git diff failed",
        )
    diff_text = res.stdout
    if not diff_text and not staged and clean_rel is not None:
        untracked = await _run_git(
            base, "ls-files", "--others", "--exclude-standard", "--", clean_rel
        )
        if untracked is not None and untracked.returncode == 0 and untracked.stdout.strip():
            diff_text = _untracked_file_diff(base, clean_rel, redactor)
    elif redactor is not None and diff_text:
        diff_text = redactor.redact(diff_text)
    return GitDiffResult(is_repo=True, staged=staged, path=clean_rel, diff_text=diff_text)


async def list_recent_commits(root: Path | str, *, limit: int = 20) -> list[GitCommit]:
    """Return recent git commits on HEAD, or an empty list outside git / before first commit."""
    base = Path(root).resolve()
    if not await _is_git_repo(base):
        return []
    bound = max(1, min(int(limit), 100))
    fmt = _FIELD_SEP.join(("%H", "%h", "%an", "%aI", "%s"))
    res = await _run_git(base, "log", f"--max-count={bound}", f"--format={fmt}")
    if res is None or res.returncode != 0:
        return []
    commits: list[GitCommit] = []
    for line in res.stdout.splitlines():
        parts = line.split(_FIELD_SEP)
        if len(parts) < 5:
            continue
        commits.append(
            GitCommit(
                sha=parts[0],
                short_sha=parts[1],
                author=parts[2],
                authored_at=parts[3],
                subject=parts[4],
            )
        )
    return commits


__all__ = [
    "GitCommit",
    "GitDiffResult",
    "GitStatusEntry",
    "GitStatusResult",
    "get_git_diff",
    "get_git_status",
    "list_recent_commits",
]
