"""Isolated git-worktree and clean-copy workspace manager for Speculative Arenas (Layer 4)."""

from __future__ import annotations

import asyncio
import difflib
import os
import re
import shutil
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from raildeck.contracts import sha256_hex
from raildeck.runtime._diff_utils import parse_unified_diff_hunks, validate_safe_rel_path
from raildeck.runtime.process_tree import run_process_tree

_SAFE_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_SKIP_DIRS = frozenset({
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".venv",
    "venv",
    "node_modules",
    "target",
    ".raildeck",
})


@dataclass(frozen=True)
class ArenaWorktree:
    """Isolated contender workspace handle created by `ArenaWorkspaceManager`."""

    contender_id: str
    path: Path
    mode: Literal["git_worktree", "directory_copy"]
    base_ref: str


@dataclass(frozen=True)
class ArenaPatch:
    """Extracted unified diff and metrics for a contender workspace."""

    diff_text: str
    diff_sha256: str
    added_lines: int
    removed_lines: int
    changed_files: tuple[str, ...]

    @property
    def diff_loc(self) -> int:
        """Total added + removed lines across the contender's patch."""
        return self.added_lines + self.removed_lines


def _validate_contender_id(contender_id: str) -> str:
    if not _SAFE_ID_RE.match(contender_id) or ".." in contender_id:
        raise ValueError(f"Invalid contender_id: {contender_id!r}")
    return contender_id


def _copy_clean_tree(src: Path, dst: Path) -> None:
    def _ignore(_directory: str, names: list[str]) -> set[str]:
        return {name for name in names if name.lower() in _SKIP_DIRS}

    shutil.copytree(src, dst, symlinks=True, ignore=_ignore)


def _iter_rel_files(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d.lower() not in _SKIP_DIRS]
        cur = Path(dirpath)
        for name in sorted(filenames):
            path = cur / name
            if path.is_symlink() or not path.is_file():
                continue
            rel = path.relative_to(root)
            found[rel.as_posix()] = path
    return found


def _unified_file_diff(
    rel_path: str,
    old_text: str,
    new_text: str,
    *,
    change_kind: Literal["modified", "added", "deleted"] = "modified",
) -> str:
    is_added = change_kind == "added" or (change_kind == "modified" and old_text == "")
    is_deleted = change_kind == "deleted" or (change_kind == "modified" and new_text == "")
    from_label = "/dev/null" if is_added else f"a/{rel_path}"
    to_label = "/dev/null" if is_deleted else f"b/{rel_path}"
    lines = list(
        difflib.unified_diff(
            old_text.splitlines(keepends=True),
            new_text.splitlines(keepends=True),
            fromfile=from_label,
            tofile=to_label,
        )
    )
    if lines:
        return "".join(lines)
    if change_kind == "deleted":
        return f"--- a/{rel_path}\n+++ /dev/null\n"
    if change_kind == "added":
        return f"--- /dev/null\n+++ b/{rel_path}\n"
    return ""


def _count_diff_metrics(diff_text: str) -> tuple[int, int]:
    added, removed, _ = parse_unified_diff_hunks(diff_text)
    return added, removed


def _parse_git_status_z(
    stdout: str,
    worktree_path: Path,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    tokens = stdout.split("\x00")
    changed: set[str] = set()
    untracked: list[str] = []
    idx = 0
    while idx < len(tokens):
        entry = tokens[idx]
        idx += 1
        if not entry:
            continue
        if len(entry) < 4 or entry[2] != " ":
            raise ValueError(f"Malformed git status entry: {entry!r}")
        xy = entry[:2]
        safe_path = validate_safe_rel_path(entry[3:], worktree_path, reject_symlinks=True)
        changed.add(safe_path)
        if "R" in xy or "C" in xy:
            if idx >= len(tokens) or not tokens[idx]:
                raise ValueError(f"Missing rename/copy source path in git status: {entry!r}")
            orig_safe = validate_safe_rel_path(tokens[idx], worktree_path, reject_symlinks=True)
            idx += 1
            if "R" in xy:
                changed.add(orig_safe)
        elif xy == "??":
            untracked.append(safe_path)
    return tuple(sorted(changed)), tuple(sorted(untracked))


def _diff_directories(base_root: Path, contender_root: Path) -> tuple[str, tuple[str, ...]]:
    base_files = _iter_rel_files(base_root)
    new_files = _iter_rel_files(contender_root)
    chunks: list[str] = []
    changed: list[str] = []
    for rel in sorted(set(base_files) | set(new_files)):
        old_path = base_files.get(rel)
        new_path = new_files.get(rel)
        old_text = old_path.read_text(encoding="utf-8", errors="replace") if old_path else ""
        new_text = new_path.read_text(encoding="utf-8", errors="replace") if new_path else ""
        if old_path is None or new_path is None or old_text != new_text:
            safe_rel = validate_safe_rel_path(rel, contender_root, reject_symlinks=True)
            kind: Literal["modified", "added", "deleted"] = (
                "deleted" if new_path is None else ("added" if old_path is None else "modified")
            )
            chunks.append(_unified_file_diff(safe_rel, old_text, new_text, change_kind=kind))
            changed.append(safe_rel)
    return "".join(chunks), tuple(changed)


def _copy_changed_files(
    repo_root: Path,
    worktree_path: Path,
    changed_files: tuple[str, ...],
) -> list[str]:
    applied: list[str] = []
    wt_resolved = worktree_path.resolve()
    repo_resolved = repo_root.resolve()
    for rel in changed_files:
        safe_rel = validate_safe_rel_path(rel, wt_resolved, reject_symlinks=True)
        validate_safe_rel_path(safe_rel, repo_resolved, reject_symlinks=True)
        src = (wt_resolved / safe_rel).resolve()
        dst = (repo_resolved / safe_rel).resolve()
        if not src.is_relative_to(wt_resolved) or not dst.is_relative_to(repo_resolved):
            raise ValueError(f"Unsafe patch path outside workspace: {rel!r}")
        try:
            src_st = os.lstat(src)
        except FileNotFoundError:
            src_st = None
        if src_st is not None:
            if not stat.S_ISREG(src_st.st_mode):
                raise ValueError(f"Refusing to copy non-regular file: {rel!r}")
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            applied.append(safe_rel)
        elif dst.exists() and stat.S_ISREG(os.lstat(dst).st_mode):
            dst.unlink()
            applied.append(safe_rel)
    return applied


class ArenaWorkspaceManager:
    """Creates, diffs, applies, and deterministically cleans up isolated contender workspaces."""

    def __init__(
        self,
        repo_root: Path | str,
        *,
        worktree_root: Path | None = None,
    ) -> None:
        self._repo_root = Path(repo_root).resolve()
        self._worktree_root = (
            Path(worktree_root).resolve()
            if worktree_root is not None
            else Path(tempfile.mkdtemp(prefix="rdk-arena-wt-"))
        )
        self._owns_root = worktree_root is None

    @property
    def repo_root(self) -> Path:
        """Return the base repository root path."""
        return self._repo_root

    @property
    def worktree_root(self) -> Path:
        """Return the parent directory holding contender worktrees."""
        return self._worktree_root

    def is_git_repo(self) -> bool:
        """Return True iff `repo_root` is a real Git repository (case-exact `.git`)."""
        git_entry = self._repo_root / ".git"
        if not git_entry.exists():
            return False
        if not any(p.name == ".git" for p in self._repo_root.iterdir()):
            return False
        return git_entry.is_file() or (git_entry / "HEAD").is_file()

    async def resolve_base_commit(self, base_ref: str = "HEAD") -> str:
        """Resolve `base_ref` to a concrete Git commit SHA, or `'non-git'` for plain directories."""
        if not self.is_git_repo():
            return "non-git"
        proc = await run_process_tree(
            ("git", "-c", "core.hooksPath=/dev/null", "rev-parse", base_ref),
            cwd=self._repo_root,
            timeout_seconds=10.0,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
        return base_ref

    async def create_worktree(
        self,
        contender_id: str,
        *,
        base_ref: str = "HEAD",
    ) -> ArenaWorktree:
        """Create an isolated contender copy with its own git dir (never main `.git/hooks`)."""
        safe_id = _validate_contender_id(contender_id)
        self._worktree_root.mkdir(parents=True, exist_ok=True)
        dest = self._worktree_root / safe_id
        if dest.exists():
            await asyncio.to_thread(shutil.rmtree, dest, True)
        await asyncio.to_thread(_copy_clean_tree, self._repo_root, dest)
        if self.is_git_repo():
            init_proc = await run_process_tree(
                ("git", "-c", "core.hooksPath=/dev/null", "init", "-q"),
                cwd=dest,
                timeout_seconds=15.0,
            )
            if init_proc.returncode == 0:
                await run_process_tree(
                    ("git", "-c", "core.hooksPath=/dev/null", "config", "user.name", "raildeck"),
                    cwd=dest, timeout_seconds=10.0,
                )
                await run_process_tree(
                    ("git", "-c", "core.hooksPath=/dev/null", "config", "user.email", "r@local"),
                    cwd=dest, timeout_seconds=10.0,
                )
                await run_process_tree(
                    (
                        "git", "-c", "core.hooksPath=/dev/null",
                        "config", "core.hooksPath", "/dev/null",
                    ),
                    cwd=dest, timeout_seconds=10.0,
                )
                await run_process_tree(
                    ("git", "-c", "core.hooksPath=/dev/null", "add", "-A"),
                    cwd=dest,
                    timeout_seconds=15.0,
                )
                commit_proc = await run_process_tree(
                    (
                        "git", "-c", "core.hooksPath=/dev/null",
                        "-c", "user.name=raildeck", "-c", "user.email=raildeck@local",
                        "-c", "commit.gpgsign=false",
                        "commit", "-q", "--allow-empty", "-m", "arena-baseline",
                    ),
                    cwd=dest,
                    timeout_seconds=15.0,
                )
                if commit_proc.returncode == 0:
                    return ArenaWorktree(
                        contender_id=safe_id,
                        path=dest.resolve(),
                        mode="git_worktree",
                        base_ref="HEAD",
                    )
        return ArenaWorktree(
            contender_id=safe_id,
            path=dest.resolve(),
            mode="directory_copy",
            base_ref=base_ref,
        )

    async def extract_patch(self, worktree: ArenaWorktree) -> ArenaPatch:
        """Extract unified diff, SHA-256 digest, diff LOC, and authoritative changed file list."""
        if worktree.mode == "git_worktree":
            status_proc = await run_process_tree(
                (
                    "git", "-c", "core.hooksPath=/dev/null",
                    "status", "--porcelain=v1", "-z", "--untracked-files=all",
                ),
                cwd=worktree.path,
                timeout_seconds=15.0,
            )
            if status_proc.returncode != 0:
                raise RuntimeError(f"git status failed: {status_proc.stderr.strip()}")
            changed_files, untracked_files = _parse_git_status_z(status_proc.stdout, worktree.path)
            tracked = await run_process_tree(
                ("git", "-c", "core.hooksPath=/dev/null", "diff", "--no-color", worktree.base_ref),
                cwd=worktree.path,
                timeout_seconds=15.0,
            )
            chunks: list[str] = [tracked.stdout if tracked.returncode == 0 else ""]
            for rel in untracked_files:
                file_path = worktree.path / rel
                if os.path.islink(file_path):
                    raise ValueError(f"Symlink rejected in untracked file: {rel!r}")
                st = os.lstat(file_path)
                if not stat.S_ISREG(st.st_mode):
                    raise ValueError(f"Non-regular untracked file rejected: {rel!r}")
                body = file_path.read_text(encoding="utf-8", errors="replace")
                chunks.append(_unified_file_diff(rel, "", body, change_kind="added"))
            diff_text = "".join(chunks)
        else:
            diff_text, changed_files = await asyncio.to_thread(
                _diff_directories, self._repo_root, worktree.path
            )
        added, removed = _count_diff_metrics(diff_text)
        return ArenaPatch(
            diff_text=diff_text,
            diff_sha256=sha256_hex(diff_text.encode("utf-8")),
            added_lines=added,
            removed_lines=removed,
            changed_files=changed_files,
        )

    async def apply_worktree(self, worktree: ArenaWorktree, patch: ArenaPatch) -> list[str]:
        """Promote a winning contender's changed files into `repo_root` safely."""
        return await asyncio.to_thread(
            _copy_changed_files,
            self._repo_root,
            worktree.path,
            patch.changed_files,
        )

    async def remove_worktree(self, worktree: ArenaWorktree) -> None:
        """Deterministically remove a contender worktree and prune Git metadata."""
        if worktree.mode == "git_worktree" and self.is_git_repo():
            await run_process_tree(
                ("git", "worktree", "remove", "--force", str(worktree.path)),
                cwd=self._repo_root,
                timeout_seconds=15.0,
            )
            await run_process_tree(
                ("git", "worktree", "prune"),
                cwd=self._repo_root,
                timeout_seconds=15.0,
            )
        if worktree.path.exists():
            await asyncio.to_thread(shutil.rmtree, worktree.path, True)

    async def cleanup_root(self) -> None:
        """Remove the temporary parent worktree root when owned by this manager."""
        if self._owns_root and self._worktree_root.exists():
            await asyncio.to_thread(shutil.rmtree, self._worktree_root, True)


__all__ = [
    "ArenaPatch",
    "ArenaWorkspaceManager",
    "ArenaWorktree",
]
