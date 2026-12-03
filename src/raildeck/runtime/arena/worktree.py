"""Isolated git-worktree and clean-copy workspace manager for Speculative Arenas (Layer 4)."""

from __future__ import annotations

import asyncio
import difflib
import os
import re
import shutil
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from raildeck.contracts import sha256_hex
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
        return {name for name in names if name in _SKIP_DIRS}

    shutil.copytree(src, dst, symlinks=True, ignore=_ignore)


def _iter_rel_files(root: Path) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = [d for d in sorted(dirnames) if d not in _SKIP_DIRS]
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


def _count_diff_metrics(diff_text: str) -> tuple[int, int, tuple[str, ...]]:
    added = 0
    removed = 0
    files: list[str] = []
    last_from: str | None = None
    for line in diff_text.splitlines():
        if line.startswith("--- "):
            src = line[4:].strip()
            last_from = (src[2:] if src.startswith("a/") else src) if src != "/dev/null" else None
        elif line.startswith("+++ "):
            target = line[4:].strip()
            if target != "/dev/null":
                cleaned = target[2:] if target.startswith("b/") else target
                if cleaned not in files:
                    files.append(cleaned)
            elif last_from is not None and last_from not in files:
                files.append(last_from)
            last_from = None
        elif line.startswith("+") and not line.startswith("+++"):
            added += 1
        elif line.startswith("-") and not line.startswith("---"):
            removed += 1
    return added, removed, tuple(sorted(files))


def _diff_directories(base_root: Path, contender_root: Path) -> str:
    base_files = _iter_rel_files(base_root)
    new_files = _iter_rel_files(contender_root)
    chunks: list[str] = []
    for rel in sorted(set(base_files) | set(new_files)):
        old_path = base_files.get(rel)
        new_path = new_files.get(rel)
        old_text = old_path.read_text(encoding="utf-8", errors="replace") if old_path else ""
        new_text = new_path.read_text(encoding="utf-8", errors="replace") if new_path else ""
        if old_path is None or new_path is None or old_text != new_text:
            kind: Literal["modified", "added", "deleted"] = (
                "deleted" if new_path is None else ("added" if old_path is None else "modified")
            )
            chunks.append(_unified_file_diff(rel, old_text, new_text, change_kind=kind))
    return "".join(chunks)


def _copy_changed_files(
    repo_root: Path,
    worktree_path: Path,
    changed_files: tuple[str, ...],
) -> list[str]:
    applied: list[str] = []
    wt_resolved = worktree_path.resolve()
    repo_resolved = repo_root.resolve()
    for rel in changed_files:
        src = (wt_resolved / rel).resolve()
        dst = (repo_resolved / rel).resolve()
        if not src.is_relative_to(wt_resolved) or not dst.is_relative_to(repo_resolved):
            raise ValueError(f"Unsafe patch path outside workspace: {rel!r}")
        if src.is_file():
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src, dst)
            applied.append(rel)
        elif not src.exists() and not src.is_symlink() and (dst.is_symlink() or dst.is_file()):
            dst.unlink()
            applied.append(rel)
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
        """Return True iff `repo_root` is a Git repository."""
        return (self._repo_root / ".git").exists()

    async def resolve_base_commit(self, base_ref: str = "HEAD") -> str:
        """Resolve `base_ref` to a concrete Git commit SHA, or `'non-git'` for plain directories."""
        if not self.is_git_repo():
            return "non-git"
        proc = await run_process_tree(
            ("git", "rev-parse", base_ref),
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
        """Create an isolated `git worktree` (when Git repo) or clean directory copy."""
        safe_id = _validate_contender_id(contender_id)
        self._worktree_root.mkdir(parents=True, exist_ok=True)
        dest = self._worktree_root / safe_id
        if dest.exists():
            await asyncio.to_thread(shutil.rmtree, dest, True)
        if self.is_git_repo():
            proc = await run_process_tree(
                ("git", "worktree", "add", "--detach", str(dest), base_ref),
                cwd=self._repo_root,
                timeout_seconds=30.0,
            )
            if proc.returncode == 0:
                return ArenaWorktree(
                    contender_id=safe_id,
                    path=dest.resolve(),
                    mode="git_worktree",
                    base_ref=base_ref,
                )
        await asyncio.to_thread(_copy_clean_tree, self._repo_root, dest)
        return ArenaWorktree(
            contender_id=safe_id,
            path=dest.resolve(),
            mode="directory_copy",
            base_ref=base_ref,
        )

    async def extract_patch(self, worktree: ArenaWorktree) -> ArenaPatch:
        """Extract unified diff, SHA-256 digest, diff LOC, and changed file list."""
        if worktree.mode == "git_worktree":
            tracked = await run_process_tree(
                ("git", "diff", "--no-color", worktree.base_ref),
                cwd=worktree.path,
                timeout_seconds=15.0,
            )
            chunks: list[str] = [tracked.stdout if tracked.returncode == 0 else ""]
            untracked = await run_process_tree(
                ("git", "ls-files", "--others", "--exclude-standard"),
                cwd=worktree.path,
                timeout_seconds=15.0,
            )
            if untracked.returncode == 0:
                for raw_rel in sorted(untracked.stdout.splitlines()):
                    rel = raw_rel.strip()
                    if not rel:
                        continue
                    file_path = worktree.path / rel
                    if file_path.is_file():
                        body = file_path.read_text(encoding="utf-8", errors="replace")
                        chunks.append(_unified_file_diff(rel, "", body))
            diff_text = "".join(chunks)
        else:
            diff_text = await asyncio.to_thread(
                _diff_directories, self._repo_root, worktree.path
            )
        added, removed, changed_files = _count_diff_metrics(diff_text)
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
