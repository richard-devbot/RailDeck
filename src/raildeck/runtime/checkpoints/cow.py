"""Cross-platform zero-copy / CoW workspace snapshotting and SHA-256 tree verification."""

from __future__ import annotations

import difflib
import hashlib
import os
import secrets
import shutil
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

DEFAULT_EXCLUDED_DIRS: frozenset[str] = frozenset({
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
})
_CHUNK_BYTES = 65_536
_DIFF_PREVIEW_BYTES = 65_536

CowStrategy = Literal["apfs_cow", "reflink_cow", "stdlib_copy", "empty"]
DiffStatus = Literal["added", "modified", "deleted"]


class SymlinkEscapeError(ValueError):
    """Raised when a workspace symlink resolves outside its workspace root."""


@dataclass(frozen=True)
class CowSnapshotResult:
    """Verified outcome of creating an immutable CoW workspace snapshot."""

    src_dir: str
    dst_dir: str
    strategy: CowStrategy
    tree_digest: str
    file_count: int
    git_tree_oid: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot result to a plain JSON-safe dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class FileDiffEntry:
    """Single file change between a parent checkpoint and a child checkpoint."""

    path: str
    status: DiffStatus
    old_sha256: str | None = None
    new_sha256: str | None = None
    unified_diff: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize diff entry to a plain JSON-safe dictionary."""
        return asdict(self)


def _check_symlink_contained(link_path: Path, resolved_root: Path) -> Path:
    raw_target = Path(os.readlink(link_path))
    candidate = raw_target if raw_target.is_absolute() else (link_path.parent / raw_target)
    resolved_target = Path(os.path.realpath(candidate))
    if not resolved_target.is_relative_to(resolved_root):
        raise SymlinkEscapeError(
            f"Symlink {link_path} escapes workspace root {resolved_root} -> {resolved_target}"
        )
    return resolved_target


def validate_workspace_tree(
    root: Path | str,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> tuple[Path, bool]:
    """Validate workspace root, reject escaping symlinks, and flag nested excluded dirs."""
    resolved_root = Path(root).resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: {resolved_root}")
    has_nested_excluded = False
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        cur = Path(dirpath)
        kept: list[str] = []
        for name in sorted(dirnames):
            if name in excluded_dirs:
                if cur != resolved_root:
                    has_nested_excluded = True
                continue
            child = cur / name
            if child.is_symlink():
                _check_symlink_contained(child, resolved_root)
                continue
            kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            child = cur / name
            if child.is_symlink():
                _check_symlink_contained(child, resolved_root)
    return resolved_root, has_nested_excluded


def _hash_file_bytes(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _scan_tree_entries(
    resolved_root: Path,
    excluded_dirs: frozenset[str],
) -> tuple[list[tuple[str, str, str]], int]:
    entries: list[tuple[str, str, str]] = []
    file_count = 0
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        cur = Path(dirpath)
        kept: list[str] = []
        for name in sorted(dirnames):
            if name in excluded_dirs:
                continue
            child = cur / name
            rel = child.relative_to(resolved_root).as_posix()
            if child.is_symlink():
                _check_symlink_contained(child, resolved_root)
                entries.append((rel, "L", os.readlink(child)))
            else:
                entries.append((rel, "D", ""))
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            child = cur / name
            rel = child.relative_to(resolved_root).as_posix()
            if child.is_symlink():
                _check_symlink_contained(child, resolved_root)
                entries.append((rel, "L", os.readlink(child)))
            else:
                entries.append((rel, "F", _hash_file_bytes(child)))
                file_count += 1
    entries.sort(key=lambda item: item[0])
    return entries, file_count


def compute_tree_digest(
    root: Path | str,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> str:
    """Compute a deterministic content-addressed SHA-256 digest of a workspace tree."""
    resolved_root, _ = validate_workspace_tree(root, excluded_dirs=excluded_dirs)
    entries, _ = _scan_tree_entries(resolved_root, excluded_dirs)
    hasher = hashlib.sha256()
    for rel, kind, val in entries:
        hasher.update(f"{kind}\0{rel}\0{val}\n".encode())
    return f"sha256:{hasher.hexdigest()}"


def list_tree_files(
    root: Path | str,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> dict[str, str]:
    """Return sorted map of relative POSIX file/symlink paths to SHA-256 or link markers."""
    resolved_root, _ = validate_workspace_tree(root, excluded_dirs=excluded_dirs)
    entries, _ = _scan_tree_entries(resolved_root, excluded_dirs)
    out: dict[str, str] = {}
    for rel, kind, val in entries:
        if kind == "F":
            out[rel] = f"sha256:{val}"
        elif kind == "L":
            out[rel] = f"symlink:{val}"
    return out


def try_git_write_tree(root: Path | str) -> str | None:
    """Best-effort read of `git write-tree` OID when `root` is a Git worktree."""
    resolved = Path(root).resolve()
    if not (resolved / ".git").exists():
        return None
    git_bin = shutil.which("git")
    if git_bin is None:
        return None
    proc = subprocess.run(
        [git_bin, "-C", str(resolved), "write-tree"],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )
    oid = proc.stdout.strip()
    return oid if proc.returncode == 0 and oid else None


def _copy_entry_stdlib(
    src_entry: Path,
    dst_entry: Path,
    excluded_dirs: frozenset[str],
) -> None:
    if src_entry.is_symlink():
        os.symlink(os.readlink(src_entry), dst_entry)
        return
    if src_entry.is_file():
        shutil.copy2(src_entry, dst_entry)
        return
    if not src_entry.is_dir():
        return
    dst_entry.mkdir(parents=True, exist_ok=True)
    for child in sorted(src_entry.iterdir(), key=lambda p: p.name):
        if child.name in excluded_dirs:
            continue
        _copy_entry_stdlib(child, dst_entry / child.name, excluded_dirs)


def _try_native_cow_entry(src_entry: Path, dst_entry: Path) -> CowStrategy | None:
    cp_bin = shutil.which("cp")
    if cp_bin is None:
        return None
    if sys.platform == "darwin":
        cmd = [cp_bin, "-cR", "--", str(src_entry), str(dst_entry)]
        strategy: CowStrategy = "apfs_cow"
    elif sys.platform.startswith("linux"):
        cmd = [cp_bin, "--reflink=auto", "-R", "--", str(src_entry), str(dst_entry)]
        strategy = "reflink_cow"
    else:
        return None
    proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30)
    if proc.returncode == 0:
        return strategy
    if dst_entry.is_symlink() or dst_entry.is_file():
        dst_entry.unlink(missing_ok=True)
    elif dst_entry.is_dir():
        shutil.rmtree(dst_entry, ignore_errors=True)
    return None


def _populate_staging(
    src_root: Path,
    staging_dir: Path,
    excluded_dirs: frozenset[str],
    allow_native_cow: bool,
) -> CowStrategy:
    children = [
        p for p in sorted(src_root.iterdir(), key=lambda x: x.name) if p.name not in excluded_dirs
    ]
    if not children:
        return "empty"
    used_native: CowStrategy | None = None
    used_fallback = False
    for entry in children:
        dst_entry = staging_dir / entry.name
        native = _try_native_cow_entry(entry, dst_entry) if allow_native_cow else None
        if native is not None:
            used_native = native
        else:
            _copy_entry_stdlib(entry, dst_entry, excluded_dirs)
            used_fallback = True
    if used_native is not None and not used_fallback:
        return used_native
    return "stdlib_copy"


def create_cow_snapshot(
    src_dir: Path | str,
    dst_dir: Path | str,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> CowSnapshotResult:
    """Create a verified, symlink-safe zero-copy/CoW snapshot of `src_dir` at `dst_dir`."""
    src_root, has_nested_excluded = validate_workspace_tree(src_dir, excluded_dirs=excluded_dirs)
    dst_root = Path(dst_dir).resolve()
    if dst_root.exists():
        raise FileExistsError(f"Snapshot destination already exists: {dst_root}")
    if dst_root == src_root:
        raise ValueError("Snapshot destination cannot equal source workspace")
    if dst_root.is_relative_to(src_root) and not any(
        part in excluded_dirs for part in dst_root.relative_to(src_root).parts
    ):
        raise ValueError("Snapshot destination cannot be inside non-excluded source workspace")

    src_entries, file_count = _scan_tree_entries(src_root, excluded_dirs)
    src_hasher = hashlib.sha256()
    for rel, kind, val in src_entries:
        src_hasher.update(f"{kind}\0{rel}\0{val}\n".encode())
    src_digest = f"sha256:{src_hasher.hexdigest()}"

    dst_root.parent.mkdir(parents=True, exist_ok=True)
    staging = dst_root.parent / f".cow_staging_{secrets.token_hex(8)}"
    staging.mkdir(parents=False, exist_ok=False)
    try:
        strategy = _populate_staging(
            src_root, staging, excluded_dirs, allow_native_cow=not has_nested_excluded
        )
        dst_digest = compute_tree_digest(staging, excluded_dirs=excluded_dirs)
        if dst_digest != src_digest:
            raise RuntimeError(
                f"Snapshot verification mismatch: src={src_digest} dst={dst_digest}"
            )
        staging.rename(dst_root)
    except BaseException:
        shutil.rmtree(staging, ignore_errors=True)
        raise

    return CowSnapshotResult(
        src_dir=str(src_root),
        dst_dir=str(dst_root),
        strategy=strategy,
        tree_digest=dst_digest,
        file_count=file_count,
        git_tree_oid=try_git_write_tree(src_root),
    )


def _read_text_lines_safe(path: Path | None) -> list[str] | None:
    if path is None or not path.exists() or path.is_symlink() or not path.is_file():
        return None
    if path.stat().st_size > _DIFF_PREVIEW_BYTES:
        return None
    try:
        return path.read_text(encoding="utf-8").splitlines(keepends=True)
    except (OSError, UnicodeDecodeError):
        return None


def _build_unified_diff(rel_path: str, old_path: Path | None, new_path: Path | None) -> str:
    old_lines = _read_text_lines_safe(old_path)
    new_lines = _read_text_lines_safe(new_path)
    if old_path is not None and old_lines is None:
        return f"[binary or large file omitted: {rel_path}]"
    if new_path is not None and new_lines is None:
        return f"[binary or large file omitted: {rel_path}]"
    return "".join(
        difflib.unified_diff(
            old_lines or [],
            new_lines or [],
            fromfile=f"a/{rel_path}" if old_path is not None else "/dev/null",
            tofile=f"b/{rel_path}" if new_path is not None else "/dev/null",
            n=2,
        )
    )


def diff_trees(
    old_root: Path | None,
    new_root: Path,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
) -> list[FileDiffEntry]:
    """Compute sorted file-level and unified text diffs from `old_root` to `new_root`."""
    old_files = list_tree_files(old_root, excluded_dirs=excluded_dirs) if old_root else {}
    new_files = list_tree_files(new_root, excluded_dirs=excluded_dirs)
    diffs: list[FileDiffEntry] = []
    for rel in sorted(set(old_files) | set(new_files)):
        old_dig = old_files.get(rel)
        new_dig = new_files.get(rel)
        if old_dig == new_dig:
            continue
        if old_dig is None:
            status: DiffStatus = "added"
            text_diff = _build_unified_diff(rel, None, new_root / rel)
        elif new_dig is None:
            status = "deleted"
            text_diff = _build_unified_diff(rel, old_root / rel if old_root else None, None)
        else:
            status = "modified"
            text_diff = _build_unified_diff(
                rel, old_root / rel if old_root else None, new_root / rel
            )
        diffs.append(
            FileDiffEntry(
                path=rel,
                status=status,
                old_sha256=old_dig,
                new_sha256=new_dig,
                unified_diff=text_diff,
            )
        )
    return diffs
