"""Cross-platform zero-copy / CoW workspace snapshotting and SHA-256 tree verification."""

from __future__ import annotations

import difflib
import hashlib
import os
import secrets
import shutil
import stat
import subprocess
import sys
from contextlib import suppress
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Literal

ROOT_ONLY_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {".git", ".raildeck", "target", "dist", "build"}
)
ANY_DEPTH_EXCLUDED_DIRS: frozenset[str] = frozenset(
    {".venv", "venv", "node_modules", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
)
DEFAULT_EXCLUDED_DIRS: frozenset[str] = ROOT_ONLY_EXCLUDED_DIRS | ANY_DEPTH_EXCLUDED_DIRS
_CHUNK_BYTES = 65_536
_DIFF_PREVIEW_BYTES = 65_536

CowStrategy = Literal["apfs_cow", "reflink_cow", "stdlib_copy", "empty"]
DiffStatus = Literal["added", "modified", "deleted"]
_ExcludedPair = tuple[frozenset[str], frozenset[str]]
_TreeEntry = tuple[str, str, str, str]  # (rel, kind, mode_oct, val)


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


def _split_excluded_dirs(excluded_dirs: frozenset[str]) -> _ExcludedPair:
    if excluded_dirs == DEFAULT_EXCLUDED_DIRS:
        return ROOT_ONLY_EXCLUDED_DIRS, ANY_DEPTH_EXCLUDED_DIRS
    return frozenset(), frozenset(d.lower() for d in excluded_dirs)


def _is_excluded_dir(name: str, is_root: bool, excluded_pair: _ExcludedPair) -> bool:
    root_only, any_depth = excluded_pair
    low = name.lower()
    return low in any_depth or (is_root and low in root_only)


def _strip_win_ext_prefix(path: Path) -> Path:
    raw = str(path)
    if os.name == "nt" and raw.startswith("\\\\?\\"):
        raw = "\\\\" + raw[8:] if raw[:8].lower() == "\\\\?\\unc\\" else raw[4:]
    return Path(raw)


def _check_symlink_contained(link_path: Path, resolved_root: Path) -> Path:
    raw_target = Path(os.readlink(link_path))
    candidate = raw_target if raw_target.is_absolute() else (link_path.parent / raw_target)
    resolved_target = _strip_win_ext_prefix(Path(os.path.realpath(candidate)))
    norm_root = _strip_win_ext_prefix(resolved_root)
    if not resolved_target.is_relative_to(norm_root):
        raise SymlinkEscapeError(
            f"Symlink {link_path} escapes workspace root {norm_root} -> {resolved_target}"
        )
    return resolved_target


def _normalized_link_target(link_path: Path, resolved_root: Path) -> str:
    resolved_target = _check_symlink_contained(link_path, resolved_root)
    raw = os.readlink(link_path)
    if os.path.isabs(raw):
        return os.path.relpath(
            str(resolved_target), start=str(_strip_win_ext_prefix(link_path.parent))
        )
    return raw


def _rmtree_readonly(path: Path) -> None:
    """Recursively delete a directory tree that may contain read-only (0444/0555) entries."""
    if not path.exists() and not path.is_symlink():
        return

    def _on_exc(func: Any, target: str, exc: BaseException) -> None:
        if not isinstance(exc, PermissionError):
            raise exc
        target_path = Path(target)
        if target_path.parent.exists():
            with suppress(OSError):
                os.chmod(target_path.parent, 0o700)
        if not target_path.is_symlink():
            with suppress(OSError):
                os.chmod(target_path, 0o700 if target_path.is_dir() else 0o600)
        func(target)

    shutil.rmtree(path, onexc=_on_exc)


def _validate_walk_dir_entry(
    child: Path, resolved_root: Path, is_root: bool, excluded_pair: _ExcludedPair
) -> tuple[bool, bool]:
    mode = os.lstat(child).st_mode
    if stat.S_ISDIR(mode) and _is_excluded_dir(child.name, is_root, excluded_pair):
        return False, not is_root
    if stat.S_ISLNK(mode):
        _check_symlink_contained(child, resolved_root)
        return False, os.path.isabs(os.readlink(child))
    return (True, False) if stat.S_ISDIR(mode) else (False, True)


def validate_workspace_tree(
    root: Path | str, *, excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS
) -> tuple[Path, bool]:
    """Validate workspace root, reject escaping symlinks, and flag native-CoW disqualifiers."""
    resolved_root = Path(root).resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        raise FileNotFoundError(f"Workspace directory does not exist: {resolved_root}")
    excluded_pair = _split_excluded_dirs(excluded_dirs)
    disable_native = False
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        cur = Path(dirpath)
        is_root = cur == resolved_root
        kept: list[str] = []
        for name in sorted(dirnames):
            keep, disq = _validate_walk_dir_entry(
                cur / name, resolved_root, is_root, excluded_pair
            )
            disable_native = disable_native or disq
            if keep:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            child = cur / name
            mode = os.lstat(child).st_mode
            if stat.S_ISLNK(mode):
                _check_symlink_contained(child, resolved_root)
                disable_native = disable_native or os.path.isabs(os.readlink(child))
            elif not stat.S_ISREG(mode):
                disable_native = True
    return resolved_root, disable_native


def _hash_file_bytes(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(_CHUNK_BYTES):
            digest.update(chunk)
    return digest.hexdigest()


def _scan_dir_entry(
    child: Path, resolved_root: Path, is_root: bool, excluded_pair: _ExcludedPair
) -> tuple[_TreeEntry | None, bool]:
    mode = os.lstat(child).st_mode
    if stat.S_ISDIR(mode) and _is_excluded_dir(child.name, is_root, excluded_pair):
        return None, False
    rel = child.relative_to(resolved_root).as_posix()
    if stat.S_ISLNK(mode):
        return (rel, "L", "", _normalized_link_target(child, resolved_root)), False
    if stat.S_ISDIR(mode):
        return (rel, "D", f"{stat.S_IMODE(mode):04o}", ""), True
    return None, False


def _scan_tree_entries(
    resolved_root: Path, excluded_dirs: frozenset[str]
) -> tuple[list[_TreeEntry], int]:
    excluded_pair = _split_excluded_dirs(excluded_dirs)
    entries: list[_TreeEntry] = []
    file_count = 0
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        cur = Path(dirpath)
        is_root = cur == resolved_root
        kept: list[str] = []
        for name in sorted(dirnames):
            entry, keep = _scan_dir_entry(cur / name, resolved_root, is_root, excluded_pair)
            if entry is not None:
                entries.append(entry)
            if keep:
                kept.append(name)
        dirnames[:] = kept
        for name in sorted(filenames):
            child = cur / name
            mode = os.lstat(child).st_mode
            rel = child.relative_to(resolved_root).as_posix()
            if stat.S_ISLNK(mode):
                entries.append((rel, "L", "", _normalized_link_target(child, resolved_root)))
            elif stat.S_ISREG(mode):
                entries.append((rel, "F", f"{stat.S_IMODE(mode):04o}", _hash_file_bytes(child)))
                file_count += 1
    entries.sort(key=lambda item: item[0])
    return entries, file_count


def _digest_entries(entries: list[_TreeEntry]) -> str:
    hasher = hashlib.sha256()
    for rel, kind, mode_oct, val in entries:
        hasher.update(f"{kind}\0{rel}\0{mode_oct}\0{val}\n".encode())
    return f"sha256:{hasher.hexdigest()}"


def compute_tree_digest(
    root: Path | str, *, excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS
) -> str:
    """Compute a deterministic content- and mode-addressed SHA-256 digest of a workspace tree."""
    resolved_root, _ = validate_workspace_tree(root, excluded_dirs=excluded_dirs)
    entries, _ = _scan_tree_entries(resolved_root, excluded_dirs)
    return _digest_entries(entries)


def list_tree_files(
    root: Path | str, *, excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS
) -> dict[str, str]:
    """Return sorted map of relative POSIX file/symlink paths to SHA-256 or link markers."""
    resolved_root, _ = validate_workspace_tree(root, excluded_dirs=excluded_dirs)
    entries, _ = _scan_tree_entries(resolved_root, excluded_dirs)
    out: dict[str, str] = {}
    for rel, kind, _mode_oct, val in entries:
        if kind == "F":
            out[rel] = f"sha256:{val}"
        elif kind == "L":
            out[rel] = f"symlink:{val}"
    return out


def try_git_write_tree(root: Path | str) -> str | None:
    """Best-effort read of `git write-tree` OID when `root` is a Git worktree."""
    resolved = Path(root).resolve()
    git_bin = shutil.which("git") if (resolved / ".git").exists() else None
    if git_bin is None:
        return None
    proc = subprocess.run(
        [git_bin, "-C", str(resolved), "write-tree"],
        capture_output=True, text=True, check=False, timeout=5,
    )
    oid = proc.stdout.strip()
    return oid if proc.returncode == 0 and oid else None


def _copy_entry_stdlib(
    src_entry: Path, dst_entry: Path, src_root: Path, excluded_pair: _ExcludedPair
) -> None:
    mode = os.lstat(src_entry).st_mode
    if stat.S_ISLNK(mode):
        os.symlink(_normalized_link_target(src_entry, src_root), dst_entry)
        return
    if stat.S_ISREG(mode):
        shutil.copy2(src_entry, dst_entry)
        return
    if not stat.S_ISDIR(mode):
        return
    dst_entry.mkdir(parents=True, exist_ok=True)
    is_root = src_entry == src_root
    for child in sorted(src_entry.iterdir(), key=lambda p: p.name):
        child_mode = os.lstat(child).st_mode
        if stat.S_ISDIR(child_mode) and _is_excluded_dir(child.name, is_root, excluded_pair):
            continue
        _copy_entry_stdlib(child, dst_entry / child.name, src_root, excluded_pair)
    if os.name == "posix":
        os.chmod(dst_entry, stat.S_IMODE(mode))


def _try_native_cow_entry(src_entry: Path, dst_entry: Path) -> CowStrategy | None:
    cp_bin = shutil.which("cp")
    if cp_bin is None:
        return None
    strategy: CowStrategy
    if sys.platform == "darwin":
        cmd = [cp_bin, "-cRp", "--", str(src_entry), str(dst_entry)]
        strategy = "apfs_cow"
    elif sys.platform.startswith("linux"):
        cmd = [cp_bin, "--reflink=auto", "-Rp", "--", str(src_entry), str(dst_entry)]
        strategy = "reflink_cow"
    else:
        return None
    proc = subprocess.run(cmd, capture_output=True, check=False, timeout=30)
    if proc.returncode == 0:
        return strategy
    if dst_entry.is_symlink() or dst_entry.is_file():
        dst_entry.unlink(missing_ok=True)
    elif dst_entry.is_dir():
        _rmtree_readonly(dst_entry)
    return None


def _populate_staging(
    src_root: Path, staging_dir: Path, excluded_pair: _ExcludedPair, allow_native_cow: bool
) -> CowStrategy:
    children: list[Path] = []
    for entry in sorted(src_root.iterdir(), key=lambda x: x.name):
        mode = os.lstat(entry).st_mode
        if stat.S_ISDIR(mode) and _is_excluded_dir(entry.name, True, excluded_pair):
            continue
        if stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode):
            children.append(entry)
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
            _copy_entry_stdlib(entry, dst_entry, src_root, excluded_pair)
            used_fallback = True
    return used_native if (used_native is not None and not used_fallback) else "stdlib_copy"


def _apply_snapshot_permissions(root: Path, *, readonly: bool) -> None:
    if os.name != "posix":
        return
    if readonly:
        for dirpath, dirnames, filenames in os.walk(root, topdown=False, followlinks=False):
            cur = Path(dirpath)
            for name in filenames:
                child = cur / name
                mode = os.lstat(child).st_mode
                if stat.S_ISREG(mode):
                    os.chmod(child, 0o555 if (mode & 0o111) else 0o444)
            for name in dirnames:
                child = cur / name
                if stat.S_ISDIR(os.lstat(child).st_mode):
                    os.chmod(child, 0o555)
        return
    os.chmod(root, stat.S_IMODE(os.lstat(root).st_mode) | 0o200)
    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur = Path(dirpath)
        for name in (*dirnames, *filenames):
            child = cur / name
            mode = os.lstat(child).st_mode
            if stat.S_ISDIR(mode) or stat.S_ISREG(mode):
                os.chmod(child, stat.S_IMODE(mode) | 0o200)


def _dst_is_inside_excluded(src_root: Path, dst_root: Path, excluded_pair: _ExcludedPair) -> bool:
    if not dst_root.is_relative_to(src_root):
        return True
    rel_parts = dst_root.relative_to(src_root).parts
    root_only, any_depth = excluded_pair
    return bool(rel_parts and rel_parts[0].lower() in root_only) or any(
        p.lower() in any_depth for p in rel_parts
    )


def create_cow_snapshot(
    src_dir: Path | str,
    dst_dir: Path | str,
    *,
    excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS,
    readonly: bool = True,
) -> CowSnapshotResult:
    """Create a verified, symlink-safe zero-copy/CoW snapshot of `src_dir` at `dst_dir`."""
    src_root, disable_native = validate_workspace_tree(src_dir, excluded_dirs=excluded_dirs)
    excluded_pair = _split_excluded_dirs(excluded_dirs)
    dst_root = Path(dst_dir).resolve()
    if dst_root.exists():
        raise FileExistsError(f"Snapshot destination already exists: {dst_root}")
    if dst_root == src_root:
        raise ValueError("Snapshot destination cannot equal source workspace")
    if not _dst_is_inside_excluded(src_root, dst_root, excluded_pair):
        raise ValueError("Snapshot destination cannot be inside non-excluded source workspace")

    src_entries, file_count = _scan_tree_entries(src_root, excluded_dirs)
    src_digest = _digest_entries(src_entries)
    dst_root.parent.mkdir(parents=True, exist_ok=True)
    staging = dst_root.parent / f".cow_staging_{secrets.token_hex(8)}"
    staging.mkdir(parents=False, exist_ok=False)
    try:
        strategy = _populate_staging(src_root, staging, excluded_pair, not disable_native)
        dst_digest = compute_tree_digest(staging, excluded_dirs=excluded_dirs)
        if dst_digest != src_digest:
            raise RuntimeError(f"Snapshot verification mismatch: src={src_digest} dst={dst_digest}")
        _apply_snapshot_permissions(staging, readonly=readonly)
        final_digest = compute_tree_digest(staging, excluded_dirs=excluded_dirs)
        staging.rename(dst_root)
        if readonly and os.name == "posix":
            os.chmod(dst_root, 0o555)
    except BaseException:
        _rmtree_readonly(staging)
        raise

    return CowSnapshotResult(
        str(src_root),
        str(dst_root),
        strategy,
        final_digest,
        file_count,
        try_git_write_tree(src_root),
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
    old_lines, new_lines = _read_text_lines_safe(old_path), _read_text_lines_safe(new_path)
    if (old_path is not None and old_lines is None) or (new_path is not None and new_lines is None):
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
    old_root: Path | None, new_root: Path, *, excluded_dirs: frozenset[str] = DEFAULT_EXCLUDED_DIRS
) -> list[FileDiffEntry]:
    """Compute sorted file-level and unified text diffs from `old_root` to `new_root`."""
    old_files = list_tree_files(old_root, excluded_dirs=excluded_dirs) if old_root else {}
    new_files = list_tree_files(new_root, excluded_dirs=excluded_dirs)
    diffs: list[FileDiffEntry] = []
    for rel in sorted(set(old_files) | set(new_files)):
        old_dig, new_dig = old_files.get(rel), new_files.get(rel)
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
            old_p = old_root / rel if old_root else None
            text_diff = _build_unified_diff(rel, old_p, new_root / rel)
        diffs.append(FileDiffEntry(rel, status, old_dig, new_dig, text_diff))
    return diffs
