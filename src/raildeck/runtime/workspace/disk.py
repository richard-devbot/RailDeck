"""Root-confined workspace file browser, .gitignore filter, and safe file reader (Layer 4)."""

from __future__ import annotations

import fnmatch
import os
import posixpath
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path

from raildeck.governance.paths import is_read_protected_path
from raildeck.governance.secrets import SecretRedactor

_IGNORED_NAMES: frozenset[str] = frozenset({".git", "__pycache__", ".venv", "node_modules"})
_BINARY_SNIFF_WINDOW = 8192


class WorkspacePathError(PermissionError):
    """Raised when a requested path escapes the workspace root or touches protected credentials."""

    def __init__(self, message: str, *, status_code: int = 403) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class WorkspaceEntry:
    """Single confined file or directory entry inside a workspace tree."""

    name: str
    path: str
    is_dir: bool
    size: int = 0

    def to_dict(self) -> dict[str, object]:
        """Serialize entry for Hub JSON APIs."""
        return {
            "name": self.name,
            "path": self.path,
            "is_dir": self.is_dir,
            "size": self.size,
        }


@dataclass(frozen=True)
class WorkspaceTree:
    """Bounded, .gitignore-filtered workspace file tree listing."""

    entries: tuple[WorkspaceEntry, ...]
    truncated: bool = False
    total_omitted: int = 0

    def to_dict(self) -> dict[str, object]:
        """Serialize tree listing for Hub JSON APIs."""
        return {
            "entries": [entry.to_dict() for entry in self.entries],
            "truncated": self.truncated,
            "total_omitted": self.total_omitted,
        }


@dataclass(frozen=True)
class WorkspaceFileContent:
    """Safely read, binary-sniffed, and optionally redacted workspace file payload."""

    path: str
    content: str
    size: int
    is_binary: bool = False
    truncated: bool = False
    redacted_categories: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """Serialize file content for Hub JSON APIs."""
        return {
            "path": self.path,
            "content": self.content,
            "size": self.size,
            "is_binary": self.is_binary,
            "truncated": self.truncated,
            "redacted_categories": list(self.redacted_categories),
        }


@dataclass(frozen=True)
class _IgnoreRule:
    base_rel: str
    pattern: str
    dir_only: bool
    anchored: bool
    negated: bool


def _is_windows_drive(raw: str) -> bool:
    return len(raw) >= 2 and raw[0].isalpha() and raw[1] == ":"


def _has_dot_git_segment(parts: Sequence[str]) -> bool:
    return any(part.lower() == ".git" for part in parts)


def resolve_workspace_path(root: Path | str, rel_path: str) -> Path:
    """Resolve `rel_path` strictly inside `root`, blocking escapes and credential paths."""
    if not rel_path or "\x00" in rel_path:
        raise WorkspacePathError("Path must be non-empty and free of NUL bytes", status_code=400)
    normalized = rel_path.replace("\\", "/").strip()
    if not normalized or normalized.startswith("/") or _is_windows_drive(normalized):
        raise WorkspacePathError("Absolute paths are forbidden", status_code=403)
    raw_parts = [p for p in normalized.split("/") if p and p != "."]
    if any(p == ".." for p in raw_parts):
        raise WorkspacePathError("Parent-directory traversal ('..') is forbidden", status_code=403)
    base = Path(root).resolve()
    candidate = base.joinpath(*raw_parts) if raw_parts else base
    try:
        resolved = candidate.resolve(strict=False)
    except OSError as exc:
        raise WorkspacePathError(f"Unable to resolve path: {exc}", status_code=400) from exc
    if resolved != base and not resolved.is_relative_to(base):
        raise WorkspacePathError("Path escapes workspace root", status_code=403)
    rel_resolved = resolved.relative_to(base).parts
    if _has_dot_git_segment(raw_parts) or _has_dot_git_segment(rel_resolved):
        raise WorkspacePathError("Access to .git internals is forbidden", status_code=403)
    if is_read_protected_path(str(candidate), workspace_root=str(base)) or is_read_protected_path(
        str(resolved), workspace_root=str(base)
    ):
        raise WorkspacePathError("Access to HOST_PROTECTED credential path denied", status_code=403)
    return resolved


def _parse_gitignore(gitignore_path: Path, base_rel: str) -> tuple[_IgnoreRule, ...]:
    if not gitignore_path.is_file():
        return ()
    try:
        raw_lines = gitignore_path.read_text(encoding="utf-8", errors="replace").splitlines()
    except OSError:
        return ()
    rules: list[_IgnoreRule] = []
    for raw in raw_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        negated = line.startswith("!")
        if negated:
            line = line[1:].strip()
        dir_only = line.endswith("/")
        if dir_only:
            line = line.rstrip("/")
        anchored = line.startswith("/") or "/" in line
        pattern = line.lstrip("/")
        if pattern:
            rules.append(_IgnoreRule(base_rel, pattern, dir_only, anchored, negated))
    return tuple(rules)


def _rule_matches(rule: _IgnoreRule, rel_posix: str, is_dir: bool) -> bool:
    if rule.dir_only and not is_dir:
        return False
    sub_rel = rel_posix
    if rule.base_rel:
        prefix = f"{rule.base_rel}/"
        if not rel_posix.startswith(prefix):
            return False
        sub_rel = rel_posix[len(prefix) :]
    if not rule.anchored:
        return fnmatch.fnmatchcase(posixpath.basename(sub_rel), rule.pattern)
    if fnmatch.fnmatchcase(sub_rel, rule.pattern):
        return True
    if rule.pattern.startswith("**/"):
        return fnmatch.fnmatchcase(sub_rel, rule.pattern[3:])
    return False


def _is_ignored_by_rules(rules: Sequence[_IgnoreRule], rel_posix: str, is_dir: bool) -> bool:
    ignored = False
    for rule in rules:
        if _rule_matches(rule, rel_posix, is_dir):
            ignored = not rule.negated
    return ignored


def _safe_child_meta(base: Path, child: Path) -> tuple[bool, int] | None:
    try:
        resolved = child.resolve(strict=False)
    except OSError:
        return None
    if resolved != base and not resolved.is_relative_to(base):
        return None
    if is_read_protected_path(str(child), workspace_root=str(base)) or is_read_protected_path(
        str(resolved), workspace_root=str(base)
    ):
        return None
    try:
        st = child.stat()
    except OSError:
        return None
    is_dir = child.is_dir()
    return is_dir, 0 if is_dir else int(st.st_size)


def _walk_directory(
    base: Path,
    folder: Path,
    rules: tuple[_IgnoreRule, ...],
    state: tuple[list[WorkspaceEntry], int, list[int]],
) -> None:
    entries, limit, omitted = state
    folder_rel = "" if folder == base else folder.relative_to(base).as_posix()
    active_rules = rules + _parse_gitignore(folder / ".gitignore", folder_rel)
    try:
        children = list(folder.iterdir())
    except OSError:
        return
    children.sort(key=lambda p: (not p.is_dir(), p.name.lower()))
    for child in children:
        if child.name in _IGNORED_NAMES:
            continue
        meta = _safe_child_meta(base, child)
        if meta is None:
            continue
        is_dir, size = meta
        rel_posix = child.relative_to(base).as_posix()
        if _is_ignored_by_rules(active_rules, rel_posix, is_dir):
            continue
        if len(entries) >= limit:
            omitted[0] += 1
            continue
        entries.append(WorkspaceEntry(name=child.name, path=rel_posix, is_dir=is_dir, size=size))
        # Do not recurse into symlinked directories to prevent cycles or out-of-tree walks.
        if is_dir and not child.is_symlink():
            _walk_directory(base, child, active_rules, state)


def list_tree(root: Path | str, *, max_entries: int = 500) -> WorkspaceTree:
    """List root-confined files/directories respecting `.gitignore` and ignoring build dirs."""
    base = Path(root).resolve()
    if not base.is_dir():
        raise FileNotFoundError(f"Workspace root does not exist: {base}")
    bound = max(1, min(int(max_entries), 5000))
    entries: list[WorkspaceEntry] = []
    omitted = [0]
    _walk_directory(base, base, (), (entries, bound, omitted))
    return WorkspaceTree(
        entries=tuple(entries),
        truncated=omitted[0] > 0,
        total_omitted=omitted[0],
    )


def read_workspace_file(
    root: Path | str,
    rel_path: str,
    *,
    max_bytes: int = 262_144,
    redactor: SecretRedactor | None = None,
) -> WorkspaceFileContent:
    """Read a root-confined UTF-8 file with binary sniffing, size bounding, and redaction."""
    base = Path(root).resolve()
    target = resolve_workspace_path(base, rel_path)
    if not target.exists():
        raise FileNotFoundError(f"Workspace file not found: {rel_path}")
    if target.is_dir():
        raise IsADirectoryError(f"Workspace path is a directory: {rel_path}")
    bound = max(1, int(max_bytes))
    size = int(os.stat(target).st_size)
    with target.open("rb") as handle:
        raw = handle.read(bound + 1)
    norm_rel = target.relative_to(base).as_posix()
    if b"\x00" in raw[:_BINARY_SNIFF_WINDOW]:
        return WorkspaceFileContent(path=norm_rel, content="", size=size, is_binary=True)
    truncated = len(raw) > bound
    text = raw[:bound].decode("utf-8", errors="replace")
    matched: tuple[str, ...] = ()
    if redactor is not None:
        text, matched = redactor.redact_with_matches(text)
    return WorkspaceFileContent(
        path=norm_rel,
        content=text,
        size=size,
        is_binary=False,
        truncated=truncated,
        redacted_categories=matched,
    )


__all__ = [
    "WorkspaceEntry",
    "WorkspaceFileContent",
    "WorkspacePathError",
    "WorkspaceTree",
    "list_tree",
    "read_workspace_file",
    "resolve_workspace_path",
]
