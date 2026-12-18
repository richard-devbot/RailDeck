"""Canonical cross-platform path normalization and HOST_PROTECTED firewall (Layer 2)."""

from __future__ import annotations

import contextlib
import fnmatch
import os
import posixpath
import re
import stat
import unicodedata

_WINDOWS_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:/|$)")
_EXTRA_INVISIBLE_CHARS: frozenset[str] = frozenset({"\u034f", "\u180e"})
_REAL_IDENTITY_ANCESTOR_STEPS = 4
_SUBTREE_SCAN_DEPTH = 6
_SUBTREE_SCAN_NODES = 8192

# Protected repo/governance control planes (writes/execs/GUI hard-denied unless signed approval).
HOST_GOVERNANCE_PATTERNS: tuple[str, ...] = (
    ".git",
    ".github/workflows",
    ".raildeck/policy",
    ".raildeck/registries",
    ".raildeck/kernel.sqlite3*",
    ".raildeck/okf.sqlite3*",
    ".raildeck/evidence",
    ".raildeck/a2a_node_key.json",
    ".raildeck/validators",
    ".raildeck/state",
    ".raildeck/config.yaml",
    ".raildeck/trusted_workspaces.json",
    "trusted_workspaces.json",
    ".raildeck/hook_policy.json",
    "hook_policy.json",
    ".raildeck/keys",
    ".raildeck/approvals.sqlite3*",
    ".mcp.json",
    ".claude.json",
    ".claude/settings*.json",
    ".codex/config.toml",
    ".codex/hooks.json",
    ".cursor/mcp.json",
    ".cursor/hooks.json",
    ".gemini/settings*.json",
    ".gemini/antigravity/mcp_config.json",
    ".gemini/antigravity/hooks.json",
    ".opencode",
    ".config/opencode",
    "opencode.json",
    "opencode.jsonc",
    ".codeium/windsurf/mcp_config.json",
    "keys/operator.pub.json",
)

# Host credential stores and secret-bearing configs (blocked even on READ unless signed approval).
HOST_CREDENTIAL_PATTERNS: tuple[str, ...] = (
    ".ssh",
    ".aws",
    ".gnupg",
    ".kube",
    ".gemini/config",
    ".config/gh",
    ".docker/config.json",
    ".netrc",
    ".npmrc",
    ".pypirc",
    ".git/config",
    ".raildeck/a2a_node_key.json",
    ".raildeck/keys",
    "keys/operator.json",
    "keys/operator.enc.json",
    "keys/attestation.json",
    ".env",
    ".env.*",
)

# Paths blocked on READ (credentials + Raildeck DBs, evidence blobs, and validator configs).
HOST_READ_PROTECTED_PATTERNS: tuple[str, ...] = (
    *HOST_CREDENTIAL_PATTERNS,
    ".raildeck/kernel.sqlite3*",
    ".raildeck/okf.sqlite3*",
    ".raildeck/approvals.sqlite3*",
    ".raildeck/evidence",
    ".raildeck/validators",
)

HOST_PROTECTED_PATTERNS: tuple[str, ...] = tuple(
    dict.fromkeys((*HOST_GOVERNANCE_PATTERNS, *HOST_CREDENTIAL_PATTERNS))
)

_GOV_SEQUENCES: tuple[tuple[str, ...], ...] = tuple(
    tuple(p.lower().split("/")) for p in HOST_GOVERNANCE_PATTERNS
)
_CRED_SEQUENCES: tuple[tuple[str, ...], ...] = tuple(
    tuple(p.lower().split("/")) for p in HOST_CREDENTIAL_PATTERNS
)
_READ_PROTECTED_SEQUENCES: tuple[tuple[str, ...], ...] = tuple(
    tuple(p.lower().split("/")) for p in HOST_READ_PROTECTED_PATTERNS
)
_ALL_SEQUENCES: tuple[tuple[str, ...], ...] = (*_GOV_SEQUENCES, *_CRED_SEQUENCES)


def _is_windows_drive_path(path_str: str) -> bool:
    return bool(_WINDOWS_DRIVE_RE.match(path_str))


def _norm_posix_lexical(raw_path: str) -> str:
    """Normalize slashes and collapse dot segments without touching the host filesystem."""
    if not raw_path or "\x00" in raw_path:
        raise ValueError("Path must be non-empty and free of NUL bytes")
    expanded = os.path.expanduser(raw_path.replace("\\", "/")).replace("\\", "/").replace("\\", "/")
    drive_match = _WINDOWS_DRIVE_RE.match(expanded)
    if drive_match:
        drive = drive_match.group(1).lower()
        rest = expanded[2:] or "/"
        norm_rest = posixpath.normpath(rest)
        if not norm_rest.startswith("/"):
            norm_rest = f"/{norm_rest}"
        return f"{drive}:{norm_rest}"
    return posixpath.normpath(expanded)


def _resolve_with_symlinks(lexical: str) -> str:
    """Resolve symlinks on host paths while preserving synthetic Windows drive paths on POSIX."""
    if _is_windows_drive_path(lexical) and os.name != "nt":
        return lexical
    resolved = os.path.realpath(lexical).replace("\\", "/")
    if os.name == "nt" and resolved.startswith("//?/"):
        resolved = "//" + resolved[8:] if resolved[:8].lower() == "//?/unc/" else resolved[4:]
    drive_match = _WINDOWS_DRIVE_RE.match(resolved)
    if drive_match:
        return f"{drive_match.group(1).lower()}:{resolved[2:]}"
    return resolved


def normalize_path(raw_path: str, workspace_root: str | None = None) -> str:
    """Return canonical POSIX-slash path after traversal collapse and symlink resolution."""
    lexical = _norm_posix_lexical(raw_path)
    is_abs = lexical.startswith("/") or _is_windows_drive_path(lexical)
    if not is_abs and workspace_root is not None:
        ws_lexical = _norm_posix_lexical(workspace_root)
        lexical = _norm_posix_lexical(f"{ws_lexical.rstrip('/')}/{lexical}")
    return _resolve_with_symlinks(lexical)


def _strip_invisible(text: str) -> str:
    return "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and ch not in _EXTRA_INVISIBLE_CHARS
    )


def fold_path_text(text: str) -> str:
    """Normalize Unicode compatibility forms, strip format/zero-width chars, and casefold."""
    folded = unicodedata.normalize("NFKC", _strip_invisible(text)).casefold()
    return _strip_invisible(unicodedata.normalize("NFKC", folded))


def _path_segments_folded(canonical_path: str) -> tuple[str, ...]:
    cleaned = canonical_path[2:] if _is_windows_drive_path(canonical_path) else canonical_path
    parts: list[str] = []
    for raw_part in cleaned.split("/"):
        norm_part = fold_path_text(raw_part)
        if norm_part and norm_part != ".":
            parts.append(norm_part)
    return tuple(parts)


def _path_segments_nfkc_lexical(canonical_path: str) -> tuple[str, ...]:
    """Fold full path (catching fullwidth slashes/dots like `／` or `．．`) then collapse."""
    folded = fold_path_text(canonical_path).replace("\\", "/")
    cleaned = folded[2:] if _is_windows_drive_path(folded) else folded
    collapsed = posixpath.normpath(cleaned)
    return tuple(part for part in collapsed.split("/") if part and part != ".")


def _segment_matches(segment: str, pattern: str) -> bool:
    if "*" in pattern or "?" in pattern:
        return fnmatch.fnmatchcase(segment, pattern)
    return segment == pattern


def _window_matches(segments: tuple[str, ...], start: int, seq: tuple[str, ...]) -> bool:
    return all(_segment_matches(segments[start + offset], pat) for offset, pat in enumerate(seq))


def _matches_sequences(segments: tuple[str, ...], sequences: tuple[tuple[str, ...], ...]) -> bool:
    seg_len = len(segments)
    for seq in sequences:
        seq_len = len(seq)
        if seq_len > seg_len:
            continue
        for idx in range(seg_len - seq_len + 1):
            if _window_matches(segments, idx, seq):
                return True
    return False


def _stat_path(path: str) -> os.stat_result | None:
    try:
        return os.stat(path)
    except OSError:
        return None


def _entry_matches_id(entry: os.DirEntry[str], target_id: tuple[int, int]) -> bool:
    try:
        if entry.inode() != target_id[1]:
            return False
        est = (
            os.stat(entry.path, follow_symlinks=False)
            if os.name == "nt"
            else entry.stat(follow_symlinks=False)
        )
    except OSError:
        return False
    return (est.st_dev, est.st_ino) == target_id


def _scandir_matching_names(
    parent: str, target_id: tuple[int, int], pattern: str | None = None
) -> tuple[str, ...]:
    names: list[str] = []
    try:
        with os.scandir(parent) as entries:
            for entry in entries:
                if not _entry_matches_id(entry, target_id):
                    continue
                if pattern is None or _segment_matches(fold_path_text(entry.name), pattern):
                    names.append(entry.name)
    except OSError:
        return ()
    return tuple(names)


def _split_deepest_existing(resolved: str) -> tuple[str | None, tuple[str, ...]]:
    cur, tail = resolved, list[str]()
    while True:
        if os.path.exists(cur):
            return (cur, tuple(reversed(tail)))
        parent, name = posixpath.split(cur)
        if not name or parent == cur:
            return (None, ())
        tail.append(name)
        cur = parent


def _matches_real_dir_entries(
    existing: str, tail: tuple[str, ...], sequences: tuple[tuple[str, ...], ...]
) -> bool:
    """Resolve existing path & ancestor directory entries by (st_dev, st_ino) via os.scandir."""
    cur, suffix = existing, [fold_path_text(part) for part in tail]
    for _ in range(_REAL_IDENTITY_ANCESTOR_STEPS):
        parent, cur_name = posixpath.split(cur)
        if not cur_name or parent == cur or (st := _stat_path(cur)) is None:
            break
        parent_segs = _path_segments_folded(parent)
        real_names = _scandir_matching_names(parent, (st.st_dev, st.st_ino))
        for real_name in real_names:
            if _matches_sequences((*parent_segs, fold_path_text(real_name), *suffix), sequences):
                return True
        suffix.insert(0, fold_path_text(real_names[0] if real_names else cur_name))
        cur = parent
    return False


def _scan_dir_step(
    cur_dir: str, target_id: tuple[int, int], collect_subdirs: bool
) -> tuple[bool, list[str], int]:
    subdirs: list[str] = []
    seen = 0
    try:
        with os.scandir(cur_dir) as entries:
            for entry in entries:
                seen += 1
                if _entry_matches_id(entry, target_id):
                    return (True, [], seen)
                if collect_subdirs and entry.is_dir(follow_symlinks=False):
                    subdirs.append(entry.path)
    except OSError:
        return (False, [], seen)
    return (False, subdirs, seen)


def _subtree_contains_inode(root_dir: str, target_id: tuple[int, int]) -> bool:
    stack: list[tuple[str, int]] = [(root_dir, 0)]
    visited = 0
    while stack and visited < _SUBTREE_SCAN_NODES:
        cur_dir, depth = stack.pop()
        found, subdirs, seen = _scan_dir_step(cur_dir, target_id, depth < _SUBTREE_SCAN_DEPTH)
        visited += seen
        if found:
            return True
        stack.extend((sub, depth + 1) for sub in subdirs)
    return False


def _seq_matches_inode_under_root(
    root: str, seq: tuple[str, ...], target_id: tuple[int, int], check_dir_children: bool
) -> bool:
    if any("*" in seg or "?" in seg for seg in seq):
        parent = os.path.join(root, *seq[:-1]) if len(seq) > 1 else root
        return bool(_scandir_matching_names(parent, target_id, seq[-1]))
    cand = os.path.join(root, *seq)
    if (cst := _stat_path(cand)) is None:
        return False
    if (cst.st_dev, cst.st_ino) == target_id:
        return True
    return bool(
        check_dir_children
        and stat.S_ISDIR(cst.st_mode)
        and _subtree_contains_inode(cand, target_id)
    )


def _identity_roots(existing: str, workspace_root: str | None) -> tuple[str, ...]:
    raw_roots: list[str] = []
    if workspace_root is not None:
        with contextlib.suppress(OSError, ValueError):
            raw_roots.append(_resolve_with_symlinks(_norm_posix_lexical(workspace_root)))
    if rdk_home := os.environ.get("RDK_HOME", "").strip():
        with contextlib.suppress(OSError, ValueError):
            raw_roots.append(_resolve_with_symlinks(_norm_posix_lexical(rdk_home)))
    with contextlib.suppress(OSError, ValueError):
        raw_roots.append(_resolve_with_symlinks(_norm_posix_lexical("~")))
    parent = posixpath.dirname(existing)
    if parent:
        raw_roots.append(parent)
    return tuple(dict.fromkeys(r for r in raw_roots if os.path.isdir(r)))


def _matches_real_identity(
    resolved: str,
    workspace_root: str | None,
    sequences: tuple[tuple[str, ...], ...],
) -> bool:
    if _is_windows_drive_path(resolved) and os.name != "nt":
        return False
    existing, tail = _split_deepest_existing(resolved)
    if existing is None:
        return False
    if _matches_real_dir_entries(existing, tail, sequences):
        return True
    st = _stat_path(existing)
    if st is None:
        return False
    is_hardlinked_file = not stat.S_ISDIR(st.st_mode) and st.st_nlink > 1
    if not is_hardlinked_file and not stat.S_ISDIR(st.st_mode):
        return False
    target_id = (st.st_dev, st.st_ino)
    for root in _identity_roots(existing, workspace_root):
        if any(
            _seq_matches_inode_under_root(root, seq, target_id, is_hardlinked_file)
            for seq in sequences
        ):
            return True
    return False


def _matches_protected(
    raw_path: str,
    workspace_root: str | None,
    sequences: tuple[tuple[str, ...], ...],
) -> bool:
    # Fail closed: malformed or NUL-injected paths are treated as protected.
    try:
        lexical = _norm_posix_lexical(raw_path)
        if workspace_root is not None and not (
            lexical.startswith("/") or _is_windows_drive_path(lexical)
        ):
            ws_lex = _norm_posix_lexical(workspace_root)
            lexical = _norm_posix_lexical(f"{ws_lex.rstrip('/')}/{lexical}")
        resolved = _resolve_with_symlinks(lexical)
    except (OSError, ValueError):
        return True
    if (
        _matches_sequences(_path_segments_folded(lexical), sequences)
        or _matches_sequences(_path_segments_folded(resolved), sequences)
        or _matches_sequences(_path_segments_nfkc_lexical(lexical), sequences)
        or _matches_sequences(_path_segments_nfkc_lexical(resolved), sequences)
    ):
        return True
    return _matches_real_identity(resolved, workspace_root, sequences)


def is_host_protected(raw_path: str, workspace_root: str | None = None) -> bool:
    """Return True if `raw_path` touches any HOST_PROTECTED path (including via symlinks)."""
    return _matches_protected(raw_path, workspace_root, _ALL_SEQUENCES)


def is_credential_path(raw_path: str, workspace_root: str | None = None) -> bool:
    """Return True if `raw_path` touches a host credential store (blocked even for reads)."""
    return _matches_protected(raw_path, workspace_root, _CRED_SEQUENCES)


def is_read_protected_path(raw_path: str, workspace_root: str | None = None) -> bool:
    """Return True if `raw_path` is forbidden even on READ (credentials + Raildeck DBs)."""
    return _matches_protected(raw_path, workspace_root, _READ_PROTECTED_SEQUENCES)


def _is_same_or_child(candidate: str, root: str) -> bool:
    cand = candidate.rstrip("/") or "/"
    base = root.rstrip("/") or "/"
    if os.name == "nt" or _is_windows_drive_path(cand) or _is_windows_drive_path(base):
        cand = cand.lower()
        base = base.lower()
    if base == "/":
        return cand.startswith("/")
    return cand == base or cand.startswith(f"{base}/")


def is_within_allowed_paths(
    raw_path: str,
    allowed_paths: tuple[str, ...],
    workspace_root: str | None = None,
) -> bool:
    """Return True iff `raw_path` stays inside `allowed_paths` (or `workspace_root`)."""
    try:
        target = normalize_path(raw_path, workspace_root=workspace_root)
    except (OSError, ValueError):
        return False
    roots = allowed_paths if allowed_paths else ((workspace_root,) if workspace_root else ())
    if not roots:
        return False
    for root in roots:
        try:
            norm_root = normalize_path(root, workspace_root=workspace_root)
        except (OSError, ValueError):
            continue
        if _is_same_or_child(target, norm_root):
            return True
    return False
