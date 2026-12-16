"""Canonical cross-platform path normalization and HOST_PROTECTED firewall (Layer 2)."""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re

_WINDOWS_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:/|$)")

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


def _path_segments_lower(canonical_path: str) -> tuple[str, ...]:
    cleaned = canonical_path
    if _is_windows_drive_path(cleaned):
        cleaned = cleaned[2:]
    return tuple(part.lower() for part in cleaned.split("/") if part and part != ".")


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
    return _matches_sequences(_path_segments_lower(lexical), sequences) or _matches_sequences(
        _path_segments_lower(resolved),
        sequences,
    )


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
