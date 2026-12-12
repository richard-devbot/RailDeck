"""Shared hunk-counter unified diff parser and symlink-safe path validator (Layer 4)."""

from __future__ import annotations

import os
import re
import stat
from pathlib import Path, PurePosixPath, PureWindowsPath

_HUNK_HEADER_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")
_FORBIDDEN_COMPONENTS = frozenset({"", ".", "..", ".git", ".raildeck"})


def _validate_rel_parts(rel_path: str) -> tuple[str, ...]:
    """Validate lexical safety of a relative path and return its POSIX components."""
    if not rel_path or "\x00" in rel_path:
        raise ValueError(f"Unsafe relative path: {rel_path!r}")
    normalized = rel_path.replace("\\", "/")
    if (
        normalized.startswith("/")
        or Path(rel_path).is_absolute()
        or PurePosixPath(normalized).is_absolute()
        or PureWindowsPath(rel_path).is_absolute()
        or (len(normalized) >= 2 and normalized[1] == ":")
    ):
        raise ValueError(f"Absolute path rejected: {rel_path!r}")
    parts = tuple(normalized.split("/"))
    if not parts or any(part.lower() in _FORBIDDEN_COMPONENTS for part in parts):
        raise ValueError(f"Forbidden path component in relative path: {rel_path!r}")
    return parts


def is_safe_diff_rel_path(rel_path: str) -> bool:
    """Return True iff `rel_path` is lexically safe (relative, no `..`, `.git`, `.raildeck`)."""
    try:
        _validate_rel_parts(rel_path)
    except ValueError:
        return False
    return True


def validate_safe_rel_path(
    rel_path: str,
    root: Path,
    *,
    reject_symlinks: bool = True,
) -> str:
    """Validate `rel_path` stays in `root` without `.git`/`.raildeck`/`..`/symlink parts."""
    parts = _validate_rel_parts(rel_path)
    resolved_root = root.resolve()
    canonical = "/".join(parts)
    if reject_symlinks:
        cur = resolved_root
        for part in parts:
            cur = cur / part
            try:
                st = os.lstat(cur)
            except FileNotFoundError:
                break
            if stat.S_ISLNK(st.st_mode):
                raise ValueError(f"Symlink component rejected in path: {rel_path!r}")
    target = (resolved_root / canonical).resolve()
    if not target.is_relative_to(resolved_root):
        raise ValueError(f"Path escapes workspace root: {rel_path!r}")
    return canonical


def _parse_plus_header(line: str) -> str | None:
    target = line[4:].split("\t", 1)[0].strip()
    if target == "/dev/null":
        return None
    return target[2:] if target.startswith("b/") else target


def _consume_hunk_line(
    line: str,
    state: list[int],
    current_file: str | None,
    changed: dict[str, set[int]],
) -> None:
    """Process one hunk body line: `state = [rem_old, rem_new, cur_new, add, rem]`."""
    if line.startswith("\\"):
        return
    if line.startswith("+") and state[1] > 0:
        state[3] += 1
        if current_file is not None:
            changed.setdefault(current_file, set()).add(state[2])
        state[2] += 1
        state[1] -= 1
    elif line.startswith("-") and state[0] > 0:
        state[4] += 1
        state[0] -= 1
    elif (line.startswith(" ") or line == "") and state[0] > 0 and state[1] > 0:
        state[2] += 1
        state[0] -= 1
        state[1] -= 1


def parse_unified_diff_hunks(diff_text: str) -> tuple[int, int, dict[str, set[int]]]:
    """Parse unified diff with a strict hunk-counter state machine immune to header spoofing.

    Returns `(added_lines, removed_lines, {rel_path: {added_new_line_numbers}})`.
    Header lines (`diff --git`, `--- `, `+++ `, `@@ `) are ONLY parsed when
    `rem_old == 0 and rem_new == 0`.
    """
    # state = [rem_old, rem_new, cur_new_line, added_count, removed_count]
    state = [0, 0, 0, 0, 0]
    current_file: str | None = None
    changed: dict[str, set[int]] = {}

    for line in diff_text.splitlines():
        if state[0] > 0 or state[1] > 0:
            _consume_hunk_line(line, state, current_file, changed)
            continue
        if line.startswith("diff --git "):
            current_file = None
        elif line.startswith("+++ "):
            current_file = _parse_plus_header(line)
        elif line.startswith("@@ "):
            match = _HUNK_HEADER_RE.match(line)
            if match is not None:
                state[0] = 1 if match.group(2) is None else int(match.group(2))
                state[1] = 1 if match.group(4) is None else int(match.group(4))
                state[2] = int(match.group(3))

    filtered = {path: lines for path, lines in changed.items() if lines}
    return state[3], state[4], filtered


__all__ = [
    "is_safe_diff_rel_path",
    "parse_unified_diff_hunks",
    "validate_safe_rel_path",
]
