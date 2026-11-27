"""Cross-platform OS permissions, symlink/owner checks, atomic I/O, and file locks."""

from __future__ import annotations

import os
from pathlib import Path
from types import TracebackType

from filelock import FileLock

from raildeck.kernel.os_compat import posix as _posix
from raildeck.kernel.os_compat import windows as _windows

_BACKEND = _windows if os.name == "nt" else _posix


class SecurityPathError(PermissionError):
    """Raised when a symlink, reparse point, or foreign-owned path is rejected."""


def set_private_dir(path: Path) -> None:
    """Create directory if needed and enforce owner-only permissions (0700 / user ACL)."""
    try:
        _BACKEND.set_private_dir(path)
    except PermissionError as exc:
        raise SecurityPathError(str(exc)) from exc


def set_private_file(path: Path) -> None:
    """Enforce owner read/write permissions (0600 / user ACL)."""
    try:
        _BACKEND.set_private_file(path)
    except PermissionError as exc:
        raise SecurityPathError(str(exc)) from exc


def set_readonly_file(path: Path) -> None:
    """Enforce immutable owner read-only permissions (0400 / read-only ACL)."""
    try:
        _BACKEND.set_readonly_file(path)
    except PermissionError as exc:
        raise SecurityPathError(str(exc)) from exc


def set_writable_for_replace(path: Path) -> None:
    """Make a private file writable again before controlled deletion or eviction."""
    try:
        _BACKEND.set_writable_for_replace(path)
    except PermissionError as exc:
        raise SecurityPathError(str(exc)) from exc


def reject_symlink_or_foreign_owner(path: Path) -> None:
    """Reject symlinks, NTFS reparse points, and foreign-owned paths."""
    try:
        _BACKEND.reject_symlink_or_foreign_owner(path)
    except PermissionError as exc:
        raise SecurityPathError(str(exc)) from exc


def fsync_directory(path: Path) -> None:
    """Flush directory metadata on platforms that support directory fsync."""
    _BACKEND.fsync_directory(path)


def atomic_write_bytes(path: Path, data: bytes, *, readonly: bool = False) -> None:
    """Atomically write bytes with fsync before rename and optional 0400 hardening."""
    try:
        _BACKEND.atomic_write_bytes(path, data, readonly=readonly)
    except PermissionError as exc:
        raise SecurityPathError(str(exc)) from exc


class ExclusiveFileLock:
    """Cross-platform exclusive advisory lock backed by `filelock` (POSIX & Windows)."""

    def __init__(self, lock_path: Path, *, timeout_seconds: float = 10.0) -> None:
        self._lock_path = lock_path
        set_private_dir(lock_path.parent)
        reject_symlink_or_foreign_owner(lock_path)
        self._lock = FileLock(str(lock_path), timeout=timeout_seconds)

    @property
    def lock_path(self) -> Path:
        """Return the underlying lock file path."""
        return self._lock_path

    def acquire(self, timeout_seconds: float | None = None) -> None:
        """Acquire the exclusive advisory file lock."""
        reject_symlink_or_foreign_owner(self._lock_path)
        if timeout_seconds is None:
            self._lock.acquire()
        else:
            self._lock.acquire(timeout=timeout_seconds)
        if self._lock_path.exists():
            set_private_file(self._lock_path)

    def release(self) -> None:
        """Release the exclusive advisory file lock."""
        self._lock.release()

    def __enter__(self) -> ExclusiveFileLock:
        self.acquire()
        return self

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.release()


__all__ = [
    "ExclusiveFileLock",
    "SecurityPathError",
    "atomic_write_bytes",
    "fsync_directory",
    "reject_symlink_or_foreign_owner",
    "set_private_dir",
    "set_private_file",
    "set_readonly_file",
    "set_writable_for_replace",
]
