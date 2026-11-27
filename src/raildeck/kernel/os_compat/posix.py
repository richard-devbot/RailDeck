"""POSIX file permissions, symlink/owner guards, and crash-safe atomic I/O."""

from __future__ import annotations

import os
import secrets
import stat
from pathlib import Path


def set_private_dir(path: Path) -> None:
    """Create directory if missing and harden permissions to owner-only 0700."""
    path.mkdir(parents=True, exist_ok=True)
    reject_symlink_or_foreign_owner(path)
    os.chmod(path, 0o700)


def set_private_file(path: Path) -> None:
    """Harden file permissions to owner read/write 0600."""
    reject_symlink_or_foreign_owner(path)
    os.chmod(path, 0o600)


def set_readonly_file(path: Path) -> None:
    """Harden immutable evidence file permissions to owner read-only 0400."""
    reject_symlink_or_foreign_owner(path)
    os.chmod(path, 0o400)


def set_writable_for_replace(path: Path) -> None:
    """Restore owner write bit on a private file before controlled eviction."""
    if not path.exists() and not path.is_symlink():
        return
    reject_symlink_or_foreign_owner(path)
    os.chmod(path, 0o600)


def reject_symlink_or_foreign_owner(path: Path) -> None:
    """Reject symlinks and files owned by a different effective UID."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Symlink path rejected: {path}")
    geteuid = getattr(os, "geteuid", None)
    if callable(geteuid) and st.st_uid != geteuid():
        raise PermissionError(f"Foreign file owner uid={st.st_uid} rejected: {path}")


def fsync_directory(path: Path) -> None:
    """Flush directory metadata so atomic renames survive power loss."""
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
    dir_fd = os.open(path, flags)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def atomic_write_bytes(path: Path, data: bytes, *, readonly: bool = False) -> None:
    """Write bytes via temp file + fsync + chmod + atomic rename + dir fsync."""
    set_private_dir(path.parent)
    reject_symlink_or_foreign_owner(path)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(tmp_path, flags, 0o600)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp_path, 0o400 if readonly else 0o600)
        os.replace(tmp_path, path)
        fsync_directory(path.parent)
    except BaseException:
        if tmp_path.exists():
            os.chmod(tmp_path, 0o600)
            tmp_path.unlink(missing_ok=True)
        raise
