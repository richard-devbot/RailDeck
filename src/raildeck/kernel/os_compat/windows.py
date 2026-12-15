"""Windows file permissions (ACLs/attributes), symlink/reparse guards, and atomic I/O."""

from __future__ import annotations

import getpass
import os
import secrets
import shutil
import stat
import subprocess
from pathlib import Path

_FILE_ATTRIBUTE_REPARSE_POINT = 0x0400
IO_REPARSE_TAG_SYMLINK = 0xA000000C
IO_REPARSE_TAG_MOUNT_POINT = 0xA0000003
_DANGEROUS_REPARSE_TAGS = frozenset({
    IO_REPARSE_TAG_SYMLINK,
    IO_REPARSE_TAG_MOUNT_POINT,
})


def _resolve_windows_principal() -> str:
    domain = os.environ.get("USERDOMAIN", "").strip()
    username = os.environ.get("USERNAME", "").strip()
    if domain and username:
        return f"{domain}\\{username}"
    return getpass.getuser()


def _apply_icacls(path: Path, grant_spec: str) -> None:
    """Best-effort user-scoped Windows ACL restriction via icacls when available."""
    icacls = shutil.which("icacls")
    if not icacls or os.name != "nt":
        return
    user = _resolve_windows_principal()
    subprocess.run(
        [icacls, str(path), "/inheritance:r", "/grant:r", f"{user}:{grant_spec}"],
        check=False,
        capture_output=True,
    )


def set_private_dir(path: Path) -> None:
    """Create directory if missing and apply owner-scoped Windows permissions."""
    path.mkdir(parents=True, exist_ok=True)
    reject_symlink_or_foreign_owner(path)
    _apply_icacls(path, "(OI)(CI)F")


def set_private_file(path: Path) -> None:
    """Apply owner read/write permissions on Windows."""
    reject_symlink_or_foreign_owner(path)
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)
    _apply_icacls(path, "F")


def set_readonly_file(path: Path) -> None:
    """Apply read-only attribute and user read-only ACL on Windows."""
    reject_symlink_or_foreign_owner(path)
    # Set FILE_ATTRIBUTE_READONLY before icacls revokes WRITE_ATTRIBUTES.
    os.chmod(path, stat.S_IREAD)
    _apply_icacls(path, "R")


def set_writable_for_replace(path: Path) -> None:
    """Clear read-only attribute before controlled replacement or eviction."""
    if not path.exists() and not path.is_symlink():
        return
    reject_symlink_or_foreign_owner(path)
    # Restore Full Control ACL before clearing FILE_ATTRIBUTE_READONLY.
    _apply_icacls(path, "F")
    os.chmod(path, stat.S_IREAD | stat.S_IWRITE)


def reject_symlink_or_foreign_owner(path: Path) -> None:
    """Reject symlinks and NTFS symlink/junction reparse points (allowing Cloud Files)."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Symlink rejected: {path}")
    attrs = getattr(st, "st_file_attributes", 0)
    if bool(attrs & _FILE_ATTRIBUTE_REPARSE_POINT):
        reparse_tag = getattr(st, "st_reparse_tag", None)
        if not reparse_tag or reparse_tag in _DANGEROUS_REPARSE_TAGS:
            raise PermissionError(
                f"Symlink or junction reparse point rejected (tag={reparse_tag!r}): {path}"
            )


def fsync_directory(path: Path) -> None:
    """No-op on Windows because directory handles do not support POSIX fsync."""
    _ = path


def atomic_write_bytes(path: Path, data: bytes, *, readonly: bool = False) -> None:
    """Write bytes via temp file + fsync + atomic replace + Windows permissions."""
    set_private_dir(path.parent)
    reject_symlink_or_foreign_owner(path)
    tmp_path = path.parent / f".{path.name}.{secrets.token_hex(8)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(tmp_path, flags, stat.S_IREAD | stat.S_IWRITE)
    try:
        try:
            view = memoryview(data)
            written = 0
            while written < len(view):
                written += os.write(fd, view[written:])
            os.fsync(fd)
        finally:
            os.close(fd)
        set_private_file(tmp_path)
        if path.exists() and not readonly:
            set_writable_for_replace(path)
        os.replace(tmp_path, path)
        if readonly:
            set_readonly_file(path)
    except BaseException:
        if tmp_path.exists():
            set_writable_for_replace(tmp_path)
            tmp_path.unlink(missing_ok=True)
        raise
