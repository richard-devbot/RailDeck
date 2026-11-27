#!/usr/bin/env python3
"""Cross-platform exclusive file-lock wrapper for serializing parallel agent builds/caches."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import IO

if os.name == "nt":
    import msvcrt
else:
    import fcntl


def _try_lock(handle: IO[bytes]) -> bool:
    try:
        if os.name == "nt":
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)  # type: ignore[attr-defined]
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return False
    return True


def _unlock(handle: IO[bytes]) -> None:
    try:
        if os.name == "nt":
            handle.seek(0)
            msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)  # type: ignore[attr-defined]
        else:
            fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass


@contextmanager
def exclusive_lock(lock_path: Path, timeout_s: float = 300.0) -> Iterator[None]:
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    deadline = time.monotonic() + timeout_s
    with lock_path.open("a+b") as handle:
        # Ensure at least 1 byte exists for Windows byte-range locking.
        handle.seek(0, os.SEEK_END)
        if handle.tell() == 0:
            handle.write(b"\n")
            handle.flush()
        while not _try_lock(handle):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Timed out after {timeout_s:.1f}s waiting for lock {lock_path}")
            time.sleep(0.05)
        try:
            yield
        finally:
            _unlock(handle)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run a command under an exclusive file lock.")
    parser.add_argument("--lock", default="build", help="Logical lock name.")
    parser.add_argument(
        "--lock-dir",
        type=Path,
        default=Path(".cache/locks"),
        help="Directory holding lock files.",
    )
    parser.add_argument("--timeout", type=float, default=300.0, help="Lock wait timeout seconds.")
    parser.add_argument("command", nargs=argparse.REMAINDER, help="Command after '--'.")
    args = parser.parse_args(argv)

    cmd = list(args.command)
    if cmd and cmd[0] == "--":
        cmd = cmd[1:]
    if not cmd:
        parser.error("Provide a command to run, e.g.: run_exclusive.py --lock build -- <cmd>")

    safe_name = "".join(c if c.isalnum() or c in "-_." else "_" for c in args.lock)
    lock_path = args.lock_dir.resolve() / f"{safe_name}.lock"
    try:
        with exclusive_lock(lock_path, timeout_s=args.timeout):
            proc = subprocess.run(cmd, check=False)
            return proc.returncode
    except TimeoutError as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 124


if __name__ == "__main__":
    sys.exit(main())
