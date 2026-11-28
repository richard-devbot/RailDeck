"""Bounded self-rotating UTF-8 log ring with secret redaction and ReDoS-safe search (Layer 4)."""

from __future__ import annotations

import codecs
import os
import re
from dataclasses import dataclass
from pathlib import Path

from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.os_compat import (
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)

DEFAULT_LOG_RING_BYTES = 33_554_432  # 32 MiB
DEFAULT_READ_BYTES = 16_384
DEFAULT_TAIL_LINES = 50
DEFAULT_PATTERN_CHARS = 256
DEFAULT_SEARCH_MATCHES = 50
_MIN_RING_BYTES = 64
_TAIL_SCAN_BYTES = 2_097_152  # 2 MiB window for bounded tail/search scans
_UNBOUNDED_QUANTIFIER_THRESHOLD = 4


class UnsafePatternError(ValueError):
    """Raised when a regex search pattern is rejected for length, syntax, or ReDoS risk."""


@dataclass(frozen=True)
class LogSlice:
    """Bounded UTF-8 slice returned by `RotatingLogBuffer.read()` and `tail()`."""

    text: str
    offset: int
    next_offset: int
    total_bytes: int
    truncated: bool = False
    lost: bool = False


@dataclass(frozen=True)
class LogMatch:
    """Single matching line returned by `RotatingLogBuffer.search()`."""

    line_number: int
    line: str


@dataclass
class _GroupFrame:
    has_quantifier: bool = False
    has_alternation: bool = False


def _consume_brace_quantifier(pattern: str, index: int) -> tuple[int, bool, bool] | None:
    close = pattern.find("}", index + 1)
    if close == -1:
        return None
    body = pattern[index + 1 : close]
    if not body:
        return None
    if "," not in body:
        return (close + 1, int(body) > 1, False) if body.isdigit() else None
    low_s, _, high_s = body.partition(",")
    if (low_s and not low_s.isdigit()) or (high_s and not high_s.isdigit()):
        return None
    if not low_s and not high_s:
        return None
    is_unbounded = high_s == ""
    return close + 1, is_unbounded or int(high_s) > 1, is_unbounded


def _next_quantifier(pattern: str, index: int) -> tuple[int, bool, bool] | None:
    """Return `(end_idx, is_repeat, is_unbounded)` if a quantifier starts at `index`."""
    if index >= len(pattern):
        return None
    ch = pattern[index]
    has_mod = index + 1 < len(pattern) and pattern[index + 1] in {"?", "+"}
    if ch in {"*", "+"}:
        return (index + 2 if has_mod else index + 1), True, True
    if ch == "?":
        return (index + 2 if has_mod else index + 1), False, False
    if ch == "{":
        parsed = _consume_brace_quantifier(pattern, index)
        if parsed is None:
            return None
        end, is_repeat, is_unbounded = parsed
        if end < len(pattern) and pattern[end] in {"?", "+"}:
            end += 1
        return end, is_repeat, is_unbounded
    return None


def _skip_char_class(pattern: str, start: int) -> int:
    idx = start + 1
    if idx < len(pattern) and pattern[idx] == "^":
        idx += 1
    if idx < len(pattern) and pattern[idx] == "]":
        idx += 1
    while idx < len(pattern):
        if pattern[idx] == "\\":
            idx += 2
            continue
        if pattern[idx] == "]":
            return idx + 1
        idx += 1
    return idx


def _check_group_header(pattern: str, index: int) -> None:
    if pattern[index + 1 : index + 2] == "?" and pattern[index + 2 :].startswith(
        ("=", "!", "<=", "<!", "P=")
    ):
        raise UnsafePatternError("Lookarounds and named backreferences are forbidden.")


def _close_group(pattern: str, index: int, stack: list[_GroupFrame]) -> tuple[int, int]:
    frame = stack.pop() if len(stack) > 1 else _GroupFrame()
    quant = _next_quantifier(pattern, index + 1)
    if quant is None:
        stack[-1].has_quantifier = stack[-1].has_quantifier or frame.has_quantifier
        stack[-1].has_alternation = stack[-1].has_alternation or frame.has_alternation
        return index + 1, 0
    end_idx, is_repeat, is_unbounded = quant
    if is_repeat and (frame.has_quantifier or frame.has_alternation):
        raise UnsafePatternError("Nested quantifiers or quantified alternations are rejected.")
    stack[-1].has_quantifier = True
    return end_idx, int(is_unbounded)


def _scan_pattern_safety(pattern: str) -> None:
    """Reject nested quantifiers, quantified alternations, backreferences, and wildcard floods."""
    stack: list[_GroupFrame] = [_GroupFrame()]
    unbounded_count = 0
    idx, length = 0, len(pattern)
    while idx < length:
        ch = pattern[idx]
        if ch == "\\":
            if idx + 1 < length and pattern[idx + 1] in "123456789":
                raise UnsafePatternError("Backreferences are forbidden in log search.")
            idx += 2
        elif ch == "[":
            idx = _skip_char_class(pattern, idx)
        elif ch == "(":
            _check_group_header(pattern, idx)
            stack.append(_GroupFrame())
            idx += 1
        elif ch == "|":
            stack[-1].has_alternation = True
            idx += 1
        elif ch == ")":
            idx, delta = _close_group(pattern, idx, stack)
            unbounded_count += delta
        else:
            quant = _next_quantifier(pattern, idx)
            if quant is None:
                idx += 1
                continue
            end_idx, _, is_unbounded = quant
            stack[-1].has_quantifier = True
            unbounded_count += int(is_unbounded)
            idx = end_idx
    if unbounded_count > _UNBOUNDED_QUANTIFIER_THRESHOLD:
        raise UnsafePatternError(f"Pattern exceeds {_UNBOUNDED_QUANTIFIER_THRESHOLD} wildcards.")


def validate_safe_pattern(
    pattern: str,
    max_pattern_len: int = DEFAULT_PATTERN_CHARS,
) -> re.Pattern[str]:
    """Validate and compile a bounded ReDoS-safe regex pattern."""
    if max_pattern_len < 1:
        raise ValueError("max_pattern_len must be >= 1")
    if not pattern or len(pattern) > max_pattern_len:
        raise UnsafePatternError(f"Pattern length must be in [1, {max_pattern_len}].")
    if ".*.*" in pattern or ".+.+" in pattern:
        raise UnsafePatternError("Adjacent wildcard quantifiers are rejected (ReDoS guard).")
    _scan_pattern_safety(pattern)
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise UnsafePatternError(f"Invalid regular expression: {exc}") from exc


def _skip_utf8_continuation(data: bytes) -> tuple[bytes, int]:
    skip = 0
    while skip < len(data) and (data[skip] & 0xC0) == 0x80:
        skip += 1
    return data[skip:], skip


def _decode_complete_utf8(data: bytes) -> tuple[str, int]:
    decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
    text = decoder.decode(data, final=False)
    consumed = len(data) - len(decoder.getstate()[0])
    if consumed == 0 and data:
        return data.decode("utf-8", errors="replace"), len(data)
    return text, consumed


def _open_private_log(path: Path) -> None:
    set_private_dir(path.parent)
    reject_symlink_or_foreign_owner(path)
    if os.name == "posix":
        flags = os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0)
        os.close(os.open(path, flags, 0o600))
    else:
        path.touch(exist_ok=True)
    set_private_file(path)


class RotatingLogBuffer:
    """Bounded self-rotating UTF-8 log file ring with mandatory `SecretRedactor` scrubbing."""

    def __init__(
        self,
        path: Path | str,
        *,
        max_bytes: int = DEFAULT_LOG_RING_BYTES,
        redactor: SecretRedactor | None = None,
    ) -> None:
        if max_bytes < _MIN_RING_BYTES:
            raise ValueError(f"max_bytes must be >= {_MIN_RING_BYTES}")
        self._path = Path(path)
        self._max_bytes = max_bytes
        self._redactor = redactor if redactor is not None else SecretRedactor()
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        _open_private_log(self._path)
        initial_size = self._path.stat().st_size
        self._file_size = initial_size
        self._base_offset = 0
        self._total_written = initial_size
        self._closed = False
        if initial_size > self._max_bytes:
            self._rewrite_tail(b"")

    @property
    def path(self) -> Path:
        return self._path

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def total_bytes(self) -> int:
        return self._total_written

    @property
    def current_bytes(self) -> int:
        return self._file_size

    @property
    def base_offset(self) -> int:
        return self._base_offset

    def append(self, chunk: bytes) -> int:
        """Decode UTF-8 incrementally, scrub secrets, and append within `max_bytes`."""
        if self._closed:
            raise ValueError("Cannot append to a closed RotatingLogBuffer")
        decoded = self._decoder.decode(chunk, final=False) if chunk else ""
        return self._write_redacted_text(decoded) if decoded else 0

    def flush(self) -> int:
        """Flush any trailing incomplete UTF-8 bytes held in the incremental decoder."""
        if self._closed:
            return 0
        remainder = self._decoder.decode(b"", final=True)
        return self._write_redacted_text(remainder) if remainder else 0

    def close(self) -> None:
        """Flush decoder state and mark the buffer closed for further appends."""
        if not self._closed:
            self.flush()
            self._closed = True

    def _write_redacted_text(self, text: str) -> int:
        encoded = self._redactor.redact(text).encode("utf-8")
        if not encoded:
            return 0
        if self._file_size + len(encoded) <= self._max_bytes:
            with self._path.open("ab") as fh:
                fh.write(encoded)
            self._file_size += len(encoded)
            self._total_written += len(encoded)
            return len(encoded)
        self._rewrite_tail(encoded)
        return len(encoded)

    def _rewrite_tail(self, incoming: bytes) -> None:
        reject_symlink_or_foreign_owner(self._path)
        incoming_len = len(incoming)
        if incoming_len >= self._max_bytes:
            tail, skipped = _skip_utf8_continuation(incoming[-self._max_bytes :])
            self._write_truncated(tail)
            self._base_offset += self._file_size + (incoming_len - self._max_bytes) + skipped
            self._file_size = len(tail)
            self._total_written = self._base_offset + self._file_size
            return
        # Keep at most half the ring (or remaining headroom) so rotation amortizes to O(1).
        keep_budget = min(self._max_bytes // 2, self._max_bytes - incoming_len)
        kept = b""
        if keep_budget > 0 and self._file_size > 0:
            start = max(0, self._file_size - keep_budget)
            with self._path.open("rb") as fh:
                fh.seek(start)
                kept, _ = _skip_utf8_continuation(fh.read(self._file_size - start))
        combined = kept + incoming
        self._base_offset += self._file_size - len(kept)
        self._write_truncated(combined)
        self._file_size = len(combined)
        self._total_written = self._base_offset + self._file_size

    def _write_truncated(self, data: bytes) -> None:
        with self._path.open("r+b") as fh:
            fh.seek(0)
            fh.write(data)
            fh.truncate(len(data))
        set_private_file(self._path)

    def read(self, offset: int = 0, limit: int = DEFAULT_READ_BYTES) -> LogSlice:
        """Read up to `limit` UTF-8 bytes starting from logical `offset`."""
        if offset < 0 or limit < 1:
            raise ValueError("offset must be >= 0 and limit must be >= 1")
        lost = offset < self._base_offset
        effective_offset = max(offset, self._base_offset)
        rel_start = effective_offset - self._base_offset
        if rel_start >= self._file_size:
            return LogSlice(
                "", effective_offset, self._total_written, self._total_written, False, lost
            )
        with self._path.open("rb") as fh:
            fh.seek(rel_start)
            raw = fh.read(min(limit, self._file_size - rel_start))
        if rel_start > 0:
            raw, skipped = _skip_utf8_continuation(raw)
            effective_offset += skipped
        text, consumed = _decode_complete_utf8(raw)
        next_offset = effective_offset + consumed
        return LogSlice(
            text=text,
            offset=effective_offset,
            next_offset=next_offset,
            total_bytes=self._total_written,
            truncated=next_offset < self._total_written,
            lost=lost,
        )

    def _read_scan_window(self) -> tuple[str, int]:
        scan_start = max(0, self._file_size - _TAIL_SCAN_BYTES)
        with self._path.open("rb") as fh:
            fh.seek(scan_start)
            raw = fh.read(self._file_size - scan_start)
        if scan_start > 0:
            raw, skipped = _skip_utf8_continuation(raw)
            scan_start += skipped
        return raw.decode("utf-8", errors="replace"), scan_start

    def tail(self, lines: int = DEFAULT_TAIL_LINES) -> LogSlice:
        """Return the last `lines` lines from the retained log without mutating any cursor."""
        if lines < 1:
            raise ValueError("lines must be >= 1")
        text, scan_start = self._read_scan_window()
        if scan_start > 0:
            _, newline, rest = text.partition("\n")
            if newline:
                text = rest
        all_lines = text.splitlines()
        truncated = self._base_offset > 0 or scan_start > 0 or len(all_lines) > lines
        return LogSlice(
            "\n".join(all_lines[-lines:]),
            self._base_offset + scan_start,
            self._total_written,
            self._total_written,
            truncated,
            False,
        )

    def search(
        self,
        pattern: str,
        max_pattern_len: int = DEFAULT_PATTERN_CHARS,
        max_matches: int = DEFAULT_SEARCH_MATCHES,
    ) -> list[LogMatch]:
        """Search retained log lines using a bounded, ReDoS-safe regular expression."""
        if max_matches < 1:
            raise ValueError("max_matches must be >= 1")
        compiled = validate_safe_pattern(pattern, max_pattern_len=max_pattern_len)
        text, _ = self._read_scan_window()
        matches: list[LogMatch] = []
        for idx, line in enumerate(text.splitlines(), start=1):
            if compiled.search(line) is not None:
                matches.append(LogMatch(line_number=idx, line=line))
                if len(matches) >= max_matches:
                    break
        return matches
