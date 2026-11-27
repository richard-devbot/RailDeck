#!/usr/bin/env python3
"""Law 10 lightweight stdlib token-window copy-paste duplication checker (<=4%, minLines=5)."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import tokenize
from pathlib import Path

SKIP_TOKENS = frozenset(
    {
        tokenize.COMMENT,
        tokenize.NL,
        tokenize.NEWLINE,
        tokenize.INDENT,
        tokenize.DEDENT,
        tokenize.ENCODING,
        tokenize.ENDMARKER,
    }
)


def _tokenize_file(path: Path) -> tuple[list[tuple[int, str, int]], int]:
    """Return list of (tok_type, tok_str, line_no) and count of non-blank code lines."""
    src = path.read_text(encoding="utf-8")
    tokens: list[tuple[int, str, int]] = []
    code_lines: set[int] = set()
    reader = io.StringIO(src).readline
    for tok in tokenize.generate_tokens(reader):
        if tok.type in SKIP_TOKENS:
            continue
        line_no = tok.start[0]
        tokens.append((tok.type, tok.string, line_no))
        code_lines.add(line_no)
    return tokens, len(code_lines)


def _index_windows(
    files: list[Path],
    min_tokens: int,
    min_lines: int,
) -> tuple[dict[bytes, list[tuple[int, int, int]]], int]:
    """Map window digest -> list of (file_idx, start_line, end_line)."""
    windows: dict[bytes, list[tuple[int, int, int]]] = {}
    total_lines = 0
    for file_idx, path in enumerate(files):
        try:
            toks, line_count = _tokenize_file(path)
        except (tokenize.TokenError, IndentationError):
            continue
        total_lines += line_count
        if len(toks) < min_tokens:
            continue
        for i in range(len(toks) - min_tokens + 1):
            chunk = toks[i : i + min_tokens]
            start_line = chunk[0][2]
            end_line = chunk[-1][2]
            if end_line - start_line + 1 < min_lines:
                continue
            payload = "\0".join(f"{t}:{s}" for t, s, _ in chunk).encode("utf-8")
            digest = hashlib.blake2b(payload, digest_size=8).digest()
            windows.setdefault(digest, []).append((file_idx, start_line, end_line))
    return windows, total_lines


def check_clones(
    src_root: Path,
    max_pct: float = 4.0,
    min_lines: int = 5,
    min_tokens: int = 50,
) -> dict[str, object]:
    if not src_root.exists():
        return {"ok": True, "duplicate_pct": 0.0, "duplicated_lines": 0, "total_lines": 0}
    files = [
        p
        for p in sorted(src_root.rglob("*.py"))
        if not any(part in {"generated", "__pycache__"} for part in p.parts)
    ]
    windows, total_lines = _index_windows(files, min_tokens, min_lines)
    dup_lines_by_file: dict[int, set[int]] = {}
    for occurrences in windows.values():
        if len(occurrences) < 2:
            continue
        # Keep the first occurrence as canonical; count subsequent non-overlapping copies.
        first_file, first_start, first_end = occurrences[0]
        for file_idx, start_line, end_line in occurrences[1:]:
            if file_idx == first_file and start_line <= first_end and end_line >= first_start:
                continue
            dup_lines_by_file.setdefault(file_idx, set()).update(range(start_line, end_line + 1))

    duplicated = sum(len(lines) for lines in dup_lines_by_file.values())
    pct = round((duplicated / total_lines) * 100.0, 2) if total_lines else 0.0
    return {
        "ok": pct <= max_pct,
        "duplicate_pct": pct,
        "duplicated_lines": duplicated,
        "total_lines": total_lines,
        "max_pct": max_pct,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check copy-paste duplication ratio (<=4%).")
    parser.add_argument("--src", type=Path, default=Path("src/raildeck"))
    parser.add_argument("--max-pct", type=float, default=4.0)
    parser.add_argument("--min-lines", type=int, default=5)
    parser.add_argument("--min-tokens", type=int, default=50)
    parser.add_argument("--json", action="store_true", dest="as_json")
    args = parser.parse_args(argv)

    result = check_clones(
        args.src.resolve(),
        max_pct=args.max_pct,
        min_lines=args.min_lines,
        min_tokens=args.min_tokens,
    )
    if args.as_json:
        print(json.dumps(result, indent=2))
    else:
        status = "OK" if result["ok"] else "ERROR"
        print(
            f"check_clones: {status} ({result['duplicate_pct']}% <= {args.max_pct}%, "
            f"{result['duplicated_lines']}/{result['total_lines']} lines)"
        )
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
