"""Hatchling wheel build hook: strip class/fn docstrings, compact JS (W1b), & deflate L9."""

from __future__ import annotations

import ast
import base64
import csv
import hashlib
import io
import os
import re
import tempfile
import tokenize
import zipfile
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

_DOC_OWNER_NODES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
_CODING_RE = re.compile(r"^[ \t\f]*#.*?coding[:=][ \t]*([-\w.]+)")
_FSTRING_MIDDLE = getattr(tokenize, "FSTRING_MIDDLE", -1)
_JS_REGEX_PREV_CHARS = frozenset("=([{,;:!?&|^+-*%<>~\n")
_JS_REGEX_PREV_WORDS = frozenset({
    "return", "case", "throw", "in", "of", "typeof", "void", "delete",
    "new", "else", "do", "yield", "await",
})


def _docstring_node(node: ast.AST) -> ast.Expr | None:
    if not isinstance(node, _DOC_OWNER_NODES) or not node.body:
        return None
    first = node.body[0]
    if (
        isinstance(first, ast.Expr)
        and isinstance(first.value, ast.Constant)
        and isinstance(first.value.value, str)
    ):
        return first
    return None


def _is_standalone_span(lines: list[str], doc: ast.Expr) -> bool:
    if doc.lineno is None or doc.end_lineno is None or doc.end_col_offset is None:
        return False
    first_prefix = lines[doc.lineno - 1][: doc.col_offset]
    last_suffix = lines[doc.end_lineno - 1][doc.end_col_offset :]
    return not first_prefix.strip() and not last_suffix.strip()


def _collect_doc_edits(
    tree: ast.Module, lines: list[str]
) -> tuple[set[int], dict[int, str]]:
    remove_lines: set[int] = set()
    replace_lines: dict[int, str] = {}
    for node in ast.walk(tree):
        doc = _docstring_node(node)
        if doc is None or not isinstance(node, _DOC_OWNER_NODES):
            continue
        if doc.lineno == node.lineno or not _is_standalone_span(lines, doc):
            continue
        assert doc.end_lineno is not None
        if len(node.body) == 1:
            raw_line = lines[doc.lineno - 1]
            indent = len(raw_line) - len(raw_line.lstrip(" \t"))
            replace_lines[doc.lineno] = f"{raw_line[:indent]}...\n"
            remove_lines.update(range(doc.lineno + 1, doc.end_lineno + 1))
        else:
            remove_lines.update(range(doc.lineno, doc.end_lineno + 1))
    return remove_lines, replace_lines


def strip_non_module_docstrings(raw: bytes, filename: str) -> bytes:
    """Remove class/function docstrings while preserving all module-level `__doc__`."""
    try:
        src = raw.decode("utf-8")
        tree = ast.parse(src, filename=filename)
    except (UnicodeDecodeError, SyntaxError):
        return raw
    lines = src.splitlines(keepends=True)
    remove_lines, replace_lines = _collect_doc_edits(tree, lines)
    if not remove_lines and not replace_lines:
        return raw
    out = [
        replace_lines.get(idx, line)
        for idx, line in enumerate(lines, start=1)
        if idx in replace_lines or idx not in remove_lines
    ]
    cleaned = "".join(out)
    compile(cleaned, filename, "exec")
    return cleaned.encode("utf-8")


def _strip_line_comments(line: str, ranges: list[tuple[int, int]]) -> tuple[str, str]:
    modified = line
    for scol, ecol in sorted(ranges, reverse=True):
        modified = modified[:scol] + modified[ecol:]
    if modified.endswith("\r\n"):
        return modified[:-2].rstrip(" \t"), "\r\n"
    if modified.endswith("\n"):
        return modified[:-1].rstrip(" \t"), "\n"
    return modified.rstrip(" \t"), ""


def _collect_py_token_info(
    tokens: list[tokenize.TokenInfo], orig_lines: list[str]
) -> tuple[dict[int, list[tuple[int, int]]], set[int]]:
    keep_header: set[int] = set()
    if orig_lines and orig_lines[0].startswith("#!"):
        keep_header.add(1)
    for idx in (1, 2):
        if len(orig_lines) >= idx and _CODING_RE.match(orig_lines[idx - 1]):
            keep_header.add(idx)
    comments: dict[int, list[tuple[int, int]]] = {}
    str_lines: set[int] = set()
    for tok in tokens:
        if tok.type == tokenize.COMMENT and tok.start[0] not in keep_header:
            comments.setdefault(tok.start[0], []).append((tok.start[1], tok.end[1]))
        elif tok.type in (tokenize.STRING, _FSTRING_MIDDLE):
            str_lines.update(range(tok.start[0], tok.end[0] + 1))
    return comments, str_lines


def strip_py_comments_and_blanks(raw: bytes, filename: str) -> bytes:
    """Strip `#` comments and blank lines via `tokenize` with exact AST/compile parity."""
    try:
        src = raw.decode("utf-8")
        orig_tree = ast.parse(src, filename=filename)
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (UnicodeDecodeError, SyntaxError, tokenize.TokenError, IndentationError):
        return raw
    orig_lines = src.splitlines(keepends=True)
    comments, str_lines = _collect_py_token_info(tokens, orig_lines)
    out: list[str] = []
    for lineno, line in enumerate(orig_lines, start=1):
        if lineno in comments:
            body, nl = _strip_line_comments(line, comments[lineno])
            if body or lineno in str_lines:
                out.append(body + nl)
        elif lineno in str_lines:
            out.append(line)
        elif line.strip():
            body, nl = _strip_line_comments(line, [])
            out.append(body + nl)

    cleaned = "".join(out)
    new_tree = ast.parse(cleaned, filename=filename)
    orig_dump = ast.dump(orig_tree, include_attributes=False)
    new_dump = ast.dump(new_tree, include_attributes=False)
    if orig_dump != new_dump or ast.get_docstring(orig_tree) != ast.get_docstring(new_tree):
        return raw
    compile(cleaned, filename, "exec")
    return cleaned.encode("utf-8")


def compact_py_indentation(raw: bytes, filename: str) -> bytes:
    """Compact 4-space indentation to 1-space on non-string lines with strict AST/compile parity."""
    try:
        src = raw.decode("utf-8")
        orig_tree = ast.parse(src, filename=filename)
        tokens = list(tokenize.generate_tokens(io.StringIO(src).readline))
    except (UnicodeDecodeError, SyntaxError, tokenize.TokenError, IndentationError):
        return raw
    str_interior: set[int] = set()
    for tok in tokens:
        if tok.type in (tokenize.STRING, _FSTRING_MIDDLE) and tok.end[0] > tok.start[0]:
            str_interior.update(range(tok.start[0] + 1, tok.end[0] + 1))
    out: list[str] = []
    for lineno, line in enumerate(src.splitlines(keepends=True), start=1):
        if lineno in str_interior:
            out.append(line)
            continue
        stripped = line.lstrip(" ")
        lead = len(line) - len(stripped)
        out.append((" " * (lead // 4) + stripped) if (lead >= 4 and lead % 4 == 0) else line)
    cleaned = "".join(out)
    try:
        new_tree = ast.parse(cleaned, filename=filename)
    except SyntaxError:
        return raw
    if (
        ast.dump(orig_tree, include_attributes=False)
        != ast.dump(new_tree, include_attributes=False)
        or ast.get_docstring(orig_tree) != ast.get_docstring(new_tree)
    ):
        return raw
    compile(cleaned, filename, "exec")
    return cleaned.encode("utf-8")


def _scan_js_quoted(src: str, start: int, quote: str) -> int:
    i, n = start + 1, len(src)
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _scan_js_braces(src: str, start: int) -> int:
    i, n, depth = start, len(src), 1
    while i < n and depth > 0:
        ch = src[i]
        if ch in ("'", '"'):
            i = _scan_js_quoted(src, i, ch)
        elif ch == "`":
            i = _scan_js_template(src, i)
        elif ch == "{":
            depth += 1
            i += 1
        elif ch == "}":
            depth -= 1
            i += 1
        else:
            i += 1
    return i


def _scan_js_template(src: str, start: int) -> int:
    i, n = start + 1, len(src)
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            return i + 1
        if ch == "$" and i + 1 < n and src[i + 1] == "{":
            i = _scan_js_braces(src, i + 2)
            continue
        i += 1
    return n


def _scan_js_regex(src: str, start: int) -> int:
    i, n, in_class = start + 1, len(src), False
    while i < n:
        ch = src[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "[":
            in_class = True
        elif ch == "]":
            in_class = False
        elif ch == "/" and not in_class:
            i += 1
            while i < n and src[i].isalpha():
                i += 1
            return i
        elif ch == "\n":
            return start + 1
        i += 1
    return n


def _can_start_regex(out: list[str]) -> bool:
    tail = "".join(out[-32:]).rstrip(" \t\r")
    if not tail or tail[-1] in _JS_REGEX_PREV_CHARS:
        return True
    j = len(tail)
    while j > 0 and (tail[j - 1].isalnum() or tail[j - 1] in "_$"):
        j -= 1
    return tail[j:] in _JS_REGEX_PREV_WORDS


def _consume_js_slash(src: str, i: int, out: list[str], at_line_start: bool) -> tuple[int, bool]:
    n = len(src)
    nxt = src[i + 1] if i + 1 < n else ""
    if nxt == "/":
        nl = src.find("\n", i + 2)
        return (n if nl == -1 else nl), at_line_start
    if nxt == "*":
        end = src.find("*/", i + 2)
        if end == -1:
            return n, at_line_start
        if not at_line_start:
            out.append("\n" if "\n" in src[i + 2 : end] else " ")
            return end + 2, "\n" in src[i + 2 : end]
        return end + 2, True
    if _can_start_regex(out):
        end = _scan_js_regex(src, i)
        out.append(src[i:end])
        return end, False
    out.append("/")
    return i + 1, False


def _flush_js_newline(out: list[str]) -> None:
    while out and out[-1] in (" ", "\t", "\r"):
        out.pop()
    if out and out[-1] != "\n":
        out.append("\n")


def compact_js(raw: bytes) -> bytes:
    """Strip JS comments and leading/trailing line indentation while preserving literals (W1b)."""
    try:
        src = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    out: list[str] = []
    i, n, at_line_start = 0, len(src), True
    while i < n:
        ch = src[i]
        if at_line_start and ch in (" ", "\t", "\r"):
            i += 1
        elif ch == "\n":
            _flush_js_newline(out)
            at_line_start = True
            i += 1
        elif ch in ("'", '"'):
            end = _scan_js_quoted(src, i, ch)
            out.append(src[i:end])
            at_line_start, i = False, end
        elif ch == "`":
            end = _scan_js_template(src, i)
            out.append(src[i:end])
            at_line_start, i = False, end
        elif ch == "/":
            i, at_line_start = _consume_js_slash(src, i, out, at_line_start)
        else:
            out.append(ch)
            at_line_start, i = False, i + 1
    _flush_js_newline(out)
    return "".join(out).encode("utf-8")


def _record_row(name: str, data: bytes) -> tuple[str, str, str]:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=").decode("ascii")
    return (name, f"sha256={digest}", str(len(data)))


def _clone_zip_info(info: zipfile.ZipInfo) -> zipfile.ZipInfo:
    cloned = zipfile.ZipInfo(info.filename, date_time=info.date_time)
    cloned.compress_type = zipfile.ZIP_DEFLATED
    cloned.create_system = info.create_system
    cloned.external_attr = info.external_attr
    return cloned


def _format_record(rows: list[tuple[str, str, str]]) -> bytes:
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8")


def optimize_wheel(wheel_path: Path) -> None:
    """Rewrite a built wheel with stripped class/fn docstrings, fresh PEP 427 RECORD, deflate L9."""
    entries: list[tuple[zipfile.ZipInfo, bytes]] = []
    record_info: zipfile.ZipInfo | None = None
    with zipfile.ZipFile(wheel_path, "r") as src_zip:
        for info in src_zip.infolist():
            if info.filename.endswith(".dist-info/RECORD"):
                record_info = info
                continue
            data = src_zip.read(info.filename)
            if info.filename.endswith(".py"):
                data = strip_non_module_docstrings(data, info.filename)
                data = strip_py_comments_and_blanks(data, info.filename)
                data = compact_py_indentation(data, info.filename)
            elif info.filename.endswith(".js"):
                data = compact_js(data)
            entries.append((_clone_zip_info(info), data))
    if record_info is None:
        raise RuntimeError(f"Missing .dist-info/RECORD in wheel: {wheel_path}")

    rows = [_record_row(info.filename, data) for info, data in entries]
    rows.append((record_info.filename, "", ""))
    entries.append((_clone_zip_info(record_info), _format_record(rows)))

    orig_mode = wheel_path.stat().st_mode & 0o777
    fd, tmp_name = tempfile.mkstemp(dir=wheel_path.parent, suffix=".whl.tmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        with zipfile.ZipFile(
            tmp_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9
        ) as dst_zip:
            for info, data in entries:
                dst_zip.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED, compresslevel=9)
        os.chmod(tmp_path, orig_mode)
        os.replace(tmp_path, wheel_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise


class CustomBuildHook(BuildHookInterface[Any]):
    """Finalize built wheels with W1a+W1b+W1c compression while keeping repo source untouched."""

    def finalize(self, version: str, build_data: dict[str, Any], artifact_path: str) -> None:
        if self.target_name != "wheel":
            return
        optimize_wheel(Path(artifact_path))
