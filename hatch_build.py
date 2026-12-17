"""Hatchling wheel build hook: strip class/fn docstrings (keep module __doc__) & deflate L9."""

from __future__ import annotations

import ast
import base64
import csv
import hashlib
import io
import os
import tempfile
import zipfile
from pathlib import Path
from typing import Any

from hatchling.builders.hooks.plugin.interface import BuildHookInterface

_DOC_OWNER_NODES = (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)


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
    """Finalize built wheels with W1a+W1c compression while keeping repo source untouched."""

    def finalize(self, version: str, build_data: dict[str, Any], artifact_path: str) -> None:
        if self.target_name != "wheel":
            return
        optimize_wheel(Path(artifact_path))
