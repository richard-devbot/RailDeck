"""AST/token-level semantic diff normalizer ignoring comment-only & whitespace-only edits (A4b)."""

from __future__ import annotations

import ast
import io
import json
import re
import tokenize
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from raildeck.contracts import sha256_hex

EMPTY_SEMANTIC_DIGEST: str = sha256_hex(b"")
_SKIP_PY_TOKENS = frozenset({
    tokenize.COMMENT, tokenize.NL, tokenize.NEWLINE, tokenize.INDENT, tokenize.DEDENT,
    tokenize.ENCODING, tokenize.ENDMARKER, getattr(tokenize, "TYPE_COMMENT", -1),
})
_PY_DOC_OWNERS = (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)
_DELIM_CHARS = frozenset("()[]{},;:")
_HTML_COMMENT_RE = re.compile(r"<!--[\s\S]*?-->")
_TAG_WS_RE = re.compile(r">\s+<")


@dataclass(frozen=True)
class _LangSpec:
    line_prefixes: tuple[str, ...] = ()
    block_delims: tuple[tuple[str, str], ...] = ()
    quotes: str = "\"'"
    char_literal_only: bool = False
    nested_block: bool = False
    token_mode: bool = True


_C_STYLE = _LangSpec(("//",), (("/*", "*/"),), "\"'")
_JS_STYLE = _LangSpec(("//",), (("/*", "*/"),), "\"'`")
_RUST_STYLE = _LangSpec(("//",), (("/*", "*/"),), '"', char_literal_only=True, nested_block=True)
_CSS_STYLE = _LangSpec((), (("/*", "*/"),), "\"'")
_SQL_STYLE = _LangSpec(("--",), (("/*", "*/"),), "\"'")
_HCL_STYLE = _LangSpec(("#", "//"), (("/*", "*/"),), "\"'")
_PHP_STYLE = _LangSpec(("//", "#"), (("/*", "*/"),), "\"'")
_LUA_STYLE = _LangSpec(("--",), (("--[[", "]]"),), "\"'")
_HASKELL_STYLE = _LangSpec(("--",), (("{-", "-}"),), '"', char_literal_only=True, nested_block=True)
_LISP_STYLE = _LangSpec((";",), (), '"')
_HASH_STYLE = _LangSpec(("#",), (), "\"'", token_mode=False)

_PY_EXTS = frozenset({".py", ".pyi", ".pyw"})
_HTML_EXTS = frozenset({
    ".html", ".htm", ".xhtml", ".xml", ".xsd", ".xsl",
    ".svg", ".vue", ".svelte", ".md", ".markdown",
})
_HASH_NAMES = frozenset({
    "makefile", "gnumakefile", "dockerfile", "containerfile", "justfile",
    "cmakelists.txt", "gemfile", "rakefile", "procfile", "brewfile", "vagrantfile",
})
_EXT_SPECS: dict[str, _LangSpec] = {
    **{e: _JS_STYLE for e in (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts", ".go")},
    **{e: _C_STYLE for e in (
        ".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx", ".m", ".mm", ".java", ".kt",
        ".kts", ".scala", ".cs", ".swift", ".dart", ".proto", ".groovy", ".zig", ".jsonc", ".json5",
        ".scss", ".sass", ".less",
    )},
    ".rs": _RUST_STYLE,
    ".css": _CSS_STYLE,
    ".sql": _SQL_STYLE,
    **{e: _HCL_STYLE for e in (".tf", ".tfvars", ".hcl")},
    ".php": _PHP_STYLE,
    ".lua": _LUA_STYLE,
    **{e: _HASKELL_STYLE for e in (".hs", ".elm")},
    **{e: _LISP_STYLE for e in (".el", ".lisp", ".clj", ".cljs", ".scm", ".asm", ".s")},
    **{e: _HASH_STYLE for e in (
        ".sh", ".bash", ".zsh", ".ksh", ".fish", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf",
        ".properties", ".rb", ".pl", ".pm", ".r", ".jl", ".nix", ".cmake", ".dockerfile",
        ".gitignore", ".dockerignore", ".editorconfig",
    )},
}


def _is_str_expr(stmt: ast.stmt) -> bool:
    return (
        isinstance(stmt, ast.Expr)
        and isinstance(stmt.value, ast.Constant)
        and isinstance(stmt.value.value, str)
    )


def _strip_py_docstrings(tree: ast.Module) -> ast.Module:
    for node in ast.walk(tree):
        if isinstance(node, _PY_DOC_OWNERS) and node.body:
            node.body = [s for s in node.body if not _is_str_expr(s)]
    return tree


def _normalize_python(text: str) -> bytes:
    try:
        tree = _strip_py_docstrings(ast.parse(text))
        if not tree.body:
            return b""
        return ast.dump(tree, include_attributes=False).encode("utf-8")
    except SyntaxError:
        pass
    try:
        parts = [
            f"{tok.type}:{tok.string}"
            for tok in tokenize.generate_tokens(io.StringIO(text).readline)
            if tok.type not in _SKIP_PY_TOKENS
        ]
        return "\x00".join(parts).encode("utf-8")
    except (tokenize.TokenError, IndentationError):
        return _normalize_hash_lines(text).encode("utf-8")


def _normalize_json(text: str) -> bytes:
    try:
        parsed = json.loads(text)
    except ValueError:
        return " ".join(text.split()).encode("utf-8")
    return json.dumps(parsed, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _scan_quoted(text: str, start: int, quote: str) -> int:
    i, n = start + 1, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and quote != "'":
            i += 2
            continue
        if ch == "\\" and i + 1 < n and text[i + 1] in (quote, "\\"):
            i += 2
            continue
        if ch == quote:
            return i + 1
        i += 1
    return n


def _scan_char_literal(text: str, start: int) -> int | None:
    n = len(text)
    if start + 2 < n and text[start + 1] != "\\" and text[start + 2] == "'":
        return start + 3
    if start + 3 < n and text[start + 1] == "\\":
        end = text.find("'", start + 3, min(n, start + 12))
        if end != -1 and "\n" not in text[start:end]:
            return end + 1
    return None


def _scan_block_comment(text: str, start: int, delim: tuple[str, str], nested: bool) -> int:
    op, cl = delim
    i, n, depth = start + len(op), len(text), 1
    while i < n and depth > 0:
        if nested and text.startswith(op, i):
            depth += 1
            i += len(op)
        elif text.startswith(cl, i):
            depth -= 1
            i += len(cl)
        else:
            i += 1
    return i


def _match_block(text: str, idx: int, spec: _LangSpec) -> tuple[str, str] | None:
    for delim in spec.block_delims:
        if text.startswith(delim[0], idx):
            return delim
    return None


def _match_line(text: str, idx: int, spec: _LangSpec) -> bool:
    return any(text.startswith(p, idx) for p in spec.line_prefixes)


def _lex_tokens(text: str, spec: _LangSpec) -> bytes:
    tokens: list[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch.isspace():
            i += 1
            continue
        if (blk := _match_block(text, i, spec)) is not None:
            i = _scan_block_comment(text, i, blk, spec.nested_block)
            continue
        if _match_line(text, i, spec):
            nl = text.find("\n", i)
            i = n if nl == -1 else nl + 1
            continue
        if ch in spec.quotes:
            end = _scan_quoted(text, i, ch)
            tokens.append(f"S:{text[i:end]}")
            i = end
            continue
        if (
            spec.char_literal_only
            and ch == "'"
            and (c_end := _scan_char_literal(text, i)) is not None
        ):
            tokens.append(f"S:{text[i:c_end]}")
            i = c_end
            continue
        if ch.isalnum() or ch in "_$":
            j = i + 1
            while j < n and (text[j].isalnum() or text[j] in "_$"):
                j += 1
            tokens.append(f"W:{text[i:j]}")
            i = j
            continue
        if ch in _DELIM_CHARS:
            tokens.append(f"P:{ch}")
            i += 1
            continue
        j = i + 1
        while (
            j < n
            and not text[j].isspace()
            and not text[j].isalnum()
            and text[j] not in "_$"
            and text[j] not in _DELIM_CHARS
            and text[j] not in spec.quotes
            and not _match_line(text, j, spec)
            and _match_block(text, j, spec) is None
        ):
            j += 1
        tokens.append(f"P:{text[i:j]}")
        i = j
    return "\x00".join(tokens).encode("utf-8")


def _normalize_hash_lines(text: str) -> str:
    out_lines: list[str] = []
    for raw_line in text.splitlines():
        buf: list[str] = []
        i, n, prev_ws = 0, len(raw_line), False
        while i < n:
            ch = raw_line[i]
            if ch in "\"'":
                end = _scan_quoted(raw_line, i, ch)
                buf.append(raw_line[i:end])
                i, prev_ws = end, False
            elif ch == "#":
                break
            elif ch.isspace():
                if buf and not prev_ws:
                    buf.append(" ")
                    prev_ws = True
                i += 1
            else:
                buf.append(ch)
                i, prev_ws = i + 1, False
        cleaned = "".join(buf).strip()
        if cleaned:
            out_lines.append(cleaned)
    return "\n".join(out_lines)


def _detect_shebang_kind(text: str) -> str | None:
    if not text.startswith("#!"):
        return None
    first = text.splitlines()[0].lower()
    if "python" in first:
        return "python"
    if any(tok in first for tok in ("node", "deno", "bun")):
        return "js"
    if any(tok in first for tok in ("sh", "bash", "zsh", "ruby", "perl", "fish")):
        return "hash"
    return None


def semantic_normalize_bytes(rel_posix: str, raw: bytes) -> bytes:
    """Return canonical semantic bytes for `rel_posix`, ignoring comments and whitespace."""
    if not raw:
        return b""
    if b"\x00" in raw:
        return raw
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw
    p = Path(rel_posix)
    ext, name = p.suffix.lower(), p.name.lower()
    if ext in _PY_EXTS:
        return _normalize_python(text)
    if ext == ".json":
        return _normalize_json(text)
    if ext in _HTML_EXTS:
        stripped = _HTML_COMMENT_RE.sub("", text)
        if ext not in {".md", ".markdown"}:
            stripped = _TAG_WS_RE.sub("><", stripped)
        return " ".join(stripped.split()).encode("utf-8")
    spec = _EXT_SPECS.get(ext) or (_HASH_STYLE if name in _HASH_NAMES else None)
    if spec is None and not ext:
        sb = _detect_shebang_kind(text)
        if sb == "python":
            return _normalize_python(text)
        spec = _JS_STYLE if sb == "js" else (_HASH_STYLE if sb == "hash" else None)
    if spec is not None:
        if spec.token_mode:
            return _lex_tokens(text, spec)
        return _normalize_hash_lines(text).encode("utf-8")
    return " ".join(text.split()).encode("utf-8")


def semantic_digest(rel_posix: str, raw: bytes) -> str:
    """Return SHA-256 hex digest of canonical semantic bytes (EMPTY_SEMANTIC_DIGEST if empty)."""
    norm = semantic_normalize_bytes(rel_posix, raw)
    return EMPTY_SEMANTIC_DIGEST if not norm else sha256_hex(norm)


def has_semantic_diff(rel_posix: str, old_raw: bytes, new_raw: bytes) -> bool:
    """Return True iff `old_raw` and `new_raw` differ semantically for `rel_posix`."""
    return semantic_digest(rel_posix, old_raw) != semantic_digest(rel_posix, new_raw)


_DECLARED_FILE_KEYS = (
    "files_created", "files_modified", "files_deleted", "files_removed", "changed_files",
)
_TOOL_PATH_KEYS = ("path", "file_path", "target_path", "paths", "target_paths")
_WORKER_NON_SUB_KEYS = frozenset({
    "summary", "evidence_refs", "artifact_digest", "kind", "status", "stage", "stage_id",
    "model", "playbook_uris", "context_pack_sha256", "compactions", "compacted_refs",
    "deduped_call_ids", "infra_retries", "tool_calls", "assignment_id", "harness_id",
    "dispatch_message_id",
})


def normalize_rel_path(raw: str, ws: Path | None = None) -> str | None:
    """Normalize a workspace-relative or workspace-contained path to canonical POSIX form."""
    cleaned = raw.strip().strip("\"'").replace("\\", "/")
    if not cleaned:
        return None
    if ws is not None and Path(cleaned).is_absolute():
        try:
            rel = Path(cleaned).resolve().relative_to(ws.resolve()).as_posix()
            cleaned = rel
        except (OSError, ValueError):
            pass
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned or None


def _add_path_values(
    mapping: Mapping[str, Any], keys: tuple[str, ...], ws: Path | None, out: set[str]
) -> None:
    for key in keys:
        val = mapping.get(key)
        items = [val] if isinstance(val, str) else list(val) if isinstance(val, Sequence) else []
        for item in items:
            if isinstance(item, str) and (norm := normalize_rel_path(item, ws)):
                out.add(norm)


def extract_declared_paths(output: Mapping[str, Any], ws: Path | None = None) -> set[str]:
    """Extract normalized declared changed file paths from builder output and its artifacts."""
    out: set[str] = set()
    _add_path_values(output, _DECLARED_FILE_KEYS, ws, out)
    if isinstance(arts := output.get("artifacts"), Mapping):
        _add_path_values(arts, _DECLARED_FILE_KEYS, ws, out)
    return out


def _extract_record_references(
    parsed: Mapping[str, Any], run_id: str, ws: Path | None
) -> tuple[set[str], list[str]]:
    subj = parsed.get("subject")
    if isinstance(subj, Mapping) and subj.get("run_id") != run_id:
        return set(), []
    paths: set[str] = set()
    texts: list[str] = []
    params = parsed.get("parameters")
    norm = parsed.get("normalized_result")
    if isinstance(params, Mapping):
        _add_path_values(params, _TOOL_PATH_KEYS, ws, paths)
        for nested in (params.get("arguments"), params.get("tool_action")):
            if isinstance(nested, Mapping):
                _add_path_values(nested, _TOOL_PATH_KEYS, ws, paths)
                if isinstance(inner := nested.get("arguments"), Mapping):
                    _add_path_values(inner, _TOOL_PATH_KEYS, ws, paths)
    if str(parsed.get("predicate_type") or "") == "raildeck.worker_attempt.v1":
        out_map = norm.get("output") if isinstance(norm, Mapping) else None
        if isinstance(out_map, Mapping):
            paths.update(extract_declared_paths(out_map, ws))
            if sub_only := {k: v for k, v in out_map.items() if k not in _WORKER_NON_SUB_KEYS}:
                texts.append(json.dumps(sub_only, ensure_ascii=False).replace("\\", "/"))
        return paths, texts
    if isinstance(norm, Mapping):
        paths.update(extract_declared_paths(norm, ws))
        _add_path_values(norm, _TOOL_PATH_KEYS, ws, paths)
        if isinstance(sub_out := norm.get("output"), Mapping):
            paths.update(extract_declared_paths(sub_out, ws))
        texts.append(json.dumps(norm, ensure_ascii=False).replace("\\", "/"))
    if isinstance(params, Mapping) and params:
        texts.append(json.dumps(params, ensure_ascii=False).replace("\\", "/"))
    return paths, texts


def collect_blob_references(
    raw: bytes, run_id: str, ws: Path | None = None
) -> tuple[set[str], list[str]]:
    """Extract structured paths & searchable texts from one verified run-scoped evidence blob."""
    if b"\x00" in raw:
        return set(), []
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return set(), []
    try:
        parsed = json.loads(text)
    except ValueError:
        return set(), [text.replace("\\", "/")]
    if not isinstance(parsed, Mapping):
        return set(), [text.replace("\\", "/")]
    if "predicate_type" in parsed:
        return _extract_record_references(parsed, run_id, ws)
    paths: set[str] = set()
    _add_path_values(parsed, _DECLARED_FILE_KEYS + _TOOL_PATH_KEYS, ws, paths)
    return paths, [text.replace("\\", "/")]


def collect_ev_ids(output: Mapping[str, Any]) -> list[str]:
    """Collect sealed evidence IDs referenced via `evidence_refs` or `artifact_digest`."""
    refs = output.get("evidence_refs")
    ev_ids = (
        [refs.strip()] if isinstance(refs, str) and refs.strip()
        else [str(x).strip() for x in refs if str(x).strip()] if isinstance(refs, Sequence) else []
    )
    digest = str(output.get("artifact_digest") or "").strip()
    if digest.startswith("ev_") and digest not in ev_ids:
        ev_ids.append(digest)
    elif digest.startswith("sha256:") and len(digest) == 71 and not ev_ids:
        ev_ids.append(f"ev_{digest[7:]}")
    return ev_ids


def find_unreferenced_paths(
    changed: Sequence[str], declared: set[str], texts: Sequence[str]
) -> list[str]:
    """Return semantically changed paths not referenced in declared lists or sealed evidence."""
    missing: list[str] = []
    for raw_rel in changed:
        rel = normalize_rel_path(raw_rel) or raw_rel
        if rel in declared:
            continue
        pat = re.compile(r"(?<![A-Za-z0-9_./\\-])" + re.escape(rel) + r"(?![A-Za-z0-9_./\\-])")
        if not any(pat.search(t) for t in texts):
            missing.append(rel)
    return missing
