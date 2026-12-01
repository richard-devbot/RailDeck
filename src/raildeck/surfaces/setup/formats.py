"""Surgical, comment-preserving config reader/writer for JSON, JSONC, TOML, and YAML."""

from __future__ import annotations

import json
import re
import tomllib
from dataclasses import dataclass
from typing import Any

from raildeck.surfaces.setup.clients import ConfigFormat


class ConfigFormatError(ValueError):
    """Raised when a host client configuration cannot be safely parsed."""


@dataclass(frozen=True, slots=True)
class ServerPatch:
    """Target server table key, entry name, and payload for surgical upsert."""

    server_key: str
    entry: dict[str, Any]
    server_name: str = "raildeck"


# ---------------------------------------------------------------------------
# JSON / JSONC (comment- and trailing-comma-preserving)
# ---------------------------------------------------------------------------


def _scan_jsonc_string(text: str, start: int) -> int:
    idx, length = start + 1, len(text)
    while idx < length:
        ch = text[idx]
        if ch == "\\":
            idx += 2
            continue
        if ch == '"':
            return idx + 1
        idx += 1
    raise ConfigFormatError("Unterminated string literal in JSONC.")


def _skip_ws_and_comments(text: str, pos: int) -> int:
    length = len(text)
    while pos < length:
        ch = text[pos]
        if ch in " \t\r\n":
            pos += 1
        elif ch == "/" and pos + 1 < length and text[pos + 1] == "/":
            nl = text.find("\n", pos + 2)
            pos = length if nl == -1 else nl + 1
        elif ch == "/" and pos + 1 < length and text[pos + 1] == "*":
            close = text.find("*/", pos + 2)
            if close == -1:
                raise ConfigFormatError("Unterminated block comment in JSONC.")
            pos = close + 2
        else:
            break
    return pos


def _jsonc_to_json(text: str) -> str:
    """Strip JSONC comments and trailing commas in one string-safe pass."""
    out: list[str] = []
    idx, length = 0, len(text)
    while idx < length:
        ch = text[idx]
        if ch == '"':
            end = _scan_jsonc_string(text, idx)
            out.append(text[idx:end])
            idx = end
        elif ch == "/" and idx + 1 < length and text[idx + 1] in "/*":
            idx = _skip_ws_and_comments(text, idx)
        elif ch == ",":
            nxt = _skip_ws_and_comments(text, idx + 1)
            if nxt < length and text[nxt] in "}]":
                idx += 1
                continue
            out.append(ch)
            idx += 1
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _parse_json_like(text: str, allow_comments: bool) -> dict[str, Any]:
    if not text.strip():
        return {}
    cleaned = _jsonc_to_json(text) if allow_comments else text
    try:
        parsed = json.loads(cleaned)
    except json.JSONDecodeError as exc:
        kind = "JSONC" if allow_comments else "JSON"
        raise ConfigFormatError(f"Invalid {kind} config: {exc}") from exc
    if not isinstance(parsed, dict):
        raise ConfigFormatError("Top-level config must be a JSON object.")
    return parsed


def _scan_jsonc_value(text: str, pos: int) -> int:
    pos = _skip_ws_and_comments(text, pos)
    if pos >= len(text):
        raise ConfigFormatError("Unexpected end of JSONC value.")
    ch = text[pos]
    if ch == '"':
        return _scan_jsonc_string(text, pos)
    if ch in "{[":
        close_ch = "}" if ch == "{" else "]"
        depth, idx = 1, pos + 1
        while idx < len(text) and depth > 0:
            idx = _skip_ws_and_comments(text, idx)
            if idx >= len(text):
                break
            if text[idx] == '"':
                idx = _scan_jsonc_string(text, idx)
                continue
            depth += 1 if text[idx] == ch else (-1 if text[idx] == close_ch else 0)
            idx += 1
        if depth != 0:
            raise ConfigFormatError("Unbalanced delimiter in JSONC.")
        return idx
    idx = pos
    while idx < len(text) and text[idx] not in ",}] \t\r\n/":
        idx += 1
    return idx


def _scan_object_entries(
    text: str,
    obj_open: int,
) -> tuple[dict[str, tuple[int, int]], int, bool, int]:
    entries: dict[str, tuple[int, int]] = {}
    pos = _skip_ws_and_comments(text, obj_open + 1)
    trailing_comma, last_val_end = False, -1
    while pos < len(text) and text[pos] != "}":
        if text[pos] != '"':
            raise ConfigFormatError(f"Expected JSONC object key at offset {pos}.")
        key_end = _scan_jsonc_string(text, pos)
        key = str(json.loads(text[pos:key_end]))
        colon = _skip_ws_and_comments(text, key_end)
        if colon >= len(text) or text[colon] != ":":
            raise ConfigFormatError(f"Expected ':' after key {key!r}.")
        val_start = _skip_ws_and_comments(text, colon + 1)
        val_end = _scan_jsonc_value(text, val_start)
        entries[key] = (val_start, val_end)
        last_val_end = val_end
        pos = _skip_ws_and_comments(text, val_end)
        trailing_comma = pos < len(text) and text[pos] == ","
        if trailing_comma:
            pos = _skip_ws_and_comments(text, pos + 1)
    if pos >= len(text) or text[pos] != "}":
        raise ConfigFormatError("Unclosed JSONC object.")
    return entries, pos, trailing_comma, last_val_end


def _indent_json(value: Any, base_indent: str) -> str:
    lines = json.dumps(value, indent=2).splitlines()
    if len(lines) <= 1:
        return lines[0]
    return "\n".join([lines[0], *(base_indent + line for line in lines[1:])])


def _insert_into_jsonc_object(text: str, obj_open: int, key: str, rendered_val: str) -> str:
    entries, close_pos, trailing_comma, last_val_end = _scan_object_entries(text, obj_open)
    line_start = text.rfind("\n", 0, obj_open) + 1
    raw_prefix = text[line_start:obj_open]
    base_indent = raw_prefix[: len(raw_prefix) - len(raw_prefix.lstrip(" \t"))]
    prop_indent = f"{base_indent}  "
    snippet = f"{prop_indent}{json.dumps(key)}: {rendered_val}"
    insert_pos = close_pos
    while insert_pos > obj_open + 1 and text[insert_pos - 1] in " \t":
        insert_pos -= 1
    if not entries:
        interior = text[obj_open + 1 : insert_pos]
        if interior.strip():
            sep = "" if interior.endswith("\n") else "\n"
            return (
                f"{text[: obj_open + 1]}{interior}{sep}{snippet}\n"
                f"{base_indent}{text[close_pos:]}"
            )
        return f"{text[: obj_open + 1]}\n{snippet}\n{base_indent}{text[close_pos:]}"
    if trailing_comma:
        sep = "" if text[:insert_pos].endswith("\n") else "\n"
        return f"{text[:insert_pos]}{sep}{snippet}\n{base_indent}{text[close_pos:]}"
    prefix = f"{text[:last_val_end]},{text[last_val_end:insert_pos]}"
    sep = "" if prefix.endswith("\n") else "\n"
    return f"{prefix}{sep}{snippet}\n{base_indent}{text[close_pos:]}"


def _patch_jsonc(text: str | None, patch: ServerPatch) -> str:
    if text is None or not text.strip():
        return json.dumps({patch.server_key: {patch.server_name: patch.entry}}, indent=2) + "\n"
    parsed = _parse_json_like(text, allow_comments=True)
    root_open = _skip_ws_and_comments(text, 0)
    if root_open >= len(text) or text[root_open] != "{":
        raise ConfigFormatError("JSONC root must be an object.")
    root_entries, _, _, _ = _scan_object_entries(text, root_open)
    if patch.server_key not in root_entries:
        rendered = _indent_json({patch.server_name: patch.entry}, "  ")
        return _insert_into_jsonc_object(text, root_open, patch.server_key, rendered)
    tbl_start, _ = root_entries[patch.server_key]
    if not isinstance(parsed.get(patch.server_key), dict) or text[tbl_start] != "{":
        raise ConfigFormatError(f"Key {patch.server_key!r} must be a JSON object.")
    tbl_entries, _, _, _ = _scan_object_entries(text, tbl_start)
    rendered_entry = _indent_json(patch.entry, "    ")
    if patch.server_name in tbl_entries:
        val_start, val_end = tbl_entries[patch.server_name]
        return f"{text[:val_start]}{rendered_entry}{text[val_end:]}"
    return _insert_into_jsonc_object(text, tbl_start, patch.server_name, rendered_entry)


def _patch_json(text: str | None, patch: ServerPatch) -> str:
    data = _parse_json_like(text or "", allow_comments=False)
    table = data.setdefault(patch.server_key, {})
    if not isinstance(table, dict):
        raise ConfigFormatError(f"Key {patch.server_key!r} must be a JSON object.")
    table[patch.server_name] = patch.entry
    return json.dumps(data, indent=2) + "\n"


# ---------------------------------------------------------------------------
# TOML (stdlib tomllib parser + comment-preserving section patcher)
# ---------------------------------------------------------------------------

_TOML_HEADER_RE = re.compile(r"^\s*(\[\[?)([^\[\]]+)(\]\]?)\s*(?:#.*)?$")
_TOML_BARE_KEY_RE = re.compile(r"^[A-Za-z0-9_-]+$")


def _parse_toml(text: str) -> dict[str, Any]:
    if not text.strip():
        return {}
    try:
        return dict(tomllib.loads(text))
    except tomllib.TOMLDecodeError as exc:
        raise ConfigFormatError(f"Invalid TOML config: {exc}") from exc


def _toml_key(part: str) -> str:
    return part if _TOML_BARE_KEY_RE.match(part) else json.dumps(part)


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value)
    if isinstance(value, list):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise ConfigFormatError(f"Unsupported TOML value type: {type(value).__name__}")


def _render_toml_entry(patch: ServerPatch) -> str:
    base = f"{_toml_key(patch.server_key)}.{_toml_key(patch.server_name)}"
    lines = [f"[{base}]"]
    subtables = [(k, v) for k, v in patch.entry.items() if isinstance(v, dict) and v]
    for key, val in patch.entry.items():
        if not isinstance(val, dict):
            lines.append(f"{_toml_key(key)} = {_toml_value(val)}")
    for sub_name, sub_map in subtables:
        lines.extend(["", f"[{base}.{_toml_key(sub_name)}]"])
        lines.extend(f"{_toml_key(sk)} = {_toml_value(sv)}" for sk, sv in sub_map.items())
    return "\n".join(lines) + "\n"


def _trim_section_end(lines: list[str], start: int, end: int) -> int:
    cursor = end
    while cursor > start + 1:
        prev = lines[cursor - 1].lstrip()
        if not prev or prev.startswith("#"):
            cursor -= 1
        else:
            break
    return cursor


def _patch_toml(text: str | None, patch: ServerPatch) -> str:
    if text is None or not text.strip():
        return _render_toml_entry(patch)
    _parse_toml(text)
    lines = text.splitlines(keepends=True)
    headers: list[tuple[int, list[str], bool]] = []
    for idx, line in enumerate(lines):
        match = _TOML_HEADER_RE.match(line)
        if match and len(match.group(1)) == len(match.group(3)):
            is_array = len(match.group(1)) == 2
            parts = [p.strip().strip("\"'") for p in match.group(2).split(".")]
            headers.append((idx, parts, is_array))
    target = [patch.server_key, patch.server_name]
    spans: list[tuple[int, int]] = []
    for h, (line_no, parts, is_array) in enumerate(headers):
        if not is_array and parts[:2] == target:
            next_start = headers[h + 1][0] if h + 1 < len(headers) else len(lines)
            spans.append((line_no, _trim_section_end(lines, line_no, next_start)))
    rendered = _render_toml_entry(patch)
    if not spans:
        return f"{text}{'\n' if text.endswith('\n') else '\n\n'}{rendered}"
    out: list[str] = []
    cursor = 0
    for idx, (start, end) in enumerate(spans):
        gap = lines[cursor:start]
        if idx == 0 or any(ln.strip() for ln in gap):
            out.extend(gap)
        if idx == 0:
            out.append(rendered)
        cursor = end
    out.extend(lines[cursor:])
    return "".join(out)


# ---------------------------------------------------------------------------
# YAML (stdlib subset parser + comment-preserving block patcher)
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line: str) -> str:
    in_single = in_double = False
    idx = 0
    while idx < len(line):
        ch = line[idx]
        if ch == "\\" and in_double:
            idx += 2
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or line[idx - 1] in " \t"):
            return line[:idx].rstrip()
        idx += 1
    if in_single or in_double:
        raise ConfigFormatError(f"Unterminated string in YAML line: {line!r}")
    return line.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    val = raw.strip()
    if val in {"null", "~", ""}:
        return None
    if val in {"true", "false"}:
        return val == "true"
    if val.startswith('"') and val.endswith('"'):
        try:
            return json.loads(val)
        except json.JSONDecodeError as exc:
            raise ConfigFormatError(f"Invalid YAML string: {val!r}") from exc
    if val.startswith("'") and val.endswith("'") and len(val) >= 2:
        return val[1:-1].replace("''", "'")
    if (val.startswith("[") and val.endswith("]")) or (val.startswith("{") and val.endswith("}")):
        try:
            return json.loads(val)
        except json.JSONDecodeError:
            if val.startswith("[") and val.endswith("]"):
                inner = val[1:-1].strip()
                return [] if not inner else [_parse_yaml_scalar(p) for p in inner.split(",")]
            raise ConfigFormatError(f"Invalid YAML flow collection: {val!r}") from None
    if re.fullmatch(r"-?[0-9]+", val):
        return int(val)
    return float(val) if re.fullmatch(r"-?[0-9]+\.[0-9]+", val) else val


def _split_yaml_key_val(content: str) -> tuple[str, str]:
    in_single = in_double = False
    for idx, ch in enumerate(content):
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == ":" and not in_single and not in_double and (
            idx + 1 == len(content) or content[idx + 1] == " "
        ):
            key = str(_parse_yaml_scalar(content[:idx].strip()))
            if not key:
                raise ConfigFormatError(f"Empty YAML mapping key in {content!r}")
            return key, content[idx + 1 :].strip()
    raise ConfigFormatError(f"Expected 'key: value' mapping entry in YAML: {content!r}")


def _parse_yaml_block(
    tokens: list[tuple[int, str]],
    index: int,
    min_indent: int,
) -> tuple[Any, int]:
    if index >= len(tokens) or tokens[index][0] < min_indent:
        return {}, index
    indent, first = tokens[index]
    is_list = first.startswith("- ") or first == "-"
    if is_list:
        items: list[Any] = []
        while index < len(tokens) and tokens[index][0] >= indent:
            cur_ind, content = tokens[index]
            if cur_ind != indent or not (content.startswith("- ") or content == "-"):
                raise ConfigFormatError(f"Invalid YAML list indentation: {content!r}")
            rest = content[1:].strip()
            index += 1
            if rest:
                items.append(_parse_yaml_scalar(rest))
            elif index < len(tokens) and tokens[index][0] > indent:
                child, index = _parse_yaml_block(tokens, index, indent + 1)
                items.append(child)
            else:
                items.append(None)
        return items, index
    mapping: dict[str, Any] = {}
    while index < len(tokens) and tokens[index][0] >= indent:
        cur_ind, content = tokens[index]
        if cur_ind != indent:
            raise ConfigFormatError(f"Unexpected YAML indentation at {content!r}")
        key, val_str = _split_yaml_key_val(content)
        index += 1
        if val_str:
            mapping[key] = _parse_yaml_scalar(val_str)
        elif index < len(tokens) and tokens[index][0] > indent:
            child, index = _parse_yaml_block(tokens, index, indent + 1)
            mapping[key] = child
        else:
            mapping[key] = {}
    return mapping, index


def _parse_yaml(text: str) -> dict[str, Any]:
    tokens: list[tuple[int, str]] = []
    for raw_line in text.splitlines():
        if "\t" in raw_line[: len(raw_line) - len(raw_line.lstrip(" \t"))]:
            raise ConfigFormatError("Tab indentation is not allowed in YAML.")
        cleaned = _strip_yaml_comment(raw_line)
        stripped = cleaned.strip()
        if stripped and stripped not in {"---", "..."}:
            tokens.append((len(cleaned) - len(cleaned.lstrip(" ")), stripped))
    if not tokens:
        return {}
    parsed, next_idx = _parse_yaml_block(tokens, 0, 0)
    if next_idx != len(tokens) or not isinstance(parsed, dict):
        raise ConfigFormatError("Top-level YAML config must be a mapping.")
    return parsed


def _yaml_scalar(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if value is None:
        return "null"
    return str(value) if isinstance(value, (int, float)) else json.dumps(str(value))


def _render_yaml_entry(name: str, entry: dict[str, Any], indent: int) -> list[str]:
    pad, sub, deep = " " * indent, " " * (indent + 2), " " * (indent + 4)
    lines = [f"{pad}{name}:\n"]
    for key, val in entry.items():
        if isinstance(val, list):
            lines.append(f"{sub}{key}: []\n" if not val else f"{sub}{key}:\n")
            lines.extend(f"{deep}- {_yaml_scalar(item)}\n" for item in val)
        elif isinstance(val, dict):
            lines.append(f"{sub}{key}: {{}}\n" if not val else f"{sub}{key}:\n")
            lines.extend(f"{deep}{dk}: {_yaml_scalar(dv)}\n" for dk, dv in val.items())
        else:
            lines.append(f"{sub}{key}: {_yaml_scalar(val)}\n")
    return lines


def _yaml_block_end(lines: list[str], start: int, parent_indent: int) -> int:
    end = start + 1
    while end < len(lines):
        stripped = lines[end].strip()
        if (
            stripped
            and not stripped.startswith("#")
            and len(lines[end]) - len(lines[end].lstrip(" ")) <= parent_indent
        ):
            break
        end += 1
    return _trim_section_end(lines, start, end)


def _patch_yaml(text: str | None, patch: ServerPatch) -> str:
    if text is None or not text.strip():
        rendered_new = _render_yaml_entry(patch.server_name, patch.entry, 2)
        return f"{patch.server_key}:\n" + "".join(rendered_new)
    parsed = _parse_yaml(text)
    if patch.server_key in parsed and not isinstance(parsed[patch.server_key], dict):
        raise ConfigFormatError(f"YAML key {patch.server_key!r} must be a mapping.")
    lines = text.splitlines(keepends=True)
    if lines and not lines[-1].endswith("\n"):
        lines[-1] += "\n"
    top_re = re.compile(rf"^{re.escape(patch.server_key)}\s*:(.*)$")
    top_idx = next((i for i, ln in enumerate(lines) if top_re.match(ln)), None)
    if top_idx is None:
        sep = "\n" if lines and lines[-1].strip() else ""
        return "".join(lines) + f"{sep}{patch.server_key}:\n" + "".join(
            _render_yaml_entry(patch.server_name, patch.entry, 2)
        )
    top_end = _yaml_block_end(lines, top_idx, 0)
    child_indents = (
        len(ln) - len(ln.lstrip(" "))
        for ln in lines[top_idx + 1 : top_end]
        if ln.strip() and not ln.lstrip().startswith("#")
    )
    child_indent = next(child_indents, 2)
    rendered = _render_yaml_entry(patch.server_name, patch.entry, child_indent)
    entry_re = re.compile(rf"^{' ' * child_indent}{re.escape(patch.server_name)}\s*:")
    entry_idx = next((i for i in range(top_idx + 1, top_end) if entry_re.match(lines[i])), None)
    if entry_idx is None and "{}" in _strip_yaml_comment(lines[top_idx]):
        comment = lines[top_idx].split("#", 1)[1] if "#" in lines[top_idx] else ""
        lines[top_idx] = f"{patch.server_key}:{f'  #{comment}' if comment else '\n'}"
        lines[top_idx + 1 : top_idx + 1] = rendered
    elif entry_idx is not None:
        lines[entry_idx : _yaml_block_end(lines, entry_idx, child_indent)] = rendered
    else:
        lines[top_end:top_end] = rendered
    return "".join(lines)


def parse_config(text: str, fmt: ConfigFormat) -> dict[str, Any]:
    """Parse a host MCP config string strictly without mutating it."""
    if fmt == "json":
        return _parse_json_like(text, allow_comments=False)
    if fmt == "jsonc":
        return _parse_json_like(text, allow_comments=True)
    if fmt == "toml":
        return _parse_toml(text)
    if fmt == "yaml":
        return _parse_yaml(text)
    raise ConfigFormatError(f"Unsupported config format: {fmt!r}")


def patch_config(text: str | None, fmt: ConfigFormat, patch: ServerPatch) -> str:
    """Surgically upsert a server entry preserving comments and unrelated config."""
    handlers = {
        "json": _patch_json,
        "jsonc": _patch_jsonc,
        "toml": _patch_toml,
        "yaml": _patch_yaml,
    }
    if fmt not in handlers:
        raise ConfigFormatError(f"Unsupported config format: {fmt!r}")
    updated = handlers[fmt](text, patch)
    verify = parse_config(updated, fmt)
    table = verify.get(patch.server_key)
    if not isinstance(table, dict) or table.get(patch.server_name) != patch.entry:
        raise ConfigFormatError(f"Round-trip verification failed for {fmt} config.")
    return updated
