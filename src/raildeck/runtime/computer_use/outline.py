"""AX-tree pruning and URL secret masking for computer-use observations (Layer 4)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any
from urllib.parse import urlsplit, urlunsplit

_REDACTED = "[REDACTED]"
_TEXT_LEN_BOUND = 80
_AX_DEPTH_BOUND = 12

_DIRECTION_MARKS_RE = re.compile(r"[\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]")

_SENSITIVE_PARAM_RE = re.compile(
    r"(?:^|[._-])("
    r"token|access_token|refresh_token|id_token|key|api_key|apikey|secret|client_secret|"
    r"auth|authorization|bearer|password|passwd|pwd|code|session|session_id|sid|jwt|sig|"
    r"signature|credential|credentials"
    r")(?:$|[._-])",
    re.IGNORECASE,
)

_INLINE_SECRET_KV_RE = re.compile(
    r"([?&#;][^=&#;\s]*(?:token|key|api_key|secret|auth|password|passwd|code|session|jwt|sig|"
    r"credential)[^=&#;\s]*=)[^&#;\s]+",
    re.IGNORECASE,
)

_EMBEDDED_URL_RE = re.compile(r"https?://[^\s<>\"']+", re.IGNORECASE)

_INTERACTIVE_ROLES: frozenset[str] = frozenset(
    {
        "button",
        "link",
        "textbox",
        "searchbox",
        "combobox",
        "listbox",
        "option",
        "checkbox",
        "radio",
        "switch",
        "slider",
        "spinbutton",
        "tab",
        "menuitem",
        "menuitemcheckbox",
        "menuitemradio",
        "treeitem",
        "textarea",
        "input",
    }
)

_LANDMARK_ROLES: frozenset[str] = frozenset(
    {
        "heading",
        "dialog",
        "alertdialog",
        "navigation",
        "main",
        "form",
        "region",
        "tablist",
        "tabpanel",
        "menu",
        "menubar",
        "toolbar",
        "banner",
        "complementary",
        "status",
        "alert",
    }
)

_HIDDEN_IGNORED_REASONS: frozenset[str] = frozenset(
    {"ariahidden", "ariahiddenroot", "hidden", "notrendered", "inert", "uninteresting"}
)

_KEPT_STATES: frozenset[str] = frozenset(
    {"disabled", "checked", "expanded", "selected", "focused", "required", "readonly", "url"}
)


def _mask_kv_segment(segment: str) -> str:
    if not segment:
        return segment
    parts = re.split(r"([&;])", segment)
    masked: list[str] = []
    for part in parts:
        if part in {"&", ";"} or "=" not in part:
            masked.append(part)
            continue
        key, val = part.split("=", maxsplit=1)
        if val and _SENSITIVE_PARAM_RE.search(key):
            masked.append(f"{key}={_REDACTED}")
        else:
            masked.append(part)
    return "".join(masked)


def _mask_netloc(netloc: str) -> str:
    if "@" not in netloc:
        return netloc
    _, host_part = netloc.rsplit("@", maxsplit=1)
    return f"{_REDACTED}@{host_part}"


def mask_url_secrets(url: str) -> str:
    """Redact sensitive query/fragment params and `user:pass@` credentials from a URL."""
    cleaned = _DIRECTION_MARKS_RE.sub("", url).strip()
    if not cleaned:
        return cleaned
    parsed = urlsplit(cleaned)
    if parsed.scheme and (parsed.netloc or parsed.query or parsed.fragment):
        safe_netloc = _mask_netloc(parsed.netloc)
        safe_query = _mask_kv_segment(parsed.query)
        safe_fragment = _mask_kv_segment(parsed.fragment)
        return urlunsplit((parsed.scheme, safe_netloc, parsed.path, safe_query, safe_fragment))
    return _INLINE_SECRET_KV_RE.sub(rf"\1{_REDACTED}", cleaned)


def _clean_text(raw: Any, bound: int = _TEXT_LEN_BOUND) -> str:
    text = " ".join(_DIRECTION_MARKS_RE.sub("", str(raw)).split())
    if not text:
        return ""
    text = _EMBEDDED_URL_RE.sub(lambda m: mask_url_secrets(m.group(0)), text)
    text = _INLINE_SECRET_KV_RE.sub(rf"\1{_REDACTED}", text)
    if len(text) <= bound:
        return text
    cut_at = text.rfind(" ", 0, bound + 1)
    cut = text[:cut_at] if cut_at >= bound // 2 else text[:bound]
    return cut.rstrip() + "..."


def _ax_value(field: Any) -> Any:
    if isinstance(field, Mapping):
        return field.get("value")
    return field


def _extract_properties(node: Mapping[str, Any]) -> dict[str, Any]:
    raw_props = node.get("properties")
    if not isinstance(raw_props, Sequence) or isinstance(raw_props, (str, bytes)):
        return {}
    props: dict[str, Any] = {}
    for entry in raw_props:
        if not isinstance(entry, Mapping):
            continue
        key = entry.get("name")
        if isinstance(key, str) and key:
            props[key.lower()] = _ax_value(entry.get("value"))
    return props


def _is_hidden_subtree(node: Mapping[str, Any], props: Mapping[str, Any]) -> bool:
    if props.get("hidden") is True or props.get("invisible") is True:
        return True
    reasons = node.get("ignoredReasons")
    if isinstance(reasons, Sequence) and not isinstance(reasons, (str, bytes)):
        for reason in reasons:
            if not isinstance(reason, Mapping):
                continue
            rname = str(reason.get("name", "")).lower()
            if rname in _HIDDEN_IGNORED_REASONS and rname != "uninteresting":
                return True
    return False


def _node_states(node: Mapping[str, Any], props: Mapping[str, Any]) -> dict[str, Any]:
    states: dict[str, Any] = {}
    for key in _KEPT_STATES:
        val = props.get(key)
        if val in (None, False, ""):
            continue
        if key == "url":
            states[key] = mask_url_secrets(str(val))
        else:
            states[key] = val
    raw_val = _ax_value(node.get("value"))
    if raw_val not in (None, ""):
        states["value"] = _clean_text(raw_val)
    placeholder = props.get("placeholder")
    if placeholder not in (None, ""):
        states["placeholder"] = _clean_text(placeholder)
    return states


def _build_traversal_order(
    raw_nodes: Sequence[dict[str, Any]],
) -> list[tuple[dict[str, Any], int]]:
    by_id: dict[str, dict[str, Any]] = {}
    referenced_children: set[str] = set()
    for node in raw_nodes:
        nid = node.get("nodeId")
        if nid is not None:
            by_id[str(nid)] = node
        child_ids = node.get("childIds")
        if isinstance(child_ids, Sequence) and not isinstance(child_ids, (str, bytes)):
            for cid in child_ids:
                referenced_children.add(str(cid))

    if not by_id:
        return [(node, 0) for node in raw_nodes]

    roots = [
        str(n["nodeId"])
        for n in raw_nodes
        if "nodeId" in n and str(n["nodeId"]) not in referenced_children
    ]
    if not roots:
        roots = [str(n["nodeId"]) for n in raw_nodes if "nodeId" in n]

    ordered: list[tuple[dict[str, Any], int]] = []
    visited: set[str] = set()
    stack: list[tuple[str, int]] = [(rid, 0) for rid in reversed(roots)]
    while stack:
        nid, depth = stack.pop()
        if nid in visited or depth > _AX_DEPTH_BOUND:
            continue
        cur_node = by_id.get(nid)
        if cur_node is None:
            continue
        visited.add(nid)
        props = _extract_properties(cur_node)
        if _is_hidden_subtree(cur_node, props):
            continue
        ordered.append((cur_node, depth))
        next_depth = depth if cur_node.get("ignored") else depth + 1
        child_ids = cur_node.get("childIds")
        if isinstance(child_ids, Sequence) and not isinstance(child_ids, (str, bytes)):
            for cid in reversed(child_ids):
                stack.append((str(cid), next_depth))
    return ordered


def _to_pruned_entry(
    node: Mapping[str, Any],
    depth: int,
) -> dict[str, Any] | None:
    if node.get("ignored") is True:
        return None
    props = _extract_properties(node)
    if _is_hidden_subtree(node, props):
        return None
    role = str(_ax_value(node.get("role")) or "").strip().lower()
    is_interactive = role in _INTERACTIVE_ROLES
    if not is_interactive and role not in _LANDMARK_ROLES:
        return None
    name = _clean_text(_ax_value(node.get("name")) or _ax_value(node.get("description")) or "")
    states = _node_states(node, props)
    raw_backend = node.get("backendDOMNodeId")
    if raw_backend is None:
        raw_backend = node.get("backend_node_id")
    backend_id = (
        raw_backend
        if isinstance(raw_backend, int) and not isinstance(raw_backend, bool) and raw_backend > 0
        else None
    )
    if not is_interactive and not name:
        return None
    if is_interactive and not name and not states and backend_id is None:
        return None
    entry: dict[str, Any] = {
        "role": role,
        "name": name,
        "interactive": is_interactive,
        "depth": depth,
    }
    if node.get("nodeId") is not None:
        entry["node_id"] = str(node["nodeId"])
    if backend_id is not None:
        entry["backend_node_id"] = backend_id
    if states:
        entry["states"] = states
    return entry


def prune_ax_tree(
    raw_nodes: Sequence[dict[str, Any]],
    *,
    max_elements: int = 120,
) -> list[dict[str, Any]]:
    """Prune raw CDP Accessibility nodes into bounded interactive controls & landmarks."""
    if max_elements <= 0 or not raw_nodes:
        return []
    pruned: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int | None]] = set()
    for node, depth in _build_traversal_order(raw_nodes):
        entry = _to_pruned_entry(node, depth)
        if entry is None:
            continue
        dedupe_key = (
            str(entry["role"]),
            str(entry["name"]),
            entry.get("backend_node_id"),
        )
        if dedupe_key in seen:
            continue
        seen.add(dedupe_key)
        pruned.append(entry)
        if len(pruned) >= max_elements:
            break
    return pruned
