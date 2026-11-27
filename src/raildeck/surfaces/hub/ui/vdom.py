"""Minimal, XSS-safe Python VDOM helper for Raildeck Visual Office UI."""

from __future__ import annotations

import html
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

_TAG_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9:-]*$")
_ATTR_RE = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_.:-]*$")

VOID_ELEMENTS: frozenset[str] = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


@dataclass(frozen=True)
class RawSvg:
    """Trusted static SVG/CSS/JS fragment rendered verbatim (never for user input)."""

    markup: str


type Child = Node | RawSvg | str | int | float | None | Iterable[Child]


@dataclass(frozen=True)
class Node:
    """Immutable VDOM element node with strictly validated tag and escaped output."""

    tag: str
    attrs: tuple[tuple[str, str | bool], ...] = ()
    children: tuple[Node | RawSvg | str, ...] = ()


def _flatten_children(items: Iterable[Child]) -> tuple[Node | RawSvg | str, ...]:
    out: list[Node | RawSvg | str] = []
    for item in items:
        if item is None or isinstance(item, bool):
            continue
        if isinstance(item, (Node, RawSvg)):
            out.append(item)
        elif isinstance(item, (str, int, float)):
            out.append(str(item))
        else:
            out.extend(_flatten_children(item))
    return tuple(out)


def _normalize_attrs(attrs: Mapping[str, Any] | None) -> tuple[tuple[str, str | bool], ...]:
    if not attrs:
        return ()
    pairs: list[tuple[str, str | bool]] = []
    for raw_key, value in attrs.items():
        if value is None or value is False:
            continue
        key = "class" if raw_key == "class_" else raw_key.replace("_", "-")
        if not _ATTR_RE.match(key):
            raise ValueError(f"Invalid HTML/SVG attribute name: {raw_key!r}")
        if value is True:
            pairs.append((key, True))
        else:
            pairs.append((key, str(value)))
    return tuple(pairs)


def el(tag: str, attrs: Mapping[str, Any] | None = None, *children: Child) -> Node:
    """Construct an immutable VDOM element node."""
    if not _TAG_RE.match(tag):
        raise ValueError(f"Invalid HTML/SVG tag name: {tag!r}")
    return Node(tag=tag, attrs=_normalize_attrs(attrs), children=_flatten_children(children))


def raw_svg(markup: str) -> RawSvg:
    """Wrap trusted static SVG markup so `render()` emits it without double-escaping."""
    return RawSvg(markup=markup)


def safe_url(url: str) -> str:
    """Allow only safe relative or http(s) URLs; reject javascript:/data: schemes."""
    cleaned = url.strip()
    if not cleaned:
        return ""
    lower = cleaned.lower()
    if cleaned.startswith("/") and not cleaned.startswith("//"):
        return cleaned
    if lower.startswith(("http://", "https://")):
        return cleaned
    return ""


def safe_json_for_script(data: Any) -> str:
    """Serialize JSON safely for inline <script> blocks (escapes </script> breakouts)."""
    dumped = json.dumps(data, separators=(",", ":"), sort_keys=True, default=str)
    return dumped.replace("&", "\\u0026").replace("<", "\\u003c").replace(">", "\\u003e")


def _render_attrs(attrs: tuple[tuple[str, str | bool], ...]) -> str:
    if not attrs:
        return ""
    parts: list[str] = []
    for key, val in attrs:
        if isinstance(val, bool):
            if val:
                parts.append(f" {key}")
        else:
            escaped = html.escape(val, quote=True)
            parts.append(f' {key}="{escaped}"')
    return "".join(parts)


def render(node: Node | RawSvg | str | int | float | None) -> str:
    """Render a VDOM tree to an HTML/SVG string with strict XSS escaping."""
    if node is None:
        return ""
    if isinstance(node, RawSvg):
        return node.markup
    if isinstance(node, (str, int, float)):
        return html.escape(str(node), quote=True)
    attr_str = _render_attrs(node.attrs)
    if node.tag.lower() in VOID_ELEMENTS and not node.children:
        return f"<{node.tag}{attr_str}>"
    inner = "".join(render(child) for child in node.children)
    return f"<{node.tag}{attr_str}>{inner}</{node.tag}>"


def esc(value: Any) -> str:
    """Strictly escape arbitrary text for HTML attribute or body interpolation."""
    return html.escape(str(value), quote=True)
