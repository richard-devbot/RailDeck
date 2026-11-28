"""Real CDP Accessibility tree observation and DOM.getBoxModel coordinate resolution (Layer 4)."""

from __future__ import annotations

import asyncio
import math
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from raildeck.contracts import ComputerActionKind, ComputerProposal
from raildeck.runtime.computer_use.cdp_guard import (
    SecretResolver,
    expand_secret_placeholder,
    validate_navigation_url,
)
from raildeck.runtime.computer_use.outline import prune_ax_tree
from raildeck.runtime.computer_use.refs import SemanticRefTable

CdpSend = Callable[[str, dict[str, Any] | None], Awaitable[dict[str, Any]]]


@dataclass(frozen=True)
class BrowserDesktopConfig:
    """Security and semantic targeting options for `HeadlessBrowserDesktop`."""

    allowed_hosts: tuple[str, ...] = ()
    allow_loopback: bool = False
    secret_resolver: SecretResolver | None = None
    max_elements: int = 120


def _quad_to_bounds(quad: Any) -> tuple[float, float, float, float] | None:
    if not isinstance(quad, Sequence) or isinstance(quad, (str, bytes)) or len(quad) < 8:
        return None
    coords: list[float] = []
    for raw in quad[:8]:
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            return None
        val = float(raw)
        if not math.isfinite(val):
            return None
        coords.append(val)
    xs = coords[0::2]
    ys = coords[1::2]
    min_x, max_x = min(xs), max(xs)
    min_y, max_y = min(ys), max(ys)
    width = max_x - min_x
    height = max_y - min_y
    if width <= 0.0 or height <= 0.0:
        return None
    return (min_x, min_y, width, height)


def _extract_box_bounds(box_result: Mapping[str, Any]) -> tuple[float, float, float, float] | None:
    model = box_result.get("model")
    if not isinstance(model, Mapping):
        return None
    for key in ("content", "padding", "border", "margin"):
        bounds = _quad_to_bounds(model.get(key))
        if bounds is not None:
            return bounds
    return None


async def _fetch_node_bounds(
    cdp_send: CdpSend,
    backend_node_id: int,
) -> tuple[float, float, float, float] | None:
    try:
        res = await cdp_send("DOM.getBoxModel", {"backendNodeId": backend_node_id})
    except Exception:
        return None
    return _extract_box_bounds(res)


async def observe_ax_elements(
    cdp_send: CdpSend,
    ref_table: SemanticRefTable,
    *,
    max_elements: int = 120,
) -> tuple[dict[str, Any], ...]:
    """Query `Accessibility.getFullAXTree` + `DOM.getBoxModel` and populate `ref_table`."""
    ax_res = await cdp_send("Accessibility.getFullAXTree", {})
    raw_nodes = ax_res.get("nodes") if isinstance(ax_res, Mapping) else None
    if not isinstance(raw_nodes, list):
        ref_table.begin_capture()
        return ()

    pruned = prune_ax_tree(raw_nodes, max_elements=max_elements)
    ref_table.begin_capture()
    elements: list[dict[str, Any]] = []
    for node in pruned:
        backend_id = node.get("backend_node_id")
        if not isinstance(backend_id, int) or backend_id <= 0:
            continue
        bounds = await _fetch_node_bounds(cdp_send, backend_id)
        if bounds is None:
            continue
        target = ref_table.bind_element(
            backend_id,
            str(node["role"]),
            str(node["name"]),
            bounds,
        )
        item = target.to_dict()
        item["interactive"] = bool(node.get("interactive", True))
        if "states" in node:
            item["states"] = node["states"]
        elements.append(item)
    return tuple(elements)


async def resolve_click_coordinates(
    target_ref: str,
    ref_table: SemanticRefTable,
    cdp_send: CdpSend | None = None,
) -> tuple[float, float]:
    """Resolve exact `(cx, cy)` click center for `target_ref`, failing closed when unknown."""
    clean_ref = target_ref.strip()
    if not clean_ref:
        raise ValueError("CLICK action requires a non-empty semantic target_ref.")
    target = ref_table.get(clean_ref)
    if target is None:
        raise ValueError(f"Unknown target_ref {clean_ref!r}; observe desktop before clicking.")
    if cdp_send is not None:
        fresh_bounds = await _fetch_node_bounds(cdp_send, target.backend_node_id)
        if fresh_bounds is not None:
            refreshed = ref_table.bind_element(
                target.backend_node_id,
                target.role,
                target.name,
                fresh_bounds,
            )
            return refreshed.center
    return ref_table.resolve_center(clean_ref)


async def _dispatch_click(cdp_send: CdpSend, cx: float, cy: float) -> None:
    base = {"x": cx, "y": cy, "button": "left", "clickCount": 1}
    await cdp_send("Input.dispatchMouseEvent", {"type": "mousePressed", **base})
    await cdp_send("Input.dispatchMouseEvent", {"type": "mouseReleased", **base})


async def dispatch_cdp_proposal(
    cdp_send: CdpSend,
    proposal: ComputerProposal,
    ref_table: SemanticRefTable,
    config: BrowserDesktopConfig,
) -> None:
    """Dispatch one authorized `ComputerProposal` via SSRF-guarded, semantic-ref CDP calls."""
    if proposal.kind is ComputerActionKind.NAVIGATE:
        safe_url = await asyncio.to_thread(
            validate_navigation_url,
            proposal.url or "",
            allowed_hosts=config.allowed_hosts,
            allow_loopback=config.allow_loopback,
        )
        await cdp_send("Page.navigate", {"url": safe_url})
        ref_table.reset()
    elif proposal.kind is ComputerActionKind.CLICK:
        cx, cy = await resolve_click_coordinates(proposal.target_ref or "", ref_table, cdp_send)
        await _dispatch_click(cdp_send, cx, cy)
    elif proposal.kind is ComputerActionKind.TYPE_TEXT and proposal.text is not None:
        if proposal.target_ref:
            cx, cy = await resolve_click_coordinates(proposal.target_ref, ref_table, cdp_send)
            await _dispatch_click(cdp_send, cx, cy)
        wire_text, _ = expand_secret_placeholder(proposal.text, config.secret_resolver)
        await cdp_send("Input.insertText", {"text": wire_text})
    elif proposal.kind is ComputerActionKind.SCROLL:
        cx, cy = (
            await resolve_click_coordinates(proposal.target_ref, ref_table, cdp_send)
            if proposal.target_ref
            else (320.0, 240.0)
        )
        await cdp_send(
            "Input.dispatchMouseEvent",
            {"type": "mouseWheel", "x": cx, "y": cy, "deltaX": 0, "deltaY": 240},
        )
    elif proposal.kind is ComputerActionKind.HOTKEY and proposal.shortcut:
        await cdp_send("Input.dispatchKeyEvent", {"type": "keyDown", "key": proposal.shortcut})
        await cdp_send("Input.dispatchKeyEvent", {"type": "keyUp", "key": proposal.shortcut})
