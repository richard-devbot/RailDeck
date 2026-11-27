"""Zero-Node Python VDOM UI exports for the Raildeck Visual Office Hub."""

from raildeck.surfaces.hub.ui.shell import render_deck_html, render_mcp_app_card
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, raw_svg, render

__all__ = [
    "Node",
    "RawSvg",
    "el",
    "raw_svg",
    "render",
    "render_deck_html",
    "render_mcp_app_card",
]
