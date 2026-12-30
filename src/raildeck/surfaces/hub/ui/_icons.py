"""Zero-Node 16px Lucide-style SVG CSS mask-image icon registry (zero inline <svg> tags)."""

from __future__ import annotations

from urllib.parse import quote

from raildeck.surfaces.hub.ui.vdom import Node, el, render

_SVG_HEAD = (
    "<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24' fill='none' "
    "stroke='#000' stroke-width='1.8' stroke-linecap='round' stroke-linejoin='round'>"
)

ICON_PATHS: dict[str, str] = {
    "cube": (
        "<path d='M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8"
        "a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z'/>"
        "<path d='m3.3 7 8.7 5 8.7-5M12 22V12'/>"
    ),
    "grid": (
        "<rect width='7' height='7' x='3' y='3' rx='1'/>"
        "<rect width='7' height='7' x='14' y='3' rx='1'/>"
        "<rect width='7' height='7' x='14' y='14' rx='1'/>"
        "<rect width='7' height='7' x='3' y='14' rx='1'/>"
    ),
    "bell": (
        "<path d='M6 8a6 6 0 0 1 12 0c0 7 3 9 3 9H3s3-2 3-9'/>"
        "<path d='M10.3 21a1.94 1.94 0 0 0 3.4 0'/>"
    ),
    "cpu": (
        "<rect width='16' height='16' x='4' y='4' rx='2'/>"
        "<rect width='6' height='6' x='9' y='9' rx='1'/>"
        "<path d='M15 2v2M15 20v2M2 15h2M2 9h2M20 15h2M20 9h2M9 2v2M9 20v2'/>"
    ),
    "folder": (
        "<path d='M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9"
        "L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z'/>"
    ),
    "shield-check": (
        "<path d='M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13"
        "V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0"
        "C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z'/><path d='m9 12 2 2 4-4'/>"
    ),
    "gauge": "<path d='m12 14 4-4'/><path d='M3.34 19a10 10 0 1 1 17.32 0'/>",
    "flask": (
        "<path d='M10 2v7.53a2 2 0 0 1-.21.9L4.72 20.55a1 1 0 0 0 .9 1.45h12.76"
        "a1 1 0 0 0 .9-1.45l-5.07-10.12a2 2 0 0 1-.21-.9V2'/><path d='M8.5 2h7M7 16h10'/>"
    ),
    "search": "<circle cx='11' cy='11' r='8'/><path d='m21 21-4.3-4.3'/>",
    "sun": (
        "<circle cx='12' cy='12' r='4'/><path d='M12 2v2M12 20v2M4.93 4.93l1.41 1.41"
        "M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41'/>"
    ),
    "moon": "<path d='M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z'/>",
    "key": (
        "<path d='m15.5 7.5 2.3 2.3a1 1 0 0 0 1.4 0l2.1-2.1a1 1 0 0 0 0-1.4L19 4'/>"
        "<path d='m21 2-9.6 9.6'/><circle cx='7.5' cy='15.5' r='5.5'/>"
    ),
    "shield": (
        "<path d='M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13"
        "V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0"
        "C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z'/>"
    ),
    "menu": "<path d='M4 12h16M4 6h16M4 18h16'/>",
    "chevron-right": "<path d='m9 18 6-6-6-6'/>",
    "copy": (
        "<rect width='14' height='14' x='8' y='8' rx='2'/>"
        "<path d='M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2'/>"
    ),
    "check": "<path d='M20 6 9 17l-5-5'/>",
    "alert": (
        "<path d='m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16"
        "a2 2 0 0 0 1.73-3Z'/><path d='M12 9v4M12 17h.01'/>"
    ),
    "history": (
        "<path d='M3 12a9 9 0 1 0 9-9 9.75 9.75 0 0 0-6.74 2.74L3 8'/>"
        "<path d='M3 3v5h5M12 7v5l4 2'/>"
    ),
    "zap": (
        "<path d='M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02"
        "A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46"
        "l1.92-6.02A1 1 0 0 0 11 14z'/>"
    ),
    "pip": (
        "<rect width='20' height='16' x='2' y='4' rx='2'/>"
        "<rect width='7' height='5' x='12' y='12' rx='1'/>"
    ),
}


def _svg_data_uri(body: str) -> str:
    encoded = quote(f"{_SVG_HEAD}{body}</svg>", safe="=':/(),.-")
    return f'url("data:image/svg+xml,{encoded}")'


def render_icon(name: str) -> Node:
    """Return a zero-inline-SVG CSS mask icon span (`<span class="rdk-ico" ...>`)."""
    if name not in ICON_PATHS:
        raise ValueError(f"Unknown Raildeck icon: {name!r}")
    return el("span", {"class_": "rdk-ico", "data-ico": name, "aria-hidden": "true"})


def render_icon_html(name: str) -> str:
    """Return the rendered HTML string for a CSS mask icon."""
    return render(render_icon(name))


def build_icons_css() -> str:
    """Compile CSS mask-image rules for all registered 16px Raildeck icons."""
    base = (
        ".rdk-ico{display:inline-block;width:15px;height:15px;flex-shrink:0;"
        "background-color:currentColor;-webkit-mask:var(--ico) no-repeat center/contain;"
        "mask:var(--ico) no-repeat center/contain}"
        ".rdk-ico-lbl{display:inline-flex;align-items:center;gap:7px;min-width:0}"
        f":root{{--ico-sun:{_svg_data_uri(ICON_PATHS['sun'])};"
        f"--ico-moon:{_svg_data_uri(ICON_PATHS['moon'])}}}"
    )
    rules = "".join(
        f'.rdk-ico[data-ico="{name}"]{{--ico:var(--ico-{name})}}'
        if name in {"sun", "moon"}
        else f'.rdk-ico[data-ico="{name}"]{{--ico:{_svg_data_uri(body)}}}'
        for name, body in ICON_PATHS.items()
    )
    return base + rules


__all__ = ["ICON_PATHS", "build_icons_css", "render_icon", "render_icon_html"]
