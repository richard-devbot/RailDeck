"""Static ESM asset allowlist and traversal-safe loader for the Raildeck Hub."""

from __future__ import annotations

from pathlib import Path

ALLOWED_STATIC_ASSETS: frozenset[str] = frozenset(
    {"live-studio.js", "workspace-panel.js", "sandbox.js"}
)

_STATIC_DIR = Path(__file__).resolve().parent
_JS_CONTENT_TYPE = "application/javascript; charset=utf-8"


def load_static_asset(name: str) -> tuple[bytes, str]:
    """Load an allowlisted static JS asset by exact basename, rejecting any traversal."""
    if (
        not isinstance(name, str)
        or not name
        or "/" in name
        or "\\" in name
        or ".." in name
        or "\x00" in name
        or name not in ALLOWED_STATIC_ASSETS
    ):
        raise FileNotFoundError(f"Unknown static asset: {name!r}")

    candidate = (_STATIC_DIR / name).resolve()
    if candidate.parent != _STATIC_DIR or candidate.name != name or not candidate.is_file():
        raise FileNotFoundError(f"Static asset not found on disk: {name!r}")
    return candidate.read_bytes(), _JS_CONTENT_TYPE


__all__ = ["ALLOWED_STATIC_ASSETS", "load_static_asset"]
