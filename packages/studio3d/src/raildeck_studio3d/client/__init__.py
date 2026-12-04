"""Packaged offline client assets for Raildeck Studio 3D (WebGL2 GLB engine & HUD)."""

from __future__ import annotations

from pathlib import Path
from typing import Final

CLIENT_DIR: Final[Path] = Path(__file__).resolve().parent

ALLOWED_CLIENT_FILES: Final[dict[str, str]] = {
    "studio3d.css": "text/css; charset=utf-8",
    "cast-assets.js": "application/javascript; charset=utf-8",
    "locomotion.js": "application/javascript; charset=utf-8",
    "robot-poses.js": "application/javascript; charset=utf-8",
    "robot.js": "application/javascript; charset=utf-8",
    "office-architecture.js": "application/javascript; charset=utf-8",
    "animator.js": "application/javascript; charset=utf-8",
    "glb-loader.js": "application/javascript; charset=utf-8",
    "office-scene.js": "application/javascript; charset=utf-8",
    "hud-inspector.js": "application/javascript; charset=utf-8",
    "boot.js": "application/javascript; charset=utf-8",
}


def read_client_asset(name: str) -> tuple[bytes, str] | None:
    """Return ``(bytes, content_type)`` for an allowlisted Studio 3D client file."""
    content_type = ALLOWED_CLIENT_FILES.get(name)
    if content_type is None:
        return None
    candidate = CLIENT_DIR / name
    if candidate.is_symlink() or not candidate.is_file():
        return None
    resolved = candidate.resolve()
    if resolved.parent != CLIENT_DIR.resolve():
        return None
    return resolved.read_bytes(), content_type


__all__ = ["ALLOWED_CLIENT_FILES", "CLIENT_DIR", "read_client_asset"]
