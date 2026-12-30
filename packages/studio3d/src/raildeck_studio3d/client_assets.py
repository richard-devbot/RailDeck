"""Studio 3D client CSS loader (canonical styles live in client/studio3d.css)."""

from __future__ import annotations

from pathlib import Path
from typing import Final

CLIENT_CSS_PATH: Final[Path] = Path(__file__).resolve().parent / "client" / "studio3d.css"


def load_client_css() -> str:
    """Return canonical Studio 3D CSS from packaged client/studio3d.css."""
    return CLIENT_CSS_PATH.read_text(encoding="utf-8")
