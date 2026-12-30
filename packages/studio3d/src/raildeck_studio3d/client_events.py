"""Studio 3D fallback client loader (canonical fallback lives in client/fallback.js)."""

from __future__ import annotations

from pathlib import Path
from typing import Final

CLIENT_FALLBACK_JS_PATH: Final[Path] = Path(__file__).resolve().parent / "client" / "fallback.js"


def load_fallback_js() -> str:
    """Return canonical Studio 3D fallback script from packaged client/fallback.js."""
    return CLIENT_FALLBACK_JS_PATH.read_text(encoding="utf-8")
