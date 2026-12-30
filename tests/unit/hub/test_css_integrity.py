"""Regression tests guarding CSS brace/paren integrity and key top-level rules."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

from raildeck.surfaces.hub.ui.badges import BADGES_CSS
from raildeck.surfaces.hub.ui.tokens import build_deck_css

_REPO_ROOT = Path(__file__).resolve().parents[3]
_STUDIO3D_CSS_PATH = (
    _REPO_ROOT / "packages" / "studio3d" / "src" / "raildeck_studio3d" / "client" / "studio3d.css"
)
_FREEZE_BANNER_RULE_RE = re.compile(r"\.freeze-banner\s*\{[^}]*display\s*:\s*none\b")


def _strip_comments_and_strings(css: str) -> str:
    """Replace CSS comments and string contents with spaces so delimiters are structural."""
    out: list[str] = []
    i = 0
    n = len(css)
    while i < n:
        ch = css[i]
        if ch == "/" and i + 1 < n and css[i + 1] == "*":
            end = css.find("*/", i + 2)
            if end == -1:
                raise AssertionError("Unterminated CSS block comment /*")
            out.append(" ")
            i = end + 2
        elif ch in ("'", '"'):
            quote = ch
            out.append(quote)
            i += 1
            while i < n and css[i] != quote:
                if css[i] == "\\" and i + 1 < n:
                    i += 2
                else:
                    i += 1
            if i >= n:
                raise AssertionError(f"Unterminated CSS string literal ({quote})")
            out.append(quote)
            i += 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _assert_balanced_delimiters(css: str, label: str) -> str:
    """Assert `{}` and `()` are balanced and never dip below depth 0."""
    cleaned = _strip_comments_and_strings(css)
    brace_depth = 0
    paren_depth = 0
    for idx, ch in enumerate(cleaned):
        if ch == "{":
            brace_depth += 1
        elif ch == "}":
            brace_depth -= 1
            if brace_depth < 0:
                snippet = cleaned[max(0, idx - 40) : idx + 20]
                raise AssertionError(f"{label}: unmatched '}}' near {snippet!r}")
        elif ch == "(":
            paren_depth += 1
        elif ch == ")":
            paren_depth -= 1
            if paren_depth < 0:
                snippet = cleaned[max(0, idx - 40) : idx + 20]
                raise AssertionError(f"{label}: unmatched ')' near {snippet!r}")
    assert brace_depth == 0, f"{label}: unbalanced braces (final depth={brace_depth})"
    assert paren_depth == 0, f"{label}: unbalanced parentheses (final depth={paren_depth})"
    return cleaned


def _brace_depth_at(cleaned_css: str, pos: int) -> int:
    depth = 0
    for ch in cleaned_css[:pos]:
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
    return depth


@pytest.mark.unit
def test_hub_deck_css_delimiters_and_top_level_freeze_banner() -> None:
    """Command Deck CSS must have balanced delimiters, top-level .freeze-banner, 0 @keyframes."""
    deck_css = build_deck_css()
    cleaned = _assert_balanced_delimiters(deck_css, "build_deck_css()")
    _assert_balanced_delimiters(BADGES_CSS, "BADGES_CSS")

    assert "@keyframes" not in deck_css.lower(), "Hub CSS must not contain @keyframes"
    assert "@keyframes" not in BADGES_CSS.lower(), "BADGES_CSS must not contain @keyframes"

    matches = list(_FREEZE_BANNER_RULE_RE.finditer(cleaned))
    assert matches, "Expected `.freeze-banner{display:none...}` rule in build_deck_css()"
    top_level_matches = [m for m in matches if _brace_depth_at(cleaned, m.start()) == 0]
    assert top_level_matches, (
        "`.freeze-banner{display:none}` must be at CSS brace depth 0 "
        "(never swallowed inside an unclosed selector block)"
    )


@pytest.mark.unit
def test_studio3d_css_delimiters_and_zero_keyframes() -> None:
    """Studio 3D CSS must have balanced delimiters and zero @keyframes."""
    assert _STUDIO3D_CSS_PATH.is_file(), f"Missing Studio 3D stylesheet: {_STUDIO3D_CSS_PATH}"
    studio3d_css = _STUDIO3D_CSS_PATH.read_text(encoding="utf-8")
    _assert_balanced_delimiters(studio3d_css, "studio3d.css")
    assert "@keyframes" not in studio3d_css.lower(), "studio3d.css must not contain @keyframes"
