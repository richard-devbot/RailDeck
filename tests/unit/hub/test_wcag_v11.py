"""Unit tests verifying all 29 Dark+Light WCAG AA contrast pairs for Raildeck Hub v1.1."""

from __future__ import annotations

import pytest

from raildeck.surfaces.hub.ui.tokens import (
    ALL_WCAG_CONTRAST_PAIRS,
    DARK_THEME_TOKENS,
    LIGHT_THEME_TOKENS,
    V11_WCAG_CONTRAST_PAIRS,
    WCAG_CONTRAST_PAIRS,
    build_deck_css,
)

_V11_REQUIRED_TOKENS = (
    "--f-hi",
    "--nav",
    "--hover",
    "--veil",
    "--stage-bg",
    "--diff-add",
    "--diff-del",
    "--accent-bd",
    "--ok-bd",
    "--warn-bd",
    "--danger-bd",
    "--purple",
    "--teal",
)

# Studio 3D HUD & high-emphasis headline contrast pairs verified alongside the 29 Hub pairs.
STUDIO3D_WCAG_CONTRAST_PAIRS: tuple[tuple[str, str, float, str], ...] = (
    ("--f-hi", "--bg", 4.5, "Studio headline ink on canvas"),
    ("--f-hi", "--s", 4.5, "Studio headline ink on topbar/input surface"),
    ("--f-hi", "--c", 4.5, "Studio headline ink on panel card"),
    ("--f", "--stage-bg", 4.5, "Studio 3D HUD foreground on stage backdrop"),
    ("--m", "--stage-bg", 4.5, "Studio 3D HUD muted text on stage backdrop"),
    ("--cy", "--stage-bg", 3.0, "Studio 3D accent beacon on stage backdrop"),
    ("--ok", "--stage-bg", 3.0, "Studio 3D ok status on stage backdrop"),
    ("--wn", "--stage-bg", 3.0, "Studio 3D warning status on stage backdrop"),
    ("--cr", "--stage-bg", 3.0, "Studio 3D critical status on stage backdrop"),
)


def _srgb_channel(value: int) -> float:
    c = value / 255.0
    return c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4


def _contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    def _lum(code: str) -> float:
        raw = code.lstrip("#")
        assert len(raw) == 6, f"Expected #RRGGBB hex color, got {code!r}"
        r, g, b = int(raw[0:2], 16), int(raw[2:4], 16), int(raw[4:6], 16)
        return (
            0.2126 * _srgb_channel(r)
            + 0.7152 * _srgb_channel(g)
            + 0.0722 * _srgb_channel(b)
        )

    l1, l2 = _lum(fg_hex) + 0.05, _lum(bg_hex) + 0.05
    return l1 / l2 if l1 > l2 else l2 / l1


@pytest.mark.unit
def test_wcag_29_pair_dark_and_light_contrast_guard() -> None:
    """Mathematically verify all 29 (22 base + 7 v1.1) Dark and Light WCAG AA pairs."""
    assert len(WCAG_CONTRAST_PAIRS) == 22
    assert len(V11_WCAG_CONTRAST_PAIRS) == 7
    assert len(ALL_WCAG_CONTRAST_PAIRS) == 29
    assert set(DARK_THEME_TOKENS) == set(LIGHT_THEME_TOKENS)

    for tok in _V11_REQUIRED_TOKENS:
        assert tok in DARK_THEME_TOKENS, f"{tok} missing in DARK_THEME_TOKENS"
        assert tok in LIGHT_THEME_TOKENS, f"{tok} missing in LIGHT_THEME_TOKENS"

    css = build_deck_css()
    assert "[hidden]{display:none!important}" in css
    assert "@keyframes" not in css

    for theme_name, palette in (("dark", DARK_THEME_TOKENS), ("light", LIGHT_THEME_TOKENS)):
        failures: list[str] = []
        for fg_tok, bg_tok, floor, reason in ALL_WCAG_CONTRAST_PAIRS:
            assert fg_tok in palette, f"{fg_tok} missing in {theme_name}"
            assert bg_tok in palette, f"{bg_tok} missing in {theme_name}"
            ratio = _contrast_ratio(palette[fg_tok], palette[bg_tok])
            if ratio < floor:
                failures.append(
                    f"{theme_name} {reason}: {fg_tok}({palette[fg_tok]}) on "
                    f"{bg_tok}({palette[bg_tok]}) = {ratio:.2f}:1 < {floor}:1"
                )
        assert not failures, "\n".join(failures)


@pytest.mark.unit
def test_studio3d_and_design_kit_wcag_contrast_pairs() -> None:
    """Verify Studio 3D HUD & design-kit --f-hi contrast pairs across dark and light themes."""
    assert DARK_THEME_TOKENS["--f-hi"] == "#f8fafc"
    assert LIGHT_THEME_TOKENS["--f-hi"] == "#0f172a"
    for theme_name, palette in (("dark", DARK_THEME_TOKENS), ("light", LIGHT_THEME_TOKENS)):
        failures: list[str] = []
        for fg_tok, bg_tok, floor, reason in STUDIO3D_WCAG_CONTRAST_PAIRS:
            ratio = _contrast_ratio(palette[fg_tok], palette[bg_tok])
            if ratio < floor:
                failures.append(
                    f"{theme_name} {reason}: {fg_tok}({palette[fg_tok]}) on "
                    f"{bg_tok}({palette[bg_tok]}) = {ratio:.2f}:1 < {floor}:1"
                )
        assert not failures, "\n".join(failures)
