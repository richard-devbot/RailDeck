"""WCAG-AA dual-theme palette tokens (22 base + 7 v1.1 = 29 pairs), calm CSS, bootstrap JS."""

from __future__ import annotations

from pathlib import Path

_STATIC_DIR = Path(__file__).resolve().parent.parent / "static"

DARK_THEME_TOKENS: dict[str, str] = {
    "--bg": "#090d14",
    "--s": "#0e141f",
    "--c": "#121926",
    "--c2": "#0b111c",
    "--s2": "#162032",
    "--b": "#1f2b3d",
    "--bh": "#476085",
    "--f": "#e8eef7",
    "--f2": "#cbd5e1",
    "--m": "#94a6be",
    "--ok": "#34d399",
    "--ok-bg": "#06241b",
    "--cy": "#38bdf8",
    "--cy-bg": "#082032",
    "--wn": "#fbbf24",
    "--wn-bg": "#271c06",
    "--hi": "#fb923c",
    "--hi-bg": "#2a1408",
    "--cr": "#f87171",
    "--cr-bg": "#2c0f14",
    "--on-ok": "#042417",
    "--chart": "#60a5fa",
    # v1.1 Chrome, diff, and semantic accent tokens
    "--nav": "#0b1019",
    "--hover": "#19253a",
    "--veil": "rgba(14,20,31,.84)",
    "--stage-bg": "#0a101b",
    "--diff-add": "#092a1e",
    "--diff-del": "#311017",
    "--accent-bd": "#1b496b",
    "--ok-bd": "#125841",
    "--warn-bd": "#6b4b0c",
    "--danger-bd": "#73232c",
    "--purple": "#c084fc",
    "--teal": "#2dd4bf",
}

LIGHT_THEME_TOKENS: dict[str, str] = {
    "--bg": "#f4f7fb",
    "--s": "#ffffff",
    "--c": "#ffffff",
    "--c2": "#f1f5f9",
    "--s2": "#e6edf6",
    "--b": "#cbd5e1",
    "--bh": "#64748b",
    "--f": "#0f172a",
    "--f2": "#1e293b",
    "--m": "#475569",
    "--ok": "#047857",
    "--ok-bg": "#ecfdf5",
    "--cy": "#0369a1",
    "--cy-bg": "#eff6ff",
    "--wn": "#92400e",
    "--wn-bg": "#fffbeb",
    "--hi": "#9a3412",
    "--hi-bg": "#fff7ed",
    "--cr": "#b91c1c",
    "--cr-bg": "#fef2f2",
    "--on-ok": "#ffffff",
    "--chart": "#2563eb",
    # v1.1 Chrome, diff, and semantic accent tokens
    "--nav": "#eef2f7",
    "--hover": "#e2e8f0",
    "--veil": "rgba(255,255,255,.86)",
    "--stage-bg": "#e8eef5",
    "--diff-add": "#dcfce7",
    "--diff-del": "#fee2e2",
    "--accent-bd": "#93c5fd",
    "--ok-bd": "#6ee7b7",
    "--warn-bd": "#fcd34d",
    "--danger-bd": "#fca5a5",
    "--purple": "#7e22ce",
    "--teal": "#0f766e",
}

# 22 load-bearing foreground/background pairs enforced mathematically in CI.
# 4.5 = WCAG 1.4.3 AA normal text; 3.0 = WCAG 1.4.11 non-text UI / large text.
WCAG_CONTRAST_PAIRS: tuple[tuple[str, str, float, str], ...] = (
    ("--f", "--bg", 4.5, "primary text on page background"),
    ("--f", "--s", 4.5, "primary text on header/input surface"),
    ("--f", "--c", 4.5, "primary text on panel card"),
    ("--f", "--c2", 4.5, "primary text on soft fill"),
    ("--f", "--s2", 4.5, "primary text on raised surface"),
    ("--f2", "--c", 4.5, "secondary text on panel card"),
    ("--f2", "--s2", 4.5, "secondary text on raised surface"),
    ("--m", "--bg", 4.5, "muted text on page background"),
    ("--m", "--c", 4.5, "muted text on panel card"),
    ("--m", "--c2", 4.5, "muted text on soft fill"),
    ("--m", "--s2", 4.5, "muted text on raised surface"),
    ("--ok", "--ok-bg", 4.5, "ok status text on ok tint"),
    ("--cy", "--cy-bg", 4.5, "info/accent text on cyan tint"),
    ("--wn", "--wn-bg", 4.5, "warning text on amber tint"),
    ("--hi", "--hi-bg", 4.5, "high-severity text on orange tint"),
    ("--cr", "--cr-bg", 4.5, "critical text on red tint"),
    ("--ok", "--c", 3.0, "ok beacon/stroke on panel"),
    ("--cy", "--c", 3.0, "accent/focus ring on panel"),
    ("--wn", "--c", 3.0, "warning stroke/lock on panel"),
    ("--cr", "--c", 3.0, "critical stroke/lock on panel"),
    ("--chart", "--c", 3.0, "live feed density bars on panel"),
    ("--on-ok", "--ok", 4.5, "primary action label on ok fill"),
)

# 7 additive v1.1 pairs verified alongside WCAG_CONTRAST_PAIRS (29 total).
V11_WCAG_CONTRAST_PAIRS: tuple[tuple[str, str, float, str], ...] = (
    ("--f", "--nav", 4.5, "primary text on left navigation rail"),
    ("--m", "--nav", 4.5, "muted text on left navigation rail"),
    ("--f", "--hover", 4.5, "primary text on hover row"),
    ("--ok", "--diff-add", 4.5, "added diff text on diff-add tint"),
    ("--cr", "--diff-del", 4.5, "removed diff text on diff-del tint"),
    ("--purple", "--c", 4.5, "purple semantic accent on panel card"),
    ("--teal", "--c", 4.5, "teal semantic accent on panel card"),
)

ALL_WCAG_CONTRAST_PAIRS: tuple[tuple[str, str, float, str], ...] = (
    WCAG_CONTRAST_PAIRS + V11_WCAG_CONTRAST_PAIRS
)


def _vars_css(tokens: dict[str, str]) -> str:
    return "".join(f"{k}:{v};" for k, v in tokens.items())


def _chrome_css() -> str:
    return "".join(
        (
            ".rdk-shell{display:grid;grid-template-columns:236px minmax(0,1fr);min-height:100vh}",
            ".rdk-rail{background:var(--nav);border-right:1px solid var(--b);padding:12px 10px;",
            "display:flex;flex-direction:column;gap:12px;position:sticky;top:0;height:100vh;",
            "overflow-y:auto}.rdk-rail-brand{display:flex;align-items:center;",
            "justify-content:space-between;padding:4px 8px 10px;border-bottom:1px solid var(--b)}",
            ".rdk-nav-group{display:grid;gap:2px}.rdk-nav-label{color:var(--m);",
            "font:600 11px var(--font-mono);text-transform:uppercase;letter-spacing:.06em;",
            "padding:4px 8px}.rdk-nav-item{display:flex;align-items:center;",
            "justify-content:space-between;gap:8px;padding:6px 8px;border-radius:7px;",
            "color:var(--f2);font-size:13px;font-weight:500;border:1px solid transparent}",
            ".rdk-nav-item:hover{background:var(--hover);color:var(--f)}.rdk-nav-item.active,",
            ".rdk-nav-item[aria-current=page]{background:var(--s2);color:var(--f);",
            "border-color:var(--accent-bd)}.rdk-main-col{min-width:0;display:flex;",
            "flex-direction:column}.rdk-topbar{position:sticky;top:0;z-index:12;min-height:58px;",
            "padding:8px 16px;background:var(--veil);backdrop-filter:blur(10px);",
            "-webkit-backdrop-filter:blur(10px);border-bottom:1px solid var(--b)}.rdk-seg{gap:0;",
            "border:1px solid var(--b);border-radius:7px;overflow:hidden;background:var(--c2)}",
            ".rdk-seg a,.rdk-seg span{padding:4px 9px;font:600 11.5px var(--font-mono);",
            "color:var(--m)}.rdk-seg .active{background:var(--cy-bg);color:var(--cy)}",
            ".rdk-kpi-grid{grid-template-columns:repeat(auto-fit,minmax(170px,1fr))}",
            ".rdk-kpi-card{background:var(--c);border:1px solid var(--b);border-radius:8px;",
            "padding:10px 12px;display:grid;gap:4px}.rdk-subbar{display:flex;align-items:center;",
            "justify-content:space-between;gap:8px;flex-wrap:wrap}.rdk-sublinks{display:flex;",
            "align-items:center;gap:6px;flex-wrap:wrap}.rdk-sublink{display:inline-flex;",
            "align-items:center;gap:4px;padding:3px 9px;border-radius:6px;font-size:12px;",
            "font-weight:500;color:var(--m);border:1px solid var(--b);background:var(--c2)}",
            ".rdk-sublink:hover{color:var(--f);background:var(--hover)}.sdot{display:inline-flex;",
            "align-items:center;gap:6px;font-size:12px;font-weight:500;color:var(--f2)}",
            ".sdot-b{width:6px;height:6px;border-radius:50%;flex-shrink:0}.t-num{",
            "font-variant-numeric:tabular-nums}.rdk-cmdk{width:min(560px,92vw);padding:0;",
            "overflow:hidden}.rdk-cmdk::backdrop,dialog::backdrop{background:rgba(4,8,15,.62)}",
            ".rdk-cmdk-in{width:100%;border:0;border-bottom:1px solid var(--b);border-radius:0;",
            "padding:12px 14px;background:var(--s);color:var(--f);font-size:14px}.rdk-cmdk-list{",
            "max-height:320px;overflow-y:auto;padding:6px;display:grid;gap:2px}.rdk-cmdk-opt{",
            "display:flex;justify-content:space-between;align-items:center;padding:8px 10px;",
            "border-radius:6px;cursor:pointer;color:var(--f);font-size:13px}.rdk-cmdk-opt:hover,",
            ".rdk-cmdk-opt[data-ui-state=highlighted]{background:var(--hover)}",
            ".rdk-os-pills{gap:6px}.rdk-os-drawer{position:fixed;top:58px;right:0;bottom:0;",
            "width:min(420px,96vw);z-index:30;background:var(--veil);backdrop-filter:blur(12px);",
            "-webkit-backdrop-filter:blur(12px);border-left:1px solid var(--b);padding:12px;",
            "overflow-y:auto;display:grid;gap:10px;align-content:start;box-shadow:-8px 0 24px ",
            "rgba(0,0,0,.28)}.rdk-os-drawer-head{padding-bottom:6px;border-bottom:1px solid ",
            "var(--b)}.rdk-plots-layout{display:grid;gap:12px}.rdk-plots-two{display:grid;gap:12px;",
            "grid-template-columns:1fr 1fr}.rdk-plot-card{padding:10px 12px}.rdk-plot-svg{",
            "width:100%;height:auto}.rail-stage-node,.gate-milestone{cursor:pointer}",
            ".rs-r{fill:var(--c);stroke-width:1.8}.rs-n{fill:var(--f);font:9px var(--font-mono);",
            "text-anchor:middle}.rs-l{fill:var(--m);font-size:8.5px;text-anchor:middle}",
            ".pl-g{stroke:var(--b);stroke-dasharray:2 4;vector-effect:non-scaling-stroke}",
            ".pl-t{fill:var(--m);font:9.5px var(--font-mono);text-anchor:end}",
            ".rdk-quick-studio{display:flex;flex-wrap:wrap;align-items:center;",
            "justify-content:space-between;gap:10px;padding:12px 14px}",
            "@media(max-width:960px){.workspace-grid,.sub-grid,.rdk-plots-two,.rdk-shell{",
            "grid-template-columns:1fr}.rdk-rail{position:static;height:auto;border-right:0;",
            "border-bottom:1px solid var(--b)}}",
        )
    )


def _studio_components_css() -> str:
    return "".join(
        (
            ".panel,form,article,.gate-item,.run-item,.pill,input,select,.btn,kbd,dialog,",
            ".freeze-banner,.human-gate-chip,.rdk-sandbox-frame{border:1px solid var(--b);",
            "border-radius:8px}.panel,form,article,.gate-item,.run-item{padding:9px}form,article,",
            ".gate-item,.run-item,.pill,.ws-tab.active,[aria-selected=true],.btn,.human-gate-chip{",
            "background:var(--c2)}.panel,dialog{background:var(--c)}[role=tablist]{",
            "padding-bottom:6px}[role=tabpanel] .panel{border:0;padding:0}.pill{",
            "border-radius:99px;cursor:default}.pill-ok,.sev-none,.btn-ok{border-color:var(--ok-bd);",
            "color:var(--ok);background:var(--ok-bg)}.pill-warn,.sev-medium,.btn-warn{",
            "border-color:var(--warn-bd);color:var(--wn);background:var(--wn-bg)}.sev-high{",
            "border-color:var(--hi);color:var(--hi);background:var(--hi-bg)}.pill-critical,",
            ".sev-critical,.btn-danger{border-color:var(--danger-bd);color:var(--cr);",
            "background:var(--cr-bg)}.pill-tier,.sev-low,.btn,dialog{border-color:var(--accent-bd)}",
            ".pill-tier,.sev-low{color:var(--cy);background:var(--cy-bg)}.pill-purple{",
            "border-color:var(--purple);color:var(--purple);background:var(--c2)}.pill-teal{",
            "border-color:var(--teal);color:var(--teal);background:var(--c2)}table{width:100%;",
            "border-collapse:collapse;font-size:12.5px}th,td{padding:6px;text-align:left}",
            "tr:hover td{background:var(--hover)}svg{display:block;max-width:100%;height:auto}",
            ".studio-room{cursor:pointer}.r-bg{fill:var(--c);stroke-width:1.4;",
            "transition:stroke .2s}.mz-bg{fill:var(--s2);stroke:var(--b);stroke-width:1}",
            ".mz-t{fill:var(--f2);",
            "font:700 9.5px var(--font-sans)}.studio-room text{fill:var(--f);font-size:9.5px}",
            ".desk-t{font-weight:700}.desk-p,.desk-sub,.desk-att{fill:var(--m);font-size:8.5px}",
            ".human-gate-chip{display:inline-flex;align-items:center;gap:5px;padding:3px 7px;",
            "min-height:26px;font-size:11.5px}.gate-lock-glyph svg{width:20px;height:20px}",
            ".gate-shackle,.gate-body,.gate-check,.gate-cross,.gate-bar{fill:none;stroke-width:2;",
            "stroke-linecap:round;transition:transform .2s,stroke-dashoffset .2s,opacity .2s}",
            ".gate-body{fill:var(--c)}.gate-locked{color:var(--m);--gl:var(--m)}.gate-pending{",
            "color:var(--wn);--gl:var(--wn)}.gate-unlocked{color:var(--ok);--gl:var(--ok)}",
            ".gate-rejected{color:var(--cr);--gl:var(--cr)}.gate-lock-glyph path,",
            ".gate-lock-glyph rect{stroke:var(--gl,var(--wn))}.gate-unlocked .gate-shackle{",
            "transform:translate(2px,-2px) rotate(-18deg)}.gate-check,.gate-cross,.gate-bar{",
            "opacity:0}.gate-unlocked .gate-check,.gate-rejected .gate-cross,.gate-pending ",
            ".gate-bar,.gate-locked .gate-bar{opacity:1}.density-strip{display:flex;",
            "align-items:flex-end;gap:3px;min-height:36px;padding:4px 0}.density-bucket{",
            "display:inline-flex;align-items:flex-end;justify-content:center;min-width:24px;",
            "min-height:24px;height:32px;padding:2px;border:1px solid var(--b);border-radius:4px;",
            "background:var(--c2);cursor:pointer}.density-bucket[aria-pressed=true]{",
            "border-color:var(--cy);background:var(--cy-bg)}.density-fill{display:block;",
            "width:100%;background:var(--chart);border-radius:2px;transition:height .2s}",
            ".density-gap{display:inline-block;min-width:10px;height:4px;background:var(--b);",
            "border-radius:2px}ul{list-style:none;margin:4px 0 0;padding:0}.dot{width:9px;",
            "height:9px;border-radius:50%}dl{display:grid;grid-template-columns:auto 1fr;",
            "gap:4px 9px;margin:6px 0 0;font-size:12px}dd{margin:0}input,select{min-height:28px;",
            "padding:4px 7px;background:var(--s);color:var(--f)}.btn{color:var(--f)}kbd{",
            "font:11px var(--font-mono);padding:1px 4px}.frozen,[data-frozen=true] svg{",
            "filter:grayscale(1);opacity:.55}.freeze-banner{display:none;padding:8px 12px;",
            "border-color:var(--cr);color:var(--cr);background:var(--cr-bg)}[data-frozen=true] ",
            ".freeze-banner{display:block}dialog{color:var(--f);padding:14px}.rdk-sandbox-frame{",
            "width:100%;background:var(--c2)}.diff-add{background:var(--diff-add);color:var(--ok)}",
            ".diff-del{background:var(--diff-del);color:var(--cr)}",
        )
    )


def build_deck_css() -> str:
    """Compile calm dark-first + light WCAG-AA CSS (transitions only, zero @keyframes)."""
    base = "".join(
        (
            f":root{{color-scheme:dark;{_vars_css(DARK_THEME_TOKENS)}",
            "--font-sans:'Inter',system-ui,-apple-system,sans-serif;",
            "--font-mono:'JetBrains Mono',ui-monospace,SFMono-Regular,monospace}",
            f"html[data-theme='light']{{color-scheme:light;{_vars_css(LIGHT_THEME_TOKENS)}}}",
            "*{box-sizing:border-box}[hidden]{display:none!important}body{margin:0;",
            "background:var(--bg);color:var(--f);font:14px/1.45 var(--font-sans);",
            "-webkit-font-smoothing:antialiased}a{color:var(--cy);text-decoration:none}",
            ".mono{font:12px/1.45 var(--font-mono)}.t-xs{font-size:11px;line-height:1.35}",
            ".t-sm{font-size:12px;line-height:1.4}.t-base{font-size:14px;line-height:1.45}",
            ".t-md{font-size:15px;line-height:1.4;font-weight:600}.t-lg{font-size:18px;",
            "line-height:1.3;font-weight:600;letter-spacing:-.01em}.t-xl{font-size:22px;",
            "line-height:1.2;font-weight:700;letter-spacing:-.02em}.muted,th,dt,label,",
            ".kbd-bar{color:var(--m);font-size:12px}.truncate{max-width:170px;overflow:hidden;",
            "text-overflow:ellipsis;white-space:nowrap}header,.panel-head,.receipt-top,",
            ".brand,nav,.pill-row,.action-row,.radar-body,.gate-item,.run-item,.kbd-bar,",
            "[role=tablist],.legend-item,.gates-human-rail,.rdk-seg,.rdk-topbar-l,",
            ".rdk-topbar-r{display:flex;flex-wrap:wrap;gap:6px;align-items:center}header,",
            ".panel-head,.receipt-top,.rdk-topbar{justify-content:space-between}header{",
            "position:sticky;top:0;z-index:9;padding:8px 14px;background:var(--s)}header,",
            "[role=tablist],th,td{border-bottom:1px solid var(--b)}h1,h2,h3,h4{margin:0;",
            "font-size:14px}.ws-tab,[role=tab],.pill,.btn{display:inline-flex;",
            "align-items:center;min-height:26px;padding:3px 8px;font:600 12px var(--font-sans);",
            "cursor:pointer;transition:background .15s,border-color .15s,color .15s}",
            ".ws-tab,[role=tab],.btn-ghost{background:none}.ws-tab,[role=tab]{color:var(--m);",
            "border:1px solid #0000}.ws-tab.active,[aria-selected=true]{color:var(--f);",
            "border-color:var(--bh)}:focus-visible{outline:2px solid var(--cy);outline-offset:1px}",
            "main,.workspace-grid,.sub-grid,.workspace-main,aside,.steer-grid,.receipt-grid,ul,",
            "form,article,.ops-stack,.rdk-kpi-grid{display:grid;gap:10px}main{width:100%;",
            "max-width:1680px;margin:0 auto;padding:14px 18px}.rdk-main-wide{max-width:none}",
            ".workspace-grid{align-items:start;grid-template-columns:1.55fr 340px}",
            ".sub-grid{grid-template-columns:1fr 1fr}",
        )
    )
    return base + _chrome_css() + _studio_components_css()


def build_deck_js() -> str:
    """Return lean Command Deck bootstrap JS sourced from `/static/deck-boot.js`."""
    return (_STATIC_DIR / "deck-boot.js").read_text(encoding="utf-8")


__all__ = [
    "ALL_WCAG_CONTRAST_PAIRS",
    "DARK_THEME_TOKENS",
    "LIGHT_THEME_TOKENS",
    "V11_WCAG_CONTRAST_PAIRS",
    "WCAG_CONTRAST_PAIRS",
    "build_deck_css",
    "build_deck_js",
]
