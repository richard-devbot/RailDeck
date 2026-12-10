"""Unified Raildeck v1.1 multi-page chrome: 236px left rail, 58px frosted topbar, Cmd+K."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote

from raildeck.surfaces.hub.ui.os_drawer import render_os_drawer, render_os_topbar_pills
from raildeck.surfaces.hub.ui.tokens import build_deck_css, build_deck_js
from raildeck.surfaces.hub.ui.vdom import Child, Node, RawSvg, el, render, safe_json_for_script


@dataclass(frozen=True)
class NavItem:
    """One destination in the unified Raildeck Hub navigation rail."""

    key: str
    label: str
    href: str
    group: str
    shortcut: str = ""
    glyph: str = "•"


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem("studio3d", "Studio 3D", "/studio3d", "Spatial", "v", "◈"),
    NavItem("overview", "Overview", "/", "Workspace", "1", "▣"),
    NavItem("inbox", "Approvals & Alerts", "/inbox", "Workspace", "2", "⚑"),
    NavItem("agents", "Agents", "/agents", "Workspace", "3", "◎"),
    NavItem("workspace", "Workspace", "/workspace", "Workspace", "4", "▤"),
    NavItem("audit", "Evidence & Audit", "/audit", "Governance", "5", "⛨"),
    NavItem("spend", "Spend & Telemetry", "/spend", "Governance", "6", "◇"),
)
_NAV_GROUPS: tuple[str, ...] = ("Spatial", "Workspace", "Governance")
_ACTIVE_ALIASES: dict[str, str] = {
    "/decisions": "/inbox",
    "/security": "/audit",
    "/ops": "/spend",
    "/arena": "/agents",
    "/pip": "/agents",
    "/timeline": "/workspace",
}
_CMDK_EXTRA_VIEWS: tuple[tuple[str, str, str, str], ...] = (
    ("Time-Travel", "/timeline", "Workspace", "↺"),
    ("Arena", "/arena", "Agents", "⚡"),
    ("Live PiP", "/pip", "Agents", "◫"),
)


@dataclass(frozen=True)
class ChromeConfig:
    """Shared render configuration for all Raildeck Hub v1.1 multi-page views."""

    active_path: str
    title: str
    run_id: str = ""
    runs: tuple[Mapping[str, Any], ...] = ()
    connected: bool = True
    autonomy_level: str = "supervised_writes"
    revision: int = 0
    has_studio3d: bool = False
    csrf_hint: str = ""
    pending_gates: int = 0
    open_decisions: int = 0
    drift_count: int = 0
    extra_scripts: tuple[str, ...] = ()
    extra_css: str = ""
    inline_boot_json: Mapping[str, Any] | None = None
    include_deck_js: bool = False
    include_approver_modal: bool = True
    wide_main: bool = False
    os_summary: Mapping[str, Any] | None = None
    approvals: tuple[Mapping[str, Any], ...] = ()
    attestations: tuple[Mapping[str, Any], ...] = ()
    include_os_drawer: bool = True


def _with_run_query(href: str, run_id: str) -> str:
    return href if not run_id or run_id == "none" else f"{href}?run_id={quote(run_id, safe='')}"


def get_nav_links(has_studio3d: bool = True, run_id: str = "") -> list[dict[str, str]]:
    """Return canonical navigation link dicts (also reusable by Studio 3D shell)."""
    return [
        {
            "key": i.key, "label": i.label, "href": _with_run_query(i.href, run_id),
            "path": i.href, "group": i.group, "shortcut": i.shortcut, "glyph": i.glyph,
        }
        for i in NAV_ITEMS
        if has_studio3d or i.key != "studio3d"
    ]


def chrome_config_from_projection(
    active_path: str,
    title: str,
    projection: Mapping[str, Any],
    *,
    extra: Mapping[str, Any] | None = None,
) -> ChromeConfig:
    """Build a `ChromeConfig` from a live `projection` dict plus optional page extras."""
    opts = extra if isinstance(extra, Mapping) else {}
    pending = projection.get("pending_approvals")
    pending_n = len(pending) if isinstance(pending, (list, tuple)) else 0
    raw_runs = opts.get("runs")
    runs_t = (
        tuple(r for r in raw_runs if isinstance(r, Mapping))
        if isinstance(raw_runs, Sequence) and not isinstance(raw_runs, (str, bytes))
        else ()
    )
    raw_sc = opts.get("extra_scripts")
    scripts = (
        tuple(str(s) for s in raw_sc if s)
        if isinstance(raw_sc, Sequence) and not isinstance(raw_sc, (str, bytes))
        else ()
    )
    boot = opts.get("inline_boot_json")
    open_dor = projection.get("open_decisions_count", projection.get("open_decisions", 0))
    raw_os = opts.get("os_summary") or projection.get("os_summary")
    os_sum = raw_os if isinstance(raw_os, Mapping) else None
    raw_apps, raw_atts = opts.get("approvals"), opts.get("attestations")
    apps_t = tuple(a for a in raw_apps if isinstance(a, Mapping)) if isinstance(raw_apps, Sequence) and not isinstance(raw_apps, (str, bytes)) else ()  # noqa: E501
    atts_t = tuple(a for a in raw_atts if isinstance(a, Mapping)) if isinstance(raw_atts, Sequence) and not isinstance(raw_atts, (str, bytes)) else ()  # noqa: E501
    return ChromeConfig(
        active_path=active_path, title=title, run_id=str(projection.get("run_id") or ""),
        runs=runs_t, connected=bool(projection.get("connected", True)),
        autonomy_level=str(projection.get("autonomy_level") or "supervised_writes"),
        revision=int(projection.get("revision", 0) or 0),
        has_studio3d=bool(opts.get("has_studio3d", False)),
        csrf_hint=str(opts.get("csrf_hint") or ""), pending_gates=pending_n,
        open_decisions=int(open_dor or 0), drift_count=int(projection.get("drift_count", 0) or 0),
        extra_scripts=scripts, extra_css=str(opts.get("extra_css") or ""),
        inline_boot_json=boot if isinstance(boot, Mapping) else None,
        include_deck_js=bool(opts.get("include_deck_js", False)),
        include_approver_modal=bool(opts.get("include_approver_modal", True)),
        wide_main=bool(opts.get("wide_main", False)), os_summary=os_sum,
        approvals=apps_t, attestations=atts_t,
        include_os_drawer=bool(opts.get("include_os_drawer", True)),
    )


def _nav_badge(item: NavItem, config: ChromeConfig) -> Node | None:
    if item.key == "inbox" and (config.pending_gates + config.open_decisions) > 0:
        cnt = str(config.pending_gates + config.open_decisions)
        return el("span", {"class_": "pill pill-warn t-xs"}, cnt)
    if item.key == "audit" and config.drift_count > 0:
        return el("span", {"class_": "pill pill-critical t-xs"}, str(config.drift_count))
    return el("kbd", None, item.shortcut) if item.shortcut else None


def _render_nav_entry(item: NavItem, config: ChromeConfig) -> Node:
    canonical_active = _ACTIVE_ALIASES.get(config.active_path, config.active_path)
    active = canonical_active == item.href
    cls = "rdk-nav-item active" if active else "rdk-nav-item"
    if item.key == "studio3d" and not config.has_studio3d:
        span_a = {
            "id": "studio3d-status", "class_": "rdk-nav-item muted",
            "data-studio3d": "unavailable", "aria-disabled": "true",
        }
        off = el("span", {"class_": "t-xs"}, "off")
        return el("span", span_a, el("span", None, "◈ 2D Core"), off)
    attrs: dict[str, Any] = {"href": item.href, "class_": cls, "data-nav-key": item.key}
    if active:
        attrs["aria-current"] = "page"
    if item.key == "studio3d":
        attrs["data-studio3d"] = "available"
    return el("a", attrs, el("span", None, f"{item.glyph} {item.label}"), _nav_badge(item, config))


def render_nav_rail(config: ChromeConfig) -> Node:
    """Render the unified 236px left navigation rail (zero raw SVG before semantic mirror)."""
    groups = [
        el(
            "div", {"class_": "rdk-nav-group"},
            el("div", {"class_": "rdk-nav-label"}, g),
            *(_render_nav_entry(i, config) for i in NAV_ITEMS if i.group == g),
        )
        for g in _NAV_GROUPS
    ]
    brand = el(
        "div", {"class_": "rdk-rail-brand"},
        el("strong", {"class_": "t-md"}, "Raildeck"),
        el("span", {"class_": "muted mono t-xs"}, "Hub"),
    )
    footer = el(
        "div", {"class_": "muted t-xs", "style": "margin-top:auto;padding:8px"},
        "Press ", el("kbd", None, "⌘K"), " · ", el("kbd", None, "1–6"),
        " · ", el("kbd", None, "t"),
    )
    return el("nav", {"class_": "rdk-rail", "aria-label": "Views"}, brand, *groups, footer)


def _run_selector(runs: tuple[Mapping[str, Any], ...], active_run_id: str) -> Node:
    seen: list[str] = []
    options: list[Node] = []
    for run in runs:
        rid = str(run.get("run_id") or "")
        if rid and rid not in seen:
            seen.append(rid)
            options.append(el("option", {"value": rid, "selected": rid == active_run_id}, rid))
    if active_run_id and active_run_id != "none" and active_run_id not in seen:
        options.insert(0, el("option", {"value": active_run_id, "selected": True}, active_run_id))
    if not options:
        options.append(el("option", {"value": ""}, "No run"))
    return el("select", {"id": "run-selector", "aria-label": "Run"}, *options)


def _view_mode_switch(config: ChromeConfig) -> Node:
    in_3d = config.active_path == "/studio3d"
    if config.has_studio3d:
        a_3d = {
            "id": "studio3d-toggle", "href": "/studio3d",
            "class_": "active" if in_3d else "", "data-studio3d": "available",
        }
        btn_3d: Node = el("a", a_3d, "3D")
    else:
        s_3d = {"class_": "muted", "data-studio3d": "unavailable", "aria-disabled": "true"}
        btn_3d = el("span", s_3d, "3D")
    btn_2d = el("a", {"href": "/", "class_": "" if in_3d else "active"}, "2D")
    seg_a = {"class_": "rdk-seg", "role": "group", "aria-label": "Studio View"}
    return el("div", seg_a, btn_3d, btn_2d)


def _default_os_summary(config: ChromeConfig) -> dict[str, Any]:
    has_run = bool(config.run_id and config.run_id != "none")
    return {
        "run_id": config.run_id if has_run else None,
        "needs_decision": {"total_count": config.pending_gates + config.open_decisions},
        "guardrails": {
            "armed_count": 4 if has_run else 0, "drift_findings_count": config.drift_count,
            "breaker_tripped": False, "sod_clean": True,
        },
    }


def render_topbar(config: ChromeConfig) -> Node:
    """Render the unified 58px frosted `--veil` topbar across all Raildeck Hub pages."""
    status_cls = "pill pill-ok" if config.connected else "pill pill-critical"
    status_txt = "Connected" if config.connected else "Disconnected — Frozen"
    left = el(
        "div", {"class_": "rdk-topbar-l"},
        el("h1", {"class_": "t-md"}, config.title), _view_mode_switch(config),
    )
    os_sum = config.os_summary if config.os_summary is not None else _default_os_summary(config)
    cmdk_a = {"type": "button", "id": "cmdk-trigger", "class_": "btn btn-ghost"}
    cmdk_btn = el("button", cmdk_a, "Search ", el("kbd", None, "⌘K"))
    t_attrs = {
        "type": "button", "id": "theme-toggle", "class_": "btn btn-ghost",
        "data-theme-toggle": "true", "aria-pressed": "false",
    }
    u_attrs = {"type": "button", "id": "unlock-approver-btn", "class_": "btn"}
    right = el(
        "div", {"class_": "rdk-topbar-r"},
        _run_selector(config.runs, config.run_id),
        el("span", {"id": "connection-status", "class_": status_cls}, status_txt),
        el("span", {"id": "header-autonomy", "class_": "pill pill-tier"}, config.autonomy_level),
        RawSvg(render_os_topbar_pills(os_sum)),
        cmdk_btn, el("button", t_attrs, "Light"), el("button", u_attrs, "Unlock Approver"),
    )
    return el("header", {"class_": "rdk-topbar deck-header"}, left, right)


def render_approver_modal() -> Node:
    """Render the shared zero-prompt Tier-2 Approver unlock modal (sessionStorage only)."""
    ok_b = el("button", {"type": "submit", "class_": "btn btn-ok"}, "Unlock 30m")
    no_a = {"type": "button", "id": "close-approver-btn", "class_": "btn btn-ghost"}
    btns = el("div", {"class_": "action-row"}, ok_b, el("button", no_a, "Cancel"))
    pid_a = {
        "id": "approver-principal-id", "name": "principal_id",
        "type": "text", "required": True,
    }
    sec_a = {"id": "approver-secret", "name": "secret", "type": "password", "required": True}
    form = el(
        "form", {"id": "approver-unlock-form"},
        el("label", {"for": "approver-principal-id"}, "Principal ID"), el("input", pid_a),
        el("label", {"for": "approver-secret"}, "Passphrase"), el("input", sec_a), btns,
    )
    return el(
        "dialog", {"id": "approver-modal", "data-ui-state": "closed"},
        el("h3", None, "Unlock Approver (30m)"),
        el("p", {"class_": "muted"}, "Stored in sessionStorage only."),
        form, el("p", {"id": "approver-status", "class_": "muted", "aria-live": "polite"}),
    )


def _cmdk_option(label: str, hint: Node, attrs: Mapping[str, Any]) -> Node:
    base = {"class_": "rdk-cmdk-opt", "role": "option", "data-cmdk-item": "true", **attrs}
    tag = "a" if "href" in attrs else "div"
    return el(tag, base, el("span", None, label), hint)


def render_command_palette(config: ChromeConfig) -> Node:
    """Render the Cmd+K Command Palette dialog wired by `/static/ui-behaviors.js`."""
    items: list[Node] = []
    for i in NAV_ITEMS:
        if i.key == "studio3d" and not config.has_studio3d:
            continue
        hint = el("kbd", None, i.shortcut) if i.shortcut else el("span", {"class_": "t-xs"}, i.href)
        opt_a = {
            "href": i.href, "data-cmdk-href": i.href,
            "data-cmdk-search": f"{i.label} {i.href} {i.group}",
        }
        items.append(_cmdk_option(f"{i.glyph} {i.label}", hint, opt_a))
    for label, href, group, glyph in _CMDK_EXTRA_VIEWS:
        opt_a = {
            "href": href, "data-cmdk-href": href,
            "data-cmdk-search": f"{label} {href} {group}",
        }
        items.append(_cmdk_option(f"{glyph} {label}", el("span", {"class_": "t-xs"}, group), opt_a))
    t_attr = {"data-cmdk-action": "theme", "data-cmdk-search": "toggle dark light theme"}
    u_attr = {"data-cmdk-action": "unlock", "data-cmdk-search": "unlock approver session"}
    items.append(_cmdk_option("◐ Toggle Dark / Light Theme", el("kbd", None, "t"), t_attr))
    t2 = el("span", {"class_": "t-xs"}, "Tier 2")
    items.append(_cmdk_option("⚿ Unlock Approver Session", t2, u_attr))
    dlg_a = {
        "id": "rdk-cmdk-dialog", "class_": "rdk-cmdk",
        "aria-label": "Command Palette", "data-ui-state": "closed",
    }
    in_a = {
        "id": "rdk-cmdk-input", "class_": "rdk-cmdk-in", "type": "search",
        "placeholder": "Jump to view, run, or action...", "autocomplete": "off",
    }
    lst_a = {"id": "rdk-cmdk-list", "class_": "rdk-cmdk-list", "role": "listbox"}
    return el("dialog", dlg_a, el("input", in_a), el("div", lst_a, *items))


def render_chrome_page(config: ChromeConfig, *main_children: Child) -> str:
    """Render a full Raildeck HTML document wrapped in the unified rail + topbar chrome."""
    css = build_deck_css() + (f"\n{config.extra_css}" if config.extra_css else "")
    head = el(
        "head", None,
        el("meta", {"charset": "utf-8"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("meta", {"name": "rdk-csrf-hint", "content": config.csrf_hint}),
        el("link", {"rel": "alternate", "href": "/decisions"}),
        el("link", {"rel": "alternate", "href": "/security"}),
        el("link", {"rel": "alternate", "href": "/ops"}),
        el("title", None, f"{config.title} — Raildeck"),
        el("style", None, RawSvg(css)),
    )
    frz_a = {"class_": "freeze-banner", "role": "alert"}
    freeze = el("div", frz_a, "Connection lost — Studio frozen.")
    main_cls = "deck-main rdk-main-wide" if config.wide_main else "deck-main"
    main_col = el(
        "div", {"class_": "rdk-main-col"}, render_topbar(config),
        el("main", {"class_": main_cls}, freeze, *main_children),
    )
    tail: list[Child] = [el("div", {"class_": "rdk-shell"}, render_nav_rail(config), main_col)]
    if config.include_os_drawer:
        os_sum = config.os_summary if config.os_summary is not None else _default_os_summary(config)
        drawer_html = render_os_drawer(
            os_sum,
            approvals=[dict(a) for a in config.approvals],
            attestations=[dict(a) for a in config.attestations],
            csrf_hint=config.csrf_hint,
        )
        tail.append(RawSvg(drawer_html))
    if config.include_approver_modal:
        tail.append(render_approver_modal())
    tail.append(render_command_palette(config))
    if config.inline_boot_json is not None:
        boot = safe_json_for_script(config.inline_boot_json)
        b_a = {"id": "rdk-boot-state", "type": "application/json"}
        tail.append(el("script", b_a, RawSvg(boot)))
    if config.include_deck_js:
        tail.append(el("script", None, RawSvg(build_deck_js())))
    tail.append(el("script", {"type": "module", "src": "/static/ui-behaviors.js"}))
    tail.append(el("script", {"type": "module", "src": "/static/os-drawer.js"}))
    tail.extend(el("script", {"type": "module", "src": src}) for src in config.extra_scripts)
    body_a = {
        "id": "raildeck-app", "data-run-id": config.run_id, "data-revision": str(config.revision),
        "data-csrf-hint": config.csrf_hint, "data-active-path": config.active_path,
        "data-connection": "connected" if config.connected else "disconnected",
        "data-frozen": "false" if config.connected else "true",
    }
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, el("body", body_a, *tail))
    return "<!doctype html>\n" + render(doc)


__all__ = [
    "NAV_ITEMS",
    "ChromeConfig",
    "NavItem",
    "chrome_config_from_projection",
    "get_nav_links",
    "render_approver_modal",
    "render_chrome_page",
    "render_command_palette",
    "render_nav_rail",
    "render_topbar",
]
