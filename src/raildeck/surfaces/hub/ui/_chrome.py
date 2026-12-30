"""Unified Raildeck v1.1 multi-page chrome: 220px rail, 52px single-row topbar, Cmd+K."""

from __future__ import annotations

from collections.abc import Iterator, Mapping, Sequence
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, replace
from typing import Any
from urllib.parse import quote

from raildeck.surfaces.hub.ui._icons import render_icon
from raildeck.surfaces.hub.ui.os_drawer import render_os_drawer, render_os_topbar_pills
from raildeck.surfaces.hub.ui.tokens import build_deck_js, build_theme_vars_css
from raildeck.surfaces.hub.ui.vdom import Child, Node, RawSvg, el, render, safe_json_for_script

_PAGE_CHROME_CTX: ContextVar[Mapping[str, Any] | None] = ContextVar(
    "_PAGE_CHROME_CTX", default=None
)


@dataclass(frozen=True)
class NavItem:
    """One destination in the unified Raildeck Hub navigation rail."""

    key: str
    label: str
    href: str
    group: str
    shortcut: str = ""
    icon: str = "grid"


NAV_ITEMS: tuple[NavItem, ...] = (
    NavItem("studio3d", "Studio 3D", "/studio3d", "Spatial", "v", "cube"),
    NavItem("overview", "Overview", "/", "Workspace", "1", "grid"),
    NavItem("inbox", "Approvals & Alerts", "/inbox", "Workspace", "2", "bell"),
    NavItem("agents", "Agents", "/agents", "Workspace", "3", "cpu"),
    NavItem("workspace", "Workspace", "/workspace", "Workspace", "4", "folder"),
    NavItem("audit", "Evidence & Audit", "/audit", "Governance", "5", "shield-check"),
    NavItem("spend", "Spend & Telemetry", "/spend", "Governance", "6", "gauge"),
    NavItem("evals", "Evals & Experiments", "/evals", "Governance", "7", "flask"),
)
_NAV_GROUPS: tuple[str, ...] = ("Spatial", "Workspace", "Governance")
_ACTIVE_ALIASES: dict[str, str] = {
    "/decisions": "/inbox", "/security": "/audit", "/ops": "/spend",
    "/arena": "/agents", "/pip": "/agents", "/timeline": "/workspace",
}
_CMDK_EXTRA_VIEWS: tuple[tuple[str, str, str, str], ...] = (
    ("Time-Travel", "/timeline", "Workspace", "history"),
    ("Arena", "/arena", "Agents", "zap"),
    ("Live PiP", "/pip", "Agents", "pip"),
    ("Red Team & MCP Audit", "/audit?tab=sec-redteam", "Governance", "shield-check"),
    ("PR Guard & Client Matrix", "/audit?tab=sec-guard", "Governance", "shield-check"),
    ("Fail-Closed Sandbox Posture", "/audit?tab=sec-broker", "Governance", "shield"),
    ("OTel Multi-Signal & Watch", "/spend?tab=ops-notify", "Governance", "gauge"),
)
_AGENTS_FAMILY = (
    "Agents Views",
    (("cpu", "Fleet & Trace", "/agents"), ("zap", "Speculative Arena", "/arena"), ("pip", "Live PiP", "/pip")),  # noqa: E501
)
_SIBLING_FAMILIES: dict[str, tuple[str, tuple[tuple[str, str, str], ...]]] = {
    "/arena": _AGENTS_FAMILY,
    "/pip": _AGENTS_FAMILY,
    "/timeline": ("Workspace Views", (("folder", "Files & Diff", "/workspace"), ("history", "Time-Travel", "/timeline"))),  # noqa: E501
}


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


def _seq_maps(val: Any) -> tuple[Mapping[str, Any], ...]:
    if not isinstance(val, Sequence) or isinstance(val, (str, bytes)):
        return ()
    return tuple(item for item in val if isinstance(item, Mapping))


def _clean_page_title(title: str, run_id: str) -> str:
    return title.removesuffix(f" — {run_id}") if run_id and title.endswith(f" — {run_id}") else title  # noqa: E501


@contextmanager
def page_chrome_context(ctx: Mapping[str, Any] | None) -> Iterator[None]:
    """Bind request-scoped shared chrome context (`runs`, `os_summary`, badges) for SSR views."""
    tok = _PAGE_CHROME_CTX.set(ctx)
    try:
        yield
    finally:
        _PAGE_CHROME_CTX.reset(tok)


def _merge_request_context(config: ChromeConfig) -> ChromeConfig:
    ctx = _PAGE_CHROME_CTX.get()
    if not isinstance(ctx, Mapping):
        return config
    os_sum = ctx.get("os_summary")
    return replace(
        config, run_id=config.run_id or str(ctx.get("run_id") or ""),
        runs=config.runs or _seq_maps(ctx.get("runs")),
        os_summary=config.os_summary if config.os_summary is not None else (os_sum if isinstance(os_sum, Mapping) else None),  # noqa: E501
        pending_gates=config.pending_gates or int(ctx.get("pending_gates", 0) or 0),
        open_decisions=config.open_decisions or int(ctx.get("open_decisions", 0) or 0),
        drift_count=config.drift_count or int(ctx.get("drift_count", 0) or 0),
        has_studio3d=config.has_studio3d or bool(ctx.get("has_studio3d", False)),
    )


def _with_run_query(href: str, run_id: str) -> str:
    return href if (not run_id or run_id == "none") else f"{href}{'&' if '?' in href else '?'}run_id={quote(run_id, safe='')}"  # noqa: E501


def render_sibling_subbar(active_path: str, run_id: str = "") -> Node | None:
    """Render sibling return sub-navigation bar for secondary family views."""
    family = _SIBLING_FAMILIES.get(active_path)
    if family is None:
        return None
    label, items = family
    links = [
        el("a", {"href": _with_run_query(p, run_id),
                 "class_": "rdk-sublink active" if p == active_path else "rdk-sublink",
                 "aria-current": "page" if p == active_path else None}, render_icon(ico), text)
        for ico, text, p in items
    ]
    return el("div", {"class_": "rdk-subbar"}, el("span", {"class_": "muted t-xs"}, label),
              el("nav", {"class_": "rdk-sublinks", "aria-label": label}, *links))


def get_nav_links(has_studio3d: bool = True, run_id: str = "") -> list[dict[str, str]]:
    """Return canonical navigation link dicts (reusable by Studio 3D shell)."""
    return [
        {"key": i.key, "label": i.label, "href": _with_run_query(i.href, run_id), "path": i.href,
         "group": i.group, "shortcut": i.shortcut, "icon": i.icon, "glyph": i.icon}
        for i in NAV_ITEMS if has_studio3d or i.key != "studio3d"
    ]


def chrome_config_from_projection(
    active_path: str, title: str, projection: Mapping[str, Any], *,
    extra: Mapping[str, Any] | None = None,
) -> ChromeConfig:
    """Build a `ChromeConfig` from a live `projection` dict plus optional page extras."""
    opts = extra if isinstance(extra, Mapping) else {}
    pending, raw_sc = projection.get("pending_approvals"), opts.get("extra_scripts")
    scripts = (
        tuple(str(s) for s in raw_sc if s)
        if isinstance(raw_sc, Sequence) and not isinstance(raw_sc, (str, bytes)) else ()
    )
    boot, raw_os = opts.get("inline_boot_json"), opts.get("os_summary") or projection.get("os_summary")  # noqa: E501
    open_dor = projection.get("open_decisions_count", projection.get("open_decisions", 0))
    return ChromeConfig(
        active_path=active_path, title=title, run_id=str(projection.get("run_id") or ""),
        runs=_seq_maps(opts.get("runs")), connected=bool(projection.get("connected", True)),
        autonomy_level=str(projection.get("autonomy_level") or "supervised_writes"),
        revision=int(projection.get("revision", 0) or 0),
        has_studio3d=bool(opts.get("has_studio3d", False)), csrf_hint=str(opts.get("csrf_hint") or ""),  # noqa: E501
        pending_gates=len(pending) if isinstance(pending, (list, tuple)) else 0,
        open_decisions=int(open_dor or 0), drift_count=int(projection.get("drift_count", 0) or 0),
        extra_scripts=scripts, extra_css=str(opts.get("extra_css") or ""),
        inline_boot_json=boot if isinstance(boot, Mapping) else None,
        include_deck_js=bool(opts.get("include_deck_js", False)),
        include_approver_modal=bool(opts.get("include_approver_modal", True)),
        wide_main=bool(opts.get("wide_main", False)),
        os_summary=raw_os if isinstance(raw_os, Mapping) else None,
        approvals=_seq_maps(opts.get("approvals")), attestations=_seq_maps(opts.get("attestations")),  # noqa: E501
        include_os_drawer=bool(opts.get("include_os_drawer", True)),
    )


def _nav_badge(item: NavItem, config: ChromeConfig) -> Node | None:
    if item.key == "inbox" and (config.pending_gates + config.open_decisions) > 0:
        return el("span", {"class_": "pill pill-warn t-xs"}, str(config.pending_gates + config.open_decisions))  # noqa: E501
    if item.key == "audit" and config.drift_count > 0:
        return el("span", {"class_": "pill pill-critical t-xs"}, str(config.drift_count))
    return el("kbd", None, item.shortcut) if item.shortcut else None


def _render_nav_entry(item: NavItem, config: ChromeConfig) -> Node:
    active = _ACTIVE_ALIASES.get(config.active_path, config.active_path) == item.href
    if item.key == "studio3d" and not config.has_studio3d:
        span_a = {"id": "studio3d-status", "class_": "rdk-nav-item muted",
                  "data-studio3d": "unavailable", "aria-disabled": "true"}
        return el("span", span_a, el("span", {"class_": "rdk-ico-lbl"}, render_icon("cube"), "2D Core"),  # noqa: E501
                  el("span", {"class_": "t-xs"}, "off"))
    attrs = {
        "href": _with_run_query(item.href, config.run_id),
        "class_": "rdk-nav-item active" if active else "rdk-nav-item",
        "data-nav-key": item.key, "aria-current": "page" if active else None,
        "data-studio3d": "available" if item.key == "studio3d" else None,
    }
    return el("a", attrs, el("span", {"class_": "rdk-ico-lbl"}, render_icon(item.icon), item.label),
              _nav_badge(item, config))


def render_nav_rail(config: ChromeConfig) -> Node:
    """Render the unified 220px left navigation rail (zero inline SVG before semantic mirror)."""
    groups = [
        el("div", {"class_": "rdk-nav-group"}, el("div", {"class_": "rdk-nav-label"}, g),
           *(_render_nav_entry(i, config) for i in NAV_ITEMS if i.group == g))
        for g in _NAV_GROUPS
    ]
    marks = (
        el("img", {"src": "/static/logo-raildeck-mark-dark.svg", "width": "20", "height": "20", "alt": "", "class_": "rdk-mark-dark"}),  # noqa: E501
        el("img", {"src": "/static/logo-raildeck-mark-light.svg", "width": "20", "height": "20", "alt": "", "class_": "rdk-mark-light"}),  # noqa: E501
    )
    brand = el("div", {"class_": "rdk-rail-brand"},
               el("span", {"class_": "rdk-brand-id"}, *marks, el("strong", {"class_": "t-md"}, "Raildeck")),  # noqa: E501
               el("span", {"class_": "muted mono t-xs"}, "Hub"))
    footer = el(
        "div", {"class_": "rdk-rail-footer", "title": "Command menu (⌘K) · Views 1–7"},
        el("label", {"for": "cmdk-trigger", "class_": "rdk-rail-cmdk"},
           el("span", {"class_": "rdk-ico-lbl"}, render_icon("search"), "Command menu"),
           el("kbd", None, "⌘K")),
    )
    return el("nav", {"id": "rdk-nav-rail", "class_": "rdk-rail", "aria-label": "Views"}, brand, *groups, footer)  # noqa: E501


def _run_selector(runs: tuple[Mapping[str, Any], ...], active_run_id: str) -> Node:
    seen: list[str] = []
    options: list[Node] = []
    for run in runs:
        rid = str(run.get("run_id") or "")
        if rid and rid not in seen:
            seen.append(rid)
            lbl = f"{rid} [audit]" if run.get("synthetic") else rid
            options.append(el("option", {"value": rid, "selected": rid == active_run_id}, lbl))
    if active_run_id and active_run_id != "none" and active_run_id not in seen:
        options.insert(0, el("option", {"value": active_run_id, "selected": True}, active_run_id))
    if not options:
        options.append(el("option", {"value": ""}, "No run"))
    return el("select", {"id": "run-selector", "aria-label": "Run", "translate": "no"}, *options)


def _view_mode_switch(config: ChromeConfig) -> Node:
    in_3d = config.active_path == "/studio3d"
    btn_3d: Node = (
        el("a", {"id": "studio3d-toggle", "href": _with_run_query("/studio3d", config.run_id),
                 "class_": "active" if in_3d else "", "data-studio3d": "available"}, "3D")
        if config.has_studio3d
        else el("span", {"class_": "muted", "data-studio3d": "unavailable", "aria-disabled": "true"}, "3D")  # noqa: E501
    )
    btn_2d = el("a", {"href": _with_run_query("/", config.run_id), "class_": "" if in_3d else "active"}, "2D")  # noqa: E501
    return el("div", {"class_": "rdk-seg", "role": "group", "aria-label": "Studio View"}, btn_3d, btn_2d)  # noqa: E501


def _default_os_summary(config: ChromeConfig) -> dict[str, Any]:
    has_run = bool(config.run_id and config.run_id != "none")
    return {
        "run_id": config.run_id if has_run else None,
        "needs_decision": {"total_count": config.pending_gates + config.open_decisions},
        "guardrails": {"armed_count": 4 if has_run else 0, "drift_findings_count": config.drift_count, "breaker_tripped": False, "sod_clean": True},  # noqa: E501
    }


def render_topbar(config: ChromeConfig) -> Node:
    """Render the unified 52px single-row frosted `--veil` topbar across all Hub pages."""
    conn_cls = "rdk-conn-dot pill-ok" if config.connected else "rdk-conn-dot pill-critical"
    conn_txt = "Connected" if config.connected else "Disconnected"
    rail_btn = el("button", {"type": "button", "id": "rdk-rail-toggle", "class_": "btn btn-ghost rdk-rail-toggle", "aria-controls": "rdk-nav-rail", "aria-expanded": "false", "aria-label": "Toggle navigation"}, render_icon("menu"))  # noqa: E501
    left = el("div", {"class_": "rdk-topbar-l"}, rail_btn, el("h1", {"class_": "t-md"}, _clean_page_title(config.title, config.run_id)), _view_mode_switch(config))  # noqa: E501
    status = el("span", {"class_": "rdk-status-cluster", "title": f"{conn_txt} · {config.autonomy_level}"},  # noqa: E501
                el("span", {"id": "connection-status", "class_": conn_cls}, conn_txt),
                el("span", {"id": "header-autonomy", "class_": "rdk-autonomy-txt"}, config.autonomy_level))  # noqa: E501
    os_sum = config.os_summary if config.os_summary is not None else _default_os_summary(config)
    cmdk_btn = el("button", {"type": "button", "id": "cmdk-trigger", "class_": "btn btn-ghost", "aria-label": "Search commands", "title": "Command Palette (⌘K)"}, render_icon("search"))  # noqa: E501
    t_btn = el("button", {"type": "button", "id": "theme-toggle", "class_": "btn btn-ghost", "data-theme-toggle": "true", "aria-pressed": "false", "aria-label": "Toggle Light/Dark Theme", "title": "Toggle Theme (t)"}, render_icon("sun"))  # noqa: E501
    u_btn = el("button", {"type": "button", "id": "unlock-approver-btn", "class_": "btn btn-ghost", "title": "Unlock Approver Session"}, render_icon("key"), el("span", {"class_": "rdk-topbar-lbl"}, "Unlock"))  # noqa: E501
    sep = el("span", {"class_": "rdk-topbar-sep", "aria-hidden": "true"})
    right = el("div", {"class_": "rdk-topbar-r"}, _run_selector(config.runs, config.run_id),
               sep, status, sep, RawSvg(render_os_topbar_pills(os_sum)),
               sep, cmdk_btn, t_btn, u_btn)
    return el("header", {"class_": "rdk-topbar deck-header"}, left, right)


def render_approver_modal() -> Node:
    """Render the shared zero-prompt Tier-2 Approver unlock modal (sessionStorage only)."""
    btns = el("div", {"class_": "action-row"}, el("button", {"type": "submit", "class_": "btn btn-ok"}, "Unlock 30m"),  # noqa: E501
              el("button", {"type": "button", "id": "close-approver-btn", "class_": "btn btn-ghost"}, "Cancel"))  # noqa: E501
    form = el("form", {"id": "approver-unlock-form"},
              el("label", {"for": "approver-principal-id"}, "Principal ID"),
              el("input", {"id": "approver-principal-id", "name": "principal_id", "type": "text", "required": True}),  # noqa: E501
              el("label", {"for": "approver-secret"}, "Passphrase"),
              el("input", {"id": "approver-secret", "name": "secret", "type": "password", "required": True}), btns)  # noqa: E501
    return el("dialog", {"id": "approver-modal", "data-ui-state": "closed"},
              el("h3", None, "Unlock Approver (30m)"), el("p", {"class_": "muted"}, "Stored in sessionStorage only."),  # noqa: E501
              form, el("p", {"id": "approver-status", "class_": "muted", "aria-live": "polite"}))


def _cmdk_option(icon: str, label: str, hint: Node, attrs: Mapping[str, Any]) -> Node:
    base = {"class_": "rdk-cmdk-opt", "role": "option", "data-cmdk-item": "true", **attrs}
    return el("a" if "href" in attrs else "div", base,
              el("span", {"class_": "rdk-ico-lbl"}, render_icon(icon), label), hint)


def render_command_palette(config: ChromeConfig) -> Node:
    """Render the Cmd+K Command Palette dialog wired by `/static/ui-behaviors.js`."""
    items: list[Node] = []
    for i in NAV_ITEMS:
        if i.key == "studio3d" and not config.has_studio3d:
            continue
        url = _with_run_query(i.href, config.run_id)
        hint = el("kbd", None, i.shortcut) if i.shortcut else el("span", {"class_": "t-xs"}, i.href)
        items.append(_cmdk_option(i.icon, i.label, hint, {"href": url, "data-cmdk-href": url, "data-cmdk-search": f"{i.label} {i.href} {i.group}"}))  # noqa: E501
    for label, href, group, ico in _CMDK_EXTRA_VIEWS:
        url = _with_run_query(href, config.run_id)
        items.append(_cmdk_option(ico, label, el("span", {"class_": "t-xs"}, group), {"href": url, "data-cmdk-href": url, "data-cmdk-search": f"{label} {href} {group}"}))  # noqa: E501
    cur_path, seen_runs = config.active_path or "/", set()
    for run in config.runs[:12]:
        rid = str(run.get("run_id") or "").strip()
        if rid and rid != "none" and rid not in seen_runs:
            seen_runs.add(rid)
            url = _with_run_query(cur_path, rid)
            items.append(_cmdk_option("chevron-right", f"Switch run: {rid}", el("span", {"class_": "t-xs"}, "Run"), {"href": url, "data-cmdk-href": url, "data-cmdk-search": f"switch run {rid} {run.get('state', '')}"}))  # noqa: E501
    for ico, lbl, hint, act, q in (
        ("bell", "Open Action Center Drawer", el("kbd", None, "n"), "os-decisions", "action center decisions gates inbox"),  # noqa: E501
        ("shield", "Open Guardrails Shield", el("kbd", None, "g"), "os-guardrails", "guardrails shield sandbox cedar drift"),  # noqa: E501
        ("sun", "Toggle Dark / Light Theme", el("kbd", None, "t"), "theme", "toggle dark light theme"),  # noqa: E501
        ("key", "Unlock Approver Session", el("span", {"class_": "t-xs"}, "Tier 2"), "unlock", "unlock approver session"),  # noqa: E501
    ):
        items.append(_cmdk_option(ico, lbl, hint, {"data-cmdk-action": act, "data-cmdk-search": q}))
    in_a = {"id": "rdk-cmdk-input", "class_": "rdk-cmdk-in", "type": "search",
            "placeholder": "Jump to view, run, or action...", "autocomplete": "off"}
    return el("dialog", {"id": "rdk-cmdk-dialog", "class_": "rdk-cmdk", "aria-label": "Command Palette", "data-ui-state": "closed"},  # noqa: E501
              el("input", in_a), el("div", {"id": "rdk-cmdk-list", "class_": "rdk-cmdk-list", "role": "listbox"}, *items))  # noqa: E501


def render_chrome_page(config: ChromeConfig, *main_children: Child) -> str:
    """Render a full Raildeck HTML document wrapped in the unified rail + topbar chrome."""
    cfg = _merge_request_context(config)
    css = build_theme_vars_css() + (f"\n{cfg.extra_css}" if cfg.extra_css else "")
    head = el(
        "head", None, el("meta", {"charset": "utf-8"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("meta", {"name": "rdk-csrf-hint", "content": cfg.csrf_hint}),
        el("link", {"rel": "icon", "type": "image/svg+xml", "href": "/static/favicon-raildeck.svg"}),  # noqa: E501
        el("link", {"rel": "stylesheet", "href": "/static/rdk-deck.css"}),
        *(el("link", {"rel": "alternate", "href": p}) for p in ("/decisions", "/security", "/ops")),
        el("title", None, f"{_clean_page_title(cfg.title, cfg.run_id)} — Raildeck"),
        el("script", {"src": "/static/theme-init.js"}), el("style", None, RawSvg(css)),
    )
    freeze = el("div", {"id": "freeze-banner", "class_": "freeze-banner", "role": "alert"},
                el("span", {"id": "freeze-banner-text"}, "Connection lost — Studio frozen."),
                el("button", {"type": "button", "id": "freeze-retry-btn", "class_": "btn btn-sm"}, "Retry"))  # noqa: E501
    main_cls = "deck-main rdk-main-wide" if cfg.wide_main else "deck-main"
    main_col = el("div", {"class_": "rdk-main-col"}, render_topbar(cfg),
                  el("main", {"id": "main-content", "tabindex": "-1", "class_": main_cls},
                     freeze, render_sibling_subbar(cfg.active_path, cfg.run_id), *main_children))
    tail: list[Child] = [
        el("a", {"href": "#main-content", "class_": "skip-link"}, "Skip to main content"),
        el("div", {"class_": "rdk-shell"}, render_nav_rail(cfg), main_col),
    ]
    if cfg.include_os_drawer:
        os_sum = cfg.os_summary if cfg.os_summary is not None else _default_os_summary(cfg)
        tail.append(RawSvg(render_os_drawer(os_sum, approvals=[dict(a) for a in cfg.approvals], attestations=[dict(a) for a in cfg.attestations], csrf_hint=cfg.csrf_hint)))  # noqa: E501
    if cfg.include_approver_modal:
        tail.append(render_approver_modal())
    tail.append(render_command_palette(cfg))
    if cfg.inline_boot_json is not None:
        tail.append(el("script", {"id": "rdk-boot-state", "type": "application/json"}, RawSvg(safe_json_for_script(cfg.inline_boot_json))))  # noqa: E501
    if cfg.include_deck_js:
        tail.append(el("script", None, RawSvg(build_deck_js())))
    tail.extend(el("script", {"type": "module", "src": s}) for s in ("/static/ui-behaviors.js", "/static/os-drawer.js", *cfg.extra_scripts))  # noqa: E501
    body_a = {
        "id": "raildeck-app", "data-run-id": cfg.run_id, "data-revision": str(cfg.revision),
        "data-csrf-hint": cfg.csrf_hint, "data-active-path": cfg.active_path,
        "data-connection": "connected" if cfg.connected else "disconnected",
        "data-frozen": "false" if cfg.connected else "true",
    }
    return "<!doctype html>\n" + render(el("html", {"lang": "en", "data-theme": "dark"}, head, el("body", body_a, *tail)))  # noqa: E501


__all__ = [
    "NAV_ITEMS", "ChromeConfig", "NavItem", "chrome_config_from_projection", "get_nav_links",
    "page_chrome_context", "render_approver_modal", "render_chrome_page", "render_command_palette",
    "render_nav_rail", "render_sibling_subbar", "render_topbar",
]
