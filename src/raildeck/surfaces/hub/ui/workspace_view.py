"""Calm HTML5 Workspace Files, Git Diff, and Line-Anchored Review UI (Layer 5)."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.runtime.workspace.disk import WorkspaceEntry, WorkspaceTree
from raildeck.runtime.workspace.review import DiffComment
from raildeck.surfaces.hub.ui.shell import DECK_CSS
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render, safe_json_for_script

_WORKSPACE_EXTRA_CSS = "".join(
    (
        ".ws-layout{display:grid;gap:12px;grid-template-columns:260px minmax(0,1fr) 300px;",
        "align-items:start}@media(max-width:1080px){.ws-layout{grid-template-columns:1fr}}",
        ".ws-tree{display:grid;gap:3px;max-height:70vh;overflow:auto}",
        ".ws-tree-item{display:flex;align-items:center;justify-content:space-between;width:100%;",
        "min-height:28px;padding:4px 8px;border:1px solid transparent;border-radius:6px;",
        "background:none;color:var(--f);font:12px monospace;text-align:left;cursor:pointer}",
        ".ws-tree-item:hover,.ws-tree-item.active{background:var(--c2);border-color:var(--bh)}",
        ".ws-tree-dir{color:var(--m);cursor:default;font-weight:700}",
        ".ws-viewer{font:12px/1.55 monospace;max-height:72vh;overflow:auto;padding:6px 0}",
        ".ws-code-row{display:grid;grid-template-columns:26px 46px 14px minmax(0,1fr);",
        "align-items:start;padding:0 6px}.ws-row-add{background:rgba(52,211,153,.14)}",
        ".ws-row-del{background:rgba(248,113,113,.14)}.ws-row-hunk{color:var(--cy);font-weight:700}",
        ".ws-row-meta{color:var(--m)}.ws-lnum,.ws-sign{color:var(--m);user-select:none;",
        "text-align:right;padding-right:6px}.ws-code{white-space:pre-wrap;overflow-wrap:anywhere}",
        ".ws-line-btn{min-width:24px;min-height:24px;border:1px solid var(--b);border-radius:4px;",
        "background:var(--c2);color:var(--cy);cursor:pointer;font-weight:700;padding:0}",
        ".ws-inline-comment,.ws-inline-form{margin:4px 8px 6px 76px;padding:8px;border-left:2px ",
        "solid var(--cy);background:var(--c2);border-radius:6px}",
        ".ws-draft-input{width:100%;min-height:60px;padding:6px;background:var(--s);color:var(--f);",
        "border:1px solid var(--b);border-radius:6px;font:13px system-ui}",
        ".ws-comment-card{display:grid;gap:4px}.ws-comments-list{display:grid;gap:8px}",
    )
)


def _normalize_entries(
    tree: WorkspaceTree | Mapping[str, Any] | Sequence[WorkspaceEntry | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    if isinstance(tree, WorkspaceTree):
        return [entry.to_dict() for entry in tree.entries]
    raw_items: Sequence[Any] = tree.get("entries") or () if isinstance(tree, Mapping) else tree
    out: list[dict[str, Any]] = []
    for item in raw_items:
        if isinstance(item, WorkspaceEntry):
            out.append(item.to_dict())
        elif isinstance(item, Mapping):
            out.append(
                {
                    "name": str(item.get("name") or item.get("path") or ""),
                    "path": str(item.get("path") or item.get("name") or ""),
                    "is_dir": bool(item.get("is_dir", False)),
                    "size": int(item.get("size", 0) or 0),
                }
            )
    return out


def _normalize_comments(
    comments: Sequence[DiffComment | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in comments:
        if isinstance(item, DiffComment):
            out.append(item.to_dict())
        elif isinstance(item, Mapping):
            out.append(
                {
                    "comment_id": str(item.get("comment_id") or ""),
                    "run_id": str(item.get("run_id") or ""),
                    "file_path": str(item.get("file_path") or ""),
                    "line_number": int(item.get("line_number", 1) or 1),
                    "side": str(item.get("side") or "new"),
                    "body": str(item.get("body") or ""),
                    "author": str(item.get("author") or "reviewer"),
                    "action": str(item.get("action") or "comment"),
                    "created_at": str(item.get("created_at") or ""),
                }
            )
    return out


def _render_nav_header(run_id: str) -> Node:
    ws_nav = el(
        "nav",
        {"aria-label": "Views"},
        el("a", {"href": "/", "class_": "ws-tab"}, "Deck"),
        el(
            "a",
            {"href": "/workspace", "class_": "ws-tab active", "aria-current": "page"},
            "Workspace",
        ),
        el("a", {"href": "/studio3d", "class_": "ws-tab"}, "3D Glass Office"),
        el("a", {"href": "/timeline", "class_": "ws-tab"}, "Time-Travel"),
        el("a", {"href": "/arena", "class_": "ws-tab"}, "Arena"),
        el("a", {"href": "/pip", "class_": "ws-tab"}, "PiP"),
    )
    tools = el(
        "div",
        {"class_": "pill-row"},
        el("span", {"class_": "pill mono"}, f"run: {run_id or 'workspace'}"),
        el("span", {"id": "ws-status", "class_": "pill pill-ok"}, "Ready"),
        el(
            "button",
            {
                "type": "button",
                "id": "theme-toggle",
                "class_": "btn btn-ghost",
                "aria-pressed": "false",
            },
            "Light",
        ),
        el("button", {"type": "button", "id": "unlock-approver-btn", "class_": "btn"}, "Unlock"),
    )
    brand = el("div", {"class_": "brand"}, el("h1", None, "Raildeck Workspace"), ws_nav)
    return el("header", {"class_": "deck-header"}, brand, tools)


def _render_tree_panel(entries: list[dict[str, Any]]) -> Node:
    rows: list[Node] = []
    for entry in entries:
        path = str(entry["path"])
        depth = path.count("/")
        pad = f"padding-left:{8 + depth * 12}px"
        if entry["is_dir"]:
            rows.append(
                el(
                    "div",
                    {"class_": "ws-tree-item ws-tree-dir", "style": pad, "data-ws-dir": path},
                    el("span", None, f"{entry['name']}/"),
                )
            )
        else:
            rows.append(
                el(
                    "button",
                    {
                        "type": "button",
                        "class_": "ws-tree-item",
                        "style": pad,
                        "data-ws-file": path,
                    },
                    el("span", None, str(entry["name"])),
                    el("span", {"class_": "muted"}, f"{int(entry['size'])}B"),
                )
            )
    body = (
        el("div", {"id": "ws-tree", "class_": "ws-tree", "role": "tree"}, *rows)
        if rows
        else el("p", {"class_": "muted"}, "Workspace is empty.")
    )
    return el(
        "aside",
        {"class_": "panel", "aria-label": "Workspace File Tree"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Files"),
            el("span", {"class_": "pill"}, str(len(entries))),
        ),
        body,
    )


def _render_diff_fallback(diff_text: str) -> Node:
    lines = diff_text.splitlines()
    if not lines:
        return el("p", {"class_": "muted"}, "No working-tree diff changes.")
    nodes = [
        el("div", {"class_": "ws-code-row"}, el("code", {"class_": "ws-code"}, ln))
        for ln in lines[:400]
    ]
    return el("div", {"id": "ws-ssr-diff"}, *nodes)


def _render_comments_panel(comments: list[dict[str, Any]]) -> Node:
    cards: list[Node] = []
    for c in comments:
        action = str(c["action"])
        badge_cls = (
            "pill pill-tier"
            if action == "whisper"
            else "pill pill-critical"
            if action == "reject"
            else "pill"
        )
        loc = f"{c['file_path']}:{c['line_number']} ({c['side']})"
        cards.append(
            el(
                "article",
                {"class_": "ws-comment-card", "data-comment-id": str(c["comment_id"])},
                el(
                    "div",
                    {"class_": "panel-head"},
                    el("span", {"class_": "mono"}, loc),
                    el("span", {"class_": badge_cls}, action),
                ),
                el("p", None, str(c["body"])),
                el("span", {"class_": "muted mono"}, f"by {c['author']}"),
            )
        )
    content = (
        el("div", {"id": "ws-comments-list", "class_": "ws-comments-list"}, *cards)
        if cards
        else el(
            "div",
            {"id": "ws-comments-list", "class_": "ws-comments-list"},
            el("p", {"class_": "muted"}, "No review comments yet."),
        )
    )
    return el(
        "aside",
        {"class_": "panel", "aria-label": "Inline Review Comments"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Review Comments"),
            el("span", {"class_": "pill"}, str(len(comments))),
        ),
        content,
    )


def _approver_dialog() -> Node:
    form = el(
        "form",
        {"id": "approver-unlock-form"},
        el("label", {"for": "approver-principal-id"}, "Principal ID"),
        el("input", {"id": "approver-principal-id", "name": "principal_id", "required": True}),
        el("label", {"for": "approver-secret"}, "Passphrase"),
        el(
            "input",
            {"id": "approver-secret", "name": "secret", "type": "password", "required": True},
        ),
        el(
            "div",
            {"class_": "action-row"},
            el("button", {"type": "submit", "class_": "btn btn-ok"}, "Unlock 30m"),
            el(
                "button",
                {"type": "button", "id": "close-approver-btn", "class_": "btn btn-ghost"},
                "Cancel",
            ),
        ),
    )
    return el(
        "dialog",
        {"id": "approver-modal"},
        el("h3", None, "Unlock Approver (30m)"),
        el("p", {"class_": "muted"}, "Approver token is required to post comments or whispers."),
        form,
        el("p", {"id": "approver-status", "class_": "muted", "aria-live": "polite"}),
    )


def render_workspace_html(
    run_id: str,
    tree: WorkspaceTree | Mapping[str, Any] | Sequence[WorkspaceEntry | Mapping[str, Any]],
    diff_text: str,
    comments: Sequence[DiffComment | Mapping[str, Any]],
) -> str:
    """Render the XSS-escaped HTML5 Workspace Files / Git Diff / Inline Review view."""
    entries = _normalize_entries(tree)
    comment_dicts = _normalize_comments(comments)
    boot_json = safe_json_for_script(
        {
            "run_id": run_id,
            "diff_text": diff_text,
            "comments": comment_dicts,
        }
    )
    viewer_head = el(
        "div",
        {"class_": "panel-head"},
        el("h2", {"id": "ws-active-path", "class_": "mono"}, "Working Tree Diff"),
        el(
            "div",
            {"class_": "pill-row"},
            el("button", {"type": "button", "id": "ws-mode-diff", "class_": "btn"}, "Diff"),
            el(
                "button",
                {"type": "button", "id": "ws-mode-file", "class_": "btn btn-ghost"},
                "File",
            ),
            el(
                "label",
                {"class_": "pill"},
                el("input", {"type": "checkbox", "id": "ws-staged-toggle"}),
                "Staged",
            ),
        ),
    )
    center = el(
        "section",
        {"class_": "panel", "aria-label": "File and Diff Viewer"},
        viewer_head,
        el("div", {"id": "ws-viewer", "class_": "ws-viewer"}, _render_diff_fallback(diff_text)),
    )
    head = el(
        "head",
        None,
        el("meta", {"charset": "utf-8"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("title", None, f"Raildeck Workspace — {run_id or 'Files & Review'}"),
        el("style", None, RawSvg(DECK_CSS + _WORKSPACE_EXTRA_CSS)),
    )
    body = el(
        "body",
        {"id": "raildeck-workspace", "data-run-id": run_id},
        _render_nav_header(run_id),
        el(
            "main",
            {"class_": "deck-main"},
            el(
                "div",
                {"class_": "ws-layout"},
                _render_tree_panel(entries),
                center,
                _render_comments_panel(comment_dicts),
            ),
        ),
        _approver_dialog(),
        el("script", {"id": "rdk-workspace-boot", "type": "application/json"}, RawSvg(boot_json)),
        el("script", {"type": "module", "src": "/static/workspace-panel.js"}),
    )
    doc = el("html", {"lang": "en", "data-theme": "dark"}, head, body)
    return "<!doctype html>\n" + render(doc)


__all__ = ["render_workspace_html"]
