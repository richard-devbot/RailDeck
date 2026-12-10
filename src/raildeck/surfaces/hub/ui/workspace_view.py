"""Calm HTML5 Workspace Files, Git Diff, and Line-Anchored Review UI (Layer 5)."""

from __future__ import annotations

import importlib.util
from collections.abc import Mapping, Sequence
from typing import Any, TypedDict, Unpack

from raildeck.runtime.workspace.disk import WorkspaceEntry, WorkspaceTree
from raildeck.runtime.workspace.review import DiffComment
from raildeck.surfaces.hub.ui._chrome import ChromeConfig, render_chrome_page
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, safe_json_for_script

_WORKSPACE_EXTRA_CSS = "".join(
    (
        ".ws-layout{display:grid;gap:12px;grid-template-columns:260px minmax(0,1fr) 310px;",
        "align-items:start;width:100%}",
        "@media(max-width:1120px){.ws-layout{grid-template-columns:1fr}}",
        ".ws-tree{display:grid;gap:3px;max-height:calc(100vh - 180px);overflow:auto}",
        ".ws-tree-item{display:flex;align-items:center;justify-content:space-between;width:100%;",
        "min-height:28px;padding:4px 8px;border:1px solid transparent;border-radius:6px;",
        "background:none;color:var(--f);font:12px var(--font-mono);text-align:left;cursor:pointer}",
        ".ws-tree-item:hover,.ws-tree-item.active{background:var(--hover);border-color:var(--bh)}",
        ".ws-tree-dir{color:var(--m);cursor:default;font-weight:700}",
        ".ws-viewer{font:12px/1.55 var(--font-mono);max-height:calc(100vh - 180px);overflow:auto;",
        "padding:6px 0}",
        ".ws-code-row{display:grid;grid-template-columns:26px 46px 14px minmax(0,1fr);",
        "align-items:start;padding:0 6px}",
        ".ws-row-add{background:var(--diff-add);color:var(--ok)}",
        ".ws-row-del{background:var(--diff-del);color:var(--cr)}",
        ".ws-row-hunk{color:var(--cy);font-weight:700}.ws-row-meta{color:var(--m)}",
        ".ws-lnum,.ws-sign{color:var(--m);user-select:none;text-align:right;padding-right:6px}",
        ".ws-code{white-space:pre-wrap;overflow-wrap:anywhere}",
        ".ws-line-btn{min-width:24px;min-height:24px;border:1px solid var(--b);border-radius:4px;",
        "background:var(--c2);color:var(--cy);cursor:pointer;font-weight:700;padding:0}",
        ".ws-inline-comment,.ws-inline-form{margin:4px 8px 6px 76px;padding:8px;border-left:2px ",
        "solid var(--cy);background:var(--c2);border-radius:6px}",
        ".ws-draft-input{width:100%;min-height:60px;padding:6px;background:var(--s);color:var(--f);",
        "border:1px solid var(--b);border-radius:6px;font:13px var(--font-sans)}",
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


class _WorkspaceRenderKwargs(TypedDict, total=False):
    diff_text: str
    comments: Sequence[DiffComment | Mapping[str, Any]]
    csrf_hint: str


def _unpack_workspace_args(
    rest: tuple[Any, ...], kwargs: Mapping[str, Any]
) -> tuple[str, Sequence[DiffComment | Mapping[str, Any]], str]:
    if len(rest) > 2:
        raise TypeError(
            f"render_workspace_html takes at most 4 positional arguments, got {2 + len(rest)}"
        )
    diff_text = str(rest[0]) if len(rest) >= 1 else str(kwargs.get("diff_text", ""))
    comments: Sequence[DiffComment | Mapping[str, Any]] = (
        rest[1] if len(rest) >= 2 else kwargs.get("comments", ())
    )
    csrf_hint = str(kwargs.get("csrf_hint", ""))
    return diff_text, comments, csrf_hint


def render_workspace_html(
    run_id: str,
    tree: WorkspaceTree | Mapping[str, Any] | Sequence[WorkspaceEntry | Mapping[str, Any]],
    *rest: Any,
    **kwargs: Unpack[_WorkspaceRenderKwargs],
) -> str:
    """Render the XSS-escaped HTML5 Workspace Files / Git Diff / Inline Review view."""
    diff_text, comments, csrf_hint = _unpack_workspace_args(rest, kwargs)
    entries = _normalize_entries(tree)
    comment_dicts = _normalize_comments(comments)
    boot_json = safe_json_for_script(
        {"run_id": run_id, "diff_text": diff_text, "comments": comment_dicts}
    )
    viewer_head = el(
        "div",
        {"class_": "panel-head"},
        el("h2", {"id": "ws-active-path", "class_": "mono"}, "Working Tree Diff"),
        el(
            "div",
            {"class_": "pill-row"},
            el("span", {"id": "ws-status", "class_": "pill pill-ok"}, "Ready"),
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
    workspace_root = el(
        "div",
        {
            "id": "raildeck-workspace",
            "class_": "ws-layout",
            "data-run-id": run_id,
            "data-csrf-hint": csrf_hint,
        },
        _render_tree_panel(entries),
        center,
        _render_comments_panel(comment_dicts),
    )
    boot_script = el(
        "script", {"id": "rdk-workspace-boot", "type": "application/json"}, RawSvg(boot_json)
    )
    subbar = el(
        "div",
        {"class_": "rdk-subbar"},
        el("span", {"class_": "muted t-xs"}, "Root-confined files, git diff & line review"),
        el(
            "div",
            {"class_": "rdk-sublinks", "aria-label": "Related Workspace Views"},
            el("a", {"href": "/timeline", "class_": "rdk-sublink"}, "↺ Time-Travel"),
        ),
    )
    cfg = ChromeConfig(
        active_path="/workspace",
        title=f"Workspace — {run_id}" if run_id else "Workspace",
        run_id=run_id,
        has_studio3d=importlib.util.find_spec("raildeck_studio3d") is not None,
        csrf_hint=csrf_hint,
        extra_scripts=("/static/workspace-panel.js",),
        extra_css=_WORKSPACE_EXTRA_CSS,
        wide_main=True,
    )
    return render_chrome_page(cfg, subbar, workspace_root, boot_script)


__all__ = ["render_workspace_html"]
