"""Calm HTML5 Workspace Files, Git Diff, and Line-Anchored Review UI (Layer 5)."""

from __future__ import annotations

import importlib.util
from collections.abc import Mapping, Sequence
from typing import Any, TypedDict, Unpack

from raildeck.runtime.workspace.disk import WorkspaceEntry, WorkspaceTree
from raildeck.runtime.workspace.review import DiffComment
from raildeck.surfaces.hub.ui._chrome import ChromeConfig, render_chrome_page
from raildeck.surfaces.hub.ui.badges import BADGES_CSS, badge
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, safe_json_for_script

_WORKSPACE_EXTRA_CSS = BADGES_CSS + "".join(
    (
        ".rdk-ide-split{display:grid;grid-template-columns:260px minmax(0,1fr) auto;",
        "height:calc(100dvh - 108px);min-height:540px;width:100%;overflow:hidden;",
        "background:var(--c);border:1px solid var(--line-subtle,var(--b));",
        "border-radius:var(--r-md,8px);box-shadow:var(--edge-top,none)}",
        "@media(max-width:1040px){.rdk-ide-split{grid-template-columns:1fr;height:auto;",
        "min-height:540px;overflow:visible}}",
        ".ws-pane{display:flex;flex-direction:column;min-height:0;min-width:0;overflow:hidden}",
        ".ws-explorer{background:var(--nav,var(--s));",
        "border-right:1px solid var(--line-subtle,var(--b))}.ws-center{background:var(--c)}",
        ".ws-pane-head{display:flex;align-items:center;justify-content:space-between;gap:8px;",
        "padding:8px 10px;border-bottom:1px solid var(--line-subtle,var(--b));flex-shrink:0;",
        "background:var(--s)}.ws-exp-controls{display:grid;gap:6px;padding:8px 10px;",
        "border-bottom:1px solid var(--line-subtle,var(--b));flex-shrink:0}",
        ".ws-exp-row{display:flex;align-items:center;justify-content:space-between;gap:6px}",
        ".ws-toggle-lbl{display:inline-flex;align-items:center;gap:5px;font-size:11.5px;",
        "color:var(--f2);cursor:pointer}.ws-toggle-lbl input{min-height:auto;margin:0}",
        ".ws-commit-sel{width:100%;font:11.5px var(--font-mono);min-height:26px;padding:3px 6px}",
        ".ws-tree{flex:1 1 auto;overflow:auto;overscroll-behavior:contain;padding:6px;",
        "display:flex;flex-direction:column;gap:2px}",
        ".ws-tree-item{display:flex;align-items:center;justify-content:space-between;gap:6px;",
        "width:100%;min-height:26px;padding:3px 8px;border:1px solid transparent;",
        "border-radius:var(--r-sm,4px);background:none;color:var(--f);font:12px var(--font-mono);",
        "text-align:left;cursor:pointer;flex-shrink:0}",
        ".ws-tree-item:hover,.ws-tree-item.active{background:var(--hover);",
        "border-color:var(--line-default,var(--bh))}",
        ".ws-tree-dir{color:var(--m);cursor:default;font-weight:600}",
        ".ws-tree-name{overflow:hidden;text-overflow:ellipsis;white-space:nowrap}",
        ".ws-tree-meta{display:inline-flex;align-items:center;gap:5px;flex-shrink:0}",
        ".ws-git-mark{display:inline-flex;align-items:center;justify-content:center;",
        "min-width:16px;height:16px;padding:0 3px;border-radius:2px;",
        "font:600 10px var(--font-mono)}",
        ".ws-git-M{background:var(--wn-bg);color:var(--wn)}.ws-git-A{background:var(--ok-bg);",
        "color:var(--ok)}.ws-git-D{background:var(--cr-bg);color:var(--cr)}",
        ".ws-git-U{background:var(--cy-bg);color:var(--cy)}",
        ".ws-viewer{flex:1 1 auto;overflow:auto;overscroll-behavior:contain;",
        "font:12px/1.55 var(--font-mono);padding:8px 0;background:var(--c2)}",
        ".ws-code-row{display:grid;grid-template-columns:26px 46px 14px minmax(0,1fr);",
        "align-items:start;padding:0 8px}",
        ".ws-row-add{background:var(--diff-add);color:var(--ok)}",
        ".ws-row-del{background:var(--diff-del);color:var(--cr)}",
        ".ws-row-hunk{color:var(--cy);font-weight:600}.ws-row-meta{color:var(--m)}",
        ".ws-lnum,.ws-sign{color:var(--m);user-select:none;text-align:right;padding-right:6px;",
        "font-variant-numeric:tabular-nums}.ws-code{white-space:pre-wrap;overflow-wrap:anywhere}",
        ".ws-line-btn{min-width:22px;min-height:22px;border:1px solid var(--line-subtle,var(--b));",
        "border-radius:var(--r-sm,4px);background:var(--c);color:var(--cy);cursor:pointer;",
        "font-weight:600;padding:0;opacity:.65}.ws-code-row:hover .ws-line-btn{opacity:1}",
        ".ws-inline-comment,.ws-inline-form{margin:4px 10px 6px 78px;padding:8px;",
        "border-left:2px solid var(--cy);background:var(--c);border-radius:var(--r-sm,4px)}",
        ".ws-draft-input{width:100%;min-height:60px;padding:6px;background:var(--s);color:var(--f);",
        "border:1px solid var(--b);border-radius:var(--r-sm,4px);font:13px var(--font-sans)}",
        ".ws-clean-banner{margin:0 12px 10px;padding:10px 12px;border-radius:var(--r-sm,4px);",
        "background:var(--c);border:1px solid var(--line-subtle,var(--b));display:grid;gap:4px}",
        ".ws-comments-drawer{width:300px;background:var(--s);",
        "border-left:1px solid var(--line-subtle,var(--b));transition:width 140ms ease}",
        ".ws-comments-drawer[data-collapsed=true]{width:40px;align-items:center}",
        ".ws-comments-drawer[data-collapsed=true] .ws-comments-body,",
        ".ws-comments-drawer[data-collapsed=true] .ws-comments-head-full{display:none}",
        ".ws-comments-rail-btn{display:none;writing-mode:vertical-rl;transform:rotate(180deg);",
        "background:none;border:0;color:var(--m);font:600 11.5px var(--font-mono);",
        "padding:14px 6px;cursor:pointer;width:100%;align-items:center;justify-content:center}",
        ".ws-comments-rail-btn:hover{color:var(--f-hi);background:var(--hover)}",
        ".ws-comments-drawer[data-collapsed=true] .ws-comments-rail-btn{display:flex}",
        ".ws-comments-body{flex:1 1 auto;overflow:auto;overscroll-behavior:contain;padding:10px}",
        ".ws-comments-list{display:grid;gap:8px}.ws-comment-card{display:grid;gap:4px;",
        "padding:8px;background:var(--c2);border:0;border-bottom:1px solid ",
        "var(--line-subtle,var(--b));border-radius:var(--r-sm,4px)}",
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
            out.append({
                "name": str(item.get("name") or item.get("path") or ""),
                "path": str(item.get("path") or item.get("name") or ""),
                "is_dir": bool(item.get("is_dir", False)),
                "size": int(item.get("size", 0) or 0),
            })
    return out


def _normalize_comments(
    comments: Sequence[DiffComment | Mapping[str, Any]],
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for item in comments:
        if isinstance(item, DiffComment):
            out.append(item.to_dict())
        elif isinstance(item, Mapping):
            out.append({
                "comment_id": str(item.get("comment_id") or ""),
                "run_id": str(item.get("run_id") or ""),
                "file_path": str(item.get("file_path") or ""),
                "line_number": int(item.get("line_number", 1) or 1),
                "side": str(item.get("side") or "new"),
                "body": str(item.get("body") or ""),
                "author": str(item.get("author") or "reviewer"),
                "action": str(item.get("action") or "comment"),
                "created_at": str(item.get("created_at") or ""),
            })
    return out


def _render_tree_panel(entries: list[dict[str, Any]]) -> Node:
    rows: list[Node] = []
    for entry in entries:
        path = str(entry["path"])
        pad = f"padding-left:{8 + path.count('/') * 12}px"
        if entry["is_dir"]:
            rows.append(el(
                "div",
                {"class_": "ws-tree-item ws-tree-dir", "role": "treeitem",
                 "aria-expanded": "true", "style": pad, "data-ws-dir": path},
                el("span", {"class_": "ws-tree-name"}, f"{entry['name']}/"),
            ))
        else:
            rows.append(el(
                "button",
                {"type": "button", "class_": "ws-tree-item", "role": "treeitem",
                 "aria-selected": "false", "style": pad, "data-ws-file": path},
                el("span", {"class_": "ws-tree-name"}, str(entry["name"])),
                el("span", {"class_": "ws-tree-meta"},
                   el("span", {"class_": "muted t-num"}, f"{int(entry['size'])}B")),
            ))
    empty = el("p", {"class_": "muted t-xs"}, "Workspace is empty.")
    body = el("div", {"id": "ws-tree", "class_": "ws-tree", "role": "tree"},
              *(rows if rows else [empty]))
    controls = el(
        "div", {"class_": "ws-exp-controls"},
        el("div", {"class_": "ws-exp-row"},
           el("label", {"class_": "ws-toggle-lbl"},
              el("input", {"type": "checkbox", "id": "ws-changed-only"}), "Changed only"),
           el("span", {"id": "ws-dirty-pill", "class_": "muted mono t-xs t-num"}, "clean")),
        el("select", {"id": "ws-commits-select", "class_": "ws-commit-sel",
                      "aria-label": "Recent Commits"},
           el("option", {"value": ""}, "Working Tree (HEAD)")),
    )
    head = el(
        "div", {"class_": "ws-pane-head"}, el("strong", {"class_": "t-sm"}, "Explorer"),
        el("div", {"class_": "pill-row"},
           el("span", {"id": "ws-branch-pill", "class_": "badge badge-neutral mono t-xs",
                       "translate": "no"}, "git"),
           el("span", {"id": "ws-file-count", "class_": "pill t-xs t-num"}, str(len(entries)))),
    )
    return el("aside", {"class_": "ws-pane ws-explorer", "aria-label": "Workspace File Tree"},
              head, controls, body)


def _render_diff_fallback(diff_text: str) -> Node:
    lines = diff_text.splitlines()
    if not lines:
        return el(
            "div", {"class_": "ws-clean-banner"},
            el("strong", {"class_": "t-sm"}, "Working tree is clean"),
            el("span", {"class_": "muted t-xs"},
               "No uncommitted diff lines. Loading file preview or recent commits..."),
        )
    nodes = [
        el("div", {"class_": "ws-code-row"}, el("code", {"class_": "ws-code"}, ln))
        for ln in lines[:400]
    ]
    return el("div", {"id": "ws-ssr-diff"}, *nodes)


def _render_comments_panel(comments: list[dict[str, Any]]) -> Node:
    collapsed = "true" if not comments else "false"
    cards: list[Node] = []
    for c in comments:
        action = str(c["action"])
        bcls = (
            "pill pill-tier" if action == "whisper"
            else "pill pill-critical" if action == "reject" else "pill"
        )
        loc = f"{c['file_path']}:{c['line_number']} ({c['side']})"
        cards.append(el(
            "article", {"class_": "ws-comment-card", "data-comment-id": str(c["comment_id"])},
            el("div", {"class_": "panel-head"},
               el("span", {"class_": "mono t-xs", "translate": "no"}, loc),
               el("span", {"class_": f"{bcls} t-xs"}, action)),
            el("p", {"class_": "t-sm"}, str(c["body"])),
            el("span", {"class_": "muted mono t-xs"}, f"by {c['author']}"),
        ))
    empty = el("p", {"class_": "muted t-xs"}, "No review comments yet. Click + on any line.")
    content = el("div", {"id": "ws-comments-list", "class_": "ws-comments-list"},
                 *(cards if cards else [empty]))
    return el(
        "aside",
        {"id": "ws-comments-drawer", "class_": "ws-pane ws-comments-drawer",
         "data-collapsed": collapsed, "aria-label": "Inline Review Comments"},
        el("button", {"type": "button", "id": "ws-comments-rail-btn",
                      "class_": "ws-comments-rail-btn",
                      "aria-expanded": "false" if not comments else "true",
                      "aria-controls": "ws-comments-list"}, f"Comments ({len(comments)})"),
        el("div", {"class_": "ws-pane-head ws-comments-head-full"},
           el("strong", {"class_": "t-sm"}, "Comments"),
           el("div", {"class_": "pill-row"},
              el("span", {"id": "ws-comments-count", "class_": "pill t-xs t-num"},
                 str(len(comments))),
              el("button", {"type": "button", "id": "ws-comments-collapse",
                            "class_": "btn btn-ghost t-xs",
                            "aria-label": "Collapse comments drawer"}, "Hide"))),
        el("div", {"class_": "ws-comments-body"}, content),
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


def _render_workspace_subbar() -> Node:
    return el(
        "div", {"class_": "rdk-subbar"},
        el("div", {"class_": "pill-row", "aria-label": "Workspace PR Guard Status"},
           badge("PR Guard: Checking...", "neutral",
                 attrs={"id": "ws-guard-badge", "class_": "t-xs", "data-guard-status": "checking"}),
           el("span", {"id": "ws-guard-detail", "class_": "muted mono t-xs", "translate": "no"})),
        el("div", {"class_": "rdk-sublinks", "aria-label": "Related Workspace Views"},
           el("a", {"href": "/audit?tab=sec-guard", "class_": "rdk-sublink"}, "Guard Audit"),
           el("a", {"href": "/timeline", "class_": "rdk-sublink"}, "Time-Travel")),
    )


def render_workspace_html(
    run_id: str,
    tree: WorkspaceTree | Mapping[str, Any] | Sequence[WorkspaceEntry | Mapping[str, Any]],
    *rest: Any,
    **kwargs: Unpack[_WorkspaceRenderKwargs],
) -> str:
    """Render the XSS-escaped HTML5 Workspace Files / Git Diff / Inline Review IDE split."""
    diff_text, comments, csrf_hint = _unpack_workspace_args(rest, kwargs)
    entries = _normalize_entries(tree)
    comment_dicts = _normalize_comments(comments)
    boot_json = safe_json_for_script({
        "run_id": run_id, "diff_text": diff_text, "comments": comment_dicts, "entries": entries,
    })
    viewer_head = el(
        "div", {"class_": "ws-pane-head"},
        el("h2", {"id": "ws-active-path", "class_": "mono t-sm", "translate": "no"},
           "Working Tree Diff"),
        el("div", {"class_": "pill-row"},
           el("span", {"id": "ws-status", "class_": "pill pill-ok t-xs"}, "Ready"),
           el("button", {"type": "button", "id": "ws-mode-diff", "class_": "btn t-xs"}, "Diff"),
           el("button", {"type": "button", "id": "ws-mode-file", "class_": "btn btn-ghost t-xs"},
              "File"),
           el("label", {"class_": "ws-toggle-lbl"},
              el("input", {"type": "checkbox", "id": "ws-staged-toggle"}), "Staged"),
           el("button", {"type": "button", "id": "ws-comments-toggle",
                         "class_": "btn btn-ghost t-xs t-num",
                         "aria-expanded": "false" if not comment_dicts else "true"},
              f"Comments ({len(comment_dicts)})")),
    )
    center = el(
        "section", {"class_": "ws-pane ws-center", "aria-label": "File and Diff Viewer"},
        viewer_head,
        el("div", {"id": "ws-viewer", "class_": "ws-viewer"}, _render_diff_fallback(diff_text)),
    )
    workspace_root = el(
        "div",
        {"id": "raildeck-workspace", "class_": "rdk-ide-split",
         "data-run-id": run_id, "data-csrf-hint": csrf_hint},
        _render_tree_panel(entries), center, _render_comments_panel(comment_dicts),
    )
    boot_script = el(
        "script", {"id": "rdk-workspace-boot", "type": "application/json"}, RawSvg(boot_json)
    )
    cfg = ChromeConfig(
        active_path="/workspace", title="Workspace", run_id=run_id,
        has_studio3d=importlib.util.find_spec("raildeck_studio3d") is not None,
        csrf_hint=csrf_hint, extra_scripts=("/static/workspace-panel.js",),
        extra_css=_WORKSPACE_EXTRA_CSS, wide_main=True,
    )
    return render_chrome_page(cfg, _render_workspace_subbar(), workspace_root, boot_script)


__all__ = ["render_workspace_html"]
