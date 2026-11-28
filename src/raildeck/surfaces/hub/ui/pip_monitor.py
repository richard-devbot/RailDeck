"""Zero-Node HTML5 Live Virtual-Desktop PiP Monitor Grid (Layer 5, strictly XSS-escaped)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from typing import Any

from raildeck.contracts import EffectJournalEntry
from raildeck.runtime.computer_use.desktop import PipSessionSnapshot
from raildeck.surfaces.hub.ui.vdom import Node, el, raw_svg, render, safe_json_for_script

_ALLOWED_IMAGE_MIMES: frozenset[str] = frozenset({"image/png", "image/svg+xml"})
_BASE64_RE = re.compile(r"^[A-Za-z0-9+/=]+$")

_STATUS_BADGE_CLASS: dict[str, str] = {
    "perceive": "pill pill-tier",
    "propose": "pill pill-tier",
    "authorize": "pill pill-warn",
    "act": "pill pill-warn",
    "verify": "pill pill-tier",
    "verified": "pill pill-ok",
    "reconciled": "pill pill-ok",
    "denied": "pill pill-critical",
    "ambiguous": "pill pill-critical",
}

PIP_CSS = "".join(
    (
        ":root{--bg:#0b0f17;--card:#131a26;--bd:#253349;--fg:#e6edf7;--mut:#9fb0c7;",
        "--ok:#34d399;--cy:#38bdf8;--wn:#fbbf24;--cr:#f87171}",
        "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);",
        "font:14px/1.45 system-ui,sans-serif}a{color:var(--cy);text-decoration:none}",
        ".mono{font-family:ui-monospace,Menlo,monospace}.muted{color:var(--mut)}",
        ".pip-header{display:flex;flex-wrap:wrap;gap:10px;align-items:center;",
        "justify-content:space-between;padding:12px 18px;border-bottom:1px solid var(--bd);",
        "background:#0f1622}.pip-header h1{margin:0;font-size:16px}",
        ".pip-main{max-width:1280px;margin:0 auto;padding:16px;display:grid;gap:16px}",
        ".alert-banner{background:#2f1719;border:1px solid var(--cr);border-radius:10px;",
        "padding:14px;display:grid;gap:10px}.alert-banner h2{margin:0;font-size:15px;",
        "color:#fecaca}",
        ".reconcile-row{display:flex;flex-wrap:wrap;gap:8px;align-items:center;",
        "justify-content:space-between;padding:10px;border-radius:8px;",
        "background:#1a0f12;border:1px solid #5b232a}",
        ".reconcile-form{display:flex;flex-wrap:wrap;gap:6px;align-items:center}",
        ".pip-grid{display:grid;gap:16px;grid-template-columns:repeat(auto-fill,minmax(320px,1fr))}",
        ".pip-card{background:var(--card);border:1px solid var(--bd);border-radius:10px;",
        "padding:12px;display:grid;gap:10px}.pip-card-head{display:flex;gap:8px;",
        "align-items:center;justify-content:space-between}.pip-frame-box{",
        "background:#090d14;border:1px solid var(--bd);border-radius:8px;overflow:hidden;",
        "aspect-ratio:16/9;display:flex;align-items:center;justify-content:center}",
        ".pip-frame-img{width:100%;height:100%;object-fit:contain;display:block}",
        ".pip-meta{display:grid;grid-template-columns:auto 1fr;gap:4px 10px;margin:0;",
        "font-size:12px}",
        ".pip-meta dt{color:var(--mut)}.pip-meta dd{margin:0;overflow:hidden;",
        "text-overflow:ellipsis;white-space:nowrap}.pill{display:inline-flex;",
        "align-items:center;min-height:24px;padding:2px 9px;border-radius:999px;",
        "border:1px solid var(--bd);background:#0d1420;font-size:12px}",
        ".pill-ok{border-color:var(--ok);color:var(--ok)}",
        ".pill-warn{border-color:var(--wn);color:var(--wn)}",
        ".pill-critical{border-color:var(--cr);color:var(--cr)}",
        ".pill-tier{border-color:var(--cy);color:var(--cy)}",
        "input{min-height:30px;padding:4px 8px;border-radius:6px;border:1px solid var(--bd);",
        "background:#0b111c;color:var(--fg);font-size:13px}",
        ".btn{min-height:30px;padding:5px 12px;border-radius:6px;border:1px solid var(--cy);",
        "background:#12253a;color:var(--fg);font-weight:600;font-size:12px;cursor:pointer}",
        ".btn-danger{border-color:var(--cr);background:#3b151a}",
        "dialog.pip-modal{background:var(--card);color:var(--fg);border:1px solid var(--cy);",
        "border-radius:12px;padding:16px;max-width:860px;width:94%}",
        "dialog.pip-modal::backdrop{background:rgba(4,8,14,.78)}",
        ".pip-modal-img{width:100%;max-height:68vh;object-fit:contain;background:#090d14;",
        "border-radius:8px;border:1px solid var(--bd)}",
    )
)

PIP_JS = "".join(
    (
        "(function(){const modal=document.getElementById('pip-expand-modal');",
        "const mTitle=document.getElementById('pip-modal-title');",
        "const mImg=document.getElementById('pip-modal-img');",
        "const mMeta=document.getElementById('pip-modal-meta');",
        "const closeBtn=document.getElementById('pip-modal-close');",
        "if(closeBtn&&modal)closeBtn.addEventListener('click',function(){modal.close();});",
        "document.querySelectorAll('[data-pip-expand]').forEach(function(btn){",
        "btn.addEventListener('click',function(){if(!modal)return;",
        "if(mTitle)mTitle.textContent=btn.dataset.deskId+' — '+btn.dataset.activeApp;",
        "if(mImg)mImg.src=btn.dataset.frameSrc||'';",
        "if(mMeta)mMeta.textContent=btn.dataset.meta||'';",
        "if(typeof modal.showModal==='function')modal.showModal();});});",
        "document.querySelectorAll('.reconcile-form').forEach(function(form){",
        "form.addEventListener('submit',async function(ev){ev.preventDefault();",
        "const token=window.sessionStorage.getItem('rdk_approve_token')||'';",
        "const entryId=form.dataset.entryId||'';",
        "const input=form.querySelector('input[name=resolution]');",
        "const res=input?input.value.trim():'';if(!res)return;",
        "const resp=await fetch('/api/pip/reconcile',{method:'POST',",
        "headers:{'Content-Type':'application/json','X-Raildeck-Approve-Token':token},",
        "body:JSON.stringify({entry_id:entryId,resolution:res})});",
        "if(resp.ok)window.location.reload();});});})();",
    )
)


def _norm_session(item: Mapping[str, Any] | PipSessionSnapshot) -> dict[str, str]:
    raw = item.to_dict() if isinstance(item, PipSessionSnapshot) else dict(item)
    return {
        "desk_id": str(raw.get("desk_id") or "desk-unknown"),
        "run_id": str(raw.get("run_id") or ""),
        "task_id": str(raw.get("task_id") or ""),
        "display_backend": str(raw.get("display_backend") or "unknown"),
        "active_app": str(raw.get("active_app") or "unknown"),
        "window_title": str(raw.get("window_title") or ""),
        "current_url": str(raw.get("current_url") or ""),
        "step_status": str(raw.get("step_status") or "idle").lower(),
        "frame_sha256": str(raw.get("frame_sha256") or ""),
        "frame_mime": str(raw.get("frame_mime") or ""),
        "frame_b64": str(raw.get("frame_b64") or ""),
        "updated_at": str(raw.get("updated_at") or ""),
    }


def _norm_reconciliation(item: Mapping[str, Any] | EffectJournalEntry) -> dict[str, str]:
    raw = item.model_dump(mode="json") if isinstance(item, EffectJournalEntry) else dict(item)
    return {
        "entry_id": str(raw.get("entry_id") or ""),
        "proposal_id": str(raw.get("proposal_id") or ""),
        "status": str(raw.get("status") or "ambiguous"),
        "pre_frame_sha256": str(raw.get("pre_frame_sha256") or ""),
        "error": str(raw.get("error") or "Unverified computer-use effect requires reconciliation."),
    }


def _safe_frame_data_uri(mime: str, frame_b64: str) -> str:
    cleaned_mime = mime.strip().lower()
    cleaned_b64 = frame_b64.strip()
    if cleaned_mime not in _ALLOWED_IMAGE_MIMES or not cleaned_b64:
        return ""
    if not _BASE64_RE.match(cleaned_b64):
        return ""
    return f"data:{cleaned_mime};base64,{cleaned_b64}"


def _render_reconcile_banner(pending: list[dict[str, str]]) -> Node | None:
    if not pending:
        return None
    rows: list[Node] = []
    for entry in pending:
        rows.append(
            el(
                "div",
                {"class_": "reconcile-row", "data_entry_id": entry["entry_id"]},
                el(
                    "div",
                    None,
                    el("strong", {"class_": "mono"}, entry["entry_id"]),
                    " ",
                    el("span", {"class_": "pill pill-critical"}, entry["status"]),
                    el("div", {"class_": "muted"}, entry["error"]),
                ),
                el(
                    "form",
                    {"class_": "reconcile-form", "data_entry_id": entry["entry_id"]},
                    el(
                        "input",
                        {
                            "type": "text",
                            "name": "resolution",
                            "placeholder": "Resolution note (e.g. verified-no-effect)",
                            "required": True,
                        },
                    ),
                    el("button", {"type": "submit", "class_": "btn btn-danger"}, "Reconcile"),
                ),
            )
        )
    return el(
        "section",
        {"id": "reconcile-alert-banner", "class_": "alert-banner", "role": "alert"},
        el(
            "h2",
            None,
            f"Ambiguous Effect Alert — {len(pending)} Action(s) Blocked Pending Reconciliation",
        ),
        *rows,
    )


def _render_session_card(sess: dict[str, str]) -> Node:
    badge_cls = _STATUS_BADGE_CLASS.get(sess["step_status"], "pill")
    frame_uri = _safe_frame_data_uri(sess["frame_mime"], sess["frame_b64"])
    frame_node: Node = (
        el(
            "img",
            {
                "class_": "pip-frame-img",
                "src": frame_uri,
                "alt": f"Virtual desktop frame for {sess['desk_id']}",
            },
        )
        if frame_uri
        else el("span", {"class_": "muted mono"}, "No frame captured")
    )
    meta_summary = (
        f"backend={sess['display_backend']} | url={sess['current_url']} | "
        f"sha256={sess['frame_sha256'][:12]}"
    )
    return el(
        "article",
        {"class_": "pip-card", "data_desk_id": sess["desk_id"], "data_status": sess["step_status"]},
        el(
            "div",
            {"class_": "pip-card-head"},
            el("strong", {"class_": "mono"}, sess["desk_id"]),
            el("span", {"class_": badge_cls}, sess["step_status"]),
        ),
        el("div", {"class_": "pip-frame-box"}, frame_node),
        el(
            "dl",
            {"class_": "pip-meta"},
            el("dt", None, "App"),
            el("dd", None, sess["active_app"]),
            el("dt", None, "Title"),
            el("dd", None, sess["window_title"]),
            el("dt", None, "URL"),
            el("dd", {"class_": "mono"}, sess["current_url"] or "—"),
            el("dt", None, "Backend"),
            el("dd", {"class_": "mono"}, sess["display_backend"]),
            el("dt", None, "Frame"),
            el("dd", {"class_": "mono"}, sess["frame_sha256"][:16] or "—"),
        ),
        el(
            "button",
            {
                "type": "button",
                "class_": "btn",
                "data_pip_expand": "true",
                "data_desk_id": sess["desk_id"],
                "data_active_app": sess["active_app"],
                "data_frame_src": frame_uri,
                "data_meta": meta_summary,
            },
            "Expand PiP",
        ),
    )


def render_pip_html(
    sessions: Sequence[Mapping[str, Any] | PipSessionSnapshot],
    pending_reconciliations: Sequence[Mapping[str, Any] | EffectJournalEntry] = (),
) -> str:
    """Render the calm, XSS-escaped HTML5 Live Virtual-Desktop PiP Monitor Grid."""
    norm_sessions = [_norm_session(item) for item in sessions]
    norm_pending = [_norm_reconciliation(item) for item in pending_reconciliations]
    banner = _render_reconcile_banner(norm_pending)

    grid_children: list[Node] = (
        [_render_session_card(sess) for sess in norm_sessions]
        if norm_sessions
        else [
            el(
                "div",
                {"class_": "pip-card", "id": "pip-empty-state"},
                el("strong", None, "No active virtual-desktop PiP sessions"),
                el(
                    "p",
                    {"class_": "muted"},
                    "Tier 4 virtual desktops appear here once a governed computer-use step runs.",
                ),
            )
        ]
    )

    modal = el(
        "dialog",
        {"id": "pip-expand-modal", "class_": "pip-modal", "aria_labelledby": "pip-modal-title"},
        el(
            "div",
            {"class_": "pip-card-head"},
            el("h3", {"id": "pip-modal-title"}, "Virtual Desktop Preview"),
            el("button", {"type": "button", "id": "pip-modal-close", "class_": "btn"}, "Close"),
        ),
        el("img", {"id": "pip-modal-img", "class_": "pip-modal-img", "alt": "Expanded PiP frame"}),
        el("p", {"id": "pip-modal-meta", "class_": "muted mono"}),
    )

    state_json = safe_json_for_script(
        {"session_count": len(norm_sessions), "pending_reconciliations": len(norm_pending)}
    )
    doc = el(
        "html",
        {"lang": "en"},
        el(
            "head",
            None,
            el("meta", {"charset": "utf-8"}),
            el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
            el("title", None, "Raildeck — Virtual-Desktop PiP Monitors"),
            el("style", None, raw_svg(PIP_CSS)),
        ),
        el(
            "body",
            {"id": "raildeck-pip-app", "data_blocked": "true" if norm_pending else "false"},
            el(
                "header",
                {"class_": "pip-header"},
                el("h1", None, "Raildeck Virtual-Desktop PiP Monitors"),
                el(
                    "div",
                    None,
                    el("span", {"class_": "pill pill-tier"}, f"{len(norm_sessions)} desktop(s)"),
                    " ",
                    el("a", {"href": "/", "class_": "btn"}, "Command Deck"),
                ),
            ),
            el(
                "main",
                {"class_": "pip-main"},
                banner,
                el("section", {"id": "pip-grid", "class_": "pip-grid"}, *grid_children),
                modal,
            ),
            el("script", {"type": "application/json", "id": "pip-state"}, raw_svg(state_json)),
            el("script", None, raw_svg(PIP_JS)),
        ),
    )
    return "<!doctype html>" + render(doc)
