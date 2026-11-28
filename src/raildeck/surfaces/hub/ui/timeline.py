"""Calm HTML5 Time-Travel Timeline Scrubber & Forking UI for Raildeck Command Deck."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import asdict, is_dataclass
from typing import Any

from raildeck.surfaces.hub.ui.shell import DECK_CSS
from raildeck.surfaces.hub.ui.vdom import Node, RawSvg, el, render, safe_json_for_script

TIMELINE_EXTRA_CSS = "".join(
    (
        ".scrubber-wrap{display:grid;gap:10px}.scrubber-range{width:100%;accent-color:var(--cy)}",
        ".step-track{display:flex;flex-wrap:wrap;gap:6px}",
        ".step-chip{min-height:28px;padding:4px 10px;border-radius:999px;",
        "border:1px solid var(--b);background:var(--c2);color:var(--f);font-size:12px;",
        "cursor:pointer}.step-chip[data-selected='true']{border-color:var(--cy);background:var(--s)}",
        ".diff-grid{display:grid;gap:12px;grid-template-columns:1fr 2fr}",
        "@media(max-width:900px){.diff-grid{grid-template-columns:1fr}}",
        ".file-list{list-style:none;margin:0;padding:0;display:grid;gap:4px}",
        ".file-item{padding:4px 8px;border:1px solid var(--b);border-radius:6px;",
        "background:var(--c2);font-size:12px}.diff-block{margin:0;padding:10px;",
        "border-radius:6px;border:1px solid var(--b);background:var(--s);color:var(--f);",
        "overflow:auto;font-size:12px;line-height:1.45;white-space:pre-wrap}",
        ".diff-card{display:grid;gap:6px;padding:8px;border:1px solid var(--b);",
        "border-radius:8px;background:var(--c2)}.fork-grid{display:grid;gap:10px;",
        "grid-template-columns:repeat(auto-fit,minmax(220px,1fr))}",
        ".fork-field{display:grid;gap:4px}.fork-field label{font-size:12px;color:var(--m)}",
        "textarea{min-height:68px;padding:6px 8px;border-radius:6px;border:1px solid var(--b);",
        "background:var(--s);color:var(--f);font:13px/1.4 system-ui,sans-serif}",
    )
)

TIMELINE_JS = "".join(
    (
        "(function(){const bootEl=document.getElementById('rdk-timeline-boot');",
        "if(!bootEl)return;let boot={};try{boot=JSON.parse(bootEl.textContent||'{}');}catch(_e){}",
        "const nodes=Array.isArray(boot.checkpoints)?boot.checkpoints:[];",
        "const runId=String(boot.run_id||''),csrfHint=String(boot.csrf_hint||'');",
        "const scrubber=document.getElementById('timeline-scrubber');",
        "const readout=document.getElementById('scrubber-readout');",
        "const cpInput=document.getElementById('fork-checkpoint-id');",
        "const filesEl=document.getElementById('timeline-files');",
        "const diffsEl=document.getElementById('timeline-diffs');",
        "const metaEl=document.getElementById('selected-checkpoint-meta');",
        "const forkForm=document.getElementById('timeline-fork-form');",
        "const forkStatus=document.getElementById('fork-status');",
        "const TOKEN_KEY='rdk_approve_token';",
        "function authHeaders(){const h={'Content-Type':'application/json'};",
        "const t=window.sessionStorage.getItem(TOKEN_KEY)||'';",
        "if(t)h['X-Raildeck-Approve-Token']=t;if(csrfHint)h['X-Raildeck-CSRF']=csrfHint;",
        "return h;}",
        "function renderDetails(insp){if(!insp||!insp.node)return;const n=insp.node;",
        "if(cpInput)cpInput.value=String(n.checkpoint_id||'');",
        "if(readout)readout.textContent='Step '+n.step_seq+' — '+String(n.label||n.checkpoint_id);",
        "if(metaEl){metaEl.textContent='';const pill=document.createElement('span');",
        "pill.className=insp.verified?'pill pill-ok':'pill pill-critical';",
        "pill.textContent=insp.verified?'SHA-256 Verified':'Integrity Mismatch';",
        "const dig=document.createElement('span');dig.className='pill mono';",
        "dig.textContent=String(n.tree_digest||'');",
        "const st=document.createElement('span');st.className='pill pill-tier';",
        "st.textContent=String(n.strategy||'');metaEl.append(pill,dig,st);}",
        "if(filesEl){filesEl.textContent='';(insp.files||[]).forEach(function(f){",
        "const li=document.createElement('li');li.className='file-item mono';",
        "li.textContent=String(f);filesEl.appendChild(li);});}",
        "if(diffsEl){diffsEl.textContent='';const ds=insp.diffs||[];",
        "if(!ds.length){const p=document.createElement('p');p.className='muted';",
        "p.textContent='No file changes from parent checkpoint.';diffsEl.appendChild(p);return;}",
        "ds.forEach(function(d){const art=document.createElement('article');",
        "art.className='diff-card';const top=document.createElement('div');",
        "top.className='receipt-top';const nm=document.createElement('strong');",
        "nm.className='mono';nm.textContent=String(d.path||'');",
        "const b=document.createElement('span');b.className='pill pill-tier';",
        "b.textContent=String(d.status||'');top.append(nm,b);",
        "const pre=document.createElement('pre');pre.className='diff-block mono';",
        "pre.textContent=String(d.unified_diff||'');art.append(top,pre);",
        "diffsEl.appendChild(art);});}}",
        "async function selectIdx(idx){const node=nodes[idx];if(!node)return;",
        "if(scrubber)scrubber.value=String(idx);",
        "document.querySelectorAll('.step-chip').forEach(function(btn){",
        "btn.dataset.selected=btn.dataset.stepIndex===String(idx)?'true':'false';});",
        "const u='/api/timeline?run_id='+encodeURIComponent(runId)+'&checkpoint_id='+",
        "encodeURIComponent(String(node.checkpoint_id||''));",
        "const r=await fetch(u,{headers:authHeaders()});",
        "if(!r.ok)return;const data=await r.json().catch(function(){return null;});",
        "if(data&&data.selected)renderDetails(data.selected);}",
        "if(scrubber)scrubber.addEventListener('input',function(){",
        "selectIdx(Number(scrubber.value||'0'));});",
        "document.querySelectorAll('.step-chip').forEach(function(btn){",
        "btn.addEventListener('click',function(){",
        "selectIdx(Number(btn.dataset.stepIndex||'0'));});});",
        "if(forkForm)forkForm.addEventListener('submit',async function(ev){",
        "ev.preventDefault();const fd=new FormData(forkForm);const payload={};",
        "fd.forEach(function(v,k){payload[k]=String(v);});",
        "const r=await fetch('/api/timeline/fork',{method:'POST',headers:authHeaders(),",
        "body:JSON.stringify(payload)});const d=await r.json().catch(function(){return {};});",
        "if(forkStatus)forkStatus.textContent=r.ok&&d.fork?",
        "'Forked '+d.fork.new_run_id+' at '+d.fork.fork_workspace_dir:",
        "'Fork failed ('+r.status+'): '+String(d.error||'unknown error');});})();",
    )
)


def _to_dict(obj: Any) -> dict[str, Any]:
    if obj is None:
        return {}
    if isinstance(obj, Mapping):
        return dict(obj)
    if hasattr(obj, "to_dict") and callable(obj.to_dict):
        res = obj.to_dict()
        return dict(res) if isinstance(res, Mapping) else {}
    if is_dataclass(obj) and not isinstance(obj, type):
        return asdict(obj)
    return {}


def _find_selected_index(
    nodes: list[dict[str, Any]],
    selected_map: dict[str, Any],
) -> int:
    if not nodes:
        return 0
    sel_node = selected_map.get("node")
    sel_id = str(sel_node.get("checkpoint_id", "")) if isinstance(sel_node, Mapping) else ""
    for idx, item in enumerate(nodes):
        if str(item.get("checkpoint_id", "")) == sel_id:
            return idx
    return len(nodes) - 1


def _render_scrubber_panel(nodes: list[dict[str, Any]], selected_idx: int) -> Node:
    if not nodes:
        return el(
            "section",
            {"id": "timeline-scrubber-panel", "class_": "panel", "aria-label": "Timeline Scrubber"},
            el("div", {"class_": "panel-head"}, el("h2", None, "Time-Travel Scrubber")),
            el("p", {"class_": "muted"}, "No checkpoints recorded for this run yet."),
        )
    active = nodes[selected_idx]
    active_lbl = active.get("label") or active.get("checkpoint_id")
    step_label = f"Step {active.get('step_seq', 0)} — {active_lbl}"
    chips = [
        el(
            "button",
            {
                "type": "button",
                "class_": "step-chip mono",
                "data-step-index": str(idx),
                "data-checkpoint-id": str(node.get("checkpoint_id", "")),
                "data-selected": "true" if idx == selected_idx else "false",
            },
            f"Step {node.get('step_seq', idx)}"
            + (f": {node.get('label')}" if node.get("label") else ""),
        )
        for idx, node in enumerate(nodes)
    ]
    range_attrs: dict[str, Any] = {
        "id": "timeline-scrubber",
        "class_": "scrubber-range",
        "type": "range",
        "min": "0",
        "max": str(max(0, len(nodes) - 1)),
        "step": "1",
        "value": str(selected_idx),
        "aria-label": "Scrub workspace checkpoint timeline",
    }
    return el(
        "section",
        {"id": "timeline-scrubber-panel", "class_": "panel", "aria-label": "Timeline Scrubber"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Time-Travel Scrubber"),
            el("output", {"id": "scrubber-readout", "class_": "pill pill-tier"}, step_label),
        ),
        el(
            "div",
            {"class_": "scrubber-wrap"},
            el("input", range_attrs),
            el("div", {"class_": "step-track", "role": "list"}, *chips),
        ),
    )


def _render_inspection_panel(selected_map: dict[str, Any], active_node: dict[str, Any]) -> Node:
    verified = bool(selected_map.get("verified", True)) if selected_map else True
    badge_cls = "pill pill-ok" if verified else "pill pill-critical"
    badge_txt = "SHA-256 Verified" if verified else "Integrity Mismatch"
    files = [str(f) for f in selected_map.get("files", [])] if selected_map else []
    raw_diffs = selected_map.get("diffs", []) if selected_map else []
    diff_cards: list[Node] = []
    for raw in raw_diffs:
        entry = _to_dict(raw)
        diff_cards.append(
            el(
                "article",
                {"class_": "diff-card", "data-diff-status": str(entry.get("status", ""))},
                el(
                    "div",
                    {"class_": "receipt-top"},
                    el("strong", {"class_": "mono"}, str(entry.get("path", ""))),
                    el("span", {"class_": "pill pill-tier"}, str(entry.get("status", ""))),
                ),
                el("pre", {"class_": "diff-block mono"}, str(entry.get("unified_diff", ""))),
            )
        )
    file_items = [el("li", {"class_": "file-item mono"}, f) for f in files]
    diffs_body: Node = (
        el("div", {"id": "timeline-diffs", "class_": "scrubber-wrap"}, *diff_cards)
        if diff_cards
        else el(
            "div",
            {"id": "timeline-diffs", "class_": "scrubber-wrap"},
            el("p", {"class_": "muted"}, "No file changes from parent checkpoint."),
        )
    )
    meta = el(
        "div",
        {"id": "selected-checkpoint-meta", "class_": "pill-row"},
        el("span", {"class_": badge_cls}, badge_txt),
        el("span", {"class_": "pill mono truncate"}, str(active_node.get("tree_digest", ""))),
        el("span", {"class_": "pill pill-tier"}, str(active_node.get("strategy", "empty"))),
    )
    return el(
        "section",
        {"id": "timeline-inspector-panel", "class_": "panel", "aria-label": "Checkpoint Diffs"},
        el("div", {"class_": "panel-head"}, el("h2", None, "Historical Tree & Diff"), meta),
        el(
            "div",
            {"class_": "diff-grid"},
            el(
                "div",
                None,
                el("h3", {"class_": "muted"}, f"Snapshot Files ({len(file_items)})"),
                el("ul", {"id": "timeline-files", "class_": "file-list"}, *file_items),
            ),
            el("div", None, el("h3", {"class_": "muted"}, "Diff Against Parent"), diffs_body),
        ),
    )


def _fork_input_field(
    field_id: str,
    name: str,
    label_text: str,
    extra: Mapping[str, Any] | None = None,
) -> Node:
    attrs: dict[str, Any] = {"id": field_id, "name": name, "type": "text"}
    if extra:
        attrs.update(extra)
    return el(
        "div",
        {"class_": "fork-field"},
        el("label", {"for": field_id}, label_text),
        el("input", attrs),
    )


def _render_fork_panel(run_id: str, active_node: dict[str, Any]) -> Node:
    cp_id = str(active_node.get("checkpoint_id", ""))
    default_fork_run = f"{run_id or 'run'}-fork-s{active_node.get('step_seq', 0)}"
    hidden_cp = {
        "id": "fork-checkpoint-id",
        "name": "checkpoint_id",
        "type": "hidden",
        "value": cp_id,
    }
    grid = el(
        "div",
        {"class_": "fork-grid"},
        _fork_input_field(
            "fork-new-run-id", "new_run_id", "Forked Run ID",
            {"value": default_fork_run, "required": True},
        ),
        _fork_input_field(
            "fork-model-hint", "model_hint", "Model Hint (Optional)",
            {"placeholder": "e.g. gemini-2.5-pro"},
        ),
        _fork_input_field(
            "fork-workspace-dir", "fork_workspace_dir", "Fork Workspace Dir (Optional)",
            {"placeholder": "Defaults to isolated .raildeck/forks/<run_id>"},
        ),
    )
    whisper_attrs = {
        "id": "fork-whisper",
        "name": "whisper",
        "placeholder": "Inject guidance for the forked timeline's next turn...",
    }
    form = el(
        "form",
        {
            "id": "timeline-fork-form",
            "method": "post",
            "action": "/api/timeline/fork",
            "class_": "scrubber-wrap",
        },
        el("input", hidden_cp),
        grid,
        el(
            "div",
            {"class_": "fork-field"},
            el("label", {"for": "fork-whisper"}, "Manager Whisper (Course Correction)"),
            el("textarea", whisper_attrs),
        ),
        el(
            "div",
            {"class_": "action-row"},
            el("button", {"type": "submit", "class_": "btn btn-ok"}, "Fork Timeline Here"),
            el("span", {"id": "fork-status", "class_": "muted", "aria-live": "polite"}),
        ),
    )
    desc = (
        "Materializes an isolated CoW copy at this checkpoint without mutating "
        "the original timeline."
    )
    return el(
        "section",
        {"id": "timeline-fork-panel", "class_": "panel", "aria-label": "Fork Timeline"},
        el(
            "div",
            {"class_": "panel-head"},
            el("h2", None, "Fork Timeline Here"),
            el("span", {"class_": "pill pill-warn"}, "Approver Auth Required"),
        ),
        el("p", {"class_": "muted"}, desc),
        form,
    )


def render_timeline_html(
    run_id: str,
    checkpoints: Sequence[Any],
    selected: Any | None = None,
    *,
    csrf_hint: str = "",
) -> str:
    """Render the calm HTML5 Time-Travel Timeline Scrubber and Forking UI."""
    nodes = [_to_dict(cp) for cp in checkpoints]
    selected_map = _to_dict(selected)
    selected_idx = _find_selected_index(nodes, selected_map)
    active_node = nodes[selected_idx] if nodes else {}
    boot_json = safe_json_for_script(
        {"run_id": run_id, "checkpoints": nodes, "csrf_hint": csrf_hint}
    )

    header = el(
        "header",
        {"class_": "deck-header"},
        el(
            "div",
            {"class_": "brand"},
            el("h1", None, "Raildeck Time-Travel Timeline"),
            el("span", {"class_": "pill mono"}, run_id or "no-run"),
        ),
        el(
            "nav",
            {"class_": "pill-row", "aria-label": "Timeline Navigation"},
            el("a", {"href": "/", "class_": "btn btn-sm btn-ghost"}, "Command Deck"),
            el("span", {"class_": "pill pill-tier"}, f"{len(nodes)} checkpoints"),
        ),
    )
    main = el(
        "main",
        {"class_": "deck-main"},
        _render_scrubber_panel(nodes, selected_idx),
        _render_inspection_panel(selected_map, active_node),
        _render_fork_panel(run_id, active_node),
    )
    head = el(
        "head",
        None,
        el("meta", {"charset": "utf-8"}),
        el("meta", {"name": "viewport", "content": "width=device-width,initial-scale=1"}),
        el("meta", {"name": "rdk-csrf-hint", "content": csrf_hint}),
        el("title", None, f"Raildeck Timeline — {run_id or 'Replay'}"),
        el("style", None, RawSvg(DECK_CSS + TIMELINE_EXTRA_CSS)),
    )
    body = el(
        "body",
        {"id": "raildeck-timeline", "data-run-id": run_id, "data-csrf-hint": csrf_hint},
        header,
        main,
        el("script", {"id": "rdk-timeline-boot", "type": "application/json"}, RawSvg(boot_json)),
        el("script", None, RawSvg(TIMELINE_JS)),
    )
    return "<!doctype html>\n" + render(el("html", {"lang": "en"}, head, body))
