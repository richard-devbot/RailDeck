"""Extracted MCP playbook/lens/workspace-skill resources and URI recommender (Layer 5)."""

from __future__ import annotations

import hashlib
import importlib
import json
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypedDict, Unpack

from raildeck.surfaces.mcp._skills_tool import query_ws_skill_rows, verify_ws_skill_bytes

_PREVIEW_CHARS = 240
_CORE_SKILL_STAGES: dict[str, tuple[str, ...]] = {
    "plan-eng-review": ("04-planning", "06-architecture"), "code-review-pr": ("07-code",),
    "investigate": ("07-code", "08-testing", "11-feedback-loop"), "qa-only": ("08-testing",),
    "security-owasp": ("07-code", "12-security-threat-model", "13-compliance-checker"),
    "document-release": ("03-documentation", "09-deployment", "10-summary"),
}
_CORE_SKILL_PRACTICES: dict[str, str] = {
    "plan-eng-review": "architecture-design", "code-review-pr": "app-engineering",
    "investigate": "app-engineering", "qa-only": "qa-sdet-verification",
    "security-owasp": "security-appsec-redteam", "document-release": "release-sre-delivery",
}
_ALL_WS_STATUSES = ("approved", "proposed", "rejected", "deprecated")
_PacksLoader = Callable[[], Any | None]


class RecommendOptions(TypedDict, total=False):
    objective: str
    practice: str | None


class SearchSkillOptions(TypedDict, total=False):
    practice: str | None
    workspace_root: Path | None
    packs_loader: _PacksLoader | None


class PlaybookToolOptions(TypedDict, total=False):
    packs_loader: _PacksLoader | None
    session_role: str


def _load_meta(raw: Any) -> dict[str, Any]:
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, dict) else {}
    except ValueError:
        return {}


def _abbreviate(text: str, chars: int = _PREVIEW_CHARS) -> str:
    c = " ".join(text.split())
    return c if len(c) <= chars else c[: chars - 3].rstrip() + "..."


def load_optional_packs_catalog() -> Any | None:
    """Dynamically load optional `raildeck_packs.catalog` without a hard core dependency."""
    try:
        return importlib.import_module("raildeck_packs.catalog")
    except ImportError:
        return None


def stage_playbook_uri(stage: str | None) -> str | None:
    """Return canonical `raildeck://playbook/stage/<id>` URI for a stage slug."""
    if not isinstance(stage, str) or not stage.strip():
        return None
    from raildeck.playbooks.loader import PlaybookNotFoundError, normalize_stage_id
    try:
        return f"raildeck://playbook/stage/{normalize_stage_id(stage)}"
    except PlaybookNotFoundError:
        return f"raildeck://playbook/stage/{stage.strip().lower()}"


def recommend_for_stage(
    workspace_root: Path | str, stage_id: str | None, role: str = "builder",
    **options: Unpack[RecommendOptions],
) -> dict[str, list[str]]:
    """Return lightweight URI-only stack tags, recommended lenses, and recommended skills."""
    if not isinstance(stage_id, str) or not stage_id.strip():
        return {"detected_stack_tags": [], "recommended_lens_uris": [],
                "recommended_skill_uris": []}
    from raildeck.runtime.context.skill_router import DomainSkillRouter, RoutingRequest
    from raildeck.runtime.stages.stack_probe import detect_stack_tags
    ws_path = Path(workspace_root)
    req = RoutingRequest(
        stage_id, role, detect_stack_tags(ws_path), str(options.get("objective") or ""),
        workspace_root=ws_path, practice=options.get("practice"),
    )
    routed = DomainSkillRouter().route(req)
    return {"detected_stack_tags": list(routed.detected_stack_tags),
            "recommended_lens_uris": list(routed.lens_uris),
            "recommended_skill_uris": list(routed.skill_uris)}


def playbook_resource_templates() -> list[dict[str, Any]]:
    """Return URI templates for Raildeck core playbooks, lenses, workspace skills, and packs."""
    specs = (
        ("raildeck://playbook/stage/{stage_id}", "Stage Playbook"),
        ("raildeck://playbook/core/{role}", "Core Role Playbook"),
        ("raildeck://playbook/lens/{lens_id}", "Cognitive Lens Playbook"),
        ("raildeck://skill/{skill_id}", "Skill Playbook"),
        ("raildeck://skill/workspace/{skill_id}", "Workspace Approved Skill"),
        ("raildeck://playbook/specialist/{specialist_id}", "Specialist Playbook"),
        ("raildeck://playbook/compliance/{pack_id}", "Compliance Mapping"),
    )
    return [{"uriTemplate": u, "name": n, "mimeType": "text/markdown"} for u, n in specs]


def _md_res(uri: str, name: str, desc: str) -> dict[str, Any]:
    return {"uri": uri, "name": name, "description": desc, "mimeType": "text/markdown"}


def _pack_resources(packs_mod: Any, seen: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    entries = (
        *((sk, "raildeck://skill/") for sk in packs_mod.list_skills()),
        *((sp, "raildeck://playbook/specialist/") for sp in packs_mod.list_specialists()),
        *((pk, "raildeck://playbook/compliance/") for pk in packs_mod.list_packs()
          if str(pk.get("id") or "").startswith("compliance-")),
    )
    for e, pfx in entries:
        if (uri := f"{pfx}{e['id']}") not in seen:
            seen.add(uri)
            out.append(_md_res(uri, str(e.get("name") or e["id"]),
                               _abbreviate(str(e.get("description") or ""))))
    return out


def _workspace_resources(workspace_root: Path, seen: set[str]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for row in query_ws_skill_rows(workspace_root, ("approved",)):
        if verify_ws_skill_bytes(workspace_root, str(row["file_path"]), str(row["sha256"])) is None:
            continue
        sid, uri = str(row["skill_id"]), f"raildeck://skill/workspace/{row['skill_id']}"
        if uri not in seen:
            seen.add(uri)
            meta = _load_meta(row["metadata_json"])
            raw_desc = str(meta.get("tier1_summary") or f"Workspace skill ({row['practice']})")
            out.append(_md_res(uri, sid, _abbreviate(raw_desc)))
    return out


def list_playbook_resources(
    *, packs_loader: _PacksLoader | None = None, workspace_root: Path | None = None
) -> list[dict[str, Any]]:
    """Build lightweight MCP resources/list metadata for core, workspace skills, and packs."""
    from raildeck.playbooks.loader import list_playbooks
    resources, seen = list[dict[str, Any]](), set[str]()
    for it in list_playbooks(include_lenses=True, include_rubrics=False, caller_role="builder"):
        seen.add(uri := str(it["uri"]))
        desc = f"Raildeck {it['kind']} ({it['id']}, sha256={str(it['sha256'])[:12]})."
        resources.append(_md_res(uri, str(it["title"]), desc))
    if workspace_root is not None:
        resources.extend(_workspace_resources(workspace_root, seen))
    if packs_mod := (load_optional_packs_catalog if packs_loader is None else packs_loader)():
        resources.extend(_pack_resources(packs_mod, seen))
    return resources


def _append_workspace_hits(
    ws_root: Path, filters: tuple[list[str], str | None, str | None],
    state: tuple[list[dict[str, Any]], set[tuple[str, str]], int],
) -> None:
    tokens, stage_key, practice_key = filters
    results, seen, cap = state
    for row in query_ws_skill_rows(ws_root, ("approved", "proposed"), practice=practice_key):
        if len(results) >= cap:
            break
        sid, status = str(row["skill_id"]), str(row["status"])
        if status == "approved" and (
            verify_ws_skill_bytes(ws_root, str(row["file_path"]), str(row["sha256"])) is None
        ):
            continue
        meta = _load_meta(row["metadata_json"])
        stages = [str(s).lower() for s in meta.get("stage_ids", [])]
        if stage_key is not None and stage_key not in stages:
            continue
        tags = [str(t).lower() for t in meta.get("stack_tags", [])]
        tier1 = str(meta.get("tier1_summary") or "")
        hay = f"{sid} {row['practice']} {' '.join(tags)} {tier1}".lower()
        if not all(tok in hay for tok in tokens) or ("workspace-skill", sid) in seen:
            continue
        seen.add(("workspace-skill", sid))
        results.append({
            "id": sid, "kind": "workspace-skill", "source": "workspace",
            "uri": f"raildeck://skill/workspace/{sid}", "name": sid,
            "practice": str(row["practice"]), "status": status,
            "trust_tier": str(row["trust_tier"]), "requires_human_approval": status == "proposed",
            "sha256": str(row["sha256"]), "description": _abbreviate(tier1), "stage_ids": stages,
        })


def _append_pack_hits(
    packs_mod: Any, filters: tuple[str, str | None, str | None],
    state: tuple[list[dict[str, Any]], set[tuple[str, str]], int],
) -> None:
    query, stage, practice = filters
    results, seen, cap = state
    try:
        hits = packs_mod.search_catalog(
            query, stage=stage, practice=practice, limit=cap + len(seen) + 8
        )
    except TypeError:
        hits = packs_mod.search_catalog(query, stage=stage, limit=cap + len(seen) + 8)
    for hit in hits:
        raw_kind, hid = str(hit.get("kind") or "skill"), str(hit.get("id") or "")
        kind = "compliance" if raw_kind == "pack" else raw_kind
        if practice is not None and str(hit.get("practice") or "").strip().lower() != practice:
            continue
        if (raw_kind == "pack" and not hid.startswith("compliance-")) or (kind, hid) in seen:
            continue
        seen.add((kind, hid))
        uri = f"raildeck://{'skill' if kind == 'skill' else f'playbook/{kind}'}/{hid}"
        results.append({
            "id": hid, "kind": kind, "source": "raildeck-packs", "uri": uri,
            "name": str(hit.get("name") or hid), "practice": str(hit.get("practice") or ""),
            "description": _abbreviate(str(hit.get("description") or "")),
            "stage_ids": list(hit.get("stage_ids") or []),
        })
        if len(results) >= cap:
            break


def search_skills_and_packs(
    query: str = "", *, stage: str | None = None, limit: int = 10,
    **options: Unpack[SearchSkillOptions],
) -> dict[str, Any]:
    """Search core skills, lenses, workspace skills (approved/proposed), and optional packs."""
    import raildeck.playbooks.loader as pl
    cleaned = query.strip()
    stage_key = stage.strip().lower() if isinstance(stage, str) and stage.strip() else None
    raw_pr = options.get("practice")
    practice_key = raw_pr.strip().lower() if isinstance(raw_pr, str) and raw_pr.strip() else None
    ws_root, packs_loader = options.get("workspace_root"), options.get("packs_loader")
    tokens, cap = [t for t in cleaned.lower().split() if t], max(1, min(int(limit), 50))
    results, seen = list[dict[str, Any]](), set[tuple[str, str]]()
    core_items = [
        ("skill", pl.load_core_skill(sid), _CORE_SKILL_STAGES.get(sid, ()))
        for sid in pl.CORE_SKILL_IDS
    ] + [
        ("lens", (d := pl.load_lens(lid)), d.meta.stage_ids or pl.LENS_STAGE_MAP.get(lid, ()))
        for lid in (pl.COGNITIVE_LENS_IDS if tokens else ())
    ]
    for kind, doc, stages in core_items:
        doc_pr = (doc.meta.practice or _CORE_SKILL_PRACTICES.get(doc.id, "")).strip().lower()
        if practice_key is not None and (kind != "skill" or doc_pr != practice_key):
            continue
        hay = f"{kind} {doc.id} {doc.title} {doc.content[:400]}".lower()
        if (stage_key is None or stage_key in stages) and all(tok in hay for tok in tokens):
            seen.add((kind, doc.id))
            results.append({"id": doc.id, "kind": kind, "source": "core", "uri": doc.uri,
                            "name": doc.title, "sha256": doc.sha256, "stage_ids": list(stages)})
    if ws_root is not None and len(results) < cap:
        _append_workspace_hits(ws_root, (tokens, stage_key, practice_key), (results, seen, cap))
    packs_mod = (load_optional_packs_catalog if packs_loader is None else packs_loader)()
    if packs_mod is not None and len(results) < cap:
        _append_pack_hits(packs_mod, (cleaned, stage_key, practice_key), (results, seen, cap))
    trimmed = results[:cap]
    return {"query": cleaned, "stage": stage_key, "practice": practice_key,
            "packs_installed": packs_mod is not None, "count": len(trimmed), "skills": trimmed}


def fetch_pack_markdown(
    entry_id: str, kind: str, *, packs_loader: _PacksLoader | None = None
) -> dict[str, Any]:
    """Fetch a SHA-256-verified Markdown body from optional `raildeck-packs`."""
    packs_mod = (load_optional_packs_catalog if packs_loader is None else packs_loader)()
    if packs_mod is None:
        raise ValueError(
            f"Optional package raildeck-packs is required for {kind} {entry_id!r} "
            "(install with: pip install raildeck[packs])."
        )
    if kind in {"skill", "specialist"}:
        is_sk = kind == "skill"
        meta = (packs_mod.get_skill if is_sk else packs_mod.get_specialist)(entry_id)
        eid, title = str(meta["id"]), str(meta.get("name") or meta["id"])
        body = str((packs_mod.get_skill_body if is_sk else packs_mod.get_specialist_body)(entry_id))
        uri = f"raildeck://{'skill' if is_sk else 'playbook/specialist'}/{eid}"
    elif kind == "compliance":
        eid = title = entry_id.strip()
        body, uri = str(packs_mod.get_compliance_map(entry_id)), f"raildeck://playbook/compliance/{eid}"
    else:
        raise ValueError(f"Unsupported skill playbook kind: {kind!r}")
    raw = body.encode("utf-8")
    return {"id": eid, "kind": kind, "source": "raildeck-packs", "uri": uri, "title": title,
            "sha256": hashlib.sha256(raw).hexdigest(), "bytes_len": len(raw), "content": body}


def _read_workspace_skill_resource(workspace_root: Path | None, skill_id: str) -> dict[str, Any]:
    if workspace_root is None:
        raise ValueError("workspace_root is required for raildeck://skill/workspace/ resources.")
    cleaned = skill_id.strip()
    rows = query_ws_skill_rows(workspace_root, _ALL_WS_STATUSES, skill_id=cleaned)
    if not rows:
        raise KeyError(f"Unknown workspace skill: {cleaned!r}")
    row, status = rows[0], str(rows[0]["status"])
    if status != "approved":
        raise PermissionError(
            f"Workspace skill {cleaned!r} is not approved (status={status!r}); human gate required."
        )
    from raildeck.kernel.trust import verify_workspace_skill_row

    if not verify_workspace_skill_row(row, workspace_root):
        raise PermissionError(
            f"Workspace skill {cleaned!r} lacks a valid operator Ed25519 approval signature."
        )
    expected_sha = str(row["sha256"])
    raw = verify_ws_skill_bytes(workspace_root, str(row["file_path"]), expected_sha)
    if raw is None:
        from raildeck.kernel.workspace_skills import WorkspaceSkillTamperError
        raise WorkspaceSkillTamperError(f"Workspace skill {cleaned!r} failed SHA-256 verification.")
    meta = {
        "sha256": expected_sha, "kind": "workspace-skill", "source": "workspace",
        "practice": str(row["practice"]), "trust_tier": str(row["trust_tier"]),
        "approved_by": str(row["approved_by"]),
    }
    uri = f"raildeck://skill/workspace/{cleaned}"
    return {"contents": [{"uri": uri, "mimeType": "text/markdown", "text": raw.decode("utf-8"),
                          "_meta": meta}]}


def _pack_md(uri: str, item: dict[str, Any], kind: str) -> dict[str, Any]:
    meta = {"sha256": item["sha256"], "kind": kind, "source": "raildeck-packs"}
    return {"contents": [{"uri": uri, "mimeType": "text/markdown",
                          "text": item["content"], "_meta": meta}]}


def handle_playbook_tool(
    name: str, args: dict[str, Any], workspace_root: Path, **options: Unpack[PlaybookToolOptions],
) -> dict[str, Any]:
    """Dispatch `get_stage_playbook`, `discover_skills`, and `get_skill_playbook`."""
    import raildeck.playbooks.loader as pl

    packs_loader, raw_role = options.get("packs_loader"), options.get("session_role", "builder")
    pinned_role = str(raw_role or "builder").strip().lower() or "builder"
    if name == "get_stage_playbook":
        doc, std = pl.load_stage_playbook(str(args["stage_id"])), pl.load_operating_standard()
        out: dict[str, Any] = {
            "stage_id": doc.id, "role": pinned_role, "playbook_uri": doc.uri, "title": doc.title,
            "sha256": doc.sha256, "bytes_len": doc.bytes_len, "content": doc.content,
            "operating_standard": {"uri": std.uri, "title": std.title, "sha256": std.sha256},
            "rubric_included": False, **recommend_for_stage(workspace_root, doc.id, pinned_role),
        }
        if pinned_role in pl.VALIDATOR_ROLES:
            rub = pl.load_stage_rubric(doc.id, caller_role=pinned_role)
            out["rubric_included"] = True
            out["rubric"] = {"uri": rub.uri, "title": rub.title,
                             "sha256": rub.sha256, "content": rub.content}
        return out
    if name == "discover_skills":
        st = s.strip() if isinstance(s := args.get("stage"), str) and s.strip() else None
        pr = p.strip() if isinstance(p := args.get("practice"), str) and p.strip() else None
        return search_skills_and_packs(
            str(args.get("query") or ""), stage=st, limit=int(args.get("limit") or 10),
            practice=pr, workspace_root=workspace_root, packs_loader=packs_loader,
        )
    sid, kind = str(args["skill_id"]).strip(), str(args.get("kind") or "skill").strip().lower()
    if kind == "workspace-skill" or (
        kind == "skill"
        and sid.lower() not in pl.CORE_SKILL_IDS
        and bool(query_ws_skill_rows(workspace_root, ("approved",), skill_id=sid))
    ):
        item = _read_workspace_skill_resource(workspace_root, sid)["contents"][0]
        m = item["_meta"]
        return {"id": sid, "kind": "workspace-skill", "source": "workspace", "uri": item["uri"],
                "title": sid, "sha256": m["sha256"], "bytes_len": len(item["text"].encode()),
                "content": item["text"], "practice": m["practice"],
                "trust_tier": m["trust_tier"], "approved_by": m["approved_by"]}
    if kind == "lens" or (kind == "skill" and sid.lower() in pl.CORE_SKILL_IDS):
        doc = (
            pl.load_lens(sid, caller_role=pinned_role)
            if kind == "lens"
            else pl.load_core_skill(sid)
        )
        return {"id": doc.id, "kind": kind, "source": "core", "uri": doc.uri, "title": doc.title,
                "sha256": doc.sha256, "bytes_len": doc.bytes_len, "content": doc.content}
    return fetch_pack_markdown(sid, kind, packs_loader=packs_loader)


def read_playbook_resource(
    uri: str, *, packs_loader: _PacksLoader | None = None,
    session_role: str = "builder", workspace_root: Path | None = None,
) -> dict[str, Any]:
    """Read a `raildeck://playbook/...` or `raildeck://skill/...` MCP resource."""
    from raildeck.playbooks.loader import PlaybookNotFoundError, resolve_playbook_uri

    if uri.startswith("raildeck://skill/workspace/"):
        return _read_workspace_skill_resource(workspace_root, uri[27:])
    pinned_role = str(session_role or "builder").strip().lower() or "builder"
    for pfx, kind in (
        ("raildeck://playbook/specialist/", "specialist"),
        ("raildeck://playbook/compliance/", "compliance"),
    ):
        if uri.startswith(pfx):
            item = fetch_pack_markdown(uri.removeprefix(pfx), kind, packs_loader=packs_loader)
            return _pack_md(uri, item, kind)
    try:
        doc = resolve_playbook_uri(uri, caller_role=pinned_role)
        meta: dict[str, Any] = {"sha256": doc.sha256, "kind": doc.kind, "id": doc.id}
        if doc.kind == "lens":
            meta.update({"stage_ids": list(doc.meta.stage_ids), "roles": list(doc.meta.roles)})
        return {"contents": [{"uri": doc.uri, "mimeType": "text/markdown",
                              "text": doc.content, "_meta": meta}]}
    except PlaybookNotFoundError:
        if not uri.startswith("raildeck://skill/"):
            raise
        item = fetch_pack_markdown(uri[17:], "skill", packs_loader=packs_loader)
        return _pack_md(uri, item, "skill")
