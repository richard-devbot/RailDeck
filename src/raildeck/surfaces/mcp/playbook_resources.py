"""Extracted MCP playbook/lens resources and stack-aware URI recommender (Layer 5)."""

from __future__ import annotations

import hashlib
import importlib
from collections.abc import Callable
from pathlib import Path
from typing import Any, TypedDict, Unpack

_PREVIEW_CHARS = 240
_CORE_SKILL_STAGES: dict[str, tuple[str, ...]] = {
    "plan-eng-review": ("04-planning", "06-architecture"), "code-review-pr": ("07-code",),
    "investigate": ("07-code", "08-testing", "11-feedback-loop"), "qa-only": ("08-testing",),
    "security-owasp": ("07-code", "12-security-threat-model", "13-compliance-checker"),
    "document-release": ("03-documentation", "09-deployment", "10-summary"),
}
_PacksLoader = Callable[[], Any | None]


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
    workspace_root: Path | str, stage_id: str | None, role: str = "builder", objective: str = "",
) -> dict[str, list[str]]:
    """Return lightweight URI-only stack tags, recommended lenses, and recommended skills."""
    if not isinstance(stage_id, str) or not stage_id.strip():
        return {"detected_stack_tags": [], "recommended_lens_uris": [],
                "recommended_skill_uris": []}
    from raildeck.runtime.context.skill_router import DomainSkillRouter, RoutingRequest
    from raildeck.runtime.stages.stack_probe import detect_stack_tags

    tags = detect_stack_tags(workspace_root)
    routed = DomainSkillRouter().route(RoutingRequest(stage_id, role, tags, objective))
    return {
        "detected_stack_tags": list(routed.detected_stack_tags),
        "recommended_lens_uris": list(routed.lens_uris),
        "recommended_skill_uris": list(routed.skill_uris),
    }


def playbook_resource_templates() -> list[dict[str, Any]]:
    """Return URI templates for Raildeck core playbooks, lenses, skills, and optional packs."""
    specs = (
        ("raildeck://playbook/stage/{stage_id}", "Stage Playbook"),
        ("raildeck://playbook/core/{role}", "Core Role Playbook"),
        ("raildeck://playbook/lens/{lens_id}", "Cognitive Lens Playbook"),
        ("raildeck://skill/{skill_id}", "Skill Playbook"),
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


def list_playbook_resources(*, packs_loader: _PacksLoader | None = None) -> list[dict[str, Any]]:
    """Build lightweight MCP resources/list metadata for core playbooks, lenses, and packs."""
    from raildeck.playbooks.loader import list_playbooks

    resources, seen = list[dict[str, Any]](), set[str]()
    for it in list_playbooks(include_lenses=True, include_rubrics=False, caller_role="builder"):
        seen.add(uri := str(it["uri"]))
        desc = f"Raildeck {it['kind']} ({it['id']}, sha256={str(it['sha256'])[:12]})."
        resources.append(_md_res(uri, str(it["title"]), desc))
    if packs_mod := (load_optional_packs_catalog if packs_loader is None else packs_loader)():
        resources.extend(_pack_resources(packs_mod, seen))
    return resources


def _append_pack_hits(
    packs_mod: Any, query: str, stage: str | None,
    state: tuple[list[dict[str, Any]], set[tuple[str, str]], int],
) -> None:
    results, seen, cap = state
    for hit in packs_mod.search_catalog(query, stage=stage, limit=cap + len(seen) + 8):
        raw_kind, hid = str(hit.get("kind") or "skill"), str(hit.get("id") or "")
        kind = "compliance" if raw_kind == "pack" else raw_kind
        if (raw_kind == "pack" and not hid.startswith("compliance-")) or (kind, hid) in seen:
            continue
        seen.add((kind, hid))
        uri = f"raildeck://{'skill' if kind == 'skill' else f'playbook/{kind}'}/{hid}"
        results.append({
            "id": hid, "kind": kind, "source": "raildeck-packs", "uri": uri,
            "name": str(hit.get("name") or hid),
            "description": _abbreviate(str(hit.get("description") or "")),
            "stage_ids": list(hit.get("stage_ids") or []),
        })
        if len(results) >= cap:
            break


def search_skills_and_packs(
    query: str = "", *, stage: str | None = None, limit: int = 10,
    packs_loader: _PacksLoader | None = None,
) -> dict[str, Any]:
    """Search core playbooks skills, lenses (on keyword queries), and optional packs."""
    import raildeck.playbooks.loader as pl

    cleaned = query.strip()
    stage_key = stage.strip().lower() if isinstance(stage, str) and stage.strip() else None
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
        hay = f"{kind} {doc.id} {doc.title} {doc.content[:400]}".lower()
        if (stage_key is None or stage_key in stages) and all(tok in hay for tok in tokens):
            seen.add((kind, doc.id))
            results.append({"id": doc.id, "kind": kind, "source": "core", "uri": doc.uri,
                            "name": doc.title, "sha256": doc.sha256, "stage_ids": list(stages)})
    packs_mod = (load_optional_packs_catalog if packs_loader is None else packs_loader)()
    if packs_mod is not None and len(results) < cap:
        _append_pack_hits(packs_mod, cleaned, stage_key, (results, seen, cap))
    trimmed = results[:cap]
    return {"query": cleaned, "stage": stage_key, "packs_installed": packs_mod is not None,
            "count": len(trimmed), "skills": trimmed}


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
        body = str(packs_mod.get_compliance_map(entry_id))
        uri = f"raildeck://playbook/compliance/{eid}"
    else:
        raise ValueError(f"Unsupported skill playbook kind: {kind!r}")
    raw = body.encode("utf-8")
    return {"id": eid, "kind": kind, "source": "raildeck-packs", "uri": uri, "title": title,
            "sha256": hashlib.sha256(raw).hexdigest(), "bytes_len": len(raw), "content": body}


def _pack_md(uri: str, item: dict[str, Any], kind: str) -> dict[str, Any]:
    meta = {"sha256": item["sha256"], "kind": kind, "source": "raildeck-packs"}
    return {"contents": [{"uri": uri, "mimeType": "text/markdown",
                          "text": item["content"], "_meta": meta}]}


class PlaybookToolOptions(TypedDict, total=False):
    """Keyword options for `handle_playbook_tool` (enforcing Law 1 param budget)."""

    packs_loader: _PacksLoader | None
    session_role: str


def handle_playbook_tool(
    name: str,
    args: dict[str, Any],
    workspace_root: Path,
    **options: Unpack[PlaybookToolOptions],
) -> dict[str, Any]:
    """Dispatch `get_stage_playbook`, `discover_skills`, and `get_skill_playbook`."""
    import raildeck.playbooks.loader as pl

    packs_loader = options.get("packs_loader")
    session_role = options.get("session_role", "builder")
    if name == "get_stage_playbook":
        # Security (#483 / P0-SEC-04): NEVER trust caller-supplied args["role"] to elevate
        # privileges or unlock validator rubrics; always pin to server-assigned session_role.
        pinned_role = str(session_role or "builder").strip().lower() or "builder"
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
        return search_skills_and_packs(
            str(args.get("query") or ""), stage=st,
            limit=int(args.get("limit") or 10), packs_loader=packs_loader,
        )
    sid, kind = str(args["skill_id"]).strip(), str(args.get("kind") or "skill").strip().lower()
    if kind == "lens" or (kind == "skill" and sid.lower() in pl.CORE_SKILL_IDS):
        doc = pl.load_lens(sid) if kind == "lens" else pl.load_core_skill(sid)
        return {"id": doc.id, "kind": kind, "source": "core", "uri": doc.uri, "title": doc.title,
                "sha256": doc.sha256, "bytes_len": doc.bytes_len, "content": doc.content}
    return fetch_pack_markdown(sid, kind, packs_loader=packs_loader)


def read_playbook_resource(
    uri: str, *, packs_loader: _PacksLoader | None = None, session_role: str = "builder",
) -> dict[str, Any]:
    """Read a `raildeck://playbook/...` or `raildeck://skill/...` MCP resource."""
    from raildeck.playbooks.loader import PlaybookNotFoundError, resolve_playbook_uri

    pinned_role = str(session_role or "builder").strip().lower() or "builder"
    for pfx, kind in (
        ("raildeck://playbook/specialist/", "specialist"),
        ("raildeck://playbook/compliance/", "compliance"),
    ):
        if uri.startswith(pfx):
            return _pack_md(uri, fetch_pack_markdown(uri.removeprefix(pfx), kind,
                                                     packs_loader=packs_loader), kind)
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
        item = fetch_pack_markdown(uri.removeprefix("raildeck://skill/"), "skill",
                                   packs_loader=packs_loader)
        return _pack_md(uri, item, "skill")
