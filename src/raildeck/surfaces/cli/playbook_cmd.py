"""`rdk playbook` and `rdk packs` subcommands (stdlib-only top-level for <150 ms startup)."""

from __future__ import annotations

import argparse
import hashlib
import importlib
import json
import sys
from typing import Any

_PACKS_HINT = "pip install raildeck[packs]"
_ROLES = ("builder", "validator", "orchestrator", "adjudicator", "redteam")
_PACK_KINDS = ("skill", "specialist", "compliance")


def _load_packs() -> Any | None:
    try:
        return importlib.import_module("raildeck_packs.catalog")
    except ImportError:
        return None


def _emit_error(message: str, as_json: bool, code: int = 1) -> int:
    if as_json:
        body: dict[str, Any] = {"ok": False, "error": message}
        if code == 2:
            body["install_hint"] = _PACKS_HINT
        print(json.dumps(body, indent=2))
    else:
        print(f"error: {message}", file=sys.stderr)
    return code


def _missing_packs(as_json: bool) -> int:
    msg = f"Optional package raildeck-packs is not installed. Install with: {_PACKS_HINT}"
    return _emit_error(msg, as_json, code=2)


def _handle_playbook_list(args: argparse.Namespace) -> int:
    loader = importlib.import_module("raildeck.playbooks.loader")
    items: list[dict[str, Any]] = loader.list_playbooks(include_rubrics=False)
    if args.as_json:
        print(json.dumps({"ok": True, "count": len(items), "playbooks": items}, indent=2))
        return 0
    for item in items:
        print(f"{item['kind']:<18} {item['id']:<26} {item['uri']}  ({item['bytes_len']} B)")
    return 0


def _handle_playbook_lenses(args: argparse.Namespace) -> int:
    loader = importlib.import_module("raildeck.playbooks.loader")
    stage = args.stage.strip() if isinstance(args.stage, str) and args.stage.strip() else None
    try:
        docs = (
            loader.lenses_for_stage(stage)
            if stage is not None
            else [loader.load_lens(lid) for lid in loader.COGNITIVE_LENS_IDS]
        )
    except ValueError as exc:
        return _emit_error(str(exc), bool(args.as_json), code=1)
    items = [
        {
            "id": d.id,
            "uri": d.uri,
            "title": d.title,
            "stage_ids": list(d.meta.stage_ids or loader.LENS_STAGE_MAP.get(d.id, ())),
            "roles": list(d.meta.roles),
            "sha256": d.sha256,
            "bytes_len": d.bytes_len,
        }
        for d in docs
    ]
    if args.as_json:
        out = {"ok": True, "stage": stage, "count": len(items), "lenses": items}
        print(json.dumps(out, indent=2))
        return 0
    for item in items:
        stages = ",".join(item["stage_ids"])
        print(f"{item['id']:<24} {item['uri']:<48} [{stages}]")
    return 0


def _resolve_target_doc(loader: Any, target: str, role: str) -> tuple[Any, Any | None]:
    cleaned = target.strip()
    low = cleaned.lower()
    if low.startswith("raildeck://"):
        return loader.resolve_playbook_uri(cleaned, caller_role=role), None
    if low == "operating-standard":
        return loader.load_operating_standard(), None
    if low in loader.CORE_ROLES:
        return loader.load_core_role(low), None
    if low in loader.COGNITIVE_LENS_IDS:
        return loader.load_lens(low, caller_role=role), None
    if low.startswith("lens:"):
        return loader.load_lens(low.removeprefix("lens:"), caller_role=role), None
    if low in loader.CORE_SKILL_IDS:
        return loader.load_core_skill(low), None
    if low.startswith("rubric:"):
        return loader.load_stage_rubric(low.removeprefix("rubric:"), caller_role=role), None
    doc = loader.load_stage_playbook(cleaned)
    rubric = (
        loader.load_stage_rubric(doc.id, caller_role=role)
        if role in loader.VALIDATOR_ROLES
        else None
    )
    return doc, rubric


def _handle_playbook_show(args: argparse.Namespace) -> int:
    loader = importlib.import_module("raildeck.playbooks.loader")
    role = str(args.role or "builder").strip().lower()
    try:
        doc, rubric = _resolve_target_doc(loader, str(args.target), role)
    except (PermissionError, ValueError) as exc:
        return _emit_error(str(exc), bool(args.as_json), code=1)
    payload: dict[str, Any] = {
        "ok": True, "uri": doc.uri, "kind": doc.kind, "id": doc.id,
        "title": doc.title, "role": role, "sha256": doc.sha256,
        "bytes_len": doc.bytes_len, "content": doc.content,
        "rubric_included": rubric is not None,
    }
    if rubric is not None:
        payload["rubric"] = {"uri": rubric.uri, "sha256": rubric.sha256, "content": rubric.content}
    if args.as_json:
        print(json.dumps(payload, indent=2))
        return 0
    print(doc.content.rstrip())
    if rubric is not None:
        print("\n---\n" + rubric.content.rstrip())
    return 0


def _handle_packs_list(args: argparse.Namespace) -> int:
    packs = _load_packs()
    if packs is None:
        return _missing_packs(bool(args.as_json))
    stage = args.stage.strip() if isinstance(args.stage, str) and args.stage.strip() else None
    skills, specialists, gov_packs = (
        packs.list_skills(stage=stage), packs.list_specialists(stage=stage), packs.list_packs()
    )
    payload = {
        "ok": True, "stage": stage,
        "counts": {"skills": len(skills), "specialists": len(specialists), "packs": len(gov_packs)},
        "skills": skills, "specialists": specialists, "packs": gov_packs,
    }
    if args.as_json:
        print(json.dumps(payload, indent=2))
        return 0
    print(
        f"raildeck-packs: {len(skills)} skills, {len(specialists)} specialists, "
        f"{len(gov_packs)} packs"
    )
    for item in skills[:15]:
        print(f"  skill       {item['id']:<28} {item.get('name', '')}")
    for item in specialists[:15]:
        print(f"  specialist  {item['id']:<28} {item.get('name', '')}")
    return 0


def _handle_packs_search(args: argparse.Namespace) -> int:
    packs = _load_packs()
    if packs is None:
        return _missing_packs(bool(args.as_json))
    stage = args.stage.strip() if isinstance(args.stage, str) and args.stage.strip() else None
    hits = packs.search_catalog(str(args.query), stage=stage, limit=int(args.limit))
    if args.as_json:
        out = {"ok": True, "query": args.query, "count": len(hits), "hits": hits}
        print(json.dumps(out, indent=2))
        return 0
    if not hits:
        print("No matching raildeck-packs entries found.")
        return 0
    for hit in hits:
        print(f"{hit.get('kind', 'skill'):<12} {hit['id']:<28} {hit.get('name', '')}")
    return 0


def _handle_packs_show(args: argparse.Namespace) -> int:
    packs = _load_packs()
    if packs is None:
        return _missing_packs(bool(args.as_json))
    entry_id = str(args.entry_id).strip()
    kind = str(args.kind or "skill").strip().lower()
    try:
        if kind == "skill":
            body = str(packs.get_skill_body(entry_id))
        elif kind == "specialist":
            body = str(packs.get_specialist_body(entry_id))
        else:
            body = str(packs.get_compliance_map(entry_id))
    except (KeyError, ValueError) as exc:
        return _emit_error(str(exc), bool(args.as_json), code=1)
    raw = body.encode("utf-8")
    payload = {
        "ok": True,
        "id": entry_id,
        "kind": kind,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "bytes_len": len(raw),
        "content": body,
    }
    if args.as_json:
        print(json.dumps(payload, indent=2))
    else:
        print(body.rstrip())
    return 0


def _handle_help(args: argparse.Namespace) -> int:
    args._help_parser.print_help()
    return 0


def register(subparsers: Any) -> None:
    """Register `rdk playbook` and `rdk packs` subcommands on the lazy CLI parser."""
    pb = subparsers.add_parser("playbook", help="Inspect Raildeck core stage & role playbooks.")
    pb_sub = pb.add_subparsers(dest="playbook_action", metavar="<action>")

    pb_list = pb_sub.add_parser("list", help="List core playbooks, roles, stages, lenses, skills.")
    pb_list.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pb_list.set_defaults(handler=_handle_playbook_list)

    pb_lenses = pb_sub.add_parser("lenses", help="List Raildeck first-class Cognitive Lenses.")
    pb_lenses.add_argument("--stage", default=None, help="Filter lenses by SDLC stage ID.")
    pb_lenses.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pb_lenses.set_defaults(handler=_handle_playbook_lenses)

    pb_show = pb_sub.add_parser("show", help="Show a stage, role, lens, skill, or URI playbook.")
    pb_show.add_argument("target", help="Stage, core role, lens, skill ID, or raildeck:// URI.")
    pb_show.add_argument("--role", choices=_ROLES, default="builder", help="Caller role.")
    pb_show.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pb_show.set_defaults(handler=_handle_playbook_show)
    pb.set_defaults(handler=_handle_help, _help_parser=pb)

    pk = subparsers.add_parser("packs", help="Browse and read optional raildeck-packs playbooks.")
    pk_sub = pk.add_subparsers(dest="packs_action", metavar="<action>")

    pk_list = pk_sub.add_parser("list", help="List installed raildeck-packs entries.")
    pk_list.add_argument("--stage", default=None, help="Filter by SDLC stage ID.")
    pk_list.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pk_list.set_defaults(handler=_handle_packs_list)

    pk_search = pk_sub.add_parser("search", help="Search raildeck-packs by keyword.")
    pk_search.add_argument("query", help="Search query string.")
    pk_search.add_argument("--stage", default=None, help="Filter by SDLC stage ID.")
    pk_search.add_argument("--limit", type=int, default=10, help="Max search hits.")
    pk_search.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pk_search.set_defaults(handler=_handle_packs_search)

    pk_show = pk_sub.add_parser("show", help="Display a raildeck-packs Markdown playbook.")
    pk_show.add_argument("entry_id", help="Skill, specialist, or compliance pack ID.")
    pk_show.add_argument("--kind", choices=_PACK_KINDS, default="skill", help="Pack entry kind.")
    pk_show.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pk_show.set_defaults(handler=_handle_packs_show)
    pk.set_defaults(handler=_handle_help, _help_parser=pk)
