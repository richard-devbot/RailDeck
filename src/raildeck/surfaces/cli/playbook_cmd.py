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
_PRACTICE_CORE_IDS: dict[str, frozenset[str]] = {
    "product-delivery": frozenset({
        "orchestrator", "office-hours", "ceo-scope-review",
        "01-transcript", "02-requirements", "04-planning", "05-jira", "10-summary",
    }),
    "architecture-design": frozenset({
        "design-ux-review", "plan-eng-review", "04-planning", "06-architecture",
    }),
    "app-engineering": frozenset({
        "builder", "tdd-verification-loop", "code-review-pr", "investigate", "07-code",
    }),
    "platform-infra-netsec": frozenset({"00-environment", "06-architecture", "09-deployment"}),
    "qa-sdet-verification": frozenset({"validator", "qa-only", "08-testing", "11-feedback-loop"}),
    "security-appsec-redteam": frozenset({
        "cso-security-audit", "security-owasp",
        "06-architecture", "07-code", "12-security-threat-model",
    }),
    "grc-compliance-finops": frozenset({
        "04-planning", "13-compliance-checker", "14-cost-estimation",
    }),
    "release-sre-delivery": frozenset({
        "canary-release-check", "retro-instinct-harvest", "document-release",
        "03-documentation", "09-deployment", "10-summary", "11-feedback-loop",
    }),
}


def _validate_practice(raw: Any) -> tuple[str | None, str | None]:
    if not isinstance(raw, str) or not raw.strip():
        return None, None
    from raildeck.playbooks.frontmatter import CANONICAL_PRACTICES

    cleaned = raw.strip().lower()
    if cleaned not in CANONICAL_PRACTICES:
        valid = ", ".join(sorted(CANONICAL_PRACTICES))
        return None, f"Unknown practice {cleaned!r}. Valid practices: {valid}"
    return cleaned, None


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
    practice, err = _validate_practice(getattr(args, "practice", None))
    if err is not None:
        return _emit_error(err, bool(args.as_json), code=2)
    loader = importlib.import_module("raildeck.playbooks.loader")
    items: list[dict[str, Any]] = loader.list_playbooks(include_rubrics=False)
    if practice is not None:
        allowed_ids = _PRACTICE_CORE_IDS[practice]
        items = [it for it in items if str(it.get("id", "")) in allowed_ids]
    if args.as_json:
        out: dict[str, Any] = {"ok": True, "count": len(items), "playbooks": items}
        if practice is not None:
            out["practice"] = practice
        print(json.dumps(out, indent=2))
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
    practice, err = _validate_practice(getattr(args, "practice", None))
    if err is not None:
        return _emit_error(err, bool(args.as_json), code=2)
    packs = _load_packs()
    if packs is None:
        return _missing_packs(bool(args.as_json))
    stage = args.stage.strip() if isinstance(args.stage, str) and args.stage.strip() else None
    skills = packs.list_skills(stage=stage, practice=practice)
    specialists = packs.list_specialists(stage=stage, practice=practice)
    gov_packs = packs.list_packs(practice=practice)
    cmaps = packs.list_compliance_maps(stage=stage, practice=practice)
    payload = {
        "ok": True, "stage": stage, "practice": practice,
        "counts": {
            "skills": len(skills), "specialists": len(specialists),
            "packs": len(gov_packs), "compliance_maps": len(cmaps),
        },
        "skills": skills, "specialists": specialists, "packs": gov_packs,
        "compliance_maps": cmaps,
    }
    if args.as_json:
        print(json.dumps(payload, indent=2))
        return 0
    scope = f" [{practice}]" if practice else ""
    print(
        f"raildeck-packs{scope}: {len(skills)} skills, {len(specialists)} specialists, "
        f"{len(gov_packs)} packs"
    )
    for item in skills[:15]:
        print(f"  skill       {item['id']:<28} {item.get('name', '')}")
    for item in specialists[:15]:
        print(f"  specialist  {item['id']:<28} {item.get('name', '')}")
    for item in cmaps[:15]:
        print(f"  compliance  {item['id']:<28} {item.get('name', '')}")
    return 0


def _handle_packs_search(args: argparse.Namespace) -> int:
    practice, err = _validate_practice(getattr(args, "practice", None))
    if err is not None:
        return _emit_error(err, bool(args.as_json), code=2)
    packs = _load_packs()
    if packs is None:
        return _missing_packs(bool(args.as_json))
    stage = args.stage.strip() if isinstance(args.stage, str) and args.stage.strip() else None
    hits = packs.search_catalog(
        str(args.query), stage=stage, practice=practice, limit=int(args.limit)
    )
    if args.as_json:
        out = {
            "ok": True, "query": args.query, "practice": practice,
            "count": len(hits), "hits": hits,
        }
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
    pb_list.add_argument("--practice", default=None, help="Filter by enterprise practice ID.")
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
    pk_list.add_argument("--practice", default=None, help="Filter by enterprise practice ID.")
    pk_list.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pk_list.set_defaults(handler=_handle_packs_list)

    pk_search = pk_sub.add_parser("search", help="Search raildeck-packs by keyword.")
    pk_search.add_argument("query", help="Search query string.")
    pk_search.add_argument("--stage", default=None, help="Filter by SDLC stage ID.")
    pk_search.add_argument("--practice", default=None, help="Filter by enterprise practice ID.")
    pk_search.add_argument("--limit", type=int, default=10, help="Max search hits.")
    pk_search.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pk_search.set_defaults(handler=_handle_packs_search)

    pk_show = pk_sub.add_parser("show", help="Display a raildeck-packs Markdown playbook.")
    pk_show.add_argument("entry_id", help="Skill, specialist, or compliance pack ID.")
    pk_show.add_argument("--kind", choices=_PACK_KINDS, default="skill", help="Pack entry kind.")
    pk_show.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    pk_show.set_defaults(handler=_handle_packs_show)
    pk.set_defaults(handler=_handle_help, _help_parser=pk)
