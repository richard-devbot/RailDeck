"""`rdk roles` 2-second Enterprise Practice Picker (stdlib-only top-level)."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any

_PRACTICE_ORDER: tuple[str, ...] = (
    "product-delivery",
    "architecture-design",
    "app-engineering",
    "platform-infra-netsec",
    "qa-sdet-verification",
    "security-appsec-redteam",
    "grc-compliance-finops",
    "release-sre-delivery",
)

_PRACTICE_SPECS: dict[str, dict[str, Any]] = {
    "product-delivery": {
        "display_name": "Product, BA & Global Delivery",
        "authority_posture": "planner / orchestrator (DoR & G1 owner)",
        "stages": ("01-transcript", "02-requirements", "04-planning", "05-jira", "10-summary"),
        "core_spine": ("role:orchestrator", "lens:office-hours", "lens:ceo-scope-review"),
    },
    "architecture-design": {
        "display_name": "Architecture, Systems & UX Design",
        "authority_posture": "planner / reviewer (G2 design owner)",
        "stages": ("04-planning", "06-architecture"),
        "core_spine": ("lens:design-ux-review", "skill:plan-eng-review"),
    },
    "app-engineering": {
        "display_name": "Application, Data & AI Engineering",
        "authority_posture": "builder (Maker - bounded writable_paths)",
        "stages": ("07-code",),
        "core_spine": (
            "role:builder",
            "lens:tdd-verification-loop",
            "skill:code-review-pr",
            "skill:investigate",
        ),
    },
    "platform-infra-netsec": {
        "display_name": "Platform, Cloud Infra & Edge/NetSec",
        "authority_posture": "builder (Infra Maker - G-action gated)",
        "stages": ("00-environment", "06-architecture", "09-deployment"),
        "core_spine": ("stage:00-environment", "stage:09-deployment"),
    },
    "qa-sdet-verification": {
        "display_name": "QA, SDET & Independent Verification",
        "authority_posture": "validator (Read-Only Checker - #483 isolated)",
        "stages": ("08-testing", "11-feedback-loop"),
        "core_spine": ("role:validator", "skill:qa-only", "rubric:08-testing"),
    },
    "security-appsec-redteam": {
        "display_name": "Security, AppSec & Red-Team",
        "authority_posture": "validator / redteam (Read-Only Checker - #483)",
        "stages": ("06-architecture", "07-code", "12-security-threat-model"),
        "core_spine": ("lens:cso-security-audit", "skill:security-owasp"),
    },
    "grc-compliance-finops": {
        "display_name": "GRC, Compliance & FinOps",
        "authority_posture": "validator / adjudicator (Audit & Cost Gate)",
        "stages": ("04-planning", "13-compliance-checker", "14-cost-estimation"),
        "core_spine": ("stage:13-compliance-checker", "stage:14-cost-estimation"),
    },
    "release-sre-delivery": {
        "display_name": "Release Engineering, SRE & Technical Docs",
        "authority_posture": "adjudicator / builder (G3 SoD Release Owner)",
        "stages": ("03-documentation", "09-deployment", "10-summary", "11-feedback-loop"),
        "core_spine": (
            "lens:canary-release-check",
            "lens:retro-instinct-harvest",
            "skill:document-release",
        ),
    },
}


def _load_packs_catalog() -> Any | None:
    try:
        return importlib.import_module("raildeck_packs.catalog")
    except ImportError:
        return None


def _scan_workspace_skills(
    workspace: Path, canonical: frozenset[str]
) -> tuple[dict[str, list[dict[str, Any]]], list[dict[str, Any]]]:
    from raildeck.playbooks.frontmatter import parse_frontmatter

    by_practice: dict[str, list[dict[str, Any]]] = {pid: [] for pid in _PRACTICE_ORDER}
    unassigned: list[dict[str, Any]] = []
    skills_dir = workspace / ".raildeck" / "skills"
    if not skills_dir.is_dir():
        return by_practice, unassigned

    for md_path in sorted(skills_dir.glob("*.md")):
        if not md_path.is_file() or md_path.is_symlink():
            continue
        try:
            raw = md_path.read_text(encoding="utf-8")
        except OSError:
            continue
        meta, _ = parse_frontmatter(raw)
        entry = {
            "id": meta.id or md_path.stem,
            "practice": meta.practice,
            "status": meta.status or "proposed",
            "role_class": meta.role_class,
            "not_for": list(meta.not_for),
            "path": str(md_path),
        }
        if meta.practice in canonical:
            by_practice[meta.practice].append(entry)
        else:
            unassigned.append(entry)
    return by_practice, unassigned


def _build_practice_row(
    pid: str,
    packs_mod: Any | None,
    ws_skills: list[dict[str, Any]],
) -> dict[str, Any]:
    spec = _PRACTICE_SPECS[pid]
    if packs_mod is not None:
        specialists = [str(x["id"]) for x in packs_mod.list_specialists(practice=pid)]
        skills = [str(x["id"]) for x in packs_mod.list_skills(practice=pid)]
        cmaps = [str(x["id"]) for x in packs_mod.list_compliance_maps(practice=pid)]
    else:
        specialists, skills, cmaps = [], [], []
    return {
        "id": pid,
        "display_name": spec["display_name"],
        "authority_posture": spec["authority_posture"],
        "stages": list(spec["stages"]),
        "core_spine": list(spec["core_spine"]),
        "pack_specialists": specialists,
        "pack_skills": skills,
        "pack_compliance_maps": cmaps,
        "workspace_skills": ws_skills,
    }


def _emit_error(message: str, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"ok": False, "error": message}, indent=2))
    else:
        print(f"error: {message}", file=sys.stderr)
    return 2


def _print_text_matrix(payload: dict[str, Any]) -> None:
    packs_tag = (
        "installed"
        if payload["packs_installed"]
        else "not installed (pip install raildeck[packs])"
    )
    print(f"Raildeck Enterprise Practices ({payload['count']})  packs={packs_tag}")
    for row in payload["practices"]:
        core = ", ".join(row["core_spine"])
        print(f"\n[{row['id']}] {row['display_name']}")
        print(f"  Authority: {row['authority_posture']}")
        print(f"  Core:      {core}")
        if payload["packs_installed"]:
            specs = ", ".join(row["pack_specialists"]) or "none"
            skills = ", ".join(row["pack_skills"]) or "none"
            print(f"  Packs:     specialists=[{specs}]  skills=[{skills}]")
            if row["pack_compliance_maps"]:
                print(f"  Maps:      {', '.join(row['pack_compliance_maps'])}")
        if row["workspace_skills"]:
            ws_text = ", ".join(f"{s['id']} ({s['status']})" for s in row["workspace_skills"])
            print(f"  Workspace: {ws_text}")


def _handle_roles(args: argparse.Namespace) -> int:
    from raildeck.playbooks.frontmatter import CANONICAL_PRACTICES

    as_json = bool(args.as_json)
    practice = args.practice.strip().lower() if isinstance(args.practice, str) else None
    if practice is not None and practice not in CANONICAL_PRACTICES:
        msg = f"Unknown practice {practice!r}. Valid practices: {', '.join(_PRACTICE_ORDER)}"
        return _emit_error(msg, as_json=as_json)

    workspace = (args.workspace or Path(".")).resolve()
    if not workspace.is_dir():
        return _emit_error(f"Workspace directory not found: {workspace}", as_json=as_json)

    packs_mod = _load_packs_catalog()
    ws_by_practice, unassigned = _scan_workspace_skills(workspace, CANONICAL_PRACTICES)
    selected = (practice,) if practice is not None else _PRACTICE_ORDER
    rows = [_build_practice_row(pid, packs_mod, ws_by_practice[pid]) for pid in selected]

    payload: dict[str, Any] = {
        "ok": True,
        "packs_installed": packs_mod is not None,
        "practice_filter": practice,
        "workspace": str(workspace),
        "count": len(rows),
        "practices": rows,
        "unassigned_workspace_skills": [] if practice is not None else unassigned,
    }
    if as_json:
        print(json.dumps(payload, indent=2))
    else:
        _print_text_matrix(payload)
    return 0


def register(subparsers: Any) -> None:
    """Register the `roles` subcommand on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "roles",
        help="Browse the 8 enterprise practices, core spine, packs, and workspace skills.",
    )
    parser.add_argument(
        "--practice",
        default=None,
        help="Filter to a single canonical practice ID (e.g. security-appsec-redteam).",
    )
    parser.add_argument(
        "--workspace",
        type=Path,
        default=None,
        help="Workspace directory to inspect for `.raildeck/skills/*.md` (default: .).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )
    parser.set_defaults(handler=_handle_roles)
