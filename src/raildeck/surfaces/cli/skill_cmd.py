"""`rdk skill` governed workspace skill lifecycle & SKILL.md interop CLI (L5)."""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import re
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

_STATUSES = ("proposed", "approved", "rejected", "deprecated")
_TRIGGERS = ("explicit_request", "router_miss", "repeated_failure", "policy_codification")
_ROLE_CLASSES = ("orchestrator", "planner", "builder", "reviewer", "adjudicator", "redteam")
_EXPORT_FORMATS = ("agentskills",)
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_HUMAN_APPROVER_ROLES = frozenset({"approver", "admin", "human", "reviewer", "security_reviewer"})


def _emit_json(payload: dict[str, Any]) -> None:
    print(json.dumps(payload, indent=2, sort_keys=True))


def _emit_error(message: str, *, as_json: bool, extra: dict[str, Any] | None = None) -> int:
    if as_json:
        body: dict[str, Any] = {"ok": False, "error": message}
        if extra:
            body.update(extra)
        _emit_json(body)
        return 1
    print(f"error: {message}", file=sys.stderr)
    findings = extra.get("findings") if extra else None
    if isinstance(findings, list):
        for f in findings:
            print(f"  [{f['severity']}] {f['rule']}: {f['message']}", file=sys.stderr)
    return 1


def _emit_lint_rejected(exc: Any, *, as_json: bool) -> int:
    rep = exc.report.model_dump(mode="json")
    extra = {"lint_report": rep, "findings": rep["findings"]}
    return _emit_error(str(exc), as_json=as_json, extra=extra)


def _resolve_ws_db(args: argparse.Namespace) -> tuple[Path, Path]:
    ws = (args.workspace or Path.cwd()).resolve()
    explicit_db: Path | None = getattr(args, "db", None)
    db_path = explicit_db.resolve() if explicit_db is not None else ws / ".raildeck/kernel.sqlite3"
    return ws, db_path


def _split_csv_list(raw_values: list[str] | None) -> tuple[str, ...]:
    items: list[str] = []
    for raw in raw_values or ():
        for part in raw.split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in items:
                items.append(cleaned)
    return tuple(items)


def _resolve_approver_secret(args: argparse.Namespace) -> str:
    if args.secret_env and args.secret is not None:
        raise ValueError("Specify either --secret-env or --secret, not both")
    if args.secret_env:
        val = os.environ.get(str(args.secret_env), "")
        if not val:
            raise ValueError(f"Environment variable {args.secret_env!r} is unset or empty")
        return val
    if args.secret is not None:
        if not str(args.secret):
            raise ValueError("--secret must be non-empty")
        return str(args.secret)
    if sys.stdin.isatty():
        if entered := getpass.getpass("Principal secret: "):
            return entered
        raise ValueError("Principal secret must be non-empty")
    raise ValueError("Provide --secret-env <VAR> or --secret <str>")


def _verify_human_principal(db: Any, principal_id: str, secret: str) -> bool:
    from raildeck.kernel.approvals import ApprovalStore

    principal = ApprovalStore(db).authenticate(principal_id, secret)
    if principal is None or not principal.active:
        return False
    return any(r.strip().lower() in _HUMAN_APPROVER_ROLES for r in principal.roles)


@contextlib.contextmanager
def _open_runtime(
    ws: Path, db_path: Path, *, auth: tuple[str, str] | None = None
) -> Iterator[tuple[Any, Any]]:
    from raildeck.kernel.db import KernelDatabase
    from raildeck.kernel.decisions import DecisionQueueStore
    from raildeck.kernel.evidence import EvidenceStore
    from raildeck.kernel.outbox import OutboxStore
    from raildeck.kernel.workspace_skills import WorkspaceSkillStore
    from raildeck.runtime.skills import SkillSynthesizer, SynthesizerDeps

    db_path.parent.mkdir(parents=True, exist_ok=True)
    with KernelDatabase(db_path) as db:
        verifier = None
        if auth is not None:
            auth_pid, auth_secret = auth
            verifier = lambda _actor: _verify_human_principal(db, auth_pid, auth_secret)  # noqa: E731
        store = WorkspaceSkillStore(db)
        deps = SynthesizerDeps(
            workspace_root=ws, store=store,
            evidence_store=EvidenceStore(ws / ".raildeck" / "evidence", db=db),
            decisions=DecisionQueueStore(db), outbox=OutboxStore(db),
            principal_verifier=verifier,
        )
        yield store, SkillSynthesizer(deps)


def _handle_list(args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    ws, db_path = _resolve_ws_db(args)
    if args.practice is not None:
        from raildeck.playbooks.frontmatter import CANONICAL_PRACTICES

        if args.practice not in CANONICAL_PRACTICES:
            return _emit_error(f"Unknown practice: {args.practice!r}", as_json=as_json)
    records_data: list[dict[str, Any]] = []
    if db_path.is_file():
        with _open_runtime(ws, db_path) as (store, _):
            records = store.list_skills(status=args.status, practice=args.practice)
            records_data = [r.model_dump(mode="json") for r in records]
    payload = {"ok": True, "workspace": str(ws), "count": len(records_data), "skills": records_data}
    if as_json:
        _emit_json(payload)
        return 0
    if not records_data:
        print("No workspace skills recorded.")
        return 0
    for rec in records_data:
        print(
            f"{rec['skill_id']:<30} {rec['status']:<10} {rec['trust_tier']:<4} "
            f"{rec['practice']:<24} sha256:{rec['sha256'][:12]}"
        )
    return 0


def _handle_show(args: argparse.Namespace) -> int:
    from raildeck.kernel.workspace_skills import resolve_workspace_skill_path

    as_json = bool(args.as_json)
    ws, db_path = _resolve_ws_db(args)
    if not db_path.is_file():
        return _emit_error(f"Workspace skill not found: {args.skill_id!r}", as_json=as_json)
    with _open_runtime(ws, db_path) as (store, _):
        record = store.get(str(args.skill_id))
        if record is None:
            return _emit_error(f"Workspace skill not found: {args.skill_id!r}", as_json=as_json)
        integrity_ok = store.verify_file_integrity(record.skill_id, ws)
    content = ""
    try:
        skill_path = resolve_workspace_skill_path(ws, record.content_path)
        if skill_path.is_file():
            content = skill_path.read_text(encoding="utf-8")
    except (OSError, PermissionError):
        integrity_ok = False
    payload = {
        "ok": True, "skill": record.model_dump(mode="json"),
        "integrity_ok": integrity_ok, "content": content,
    }
    if as_json:
        _emit_json(payload)
        return 0
    tag = "OK" if integrity_ok else "TAMPERED/MISSING"
    print(
        f"skill={record.skill_id} status={record.status.value} tier={record.trust_tier.value} "
        f"practice={record.practice} sha256={record.sha256[:16]} integrity={tag}"
    )
    if content:
        print("---\n" + content.rstrip())
    return 0


def _handle_lint(args: argparse.Namespace) -> int:
    from raildeck.playbooks.linter import lint_playbook_markdown

    as_json = bool(args.as_json)
    target = Path(args.path)
    if not target.is_file():
        return _emit_error(f"Skill file not found: {target}", as_json=as_json)
    is_ws = bool(args.workspace_skill) or ".raildeck/skills" in target.as_posix()
    report = lint_playbook_markdown(
        target.read_text(encoding="utf-8"), path_label=str(target), is_workspace_skill=is_ws
    )
    if as_json:
        _emit_json(report.to_dict())
    elif report.ok:
        print(
            f"[OK] {target} (0 errors, {report.warn_count} warnings, "
            f"{report.bytes_len} B, sha256:{report.sha256[:12]})"
        )
    else:
        print(f"[FAIL] {target} ({report.error_count} errors, {report.warn_count} warnings)")
        for f in report.findings:
            print(f"  [{f.severity}] {f.rule}: {f.message}")
    return 0 if report.ok else 1


def _handle_propose(args: argparse.Namespace) -> int:
    from raildeck.runtime.skills import SkillDraftRequest, SkillLintRejectedError

    as_json = bool(args.as_json)
    ws, db_path = _resolve_ws_db(args)
    req = SkillDraftRequest(
        skill_id=str(args.skill_id).strip(), title=str(args.title).strip(),
        practice=str(args.practice).strip(),
        stage_ids=_split_csv_list(args.stages) or ("07-code", "08-testing"),
        role_class=str(args.role_class), stack_tags=_split_csv_list(args.stack_tags),
        not_for=_split_csv_list(args.not_for), directives=tuple(args.directive or ()),
        checklist=tuple(args.checklist or ()), policy_refs=tuple(args.policy_ref or ()),
        trigger=str(args.trigger),
    )
    try:
        with _open_runtime(ws, db_path) as (_, synth):
            outcome = synth.propose_skill(req)
    except SkillLintRejectedError as exc:
        return _emit_lint_rejected(exc, as_json=as_json)
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), as_json=as_json)
    payload = {
        "ok": True, "skill": outcome.record.model_dump(mode="json"),
        "proposal": outcome.proposal.model_dump(mode="json"),
        "file_path": str(outcome.file_path), "repair_attempts": outcome.repair_attempts,
    }
    if as_json:
        _emit_json(payload)
    else:
        rec = outcome.record
        print(
            f"[PROPOSED] {rec.skill_id} ({rec.trust_tier.value}) practice={rec.practice} "
            f"sha256:{rec.sha256[:12]} path={outcome.file_path}"
        )
    return 0


def _handle_approve(args: argparse.Namespace) -> int:
    from raildeck.contracts.skills import validate_human_approver

    as_json, (ws, db_path) = bool(args.as_json), _resolve_ws_db(args)
    expected_sha = str(args.expected_sha256).strip().lower()
    if not _SHA256_HEX_RE.match(expected_sha):
        return _emit_error("Invalid --expected-sha256 (expected 64-char hex)", as_json=as_json)
    if not db_path.is_file():
        return _emit_error(f"Workspace skill not found: {args.skill_id!r}", as_json=as_json)
    approved_by = str(args.approved_by).strip()
    principal_id = str(args.principal_id or approved_by).strip()
    if args.principal_id and principal_id != approved_by:
        return _emit_error(
            "--principal-id must match --approved-by (authenticated principal must match actor)",
            as_json=as_json,
        )
    try:
        approved_by = validate_human_approver(approved_by)
        secret = _resolve_approver_secret(args)
        with _open_runtime(ws, db_path, auth=(principal_id, secret)) as (_, synth):
            receipt = synth.approve_workspace_skill(
                str(args.skill_id), approved_by=approved_by, expected_sha256=expected_sha
            )
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), as_json=as_json)
    if as_json:
        _emit_json({"ok": True, "receipt": receipt.model_dump(mode="json")})
    else:
        print(
            f"[APPROVED] {receipt.skill_id} tier={receipt.new_tier.value} "
            f"by={receipt.approved_by} sha256:{receipt.sha256[:12]}"
        )
    return 0


def _handle_reject(args: argparse.Namespace) -> int:
    from raildeck.contracts.skills import validate_human_approver

    as_json, (ws, db_path) = bool(args.as_json), _resolve_ws_db(args)
    if not db_path.is_file():
        return _emit_error(f"Workspace skill not found: {args.skill_id!r}", as_json=as_json)
    rejected_by = str(args.rejected_by).strip()
    principal_id = str(args.principal_id or rejected_by).strip()
    if args.principal_id and principal_id != rejected_by:
        return _emit_error(
            "--principal-id must match --rejected-by (authenticated principal must match actor)",
            as_json=as_json,
        )
    try:
        rejected_by = validate_human_approver(rejected_by)
        secret = _resolve_approver_secret(args)
        with _open_runtime(ws, db_path, auth=(principal_id, secret)) as (store, synth):
            if not _verify_human_principal(store.db, principal_id, secret):
                return _emit_error(
                    f"Principal verification failed for {rejected_by!r}", as_json=as_json
                )
            receipt = synth.reject_workspace_skill(
                str(args.skill_id), rejected_by=rejected_by, reason=str(args.reason)
            )
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), as_json=as_json)
    if as_json:
        _emit_json({"ok": True, "receipt": receipt.model_dump(mode="json")})
    else:
        print(f"[REJECTED] {receipt.skill_id} by={receipt.approved_by} reason={args.reason}")
    return 0


def _handle_import(args: argparse.Namespace) -> int:
    from raildeck.runtime.skills import SkillLintRejectedError

    as_json = bool(args.as_json)
    ws, db_path = _resolve_ws_db(args)
    try:
        with _open_runtime(ws, db_path) as (_, synth):
            outcome = synth.import_skill_markdown(
                Path(args.path), skill_id=args.skill_id, practice=str(args.practice)
            )
    except SkillLintRejectedError as exc:
        return _emit_lint_rejected(exc, as_json=as_json)
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), as_json=as_json)
    payload = {
        "ok": True, "skill": outcome.record.model_dump(mode="json"),
        "file_path": str(outcome.file_path),
    }
    if as_json:
        _emit_json(payload)
    else:
        rec = outcome.record
        print(
            f"[IMPORTED] {rec.skill_id} status={rec.status.value} tier={rec.trust_tier.value} "
            f"sha256:{rec.sha256[:12]} path={outcome.file_path}"
        )
    return 0


def _handle_export(args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    ws, db_path = _resolve_ws_db(args)
    if not db_path.is_file():
        return _emit_error(f"Workspace skill not found: {args.skill_id!r}", as_json=as_json)
    try:
        with _open_runtime(ws, db_path) as (_, synth):
            out_path = synth.export_skill_agentskills(str(args.skill_id), Path(args.output_dir))
    except Exception as exc:  # noqa: BLE001
        return _emit_error(str(exc), as_json=as_json)
    payload = {
        "ok": True, "skill_id": str(args.skill_id),
        "format": str(args.format), "output_path": str(out_path),
    }
    if as_json:
        _emit_json(payload)
    else:
        print(f"[EXPORTED] {args.skill_id} format={args.format} path={out_path}")
    return 0


def _handle_help(args: argparse.Namespace) -> int:
    args._help_parser.print_help()
    return 0


def _add_ws_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace root directory.")
    parser.add_argument("--db", type=Path, default=None, help="Optional SQLite kernel DB path.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")


def _register_mutation_cmds(sub: Any) -> None:
    prop = sub.add_parser("propose", help="Draft and lint a new workspace skill as proposed (T1).")
    prop.add_argument("skill_id", help="Canonical slug for the workspace skill.")
    prop.add_argument("--title", required=True, help="Human-readable skill title.")
    prop.add_argument("--practice", required=True, help="Canonical enterprise practice ID.")
    prop.add_argument("--trigger", choices=_TRIGGERS, default="explicit_request", help="Trigger.")
    prop.add_argument("--stages", action="append", default=None, help="Stage IDs (CSV/repeatable).")
    prop.add_argument("--stack-tags", action="append", default=None, help="Stack tags.")
    prop.add_argument("--not-for", action="append", default=None, help="Negative routing tags.")
    prop.add_argument("--directive", action="append", default=None, help="Tier-1 directive bullet.")
    prop.add_argument("--checklist", action="append", default=None, help="Tier-2 checklist step.")
    prop.add_argument("--policy-ref", action="append", default=None, help="Workspace policy file.")
    prop.add_argument("--role-class", choices=_ROLE_CLASSES, default="builder", help="Role class.")
    _add_ws_flags(prop)
    prop.set_defaults(handler=_handle_propose)

    app_p = sub.add_parser("approve", help="Human-only Gate 4 promotion.")
    app_p.add_argument("skill_id", help="Workspace skill ID to approve.")
    app_p.add_argument("--approved-by", required=True, help="Accountable human approver name.")
    app_p.add_argument("--expected-sha256", required=True, help="Expected 64-char hex SHA-256.")
    app_p.add_argument("--principal-id", default=None, help="Auth principal ID.")
    app_p.add_argument("--secret-env", default=None, help="Env var holding principal secret.")
    app_p.add_argument("--secret", default=None, help="Principal secret string.")
    _add_ws_flags(app_p)
    app_p.set_defaults(handler=_handle_approve)

    rej_p = sub.add_parser("reject", help="Reject a proposed skill.")
    rej_p.add_argument("skill_id", help="Workspace skill ID to reject.")
    rej_p.add_argument("--rejected-by", required=True, help="Accountable human reviewer name.")
    rej_p.add_argument("--reason", required=True, help="Rejection reason recorded in ledger.")
    rej_p.add_argument("--principal-id", default=None, help="Auth principal ID.")
    rej_p.add_argument("--secret-env", default=None, help="Env var holding principal secret.")
    rej_p.add_argument("--secret", default=None, help="Principal secret string.")
    _add_ws_flags(rej_p)
    rej_p.set_defaults(handler=_handle_reject)

    imp_p = sub.add_parser("import", help="Audit and import external SKILL.md as proposed (T1).")
    imp_p.add_argument("path", type=Path, help="Path to external SKILL.md file.")
    imp_p.add_argument("--practice", default="app-engineering", help="Target practice ID.")
    imp_p.add_argument("--skill-id", default=None, help="Optional override skill slug.")
    _add_ws_flags(imp_p)
    imp_p.set_defaults(handler=_handle_import)

    exp_p = sub.add_parser("export", help="Export an approved, SHA-256-verified workspace skill.")
    exp_p.add_argument("skill_id", help="Approved workspace skill ID to export.")
    exp_p.add_argument("--format", choices=_EXPORT_FORMATS, required=True, help="Export format.")
    exp_p.add_argument("--output-dir", type=Path, required=True, help="Destination directory.")
    _add_ws_flags(exp_p)
    exp_p.set_defaults(handler=_handle_export)


def register(subparsers: Any) -> None:
    """Register `rdk skill` subcommands on the lazy `rdk` CLI parser."""
    p: argparse.ArgumentParser = subparsers.add_parser(
        "skill", help="Govern, lint, approve, import, and export dynamic workspace skills."
    )
    sub = p.add_subparsers(dest="skill_action", metavar="<action>")

    ls_p = sub.add_parser("list", help="List workspace skills.")
    ls_p.add_argument("--status", choices=_STATUSES, default=None, help="Filter by status.")
    ls_p.add_argument("--practice", default=None, help="Filter by enterprise practice ID.")
    _add_ws_flags(ls_p)
    ls_p.set_defaults(handler=_handle_list)

    sh_p = sub.add_parser("show", help="Inspect a workspace skill.")
    sh_p.add_argument("skill_id", help="Workspace skill ID.")
    _add_ws_flags(sh_p)
    sh_p.set_defaults(handler=_handle_show)

    ln_p = sub.add_parser("lint", help="Lint a skill Markdown file.")
    ln_p.add_argument("path", type=Path, help="Path to Markdown skill file.")
    ln_p.add_argument("--workspace-skill", action="store_true", help="Enforce workspace caps.")
    ln_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    ln_p.set_defaults(handler=_handle_lint)

    _register_mutation_cmds(sub)
    p.set_defaults(handler=_handle_help, _help_parser=p)
