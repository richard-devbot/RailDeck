"""`rdk trust` operator workspace trust registry CLI (stdlib-only top-level imports)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

_AUTONOMY_CHOICES = ("supervised_writes", "auto_pilot", "read_only_recon")


def _emit_error(message: str, *, as_json: bool) -> int:
    if as_json:
        print(json.dumps({"ok": False, "error": message}, indent=2, sort_keys=True))
    else:
        print(f"error: {message}", file=sys.stderr)
    return 2


def _emit_payload(payload: dict[str, Any], *, as_json: bool, lines: list[str]) -> int:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for line in lines:
            print(line)
    return 0


def _resolve_target_dir(raw_path: Path | None) -> Path:
    return (Path(".") if raw_path is None else raw_path).expanduser().resolve()


def _handle_grant(target_path: Path, args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    if not target_path.exists() or not target_path.is_dir():
        return _emit_error(f"Workspace directory not found: {target_path}", as_json=as_json)

    from raildeck.contracts._enums import AutonomyLevel
    from raildeck.kernel.trust import (
        load_operator_public_key,
        trust_workspace,
        trusted_workspaces_path,
    )

    try:
        autonomy = AutonomyLevel(str(args.autonomy))
        entry = trust_workspace(
            target_path,
            autonomy=autonomy,
            allow_repo_config=bool(args.allow_repo_config),
            note=str(args.note or ""),
        )
        op_pub = load_operator_public_key()
        reg_path = str(trusted_workspaces_path())
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)

    key_id = op_pub[0] if op_pub is not None else None
    auto_pilot_warning: str | None = (
        "auto_pilot uses rdk-hook as a policy gate, not OS containment; "
        "use a container/VM or --docker-image for untrusted code."
        if entry.autonomy is AutonomyLevel.AUTO_PILOT
        else None
    )
    payload: dict[str, Any] = {
        "ok": True,
        "action": "trust",
        "workspace": entry.workspace,
        "entry": entry.to_dict(),
        "operator_key_id": key_id,
        "registry_path": reg_path,
    }
    if auto_pilot_warning is not None:
        payload["warning"] = auto_pilot_warning
    lines = [
        f"[OK] Trusted workspace: {entry.workspace}",
        f"Autonomy:          {entry.autonomy.value}",
        f"Allow repo config: {entry.allow_repo_config}",
        f"Operator key:      {key_id or 'unavailable'}",
        f"Registry:          {reg_path}",
    ]
    if auto_pilot_warning is not None:
        lines.append(f"Warning:           {auto_pilot_warning}")
    return _emit_payload(payload, as_json=as_json, lines=lines)


def _handle_revoke(target_path: Path, *, as_json: bool) -> int:
    from raildeck.governance.paths import normalize_path
    from raildeck.kernel.trust import revoke_workspace, trusted_workspaces_path

    try:
        canonical = normalize_path(str(target_path))
        removed = revoke_workspace(target_path)
        reg_path = str(trusted_workspaces_path())
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)

    payload: dict[str, Any] = {
        "ok": True,
        "action": "revoke",
        "workspace": canonical,
        "revoked": removed,
        "registry_path": reg_path,
    }
    status_line = (
        f"[OK] Revoked trust for {canonical}"
        if removed
        else f"[OK] Workspace was not trusted: {canonical}"
    )
    return _emit_payload(payload, as_json=as_json, lines=[status_line])


def _handle_status(target_path: Path, *, as_json: bool) -> int:
    from raildeck.governance.paths import normalize_path
    from raildeck.kernel._system_pin import system_pin_path
    from raildeck.kernel.operator_custody import get_operator_custody_status
    from raildeck.kernel.trust import (
        load_operator_public_key,
        resolve_effective_autonomy,
        trusted_workspaces_path,
    )

    try:
        canonical = normalize_path(str(target_path))
        res = resolve_effective_autonomy(target_path)
        op_pub = load_operator_public_key()
        custody = get_operator_custody_status()
        reg_path = str(trusted_workspaces_path())
        pin_path = str(system_pin_path())
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)

    trusted = res.trusted_entry is not None
    key_id = op_pub[0] if op_pub is not None else None
    warning: str | None = None
    if not trusted and res.ignored_repo_config is not None:
        warning = (
            f"Untrusted repo .raildeck/config.yaml declares autonomy "
            f"'{res.ignored_repo_config.value}' and is being ignored."
        )
    elif trusted and res.ignored_repo_config is not None:
        warning = (
            f"Repo .raildeck/config.yaml declares autonomy '{res.ignored_repo_config.value}', "
            f"which is ignored/clamped by operator trust policy ({res.level.value})."
        )

    payload: dict[str, Any] = {
        "ok": True,
        "action": "status",
        "workspace": canonical,
        "trusted": trusted,
        "effective_autonomy": res.level.value,
        "source": res.source,
        "operator_key_id": key_id,
        "operator_custody": custody.mode,
        "human_presence_ready": custody.human_presence_ready,
        "legacy_plaintext_present": custody.legacy_plaintext_present,
        "system_pin_path": pin_path,
        "system_pin_ready": op_pub is not None,
        "trusted_entry": None if res.trusted_entry is None else res.trusted_entry.to_dict(),
        "ignored_repo_config": (
            None if res.ignored_repo_config is None else res.ignored_repo_config.value
        ),
        "warning": warning,
        "registry_path": reg_path,
    }
    lines = [
        f"Workspace:          {canonical}",
        f"Trusted:            {trusted}",
        f"Effective autonomy: {res.level.value} (source={res.source})",
        f"Operator key:       {key_id or 'not initialized'}",
    ]
    if warning is not None:
        lines.append(f"Warning:            {warning}")
    return _emit_payload(payload, as_json=as_json, lines=lines)


def _handle_list(*, as_json: bool) -> int:
    from raildeck.kernel.trust import list_trusted_workspaces, trusted_workspaces_path

    try:
        entries = list_trusted_workspaces()
        reg_path = str(trusted_workspaces_path())
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)

    payload: dict[str, Any] = {
        "ok": True,
        "action": "list",
        "count": len(entries),
        "registry_path": reg_path,
        "workspaces": [{"workspace": e.workspace, **e.to_dict()} for e in entries],
    }
    if not entries:
        lines = ["No trusted workspaces configured."]
    else:
        lines = [
            f"{e.workspace}  autonomy={e.autonomy.value}  "
            f"allow_repo_config={e.allow_repo_config}  trusted_at={e.trusted_at}"
            for e in entries
        ]
    return _emit_payload(payload, as_json=as_json, lines=lines)


def _handle_init_key(*, as_json: bool) -> int:
    from raildeck.kernel.operator_custody import init_encrypted_operator_key

    try:
        res = init_encrypted_operator_key()
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)
    payload: dict[str, Any] = {
        "ok": True,
        "action": "init-key",
        "key_id": res.key_id,
        "public_key_hex": res.public_key_hex,
        "enc_path": str(res.enc_path),
        "pub_path": str(res.pub_path),
    }
    return _emit_payload(
        payload,
        as_json=as_json,
        lines=[f"[OK] Initialized encrypted operator key: {res.key_id} ({res.enc_path})"],
    )


def _handle_migrate_key(*, as_json: bool) -> int:
    from raildeck.kernel.operator_custody import migrate_legacy_operator_key

    try:
        res = migrate_legacy_operator_key()
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)
    payload: dict[str, Any] = {
        "ok": True,
        "action": "migrate-key",
        "key_id": res.key_id,
        "public_key_hex": res.public_key_hex,
        "enc_path": str(res.enc_path),
        "pub_path": str(res.pub_path),
        "removed_legacy": res.removed_legacy,
    }
    return _emit_payload(
        payload,
        as_json=as_json,
        lines=[f"[OK] Migrated operator key {res.key_id} -> {res.enc_path} (plaintext removed)"],
    )


def _handle_pin_key(args: argparse.Namespace) -> int:
    import os
    import tempfile

    from raildeck.kernel._system_pin import (
        _default_staging_home,
        _read_staging_pubkey_from_home,
        _require_privileged_writer,
        pin_operator_public_key,
    )
    from raildeck.kernel.operator_custody import sign_operator_payload

    as_json = bool(args.as_json)
    try:
        from_home: Path | None = args.from_home
        if (
            from_home is None
            and args.pubkey_hex is None
            and _read_staging_pubkey_from_home(_default_staging_home()) is None
            and (
                os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip()
                or os.environ.get("RDK_OPERATOR_SSH_KEY", "").strip()
            )
        ):
            _require_privileged_writer()
            with tempfile.TemporaryDirectory(prefix="rdk-pin-probe-") as tmp_dir:
                probe_home = Path(tmp_dir)
                sign_operator_payload(b"raildeck.pin_key.v1\x00", home=probe_home)
                res = pin_operator_public_key(from_home=probe_home)
        else:
            res = pin_operator_public_key(
                from_home=from_home,
                pubkey_hex=args.pubkey_hex,
                key_id=args.key_id,
                algorithm=args.algorithm,
            )
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)
    payload: dict[str, Any] = {
        "ok": True,
        "action": "pin-key",
        "key_id": res.key_id,
        "public_key_hex": res.public_key_hex,
        "algorithm": res.algorithm,
        "pin_path": str(res.pin_path),
    }
    return _emit_payload(
        payload,
        as_json=as_json,
        lines=[f"[OK] Pinned root-owned operator public key: {res.key_id} -> {res.pin_path}"],
    )


def _handle_sign_policy(policy_path: Path | None, *, as_json: bool) -> int:
    from raildeck.kernel.hook_policy import sign_hook_policy

    try:
        kid, _sig, target = sign_hook_policy(policy_path)
    except (OSError, PermissionError, ValueError) as exc:
        return _emit_error(str(exc), as_json=as_json)
    payload: dict[str, Any] = {
        "ok": True,
        "action": "sign-policy",
        "key_id": kid,
        "policy_path": str(target),
    }
    return _emit_payload(
        payload,
        as_json=as_json,
        lines=[f"[OK] Signed hook policy: {target} (key_id={kid})"],
    )


def _handle_trust(args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    target = args.target
    if target == "list":
        if args.path is not None:
            return _emit_error("'rdk trust list' does not accept a path argument.", as_json=as_json)
        return _handle_list(as_json=as_json)
    if target == "init-key":
        return _handle_init_key(as_json=as_json)
    if target == "migrate-key":
        return _handle_migrate_key(as_json=as_json)
    if target == "pin-key":
        return _handle_pin_key(args)
    if target == "sign-policy":
        return _handle_sign_policy(args.path, as_json=as_json)
    if target == "revoke":
        return _handle_revoke(_resolve_target_dir(args.path), as_json=as_json)
    if target == "status":
        return _handle_status(_resolve_target_dir(args.path), as_json=as_json)
    if args.path is not None:
        return _emit_error(f"Unexpected extra argument: {args.path}", as_json=as_json)
    raw_ws = Path(target) if target is not None else None
    return _handle_grant(_resolve_target_dir(raw_ws), args)


def register(subparsers: Any) -> None:
    """Register the `trust` subcommand on the `rdk` CLI parser."""
    p: argparse.ArgumentParser = subparsers.add_parser(
        "trust",
        help="Manage operator workspace trust (~/.raildeck/trusted_workspaces.json).",
    )
    p.add_argument(
        "target",
        nargs="?",
        default=None,
        help=(
            "Subcommand (revoke|status|list|init-key|migrate-key|pin-key|sign-policy) "
            "or path (default: '.')."
        ),
    )
    p.add_argument(
        "path",
        nargs="?",
        type=Path,
        default=None,
        help="Target workspace directory for revoke/status (default: '.').",
    )
    p.add_argument(
        "--from-home",
        type=Path,
        default=None,
        dest="from_home",
        help="Source RDK_HOME directory for 'rdk trust pin-key'.",
    )
    p.add_argument(
        "--pubkey-hex",
        default=None,
        dest="pubkey_hex",
        help="Explicit 64-hex Ed25519 public key for 'rdk trust pin-key'.",
    )
    p.add_argument(
        "--key-id",
        default=None,
        dest="key_id",
        help="Expected operator key_id for 'rdk trust pin-key'.",
    )
    p.add_argument(
        "--algorithm",
        choices=("ed25519", "ssh-ed25519", "sk-ssh-ed25519"),
        default=None,
        help="Public key algorithm for 'rdk trust pin-key --pubkey-hex' (default: ed25519).",
    )
    p.add_argument(
        "--autonomy",
        choices=_AUTONOMY_CHOICES,
        default="supervised_writes",
        help="Operator autonomy ceiling for this workspace (default: supervised_writes).",
    )
    p.add_argument(
        "--allow-repo-config",
        action="store_true",
        help="Allow repo .raildeck/config.yaml to tighten (never widen) autonomy.",
    )
    p.add_argument("--note", default="", help="Optional operator note stored with trust entry.")
    p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    p.set_defaults(handler=_handle_trust)
