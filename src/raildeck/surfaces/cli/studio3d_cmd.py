"""`rdk studio3d` subcommand (stdlib-only top-level; lazy raildeck_studio3d imports)."""

from __future__ import annotations

import argparse
import importlib
import json
import sys
from pathlib import Path
from typing import Any

_INSTALL_HINT = "pip install raildeck[studio3d]"


def _load_glb_module() -> Any | None:
    try:
        return importlib.import_module("raildeck_studio3d.glb_assets")
    except ModuleNotFoundError:
        return None


def _missing_studio3d(as_json: bool) -> int:
    if as_json:
        payload = {
            "ok": False,
            "error": "Optional package raildeck-studio3d is not installed.",
            "install_hint": _INSTALL_HINT,
        }
        print(json.dumps(payload, indent=2))
    else:
        print(
            "error: optional package raildeck-studio3d is not installed. "
            f"Install it with: {_INSTALL_HINT}",
            file=sys.stderr,
        )
    return 2


def _emit(payload: dict[str, Any], as_json: bool, summary: str) -> None:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(summary)


def _handle_status(args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    glb_mod = _load_glb_module()
    if glb_mod is None:
        return _missing_studio3d(as_json)
    target = glb_mod.resolve_asset_dir(args.asset_dir)
    inspector = getattr(glb_mod, "inspect_glb_status", None)
    if callable(inspector):
        status: dict[str, Any] = inspector(target)
    else:
        manifest: dict[str, Any] = glb_mod.load_glb_manifest(target)
        assets_fb = dict(manifest.get("assets", {}))
        canonical = getattr(glb_mod, "CANONICAL_GLB_SLOTS", {})
        status = {
            "mode": manifest["mode"],
            "asset_dir": str(target),
            "assets": assets_fb,
            "missing_slots": sorted(s for s in canonical if s not in assets_fb),
            "invalid_slots": {},
        }
    assets: dict[str, Any] = dict(status.get("assets", {}))
    missing_slots: list[str] = list(status.get("missing_slots", []))
    invalid_slots: dict[str, str] = dict(status.get("invalid_slots", {}))
    total_slots = len(getattr(glb_mod, "CANONICAL_GLB_SLOTS", {})) or 6
    payload = {
        "ok": True,
        "mode": status["mode"],
        "asset_dir": str(target),
        "loaded_count": len(assets),
        "total_slots": total_slots,
        "slots": sorted(assets),
        "missing_slots": missing_slots,
        "invalid_slots": invalid_slots,
        "assets": assets,
    }
    slots_text = ", ".join(sorted(assets)) if assets else "none (procedural fallback)"
    parts = [
        f"Studio3D assets: mode={status['mode']} dir={target} "
        f"loaded={len(assets)}/{total_slots} [{slots_text}]"
    ]
    if missing_slots:
        parts.append(f"missing=[{', '.join(missing_slots)}]")
    if invalid_slots:
        inv = ", ".join(f"{k}:{v}" for k, v in sorted(invalid_slots.items()))
        parts.append(f"invalid=[{inv}]")
    _emit(payload, as_json, " ".join(parts))
    return 0


def _handle_import(args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    glb_mod = _load_glb_module()
    if glb_mod is None:
        return _missing_studio3d(as_json)
    try:
        result: dict[str, Any] = glb_mod.import_glb_assets(
            args.source_dir,
            target_dir=args.asset_dir,
            replace=bool(getattr(args, "replace", False)),
        )
    except (OSError, ValueError) as exc:
        if as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
    total_slots = int(result.get("total_slots", 6))
    payload = {"ok": True, "total_slots": total_slots, **result}
    slots = ", ".join(sorted(result["assets"]))
    attr_note = " + ATTRIBUTIONS.md" if result.get("attributions_copied") else ""
    loaded = int(result.get("loaded_count", len(result["assets"])))
    summary = (
        f"[OK] imported {result['imported_count']} GLB asset(s) "
        f"({loaded}/{total_slots} cached){attr_note} into {result['asset_dir']} [{slots}]"
    )
    if not as_json:
        for warn in result.get("warnings") or ():
            print(f"warning: {warn}", file=sys.stderr)
    _emit(payload, as_json, summary)
    return 0


def _handle_clear(args: argparse.Namespace) -> int:
    as_json = bool(args.as_json)
    glb_mod = _load_glb_module()
    if glb_mod is None:
        return _missing_studio3d(as_json)
    result: dict[str, Any] = glb_mod.clear_glb_assets(args.asset_dir)
    payload = {"ok": True, **result}
    removed = result["removed_files"]
    summary = f"[OK] cleared {len(removed)} file(s) from {result['asset_dir']}"
    _emit(payload, as_json, summary)
    return 0


def _handle_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._help_parser
    parser.print_help()
    return 0


def _add_asset_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--dir",
        dest="asset_dir",
        type=Path,
        default=None,
        help="Local GLB asset cache directory (default: ~/.raildeck/studio3d/assets).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit machine-readable JSON output.",
    )


def _register_assets(subparsers: Any) -> None:
    assets_p: argparse.ArgumentParser = subparsers.add_parser(
        "assets",
        help="Manage optional local drop-in Studio3D GLB assets.",
    )
    assets_sub = assets_p.add_subparsers(dest="assets_action", metavar="<action>")

    status_p: argparse.ArgumentParser = assets_sub.add_parser(
        "status",
        help="Show local GLB asset cache status and SHA-256 verification state.",
    )
    _add_asset_flags(status_p)
    status_p.set_defaults(handler=_handle_status)

    import_p: argparse.ArgumentParser = assets_sub.add_parser(
        "import",
        help="Validate and import canonical Studio3D .glb assets + ATTRIBUTIONS.md into cache.",
    )
    import_p.add_argument("source_dir", type=Path, help="Directory containing .glb asset files.")
    import_p.add_argument(
        "--replace",
        action="store_true",
        default=False,
        help="Replace entire cache instead of merging into existing verified manifest entries.",
    )
    _add_asset_flags(import_p)
    import_p.set_defaults(handler=_handle_import)

    clear_p: argparse.ArgumentParser = assets_sub.add_parser(
        "clear",
        help="Remove cached local GLB assets and revert to procedural WebGL2 geometry.",
    )
    _add_asset_flags(clear_p)
    clear_p.set_defaults(handler=_handle_clear)

    assets_p.set_defaults(handler=_handle_help, _help_parser=assets_p)


def register(subparsers: Any) -> None:
    """Register the `studio3d` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "studio3d",
        help="Manage optional Raildeck Studio 3D local drop-in assets.",
    )
    studio3d_sub = parser.add_subparsers(dest="studio3d_action", metavar="<group>")
    _register_assets(studio3d_sub)
    parser.set_defaults(handler=_handle_help, _help_parser=parser)
