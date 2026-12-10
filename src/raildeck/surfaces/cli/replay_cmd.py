"""`rdk replay` subcommand (stdlib-only top-level; lazy checkpoint runtime imports)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any


def _resolve_state_dir(args: argparse.Namespace) -> Path:
    explicit: Path | None = getattr(args, "state_dir", None)
    if explicit is not None:
        return explicit.resolve()
    workspace: Path | None = getattr(args, "workspace", None)
    base = workspace.resolve() if workspace is not None else Path.cwd().resolve()
    return base / ".raildeck"


def _emit_output(payload: Any, *, as_json: bool, lines: list[str]) -> int:
    if as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        for line in lines:
            print(line)
    return 0


def _handle_snapshot(args: argparse.Namespace) -> int:
    from raildeck.runtime.checkpoints import CheckpointGraph

    state_dir = _resolve_state_dir(args)
    try:
        with CheckpointGraph(state_dir) as graph:
            node = graph.record_checkpoint(
                args.run_id,
                args.step,
                args.workspace,
                label=args.label,
                parent_id=args.parent_id,
            )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    summary = [
        f"[OK] snapshot id={node.checkpoint_id} run={node.run_id} step={node.step_seq} "
        f"strategy={node.strategy} files={node.file_count} digest={node.tree_digest}"
    ]
    return _emit_output(node.to_dict(), as_json=bool(args.as_json), lines=summary)


def _handle_list(args: argparse.Namespace) -> int:
    from raildeck.runtime.checkpoints import CheckpointGraph

    state_dir = _resolve_state_dir(args)
    try:
        with CheckpointGraph(state_dir) as graph:
            nodes = graph.list_timeline(args.run_id)
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    lines = [
        f"step={n.step_seq} id={n.checkpoint_id} parent={n.parent_id or '-'} "
        f"files={n.file_count} digest={n.tree_digest} label={n.label!r}"
        for n in nodes
    ] or [f"No checkpoints recorded for run {args.run_id!r}."]
    payload = {"run_id": args.run_id, "checkpoints": [n.to_dict() for n in nodes]}
    return _emit_output(payload, as_json=bool(args.as_json), lines=lines)


def _handle_inspect(args: argparse.Namespace) -> int:
    from raildeck.runtime.checkpoints import CheckpointGraph

    state_dir = _resolve_state_dir(args)
    try:
        with CheckpointGraph(state_dir) as graph:
            insp = graph.inspect_checkpoint(args.checkpoint_id)
            file_content = (
                graph.read_checkpoint_file(args.checkpoint_id, args.file, verify=False)
                if (args.file and insp.verified)
                else None
            )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    payload = insp.to_dict()
    if file_content is not None:
        payload["file_path"] = args.file
        payload["file_content"] = file_content
    status = "VERIFIED" if insp.verified else "TAMPERED"
    lines = [
        f"[{status}] id={insp.node.checkpoint_id} run={insp.node.run_id} "
        f"step={insp.node.step_seq} digest={insp.node.tree_digest} files={len(insp.files)}",
        *(f"  diff {d.status}: {d.path}" for d in insp.diffs),
    ]
    if file_content is not None:
        lines.append(f"--- {args.file} ---\n{file_content}")
    elif args.file and not insp.verified:
        lines.append(f"Refused to read --file {args.file!r}: checkpoint failed integrity check.")
    _emit_output(payload, as_json=bool(args.as_json), lines=lines)
    return 0 if insp.verified else 1


def _handle_fork(args: argparse.Namespace) -> int:
    from raildeck.kernel.db import KernelDatabase
    from raildeck.kernel.inbox import InboxStore
    from raildeck.runtime.checkpoints import CheckpointGraph

    state_dir = _resolve_state_dir(args)
    db: KernelDatabase | None = None
    try:
        inbox: InboxStore | None = None
        if args.db is not None:
            db = KernelDatabase(args.db)
            inbox = InboxStore(db)
        with CheckpointGraph(state_dir) as graph:
            result = graph.fork_timeline(
                args.checkpoint_id,
                new_run_id=args.new_run_id,
                fork_workspace_dir=args.fork_dir,
                whisper=args.whisper,
                model_hint=args.model_hint,
                db=db,
                inbox=inbox,
            )
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    finally:
        if db is not None:
            db.close()

    lines = [
        f"[OK] forked id={result.fork_id} from={result.source_checkpoint_id} "
        f"new_run={result.new_run_id} dir={result.fork_workspace_dir} strategy={result.strategy}"
    ]
    return _emit_output(result.to_dict(), as_json=bool(args.as_json), lines=lines)


def _handle_replay_help(args: argparse.Namespace) -> int:
    parser: argparse.ArgumentParser = args._replay_parser
    parser.print_help()
    return 0


def _add_common_flags(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--state-dir", type=Path, default=None, help="Raildeck state directory.")
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace root directory.")
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")


def _register_snapshot(subparsers: Any) -> None:
    snap_p: argparse.ArgumentParser = subparsers.add_parser(
        "snapshot", help="Capture a verified CoW workspace checkpoint for a run step."
    )
    snap_p.add_argument("--run-id", required=True, help="Target Raildeck run ID.")
    snap_p.add_argument("--step", required=True, type=int, help="Outbox step sequence number.")
    snap_p.add_argument("--workspace", required=True, type=Path, help="Workspace directory.")
    snap_p.add_argument("--state-dir", type=Path, default=None, help="Raildeck state directory.")
    snap_p.add_argument("--label", default="", help="Optional human label for this checkpoint.")
    snap_p.add_argument("--parent-id", default=None, help="Optional explicit parent checkpoint ID.")
    snap_p.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON output.")
    snap_p.set_defaults(handler=_handle_snapshot)


def _register_list(subparsers: Any) -> None:
    list_p: argparse.ArgumentParser = subparsers.add_parser(
        "list", help="List recorded checkpoints for a run in step order."
    )
    list_p.add_argument("--run-id", required=True, help="Target Raildeck run ID.")
    _add_common_flags(list_p)
    list_p.set_defaults(handler=_handle_list)


def _register_inspect(subparsers: Any) -> None:
    insp_p: argparse.ArgumentParser = subparsers.add_parser(
        "inspect", help="Verify tree digest, list files, and show parent diffs for a checkpoint."
    )
    insp_p.add_argument("checkpoint_id", help="Checkpoint ID to inspect.")
    insp_p.add_argument("--file", default=None, help="Optional relative file path to read.")
    _add_common_flags(insp_p)
    insp_p.set_defaults(handler=_handle_inspect)


def _register_fork(subparsers: Any) -> None:
    fork_p: argparse.ArgumentParser = subparsers.add_parser(
        "fork", help="Fork an isolated CoW workspace and optional Run/Whisper from a checkpoint."
    )
    fork_p.add_argument("checkpoint_id", help="Source checkpoint ID to fork from.")
    fork_p.add_argument("--new-run-id", required=True, help="Run ID for the forked timeline.")
    fork_p.add_argument(
        "--fork-dir", required=True, type=Path, help="Isolated fork workspace path."
    )
    fork_p.add_argument("--whisper", default="", help="Optional manager whisper for forked run.")
    fork_p.add_argument("--model-hint", default="", help="Optional model override hint.")
    fork_p.add_argument("--db", type=Path, default=None, help="Optional kernel SQLite DB path.")
    _add_common_flags(fork_p)
    fork_p.set_defaults(handler=_handle_fork)


def register(subparsers: Any) -> None:
    """Register the `replay` subcommand tree on the `rdk` CLI parser."""
    parser: argparse.ArgumentParser = subparsers.add_parser(
        "replay",
        help="Time-travel CoW workspace snapshots, inspection, and isolated timeline forking.",
    )
    replay_sub = parser.add_subparsers(dest="replay_action", metavar="<action>")
    _register_snapshot(replay_sub)
    _register_list(replay_sub)
    _register_inspect(replay_sub)
    _register_fork(replay_sub)
    parser.set_defaults(handler=_handle_replay_help, _replay_parser=parser)
