"""Fast CLI entrypoint for `rdk-hook` reading UTF-8 JSON on stdin and writing host JSON."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from raildeck.surfaces.hooks.fast_path import fast_fail_closed, try_fast_evaluate

_READ_CHUNK_SIZE = 65_536


def _read_stdin_utf8() -> str:
    """Read stdin completely in fixed chunks and decode strictly as UTF-8."""
    buffer = getattr(sys.stdin, "buffer", None)
    if buffer is not None:
        chunks: list[bytes] = []
        while True:
            chunk = buffer.read(_READ_CHUNK_SIZE)
            if not chunk:
                break
            chunks.append(chunk)
        return b"".join(chunks).decode("utf-8")
    text_chunks: list[str] = []
    while True:
        chunk_str = sys.stdin.read(_READ_CHUNK_SIZE)
        if not chunk_str:
            break
        text_chunks.append(chunk_str)
    return "".join(text_chunks)


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="rdk-hook",
        description="Raildeck universal fail-closed host hook bridge.",
    )
    parser.add_argument("--harness", required=True, help="Host harness name (e.g. antigravity).")
    parser.add_argument("--workspace", type=Path, default=None, help="Workspace root override.")
    parser.add_argument("--state-dir", type=Path, default=None, help="Dedup state directory.")
    return parser.parse_args(argv)


def _emit_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    """Execute one fail-closed `rdk-hook` invocation against stdin JSON."""
    args = _parse_args(argv)
    try:
        raw_text = _read_stdin_utf8()
        if not raw_text.strip():
            code, body = fast_fail_closed(
                args.harness,
                "Fail-closed: empty stdin payload received by rdk-hook.",
            )
            _emit_json(body)
            return code
        parsed = json.loads(raw_text)
    except Exception as exc:  # noqa: BLE001
        code, body = fast_fail_closed(
            args.harness,
            f"Fail-closed: malformed hook stdin JSON ({type(exc).__name__}): {exc}",
        )
        _emit_json(body)
        return code

    if not isinstance(parsed, dict):
        code, body = fast_fail_closed(
            args.harness,
            "Fail-closed: hook stdin JSON must decode to an object.",
        )
        _emit_json(body)
        return code

    fast_result = try_fast_evaluate(args.harness, parsed, workspace_root=args.workspace)
    if fast_result is not None:
        _emit_json(fast_result[1])
        return fast_result[0]

    from raildeck.surfaces.hooks.bridge import evaluate_hook_payload

    response = evaluate_hook_payload(
        args.harness,
        parsed,
        workspace_root=args.workspace,
        state_dir=args.state_dir,
    )
    _emit_json(response.stdout_payload)
    return response.exit_code


if __name__ == "__main__":
    sys.exit(main())
