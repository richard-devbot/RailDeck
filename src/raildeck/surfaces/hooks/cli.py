"""Fast CLI entrypoint for `rdk-hook` reading UTF-8 JSON on stdin and writing host JSON."""

from __future__ import annotations

import json
import os
import sys

from raildeck.surfaces.hooks.fast_path import fast_fail_closed, try_fast_evaluate

_READ_CHUNK_SIZE = 65_536
_VALUE_FLAGS = frozenset({"--harness", "--workspace", "--state-dir"})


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


def _parse_args_argparse(argv: list[str]) -> tuple[str, str | None, str | None]:
    import argparse

    parser = argparse.ArgumentParser(
        prog="rdk-hook",
        description="Raildeck universal fail-closed host hook bridge.",
    )
    parser.add_argument("--harness", required=True, help="Host harness name (e.g. antigravity).")
    parser.add_argument("--workspace", default=None, help="Workspace root override.")
    parser.add_argument("--state-dir", default=None, help="Dedup state directory.")
    ns = parser.parse_args(argv)
    return (str(ns.harness), ns.workspace, ns.state_dir)


def _parse_args(argv: list[str] | None) -> tuple[str, str | None, str | None]:
    tokens = sys.argv[1:] if argv is None else list(argv)
    if "-h" in tokens or "--help" in tokens:
        return _parse_args_argparse(tokens)
    values: dict[str, str] = {}
    idx = 0
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.startswith("--") and "=" in tok:
            flag, val = tok.split("=", maxsplit=1)
            step = 1
        elif tok in _VALUE_FLAGS and idx + 1 < len(tokens):
            flag, val = tok, tokens[idx + 1]
            step = 2
        else:
            return _parse_args_argparse(tokens)
        if flag not in _VALUE_FLAGS:
            return _parse_args_argparse(tokens)
        values[flag] = val
        idx += step
    harness = values.get("--harness")
    if not harness:
        return _parse_args_argparse(tokens)
    return (harness, values.get("--workspace"), values.get("--state-dir"))


def _emit_json(payload: dict[str, object]) -> None:
    sys.stdout.write(json.dumps(payload, separators=(",", ":"), ensure_ascii=False) + "\n")
    sys.stdout.flush()


def main(argv: list[str] | None = None) -> int:
    """Execute one fail-closed `rdk-hook` invocation against stdin JSON."""
    harness, raw_ws, raw_state = _parse_args(argv)
    try:
        raw_text = _read_stdin_utf8()
        if not raw_text.strip():
            code, body = fast_fail_closed(
                harness, "Fail-closed: empty stdin payload received by rdk-hook."
            )
            _emit_json(body)
            return code
        parsed = json.loads(raw_text)
    except Exception as exc:  # noqa: BLE001
        code, body = fast_fail_closed(
            harness, f"Fail-closed: malformed hook stdin JSON ({type(exc).__name__}): {exc}"
        )
        _emit_json(body)
        return code

    if not isinstance(parsed, dict):
        code, body = fast_fail_closed(
            harness, "Fail-closed: hook stdin JSON must decode to an object."
        )
        _emit_json(body)
        return code

    workspace = os.path.expanduser(raw_ws) if raw_ws else None
    state_dir = os.path.expanduser(raw_state) if raw_state else None
    fast_result = try_fast_evaluate(
        harness, parsed, workspace_root=workspace, state_dir=state_dir
    )
    if fast_result is not None:
        _emit_json(fast_result[1])
        return fast_result[0]

    from pathlib import Path

    from raildeck.surfaces.hooks.bridge import evaluate_hook_payload

    response = evaluate_hook_payload(
        harness,
        parsed,
        workspace_root=Path(workspace) if workspace else None,
        state_dir=Path(state_dir) if state_dir else None,
    )
    _emit_json(response.stdout_payload)
    return response.exit_code


if __name__ == "__main__":
    sys.exit(main())
