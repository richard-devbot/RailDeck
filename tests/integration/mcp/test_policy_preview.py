"""Exercise the stdio policy preview without granting the client write access."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest


@pytest.mark.integration
def test_stdio_policy_previews_leave_fixture_unchanged(tmp_path: Path) -> None:
    """A preview reports a decision. It must never perform the requested action."""
    sample = tmp_path / "sample.txt"
    protected = tmp_path / ".env"
    sample.write_bytes(b"sample")
    protected.write_bytes(b"fixture")
    paths = (sample, protected)
    before = [hashlib.sha256(path.read_bytes()).digest() for path in paths]
    cases = [
        ("read", sample.name, "allow", "POLICY_ALLOW"),
        ("write", sample.name, "ask", "AUTONOMY_SUPERVISED_ASK"),
        ("write", protected.name, "deny", "HOST_PROTECTED_PATH"),
    ]
    messages = [
        {"id": 1, "method": "initialize", "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": {"name": "policy-preview", "version": "1"},
        }},
        {"method": "notifications/initialized", "params": {}},
        {"id": 2, "method": "tools/list", "params": {}},
    ]
    for index, (tool, target, _, _) in enumerate(cases, 3):
        args = {"tool_name": tool, "effect": tool, "target_paths": [target]}
        messages.append({
            "id": index, "method": "tools/call",
            "params": {"name": "check_policy", "arguments": args},
        })
    wire = "".join(json.dumps({"jsonrpc": "2.0", **msg}) + "\n" for msg in messages)
    env = {**os.environ, "RDK_MCP_TOOL_CATALOG_PROFILE": "full"}
    env.pop("RDK_MCP_TOOL_FAMILIES", None)
    result = subprocess.run(
        [sys.executable, "-m", "raildeck.surfaces.cli.app", "mcp", "--transport", "stdio"],
        cwd=tmp_path, env=env, input=wire, capture_output=True, text=True, timeout=30, check=True,
    )
    replies = {msg["id"]: msg for msg in map(json.loads, result.stdout.splitlines()) if "id" in msg}
    assert "serverInfo" in replies[1]["result"]
    assert "check_policy" in {tool["name"] for tool in replies[2]["result"]["tools"]}
    for index, (_, _, outcome, rule) in enumerate(cases, 3):
        response = replies[index]["result"]
        assert not response.get("isError")
        decision = response["structuredContent"]["structured_content"]
        assert (decision["outcome"], decision["rule_id"]) == (outcome, rule)
    assert [hashlib.sha256(path.read_bytes()).digest() for path in paths] == before
