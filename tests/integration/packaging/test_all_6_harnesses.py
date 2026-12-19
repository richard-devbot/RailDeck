"""End-to-end packaging, setup/doctor, hook, and live stdio MCP tests across all 6 harnesses."""

from __future__ import annotations

import json
import os
import shlex
import stat
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.playbooks import COGNITIVE_LENS_IDS
from raildeck.surfaces.hooks.adapters import HARNESS_ADAPTERS
from raildeck.surfaces.mcp.registry import HOT_TOOL_NAMES
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.mcp.transport import JSONRPC_INVALID_PARAMS
from raildeck.surfaces.setup.clients import SUPPORTED_CLIENTS, resolve_config_path
from raildeck.surfaces.setup.formats import parse_config

pytestmark = pytest.mark.integration

REPO_ROOT = Path(__file__).resolve().parents[3]
SCRIPTS_DIR = REPO_ROOT / "scripts"
SKILL_MAX_BYTES = 12_288
EXPECTED_VERSION = "2.3.0a1"
EXPECTED_SEMVER = "2.3.0-alpha.1"

# (label, manifest_rel, mcp_rel, server_name, expected_profile)
PLUGIN_BUNDLES: tuple[tuple[str, str, str, str, str], ...] = (
    ("antigravity", "antigravity/plugin.json", "antigravity/mcp_config.json",
     "raildeck-mcp", "hot-cold"),
    ("claude-code", "claude-plugin/.claude-plugin/plugin.json", "claude-plugin/.mcp.json",
     "raildeck", "hot-cold"),
    ("codex", "codex-plugin/.codex-plugin/plugin.json", "codex-plugin/.codex-plugin/mcp.json",
     "raildeck", "hot-cold"),
    ("cursor", "cursor-plugin/.cursor-plugin/plugin.json", "cursor-plugin/mcp.json",
     "raildeck", "full"),
    ("gemini-cli", "gemini-cli/gemini-extension.json", "gemini-cli/gemini-extension.json",
     "raildeck", "full"),
    ("generic-agent", "agent-plugin/plugin.json", "agent-plugin/mcp.json",
     "raildeck", "hot-cold"),
)

PLUGIN_HOOK_FILES: tuple[tuple[str, str], ...] = (
    ("plugins/antigravity/hooks.json", "antigravity"),
    ("plugins/claude-plugin/hooks/hooks.json", "claude-code"),
    ("plugins/codex-plugin/hooks.json", "codex"),
    ("plugins/cursor-plugin/hooks.json", "cursor"),
    ("plugins/gemini-cli/hooks/hooks.json", "gemini-cli"),
)


def _rdk_run(args: list[str], env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    rdk = Path(sys.executable).parent / "rdk"
    base = [str(rdk)] if rdk.is_file() else [sys.executable, "-m", "raildeck.surfaces.cli.app"]
    return subprocess.run([*base, *args], env=env, capture_output=True, text=True, check=False)


def _hook_cmd(harness: str, ws: Path, state_dir: Path) -> list[str]:
    hook = Path(sys.executable).parent / "rdk-hook"
    base = [str(hook)] if hook.is_file() else [sys.executable, "-m", "raildeck.surfaces.hooks.cli"]
    return [*base, "--harness", harness, "--workspace", str(ws), "--state-dir", str(state_dir)]


def _poison_sh_env(tmp_path: Path) -> dict[str, str]:
    """Put a failing `sh` first on PATH to simulate ~/.local/bin/sh shadowing /bin/sh."""
    fake_bin = tmp_path / "shadow-bin"
    fake_bin.mkdir(exist_ok=True)
    poison_sh = fake_bin / "sh"
    body = f"#!{sys.executable}\nimport sys; sys.stderr.write('POISON_SH\\n'); sys.exit(99)\n"
    poison_sh.write_text(body, encoding="utf-8")
    poison_sh.chmod(poison_sh.stat().st_mode | stat.S_IXUSR)
    return {**os.environ, "PATH": f"{fake_bin}{os.pathsep}{os.environ.get('PATH', '')}"}


def _extract_commands(node: Any, out: list[str]) -> None:
    if isinstance(node, dict):
        if isinstance(node.get("command"), str):
            out.append(node["command"])
        for val in node.values():
            _extract_commands(val, out)
    elif isinstance(node, list):
        for item in node:
            _extract_commands(item, out)


def _seed_commented_config(client_name: str, cfg_path: Path) -> str | None:
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    spec = SUPPORTED_CLIENTS[client_name]
    k = spec.server_key
    if spec.config_format == "json":
        data = {k: {"keep": {"command": "/bin/echo", "args": ["ok"]}}}
        cfg_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        return None
    if spec.config_format == "jsonc":
        marker = f"// {client_name} comment"
        body = (
            f'{marker}\n{{\n  "{k}": {{\n'
            '    "keep": {"command": "/bin/echo", "args": ["ok"],},\n  },\n}\n'
        )
        cfg_path.write_text(body, encoding="utf-8")
        return marker
    if spec.config_format == "toml":
        marker = "# codex comment"
        body = f'{marker}\nmodel = "o3"\n\n[{k}.keep]\ncommand = "/bin/echo"\nargs = ["ok"]\n'
        cfg_path.write_text(body, encoding="utf-8")
        return marker
    marker = "# windsurf comment"
    body = f'{marker}\n{k}:\n  keep:\n    command: "/bin/echo"\n    args:\n      - "ok"\n'
    cfg_path.write_text(body, encoding="utf-8")
    return marker


def _hook_payload(harness: str, tool: str, args: dict[str, Any], ws: Path) -> dict[str, Any]:
    cid = f"cid-{tool}"
    if harness == "antigravity":
        return {"hookEventName": "PreToolUse", "conversationId": "p14", "cwd": str(ws),
                "toolCall": {"id": cid, "name": tool, "args": args}}
    if harness == "cursor":
        return {"hook_event_name": "beforeMCPExecution", "conversation_id": "p14", "call_id": cid,
                "tool_name": tool, "tool_input": args, "workspace_roots": [str(ws)]}
    if harness == "gemini-cli":
        return {"hook_event_name": "BeforeTool", "session_id": "p14", "tool_use_id": cid,
                "tool_name": tool, "tool_input": args, "cwd": str(ws)}
    if harness == "opencode":
        return {"event": "tool.execute.before", "sessionID": "p14", "callID": cid,
                "tool": tool, "args": args, "directory": str(ws)}
    return {"hook_event_name": "PreToolUse", "session_id": "p14", "tool_use_id": cid,
            "tool_name": tool, "tool_input": args, "cwd": str(ws)}


def _send_stdio_rpc(
    proc: subprocess.Popen[str],
    method: str,
    params: dict[str, Any] | None,
    req_id: int,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    assert proc.stdin is not None and proc.stdout is not None
    msg: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        msg["params"] = params
    proc.stdin.write(json.dumps(msg) + "\n")
    proc.stdin.flush()
    notes: list[dict[str, Any]] = []
    while True:
        line = proc.stdout.readline()
        assert line, f"Unexpected EOF waiting for id={req_id} ({method})"
        parsed: dict[str, Any] = json.loads(line)
        if parsed.get("id") == req_id:
            return parsed, notes
        notes.append(parsed)


def test_all_6_plugin_bundles_manifests_skills_and_registry_parity() -> None:
    """All 6 plugin bundles + server.json parse cleanly, match 2.0.0, and obey SKILL <= 12 KB."""
    for script_args in (
        [str(SCRIPTS_DIR / "generate_skills.py"), "--check"],
        [str(SCRIPTS_DIR / "verify_registry.py")],
    ):
        proc = subprocess.run(
            [sys.executable, *script_args], capture_output=True, text=True, check=False
        )
        assert proc.returncode == 0, proc.stderr + proc.stdout

    plugins_root = REPO_ROOT / "plugins"
    for label, manifest_rel, mcp_rel, server_name, expected_profile in PLUGIN_BUNDLES:
        manifest_path = plugins_root / manifest_rel
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        assert manifest["version"] == EXPECTED_SEMVER, label
        mcp_doc = json.loads((plugins_root / mcp_rel).read_text(encoding="utf-8"))
        entry = mcp_doc["mcpServers"][server_name]
        assert entry["command"] == "rdk" and entry["args"] == ["mcp", "--transport", "stdio"]
        assert entry["env"]["RDK_MCP_TOOL_CATALOG_PROFILE"] == expected_profile, label
        if expected_profile == "full":
            fams = set(entry["env"]["RDK_MCP_TOOL_FAMILIES"].split(","))
            assert {"core", "workflow", "evidence", "verification"} <= fams, label

        bundle_root = manifest_path.parent
        if bundle_root.name.startswith("."):
            bundle_root = bundle_root.parent
        for ref_key in ("skills", "mcpServers", "hooks", "mcp"):
            ref_val = manifest.get(ref_key)
            if isinstance(ref_val, str) and ref_val.startswith("./"):
                assert (bundle_root / ref_val).exists(), f"{label}: missing {ref_val}"

    server_json = json.loads((REPO_ROOT / "server.json").read_text(encoding="utf-8"))
    pkgs = server_json["packages"]
    assert server_json["version"] == EXPECTED_VERSION
    assert {p["transport"]["type"] for p in pkgs} == {"stdio", "streamable-http"}
    assert all(p["version"] == EXPECTED_VERSION for p in pkgs)
    stdio_env = {e["name"]: e.get("default") for e in pkgs[0]["environmentVariables"]}
    assert stdio_env["RDK_MCP_TOOL_CATALOG_PROFILE"] == "hot-cold"

    skill_files = sorted(plugins_root.rglob("SKILL.md"))
    assert len(skill_files) == 4
    for skill in skill_files:
        raw = skill.read_bytes()
        assert len(raw) <= SKILL_MAX_BYTES, f"{skill} exceeds 12 KB ({len(raw)} B)"
        text = raw.decode("utf-8")
        assert text.startswith("---\n") and "raildeck://playbook/" in text


def test_install_sh_and_hooks_json_resilient_to_shadowed_sh(tmp_path: Path) -> None:
    """install.sh passes /bin/sh -n and hooks.json invokes direct rdk-hook, never sh -c."""
    installer = REPO_ROOT / "install.sh"
    assert installer.read_text(encoding="utf-8").startswith("#!/bin/sh\n")
    env = _poison_sh_env(tmp_path) if os.name == "posix" else dict(os.environ)
    if os.name == "posix":
        syn = subprocess.run(
            ["/bin/sh", "-n", str(installer)], env=env, capture_output=True, text=True, check=False
        )
        assert syn.returncode == 0, syn.stderr
        dry = subprocess.run(
            [str(installer), "--dry-run", "--version", EXPECTED_VERSION],
            env=env, capture_output=True, text=True, check=False,
        )
        assert dry.returncode == 0 and "POISON_SH" not in dry.stderr, dry.stderr
        assert f"raildeck=={EXPECTED_VERSION}" in dry.stdout
        assert "rdk setup --all-detected --dry-run" in dry.stdout

    for rel, expected_harness in PLUGIN_HOOK_FILES:
        cmds: list[str] = []
        _extract_commands(json.loads((REPO_ROOT / rel).read_text(encoding="utf-8")), cmds)
        assert cmds, f"No hook commands found in {rel}"
        for cmd in cmds:
            tokens = shlex.split(cmd)
            assert tokens == ["rdk-hook", "--harness", expected_harness], (rel, cmd)
            assert expected_harness in HARNESS_ADAPTERS

    for harness in ("antigravity", "claude-code", "codex", "cursor", "gemini-cli", "opencode"):
        hook_argv = _hook_cmd(harness, tmp_path, tmp_path / f"st-{harness}")
        ok_in = json.dumps(_hook_payload(harness, "read_file", {"path": "src/a.py"}, tmp_path))
        p_ok = subprocess.run(
            hook_argv, input=ok_in, env=env, capture_output=True, text=True, check=False
        )
        assert p_ok.returncode == 0 and "POISON_SH" not in p_ok.stderr, (harness, p_ok.stderr)
        deny_arg = {"file_path": ".git/config"}
        deny_in = json.dumps(_hook_payload(harness, "write_file", deny_arg, tmp_path))
        p_deny = subprocess.run(
            hook_argv, input=deny_in, env=env, capture_output=True, text=True, check=False
        )
        assert "HOST_PROTECTED" in p_deny.stdout and "POISON_SH" not in p_deny.stderr


@pytest.mark.parametrize("client_name", list(SUPPORTED_CLIENTS))
def test_setup_dry_run_apply_idempotency_and_doctor_deep_per_client(
    tmp_path: Path,
    client_name: str,
) -> None:
    """Every supported harness passes setup dry-run/apply/idempotency + honest doctor --deep."""
    fake_home, ws = tmp_path / "home", tmp_path / "ws"
    fake_home.mkdir()
    ws.mkdir()
    env = {
        **os.environ,
        "HOME": str(fake_home),
        "USERPROFILE": str(fake_home),
        "APPDATA": str(fake_home / "AppData" / "Roaming"),
    }
    spec = SUPPORTED_CLIENTS[client_name]
    cfg_path = resolve_config_path(spec, home=fake_home)

    # 1. Doctor MUST fail loudly before setup (#597: never false-green).
    doc_args = ["doctor", "--client", client_name, "--deep", "--workspace", str(ws), "--json"]
    doc_missing = _rdk_run(doc_args, env)
    assert doc_missing.returncode == 1
    assert json.loads(doc_missing.stdout)["clients"][0]["status"] == "missing"

    # 2. Seed existing commented config, verify dry-run writes 0 bytes.
    comment_marker = _seed_commented_config(client_name, cfg_path)
    before_bytes = cfg_path.read_bytes()
    dry = _rdk_run(["setup", "--client", client_name, "--dry-run", "--json"], env)
    assert dry.returncode == 0 and json.loads(dry.stdout)["dry_run"] is True
    assert cfg_path.read_bytes() == before_bytes

    # 3. Apply setup, verify comment preservation + parsed config + strict idempotency.
    applied = _rdk_run(["setup", "--client", client_name, "--json"], env)
    assert applied.returncode == 0 and json.loads(applied.stdout)["ok"] is True
    after_text = cfg_path.read_text(encoding="utf-8")
    if comment_marker is not None:
        assert comment_marker in after_text
    parsed = parse_config(after_text, spec.config_format)
    assert "keep" in parsed[spec.server_key] and spec.server_name in parsed[spec.server_key]

    second = _rdk_run(["setup", "--client", client_name, "--json"], env)
    assert second.returncode == 0
    assert json.loads(second.stdout)["results"][0]["action"] == "unchanged"

    # 4. Doctor --deep MUST now pass with real live canary and zero workspace writes.
    doc_ok = _rdk_run(doc_args, env)
    assert doc_ok.returncode == 0, doc_ok.stdout + doc_ok.stderr
    doc_data = json.loads(doc_ok.stdout)
    assert doc_data["ok"] is True and doc_data["clients"][0]["status"] == "ok"
    assert doc_data["canary"]["ok"] is True
    assert doc_data["canary"]["unknown_tool_denied"] is True
    assert doc_data["canary"]["host_protected_denied"] is True
    assert list(ws.iterdir()) == []


def test_live_stdio_mcp_subprocess_hot_cold_lenses_and_483_isolation(tmp_path: Path) -> None:
    """Live stdio `python -m raildeck.surfaces.cli.app mcp` enforces hot/cold, lenses, and #483."""
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "demo"\ndependencies = ["fastapi", "psycopg"]\n', encoding="utf-8"
    )
    env = {**os.environ, "RDK_MCP_TOOL_CATALOG_PROFILE": "hot-cold"}
    cmd = [sys.executable, "-m", "raildeck.surfaces.cli.app", "mcp", "--workspace", str(tmp_path)]
    pipe = subprocess.PIPE
    proc = subprocess.Popen(cmd, stdin=pipe, stdout=pipe, stderr=pipe, text=True, env=env)
    try:
        init_p = {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t"}}
        init_resp, _ = _send_stdio_rpc(proc, "initialize", init_p, req_id=1)
        caps = init_resp["result"]["capabilities"]
        assert caps["tools"]["listChanged"] is True and "resources" in caps
        assert "io.modelcontextprotocol/tasks" in caps["experimental"]

        tools_resp, _ = _send_stdio_rpc(proc, "tools/list", None, req_id=2)
        hot_tools = tools_resp["result"]["tools"]
        assert tuple(t["name"] for t in hot_tools) == HOT_TOOL_NAMES

        full_srv = RaildeckMcpServer(tmp_path, profile="full")
        try:
            full_resp, _ = full_srv.new_transport().handle_message(
                {"jsonrpc": "2.0", "id": 99, "method": "tools/list"}
            )
            assert full_resp is not None
            full_bytes = len(json.dumps(full_resp["result"]["tools"], separators=(",", ":")))
        finally:
            full_srv.close()
        assert (1.0 - len(json.dumps(hot_tools, separators=(",", ":"))) / full_bytes) > 0.94

        res_resp, _ = _send_stdio_rpc(proc, "resources/list", None, req_id=3)
        uris = {r["uri"] for r in res_resp["result"]["resources"]}
        assert "raildeck://playbook/operating-standard" in uris
        assert all(f"raildeck://playbook/lens/{lid}" in uris for lid in COGNITIVE_LENS_IDS)
        assert not any("/rubric/" in u for u in uris)

        pb_tools = ["get_stage_playbook", "discover_skills", "get_skill_playbook"]
        disc_p = {"name": "discover_tools", "arguments": {"names": pb_tools}}
        disc_resp, disc_notes = _send_stdio_rpc(proc, "tools/call", disc_p, req_id=4)
        loaded = {t["name"] for t in disc_resp["result"]["structuredContent"]["tools"]}
        assert loaded == set(pb_tools)
        assert any(n.get("method") == "notifications/tools/list_changed" for n in disc_notes)

        pb_arg = {"stage_id": "07-code", "role": "builder"}
        pb_resp, _ = _send_stdio_rpc(
            proc, "tools/call", {"name": "get_stage_playbook", "arguments": pb_arg}, req_id=5
        )
        pb = pb_resp["result"]["structuredContent"]["structured_content"]
        assert pb["stage_id"] == "07-code" and pb["rubric_included"] is False and "rubric" not in pb
        assert "raildeck://playbook/lens/tdd-verification-loop" in pb["recommended_lens_uris"]
        assert pb["recommended_skill_uris"]

        rubric_resp, _ = _send_stdio_rpc(
            proc, "resources/read", {"uri": "raildeck://playbook/rubric/07-code"}, req_id=6
        )
        assert rubric_resp["error"]["code"] == JSONRPC_INVALID_PARAMS
        assert rubric_resp["error"]["data"]["rule_id"] == "RUBRIC_ISOLATION"
        assert rubric_resp["error"]["data"]["permission_denied"] is True
    finally:
        assert proc.stdin is not None
        proc.stdin.close()
        assert proc.wait(timeout=10) == 0
