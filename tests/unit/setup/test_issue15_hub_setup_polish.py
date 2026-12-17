"""Regression tests for GitHub Issue #15 ([P2][DX/Hub+Setup])."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.kernel import LeaseFence, TaskStore, ValidationOutcomeInput
from raildeck.surfaces.cli.app import main as cli_main
from raildeck.surfaces.hub import SESSION_COOKIE_NAME, HttpRequest, HubServer
from raildeck.surfaces.hub.routes._os_data import build_gate_rail
from raildeck.surfaces.hub.ui.charts import (
    _derive_gate_rail_from_projection,
    render_all_dashboard_plots,
)
from raildeck.surfaces.mcp.apps_ui import (
    GATE_REVIEW_UI_URI,
    STRICT_APP_CSP,
    build_gate_review_resource,
)
from raildeck.surfaces.mcp.server import RaildeckMcpServer
from raildeck.surfaces.setup.clients import (
    _safe_exists,
    _safe_is_file,
    detect_installed_clients,
    get_client,
)
from raildeck.surfaces.setup.doctor import run_doctor
from raildeck.surfaces.setup.hook_installer import inspect_client_hooks

pytestmark = pytest.mark.unit
_HOST = "127.0.0.1:8770"
_STATIC_DIR = Path(__file__).resolve().parents[3] / "src/raildeck/surfaces/hub/static"
_PY_RDK_ARGS = ("-m", "raildeck.surfaces.cli.app", "mcp")
_RANK_DESC = (
    TaskState.RUNNING,
    TaskState.VALIDATING,
    TaskState.LEASED,
    TaskState.INPUT_REQUIRED,
    TaskState.QUEUED,
    TaskState.FAILED,
    TaskState.SUCCEEDED,
    TaskState.CANCELLED,
)


def _mk_task(task_id: str, state: TaskState, stage: str = "07-code") -> Task:
    return Task(
        task_id=task_id,
        run_id="run-rail-1",
        stage=stage,
        role=AgentRole.BUILDER,
        title=f"Task {task_id}",
        state=state,
    )


def _stage_entry(rail: dict[str, Any], stage_id: str) -> dict[str, Any]:
    return next(s for s in rail["stages"] if s["stage_id"] == stage_id)


# ---------------------------------------------------------------------------
# 1. Multi-task same-stage shadowing in build_gate_rail & charts fallback
# ---------------------------------------------------------------------------


def test_build_gate_rail_prefers_active_task_over_earlier_succeeded_task() -> None:
    tasks = [
        _mk_task("t-done", TaskState.SUCCEEDED),
        _mk_task("t-active", TaskState.RUNNING),
    ]
    rail = build_gate_rail(tasks, [], [])
    code_stage = _stage_entry(rail, "07-code")
    assert code_stage["state"] == "running"
    assert code_stage["task_id"] == "t-active"

    # Mirror in charts._derive_gate_rail_from_projection
    proj = {
        "desks": [
            {"stage": "07-code", "role": "builder", "state": "succeeded", "task_id": "t-done"},
            {"stage": "07-code", "role": "builder", "state": "running", "task_id": "t-active"},
        ],
        "pending_approvals": [],
    }
    derived = _derive_gate_rail_from_projection(proj)
    derived_code = _stage_entry(derived, "07-code")
    assert derived_code["state"] == "running"
    assert derived_code["task_id"] == "t-active"

    svg = render_all_dashboard_plots({}, proj)
    assert 'data-task-id="t-active"' in svg
    assert 'data-state="running"' in svg


def test_gate_rail_full_state_ranking_and_tie_break() -> None:
    # Pairwise precedence across full chain:
    # running > validating > leased > input_required > queued > failed > succeeded > cancelled
    for idx in range(len(_RANK_DESC) - 1):
        higher, lower = _RANK_DESC[idx], _RANK_DESC[idx + 1]
        rail = build_gate_rail(
            [_mk_task("t-low", lower), _mk_task("t-high", higher)],
            [],
            [],
        )
        entry = _stage_entry(rail, "07-code")
        assert entry["state"] == higher.value
        assert entry["task_id"] == "t-high"

        proj_rail = _derive_gate_rail_from_projection(
            {
                "desks": [
                    {"stage": "07-code", "state": lower.value, "task_id": "t-low"},
                    {"stage": "07-code", "state": higher.value, "task_id": "t-high"},
                ]
            }
        )
        proj_entry = _stage_entry(proj_rail, "07-code")
        assert proj_entry["state"] == higher.value
        assert proj_entry["task_id"] == "t-high"

    # Equal-rank tie preserves first-seen task deterministically.
    tie = build_gate_rail(
        [_mk_task("t-first", TaskState.RUNNING), _mk_task("t-second", TaskState.RUNNING)],
        [],
        [],
    )
    assert _stage_entry(tie, "07-code")["task_id"] == "t-first"


async def test_os_summary_multi_task_stage_exposes_running_task_for_steer(tmp_path: Path) -> None:
    hub = HubServer(tmp_path)
    try:
        tasks = TaskStore(hub.db, outbox=hub.stores.outbox)
        run = tasks.create_run(
            Run(
                run_id="run-multi-07",
                workspace_root=str(tmp_path),
                spec_digest="d" * 64,
                stage="07-code",
                autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
                state=TaskState.RUNNING,
            )
        )
        t_done = tasks.create_task(
            _mk_task("t-done", TaskState.QUEUED).model_copy(update={"run_id": run.run_id})
        )
        leased_done = tasks.lease_task(t_done.task_id, "w-1")
        tasks.transition_task(
            t_done.task_id, TaskState.RUNNING, fence=LeaseFence("w-1", leased_done.fencing_epoch)
        )
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-done-1",
                    task_id=t_done.task_id,
                    run_id=run.run_id,
                    fencing_epoch=leased_done.fencing_epoch,
                    infra_retry_count=0,
                    content_attempt_count=1,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="w-1",
                actor="validator",
            )
        )

        t_active = tasks.create_task(
            _mk_task("t-active", TaskState.QUEUED).model_copy(update={"run_id": run.run_id})
        )
        leased_active = tasks.lease_task(t_active.task_id, "w-2")
        tasks.transition_task(
            t_active.task_id,
            TaskState.RUNNING,
            fence=LeaseFence("w-2", leased_active.fencing_epoch),
        )

        code = hub.issue_launch_code()
        login = await hub.handle_http_request(
            HttpRequest("GET", "/auth/launch", {"host": _HOST}, query={"code": [code]})
        )
        cookie = login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
        assert cookie.startswith(f"{SESSION_COOKIE_NAME}=")

        resp = await hub.handle_http_request(
            HttpRequest(
                "GET",
                "/api/os/summary",
                {"host": _HOST, "cookie": cookie},
                query={"run_id": [run.run_id]},
            )
        )
        assert resp.status_code == 200
        data = json.loads(resp.body)
        code_stage = _stage_entry(data["charts"]["gate_rail"], "07-code")
        assert code_stage["state"] == "running"
        assert code_stage["task_id"] == "t-active"
    finally:
        hub.close()


# ---------------------------------------------------------------------------
# 2. chmod 000 host client dirs: clients.py, doctor.py, hook_installer.py, CLI
# ---------------------------------------------------------------------------


def _setup_chmod_000_home(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    fake_home = tmp_path / "home"
    ws = tmp_path / "workspace"
    ws.mkdir()
    cursor_dir = fake_home / ".cursor"
    codex_dir = fake_home / ".codex"
    gemini_dir = fake_home / ".gemini"
    cursor_dir.mkdir(parents=True)
    codex_dir.mkdir(parents=True)
    gemini_dir.mkdir(parents=True)
    (codex_dir / "config.toml").write_text(
        f'[mcp_servers.raildeck]\ncommand = "{sys.executable}"\n'
        f"args = {json.dumps(list(_PY_RDK_ARGS))}\n",
        encoding="utf-8",
    )
    from raildeck.surfaces.setup.hook_installer import apply_hook_setup

    apply_hook_setup(get_client("codex"), home=fake_home, hook_binary="rdk-hook")
    cursor_dir.chmod(0o000)
    gemini_dir.chmod(0o000)
    return fake_home, ws, cursor_dir, gemini_dir


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="POSIX non-root chmod test")
def test_chmod_000_client_dirs_isolated_in_detect_hooks_and_doctor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_home, ws, cursor_dir, gemini_dir = _setup_chmod_000_home(tmp_path)
    monkeypatch.setenv("HOME", str(fake_home))
    try:
        assert _safe_exists(cursor_dir / "mcp.json") is False
        assert _safe_is_file(cursor_dir / "mcp.json") is False

        detected = [c.name for c in detect_installed_clients(home=fake_home)]
        assert {"cursor", "codex", "antigravity", "gemini-cli"}.issubset(detected)

        hook_diag = inspect_client_hooks(get_client("cursor"), home=fake_home)
        assert hook_diag["supported"] is True and hook_diag["configured"] is False
        assert str(hook_diag.get("error", "")).startswith("io_error:")

        # Exact repro: rdk doctor --deep --json
        rc_deep = cli_main(["doctor", "--deep", "--json", "--workspace", str(ws)])
        out_deep = capsys.readouterr()
        assert rc_deep == 1 and "Traceback" not in out_deep.err
        by_client = {c["client"]: c for c in json.loads(out_deep.out)["clients"]}
        assert by_client["cursor"]["ok"] is False
        assert by_client["cursor"]["status"] == "io_error"
        assert any(i.startswith("io_error:") for i in by_client["cursor"]["issues"])
        assert by_client["codex"]["ok"] is True and by_client["codex"]["status"] == "ok"

        # rdk doctor --client cursor --json
        rc_cur = cli_main(["doctor", "--client", "cursor", "--json"])
        out_cur = capsys.readouterr()
        assert rc_cur == 1 and "Traceback" not in out_cur.err
        cur_client = json.loads(out_cur.out)["clients"][0]
        assert cur_client["status"] == "io_error"
        assert str(cur_client["hooks"].get("error", "")).startswith("io_error:")
    finally:
        cursor_dir.chmod(0o755)
        gemini_dir.chmod(0o755)


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="POSIX non-root chmod test")
def test_chmod_000_client_dirs_isolated_in_setup_with_hooks_and_init(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    fake_home, ws, cursor_dir, gemini_dir = _setup_chmod_000_home(tmp_path)
    monkeypatch.setenv("HOME", str(fake_home))
    try:
        rc_setup = cli_main(["setup", "--all-detected", "--with-hooks", "--json"])
        out_setup = capsys.readouterr()
        assert rc_setup == 1 and "Traceback" not in out_setup.err
        setup_payload = json.loads(out_setup.out)
        res_by_client = {r["client"]: r for r in setup_payload["results"]}
        hook_by_client = {h["client"]: h for h in setup_payload["hook_results"]}
        assert res_by_client["cursor"]["action"] == "error"
        assert res_by_client["cursor"]["reason"].startswith("io_error:")
        assert hook_by_client["cursor"]["action"] == "error"
        assert hook_by_client["cursor"]["reason"].startswith("io_error:")
        assert res_by_client["codex"]["ok"] is True
        assert hook_by_client["codex"]["ok"] is True

        rc_init = cli_main(["init", str(ws), "--json"])
        out_init = capsys.readouterr()
        assert rc_init == 1 and "Traceback" not in out_init.err
        assert json.loads(out_init.out)["setup"]["status"] == "failed"
    finally:
        cursor_dir.chmod(0o755)
        gemini_dir.chmod(0o755)


@pytest.mark.skipif(os.name == "nt" or os.geteuid() == 0, reason="POSIX non-root chmod test")
def test_doctor_plugin_fallback_handles_chmod_000_plugin_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home_plugin"
    plugin_parent = fake_home / ".gemini" / "config" / "plugins" / "raildeck"
    plugin_parent.mkdir(parents=True)
    plugin_parent.chmod(0o000)
    monkeypatch.setenv("HOME", str(fake_home))
    try:
        report = run_doctor(["antigravity"])
        assert report.ok is False
        assert report.clients[0].status == "io_error"
        assert any(i.startswith("io_error:") for i in report.clients[0].issues)
    finally:
        plugin_parent.chmod(0o755)


# ---------------------------------------------------------------------------
# 3. Empty-workspace trust-ops-panel.js & apps_ui.py _meta parity
# ---------------------------------------------------------------------------


def test_trust_ops_panel_strips_none_run_id_and_guards_empty_drift_rescan() -> None:
    js_path = _STATIC_DIR / "trust-ops-panel.js"
    src = js_path.read_text(encoding="utf-8")
    assert '!== "none"' in src
    assert "if (!getRunId())" in src

    node_bin = shutil.which("node")
    if node_bin is None:
        pytest.skip("node binary not available")

    chk = subprocess.run([node_bin, "--check", str(js_path)], capture_output=True, text=True)
    assert chk.returncode == 0, chk.stderr

    # Execute actual ESM behavior against minimal DOM stub to verify empty-workspace rescan guard.
    harness = f"""
import fs from "node:fs";
const raw = fs.readFileSync({json.dumps(str(js_path))}, "utf8")
  .replace('import {{ getAuthHeaders }} from "/static/ui-behaviors.js";',
           'const getAuthHeaders = () => ({{ "Content-Type": "application/json" }});');
const listeners = new Map();
const elements = new Map();
const mkEl = (id) => ({{
  id, textContent: "", className: "", children: [],
  addEventListener(ev, fn) {{ listeners.set(`${{id}}:${{ev}}`, fn); }},
  replaceChildren() {{ this.children = []; }},
  append(...items) {{ this.children.push(...items); }},
  setAttribute() {{}},
  reset() {{}},
}});
for (const id of [
  "evidence-vault-panel", "sec-drift-rescan", "sec-drift-badge",
  "sec-drift-rows", "sec-kpi-drift", "sec-cryst-form", "sec-cryst-msg"
]) elements.set(id, mkEl(id));
const fetches = [];
globalThis.fetch = async (url, opts) => {{
  fetches.push({{ url: String(url), opts }});
  return {{ ok: true, status: 200, json: async () => ({{ rule: {{ rule_id: "r1" }} }}) }};
}};
globalThis.FormData = class {{ get(k) {{ return k === "tool_name" ? "shell.exec" : "test"; }} }};
globalThis.document = {{
  readyState: "complete",
  body: {{ dataset: {{ runId: "none" }} }},
  getElementById: (id) => elements.get(id) || null,
  querySelector: () => null,
  querySelectorAll: () => [],
  createElement: (tag) => mkEl(tag),
  createTextNode: (t) => String(t),
}};
const mod = await import("data:text/javascript;base64," + Buffer.from(raw).toString("base64"));
fetches.length = 0;
await listeners.get("sec-drift-rescan:click")();
if (fetches.some((f) => f.url.includes("/api/drift"))) {{
  throw new Error("Unexpected /api/drift call on empty workspace");
}}
if (elements.get("sec-drift-badge").textContent !== "Clean") {{
  throw new Error("Expected Clean badge on empty drift rescan");
}}
await listeners.get("sec-cryst-form:submit")({{ preventDefault() {{}} }});
const compileCall = fetches.find((f) => f.url === "/api/crystallizer/compile");
const body = JSON.parse(compileCall.opts.body);
if (body.source_run_id !== "manual") {{
  throw new Error(`Expected source_run_id='manual', got ${{body.source_run_id}}`);
}}
console.log("OK");
"""
    proc = subprocess.run(
        [node_bin, "--input-type=module", "-e", harness],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, f"stdout={proc.stdout}\nstderr={proc.stderr}"
    assert "OK" in proc.stdout


def test_runtime_read_resource_gate_review_matches_jsonrpc_full_sep1865_meta(
    tmp_path: Path,
) -> None:
    server = RaildeckMcpServer(tmp_path, profile="hot-cold")
    try:
        direct = server.runtime.read_resource(GATE_REVIEW_UI_URI)
        tr = server.new_transport()
        rpc, _ = tr.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "resources/read",
                "params": {"uri": GATE_REVIEW_UI_URI},
            }
        )
        assert rpc is not None and "result" in rpc
        direct_item = direct["contents"][0]
        rpc_item = rpc["result"]["contents"][0]

        assert direct_item["_meta"] == rpc_item["_meta"]
        assert isinstance(direct_item["_meta"]["etag"], str)
        assert direct_item["_meta"]["projectionSchema"] == "StudioProjection"
        assert direct_item["_meta"]["ui"] == {"csp": STRICT_APP_CSP}
        assert not (tmp_path / ".raildeck" / "kernel.sqlite3").exists()

        # Explicit opt-out still works when callers pass include_ui_meta=False.
        stripped = build_gate_review_resource(server.runtime, include_ui_meta=False)
        stripped_meta = stripped["contents"][0]["_meta"]
        assert "etag" not in stripped_meta
        assert "projectionSchema" not in stripped_meta
        assert "ui" not in stripped_meta
    finally:
        server.close()
