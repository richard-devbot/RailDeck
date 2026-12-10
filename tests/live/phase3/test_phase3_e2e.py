"""Phase 3 Live Hard Mechanical Exit Gate E2E: WS steering, worker drain, DSSE tamper, CLI."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from raildeck.contracts import (
    AgentRole,
    Attempt,
    AutonomyLevel,
    IsolationTier,
    Run,
    Task,
    TaskState,
    ValidationVerdict,
)
from raildeck.governance import PolicyBroker
from raildeck.kernel import (
    ApprovalStore,
    EvidenceStore,
    InboxStore,
    KernelDatabase,
    LeaseFence,
    PrincipalCreate,
    TaskStore,
    ValidationOutcomeInput,
)
from raildeck.kernel.attestation import Ed25519KeyPair
from raildeck.runtime.worker import StepResult, TaskWorker, WorkerDeps, WorkerStepContext
from raildeck.surfaces.hub import (
    APPROVE_TOKEN_HEADER,
    HttpRequest,
    HubServer,
    encode_frame,
    read_frame,
)
from raildeck.surfaces.hub.ws import OP_CLOSE, OP_PING, OP_PONG

pytestmark = pytest.mark.live

REPO_ROOT = Path(__file__).resolve().parents[3]


class _WhisperDrainingExecutor:
    """Real StepExecutor that captures manager whispers drained by TaskWorker."""

    def __init__(self) -> None:
        self.seen_whispers: list[str] = []

    async def execute(self, ctx: WorkerStepContext) -> StepResult:
        for msg in ctx.unread_messages:
            if msg.kind == "whisper":
                self.seen_whispers.append(msg.body)
        return StepResult(
            summary=f"Drained {len(self.seen_whispers)} manager whisper(s)",
            succeeded=True,
            output={"whispers": list(self.seen_whispers)},
            input_tokens=320,
            output_tokens=110,
            agent_exec_ms=45,
        )


def _flip_b64_bit(b64_text: str) -> str:
    raw = bytearray(base64.b64decode(b64_text.encode("ascii"), validate=True))
    raw[len(raw) // 2] ^= 0x01
    return base64.b64encode(bytes(raw)).decode("ascii")


async def _connect_ws_client(
    hub: HubServer,
    run_id: str,
    cookie: str,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter, asyncio.Task[None]]:
    s_cli, s_srv = socket.socketpair()
    s_cli.setblocking(False)
    s_srv.setblocking(False)
    c_r, c_w = await asyncio.open_connection(sock=s_cli)
    srv_r, srv_w = await asyncio.open_connection(sock=s_srv)
    srv_task = asyncio.create_task(hub.handle_client(srv_r, srv_w))
    req = (
        f"GET /ws/events?run_id={run_id} HTTP/1.1\r\n"
        "Host: 127.0.0.1:8770\r\n"
        "Origin: http://127.0.0.1:8770\r\n"
        f"Cookie: {cookie}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    ).encode("ascii")
    c_w.write(req)
    await c_w.drain()
    handshake = (await asyncio.wait_for(c_r.readuntil(b"\r\n\r\n"), timeout=2.0)).decode("ascii")
    assert handshake.startswith("HTTP/1.1 101 ")
    assert "Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" in handshake
    hello = await asyncio.wait_for(read_frame(c_r, require_masked=False), timeout=2.0)
    assert hello is not None and json.loads(hello.text())["type"] == "connected"
    return c_r, c_w, srv_task


async def _login_and_unlock(hub: HubServer) -> tuple[str, str, str]:
    code = hub.issue_launch_code()
    r_login = await hub.handle_http_request(
        HttpRequest("GET", "/auth/launch", {"host": "127.0.0.1:8770"}, query={"code": [code]})
    )
    assert r_login.status_code == 302
    cookie = r_login.headers["Set-Cookie"].split(";", maxsplit=1)[0]
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None

    async def _tok(principal_id: str, secret: str) -> str:
        resp = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/approver-session",
                {"host": "127.0.0.1:8770", "cookie": cookie, "x-raildeck-csrf": sess.csrf_token},
                body=json.dumps({"principal_id": principal_id, "secret": secret}).encode("utf-8"),
            )
        )
        assert resp.status_code == 200
        return str(json.loads(resp.body)["token"])

    return cookie, await _tok("alice", "alice-live!"), await _tok("bob", "bob-live!")


async def _read_ws_event(reader: asyncio.StreamReader) -> dict[str, Any]:
    frame = await asyncio.wait_for(read_frame(reader, require_masked=False), timeout=2.0)
    assert frame is not None
    loaded: dict[str, Any] = json.loads(frame.text())
    return loaded


def _run_cli(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-m", "raildeck.surfaces.cli.app", *args],
        capture_output=True,
        text=True,
        check=False,
    )


def _seed_live_state(
    db: KernelDatabase,
    workspace: Path,
    run_id: str,
) -> tuple[Run, Task, Task]:
    tasks = TaskStore(db)
    approvals = ApprovalStore(db)
    run = tasks.create_run(
        Run(
            run_id=run_id,
            workspace_root=str(workspace),
            spec_digest="e" * 64,
            stage="build",
            autonomy_level=AutonomyLevel.SUPERVISED_WRITES,
            isolation_tier=IsolationTier.TIER_1_LOCAL_MICROVM,
            state=TaskState.RUNNING,
        )
    )
    t_whisper = tasks.create_task(
        Task(
            task_id="task-live-whisper",
            run_id=run_id,
            stage="build",
            role=AgentRole.BUILDER,
            title="Apply steered patch",
            state=TaskState.QUEUED,
        )
    )
    t_pause = tasks.create_task(
        Task(
            task_id="task-live-pause",
            run_id=run_id,
            stage="validate",
            role=AgentRole.VALIDATOR,
            title="Validate steered patch",
            state=TaskState.QUEUED,
        )
    )
    leased_w = tasks.lease_task(t_whisper.task_id, "worker-live-1")
    leased_p = tasks.lease_task(t_pause.task_id, "worker-live-2")
    tasks.transition_task(
        leased_p.task_id,
        TaskState.RUNNING,
        fence=LeaseFence("worker-live-2", leased_p.fencing_epoch),
    )
    approvals.register_principal(
        PrincipalCreate("alice", "Alice Reviewer", ("reviewer", "adjudicator"), "alice-live!")
    )
    approvals.register_principal(
        PrincipalCreate("bob", "Bob Releaser", ("releaser", "adjudicator"), "bob-live!")
    )
    return run, leased_w, leased_p


async def _exercise_live_ws_steering(
    hub: HubServer,
    db: KernelDatabase,
    evidence: EvidenceStore,
    run: Run,
    leased_w: Task,
    leased_p: Task,
    diff_sha: str,
) -> None:
    tasks = TaskStore(db)
    inbox = InboxStore(db)
    cookie, alice_tok, bob_tok = await _login_and_unlock(hub)
    sess = hub.auth.verify_request_session({"cookie": cookie})
    assert sess is not None
    alice_hdrs = {
        "host": "127.0.0.1:8770",
        "cookie": cookie,
        "x-raildeck-csrf": sess.csrf_token,
        APPROVE_TOKEN_HEADER: alice_tok,
    }
    bob_hdrs = {
        "host": "127.0.0.1:8770",
        "cookie": cookie,
        "x-raildeck-csrf": sess.csrf_token,
        APPROVE_TOKEN_HEADER: bob_tok,
    }
    ws_r, ws_w, ws_task = await _connect_ws_client(hub, run.run_id, cookie)
    try:
        ws_w.write(encode_frame(b"ping-p3", opcode=OP_PING, mask=True))
        await ws_w.drain()
        pong = await asyncio.wait_for(read_frame(ws_r, require_masked=False), timeout=2.0)
        assert pong is not None and pong.opcode == OP_PONG and pong.payload == b"ping-p3"

        r_wh = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/whisper",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run.run_id,
                        "task_id": leased_w.task_id,
                        "message": "Keep diff minimal and verify 0400 evidence",
                        "command_id": "cmd-live-whisper",
                        "expected_revision": 0,
                    }
                ).encode("utf-8"),
            )
        )
        assert r_wh.status_code == 200
        ev_wh = await _read_ws_event(ws_r)
        assert ev_wh["event_type"] == "manager.whisper"

        executor = _WhisperDrainingExecutor()
        worker = TaskWorker(
            WorkerDeps(tasks, PolicyBroker(), evidence, inbox_store=inbox),
            worker_id="worker-live-1",
        )
        worker_res = await worker.execute_task(run, leased_w, executor)
        assert worker_res.succeeded is True
        assert executor.seen_whispers == ["Keep diff minimal and verify 0400 evidence"]
        assert inbox.receive_unread(run.run_id, leased_w.task_id) == []
        tasks.finish_validation_and_schedule_retry(
            ValidationOutcomeInput(
                attempt=Attempt(
                    attempt_id="att-live-whisper-1",
                    task_id=leased_w.task_id,
                    run_id=run.run_id,
                    fencing_epoch=leased_w.fencing_epoch,
                    verdict=ValidationVerdict.PASS,
                ),
                lease_owner="worker-live-1",
            )
        )

        r_auto = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/autonomy",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run.run_id,
                        "autonomy_level": "read_only_recon",
                        "command_id": "cmd-live-autonomy",
                        "expected_revision": 1,
                    }
                ).encode("utf-8"),
            )
        )
        assert r_auto.status_code == 200
        ev_auto = await _read_ws_event(ws_r)
        assert ev_auto["event_type"] == "manager.autonomy"
        assert tasks.get_run(run.run_id).autonomy_level is AutonomyLevel.READ_ONLY_RECON

        r_pause = await hub.handle_http_request(
            HttpRequest(
                "POST",
                "/api/steer/pause",
                alice_hdrs,
                body=json.dumps(
                    {
                        "run_id": run.run_id,
                        "task_id": leased_p.task_id,
                        "reason": "Hold before release",
                        "command_id": "cmd-live-pause",
                        "expected_revision": 2,
                    }
                ).encode("utf-8"),
            )
        )
        assert r_pause.status_code == 200
        ev_pause = await _read_ws_event(ws_r)
        assert ev_pause["event_type"] == "manager.pause"
        assert tasks.get_task(leased_p.task_id).state is TaskState.INPUT_REQUIRED

        ev_g2, ev_g3 = await _exercise_sod_approvals(
            hub, run.run_id, diff_sha, alice_hdrs, bob_hdrs, ws_r
        )
        seqs = [e["seq"] for e in (ev_wh, ev_auto, ev_pause, ev_g2, ev_g3)]
        assert seqs == sorted(seqs) and len(set(seqs)) == 5

        ws_w.write(encode_frame(b"", opcode=OP_CLOSE, mask=True))
        await ws_w.drain()
        close_f = await asyncio.wait_for(read_frame(ws_r, require_masked=False), timeout=2.0)
        assert close_f is not None and close_f.opcode == OP_CLOSE
    finally:
        ws_w.close()
        await ws_w.wait_closed()
        await ws_task


async def _exercise_sod_approvals(
    hub: HubServer,
    run_id: str,
    diff_sha: str,
    alice_hdrs: dict[str, str],
    bob_hdrs: dict[str, str],
    ws_r: asyncio.StreamReader,
) -> tuple[dict[str, Any], dict[str, Any]]:
    r_g2 = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            alice_hdrs,
            body=json.dumps(
                {
                    "run_id": run_id,
                    "gate_id": "G2_REVIEW",
                    "secret": "alice-live!",
                    "role": "reviewer",
                    "artifact_digest": diff_sha,
                    "decision": "approved",
                }
            ).encode("utf-8"),
        )
    )
    assert r_g2.status_code == 200
    ev_g2 = await _read_ws_event(ws_r)
    assert ev_g2["event_type"] == "approval.recorded"

    r_g3_sod = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            alice_hdrs,
            body=json.dumps(
                {
                    "run_id": run_id,
                    "gate_id": "G3_RELEASE",
                    "secret": "alice-live!",
                    "role": "adjudicator",
                    "artifact_digest": diff_sha,
                    "decision": "approved",
                }
            ).encode("utf-8"),
        )
    )
    assert r_g3_sod.status_code == 409

    r_g3 = await hub.handle_http_request(
        HttpRequest(
            "POST",
            "/api/approvals/decide",
            bob_hdrs,
            body=json.dumps(
                {
                    "run_id": run_id,
                    "gate_id": "G3_RELEASE",
                    "secret": "bob-live!",
                    "role": "releaser",
                    "artifact_digest": diff_sha,
                    "decision": "approved",
                }
            ).encode("utf-8"),
        )
    )
    assert r_g3.status_code == 200
    ev_g3 = await _read_ws_event(ws_r)
    assert ev_g3["event_type"] == "approval.recorded"
    return ev_g2, ev_g3


def _verify_offline_dsse_and_1bit_tamper(
    tmp_path: Path,
    db_path: Path,
    evidence_dir: Path,
    run_id: str,
    diff_sha: str,
) -> None:
    key_path = tmp_path / "keys" / "live.key.json"
    out_path = tmp_path / "out" / "live.attest.json"
    exp = _run_cli(
        "attest",
        "export",
        "--run-id",
        run_id,
        "--db",
        str(db_path),
        "--evidence-dir",
        str(evidence_dir),
        "--out",
        str(out_path),
        "--key",
        str(key_path),
        "--diff-sha256",
        diff_sha,
        "--badge",
    )
    assert exp.returncode == 0, exp.stderr
    assert "VERIFIED" in exp.stdout and run_id in exp.stdout

    pub_hex = Ed25519KeyPair.load_private_key(key_path).public_key_hex
    ver_ok = _run_cli("attest", "verify", str(out_path), "--public-key", pub_hex, "--json")
    assert ver_ok.returncode == 0, ver_ok.stdout + ver_ok.stderr
    assert json.loads(ver_ok.stdout)["ok"] is True

    bundle_payload_bad = json.loads(out_path.read_text(encoding="utf-8"))
    bundle_payload_bad["payload"] = _flip_b64_bit(bundle_payload_bad["payload"])
    bad_payload_path = tmp_path / "out" / "tampered_payload.attest.json"
    bad_payload_path.write_text(json.dumps(bundle_payload_bad), encoding="utf-8")
    assert _run_cli("attest", "verify", str(bad_payload_path), "--public-key", pub_hex).returncode

    bundle_sig_bad = json.loads(out_path.read_text(encoding="utf-8"))
    bundle_sig_bad["signatures"][0]["sig"] = _flip_b64_bit(bundle_sig_bad["signatures"][0]["sig"])
    bad_sig_path = tmp_path / "out" / "tampered_sig.attest.json"
    bad_sig_path.write_text(json.dumps(bundle_sig_bad), encoding="utf-8")
    assert _run_cli("attest", "verify", str(bad_sig_path), "--public-key", pub_hex).returncode


async def test_phase3_live_ws_steering_worker_drain_and_dsse_tamper(tmp_path: Path) -> None:
    """Full Phase 3 live E2E: WS steering -> worker drain -> DSSE export/verify/1-bit tamper."""
    db_path = tmp_path / "state" / "kernel.sqlite3"
    evidence_dir = tmp_path / "state" / "evidence"
    run_id = "run-live-phase3"
    diff_sha = "d" * 64

    db = KernelDatabase(db_path)
    hub = HubServer(tmp_path, db=db)
    sock_path = Path(f"/tmp/rdk_live_p3_{secrets.token_hex(6)}.sock")
    try:
        evidence = EvidenceStore(evidence_dir, db=db)
        run, leased_w, leased_p = _seed_live_state(db, tmp_path, run_id)
        async with await hub.start_unix_server(sock_path):
            await _exercise_live_ws_steering(hub, db, evidence, run, leased_w, leased_p, diff_sha)
        evidence.put_bytes(
            b"phase3 live verification passed\n",
            run_id=run_id,
            metadata={"exit_code": 0},
        )
    finally:
        hub.close()
        db.close()

    _verify_offline_dsse_and_1bit_tamper(tmp_path, db_path, evidence_dir, run_id, diff_sha)


def test_phase3_cli_cold_start_latency_under_150ms() -> None:
    """Verify rdk --version, rdk deck --help, and rdk attest --help stay under 150 ms."""
    for argv in (("--version",), ("deck", "--help"), ("attest", "--help")):
        # Warm OS page cache / bytecode once, then measure 3 runs and check median < 150 ms.
        warm = _run_cli(*argv)
        assert warm.returncode == 0, warm.stderr
        samples_ms: list[float] = []
        for _ in range(3):
            t0 = time.perf_counter()
            proc = _run_cli(*argv)
            samples_ms.append((time.perf_counter() - t0) * 1000.0)
            assert proc.returncode == 0, proc.stderr
        median_ms = sorted(samples_ms)[1]
        assert median_ms < 150.0, f"rdk {' '.join(argv)} median {median_ms:.1f} ms >= 150 ms"
