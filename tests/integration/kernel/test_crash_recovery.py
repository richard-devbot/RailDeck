"""Real subprocess SIGKILL crash-recovery integration test (Law 6 & Law 9)."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from raildeck.contracts import AgentRole, Run, Task, TaskState
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.outbox import OutboxStore
from raildeck.kernel.tasks import LeaseFence, TaskStore

pytestmark = pytest.mark.integration

_UNCOMMITTED_CRASH_SCRIPT = """
import sys
from pathlib import Path
from raildeck.kernel.db import KernelDatabase

db = KernelDatabase(Path(sys.argv[1]))
with db.transaction() as conn:
    conn.execute("UPDATE tasks SET state = 'failed', revision = revision + 1 WHERE task_id = 't1'")
    conn.execute(
        "INSERT INTO attempts (attempt_id, task_id, run_id, fencing_epoch, infra_retry_count, "
        "content_attempt_count, human_wait_ms, agent_exec_ms, cost_usd, input_tokens, "
        "output_tokens, verdict, failure_signature, started_at, finished_at) "
        "VALUES ('att-uncommitted', 't1', 'run-crash', 1, 0, 1, 0, 50, NULL, 10, 5, 'fail', "
        "'sig-x', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00')"
    )
    print("READY_FOR_SIGKILL", flush=True)
    sys.stdin.read()
"""

_ATOMIC_COMMIT_CRASH_SCRIPT = """
import sys
from decimal import Decimal
from pathlib import Path
from raildeck.contracts import Attempt, ValidationVerdict
from raildeck.kernel.db import KernelDatabase
from raildeck.kernel.evidence import EvidenceStore
from raildeck.kernel.tasks import TaskStore, ValidationOutcomeInput

db = KernelDatabase(Path(sys.argv[1]))
ev_store = EvidenceStore(Path(sys.argv[2]), db=db)
ev_id = ev_store.put_bytes(b"crash-durable-evidence-blob", run_id="run-crash")
tasks = TaskStore(db)
res = tasks.finish_validation_and_schedule_retry(
    ValidationOutcomeInput(
        attempt=Attempt(
            attempt_id="att-committed",
            task_id="t1",
            run_id="run-crash",
            fencing_epoch=1,
            verdict=ValidationVerdict.FAIL,
            agent_exec_ms=333,
            cost_usd=Decimal("0.05"),
        ),
        lease_owner="worker-crash",
    ),
)
print(f"COMMITTED:{ev_id}:{res.event.seq}", flush=True)
sys.stdin.read()
"""


def _kill_hard(proc: subprocess.Popen[str]) -> None:
    if os.name == "posix":
        os.kill(proc.pid, signal.SIGKILL)
    else:
        proc.kill()
    proc.wait(timeout=10)


def test_sigkill_mid_transaction_rolls_back_atomically_with_zero_stranding(
    tmp_path: Path,
) -> None:
    db_path = tmp_path / "crash.db"
    ev_dir = tmp_path / "evidence"

    with KernelDatabase(db_path) as db:
        tasks = TaskStore(db)
        tasks.create_run(Run(run_id="run-crash", workspace_root="/repo", spec_digest="sha256:s"))
        tasks.create_task(
            Task(
                task_id="t1",
                run_id="run-crash",
                stage="build",
                role=AgentRole.BUILDER,
                title="Crash target",
                max_content_attempts=3,
            ),
        )
        leased = tasks.lease_task("t1", "worker-crash")
        fence = LeaseFence("worker-crash", leased.fencing_epoch)
        tasks.transition_task("t1", TaskState.RUNNING, fence=fence)
        tasks.transition_task("t1", TaskState.VALIDATING, fence=fence)

    # Phase A: SIGKILL subprocess mid-transaction BEFORE commit -> zero stranded/partial writes.
    proc_a = subprocess.Popen(
        [sys.executable, "-c", _UNCOMMITTED_CRASH_SCRIPT, str(db_path)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc_a.stdout is not None
    marker = proc_a.stdout.readline().strip()
    assert marker == "READY_FOR_SIGKILL"
    _kill_hard(proc_a)

    with KernelDatabase(db_path) as db:
        integrity = db.query_one("PRAGMA integrity_check")
        assert integrity is not None and str(integrity[0]) == "ok"
        tasks = TaskStore(db)
        # Task remains cleanly in VALIDATING with zero partial attempts (#92).
        assert tasks.get_task("t1").state is TaskState.VALIDATING
        assert tasks.list_attempts("t1") == []

    # Phase B: SIGKILL subprocess immediately AFTER atomic commit + 0400 evidence fsync.
    proc_b = subprocess.Popen(
        [sys.executable, "-c", _ATOMIC_COMMIT_CRASH_SCRIPT, str(db_path), str(ev_dir)],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    assert proc_b.stdout is not None
    committed_line = proc_b.stdout.readline().strip()
    assert committed_line.startswith("COMMITTED:ev_")
    _, ev_id, seq_str = committed_line.split(":")
    _kill_hard(proc_b)

    with KernelDatabase(db_path) as db:
        integrity = db.query_one("PRAGMA integrity_check")
        assert integrity is not None and str(integrity[0]) == "ok"
        tasks = TaskStore(db)
        outbox = OutboxStore(db)
        ev_store = EvidenceStore(ev_dir, db=db)

        recovered = tasks.get_task("t1")
        assert recovered.state is TaskState.QUEUED  # Retry scheduled atomically!
        assert recovered.lease_owner is None
        attempts = tasks.list_attempts("t1")
        assert len(attempts) == 1 and attempts[0].attempt_id == "att-committed"
        assert outbox.latest_seq("run-crash") >= int(seq_str)
        assert ev_store.get_bytes(ev_id) == b"crash-durable-evidence-blob"
