"""SQLite STRICT WAL CheckpointGraph for time-travel replay and isolated timeline forking."""

from __future__ import annotations

import json
import os
import secrets
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any, Required, TypedDict, Unpack

from raildeck.contracts import (
    AutonomyLevel,
    InboxMessage,
    IsolationTier,
    Run,
    TaskState,
    canonical_json_bytes,
    utc_now,
)
from raildeck.kernel.db import KernelDatabase, dt_to_iso
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.os_compat import (
    reject_symlink_or_foreign_owner,
    set_private_dir,
    set_private_file,
)
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import RunNotFoundError, TaskStore
from raildeck.runtime.checkpoints.cow import (
    FileDiffEntry,
    SymlinkEscapeError,
    _rmtree_readonly,
    compute_tree_digest,
    create_cow_snapshot,
    diff_trees,
    list_tree_files,
)

_SCHEMA_STATEMENTS: tuple[str, ...] = (
    (
        "CREATE TABLE IF NOT EXISTS checkpoints ("
        "checkpoint_id TEXT PRIMARY KEY, run_id TEXT NOT NULL, step_seq INTEGER NOT NULL, "
        "parent_id TEXT REFERENCES checkpoints(checkpoint_id), tree_digest TEXT NOT NULL, "
        "snapshot_path TEXT NOT NULL, strategy TEXT NOT NULL, file_count INTEGER NOT NULL, "
        "label TEXT NOT NULL, metadata_json TEXT NOT NULL, created_at TEXT NOT NULL) STRICT"
    ),
    "CREATE INDEX IF NOT EXISTS idx_checkpoints_run_seq ON checkpoints(run_id, step_seq)",
    (
        "CREATE TABLE IF NOT EXISTS forks ("
        "fork_id TEXT PRIMARY KEY, "
        "source_checkpoint_id TEXT NOT NULL REFERENCES checkpoints(checkpoint_id), "
        "source_run_id TEXT NOT NULL, new_run_id TEXT NOT NULL, "
        "fork_workspace_dir TEXT NOT NULL, tree_digest TEXT NOT NULL, strategy TEXT NOT NULL, "
        "whisper TEXT NOT NULL, model_hint TEXT NOT NULL, created_run_id TEXT, "
        "whisper_message_id TEXT, created_at TEXT NOT NULL) STRICT"
    ),
    "CREATE INDEX IF NOT EXISTS idx_forks_source_run ON forks(source_run_id, created_at)",
)
_RECORD_KEYS = frozenset({"label", "parent_id", "metadata"})
_FORK_KEYS = frozenset(
    {"new_run_id", "fork_workspace_dir", "whisper", "model_hint", "db", "inbox", "actor"}
)


class CheckpointNotFoundError(KeyError):
    """Raised when a requested checkpoint ID does not exist."""


class CheckpointIntegrityError(RuntimeError):
    """Raised when a checkpoint snapshot fails SHA-256 tree verification."""


class RecordCheckpointOptions(TypedDict, total=False):
    """Optional keyword arguments for `CheckpointGraph.record_checkpoint`."""

    label: str
    parent_id: str | None
    metadata: dict[str, Any] | None


class ForkTimelineOptions(TypedDict, total=False):
    """Keyword arguments for `CheckpointGraph.fork_timeline`."""

    new_run_id: Required[str]
    fork_workspace_dir: Required[Path | str]
    whisper: str
    model_hint: str
    db: KernelDatabase | None
    inbox: InboxStore | None
    actor: str


@dataclass(frozen=True)
class CheckpointNode:
    """Persisted checkpoint pairing an outbox `step_seq` with an immutable CoW tree."""

    checkpoint_id: str
    run_id: str
    step_seq: int
    tree_digest: str
    snapshot_path: str
    parent_id: str | None = None
    label: str = ""
    strategy: str = "stdlib_copy"
    file_count: int = 0
    metadata: dict[str, Any] = field(default_factory=dict)
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize checkpoint node to a plain JSON-safe dictionary."""
        return asdict(self)


@dataclass(frozen=True)
class CheckpointInspection:
    """Verified inspection result for a checkpoint, including files and parent diffs."""

    node: CheckpointNode
    verified: bool
    computed_digest: str
    files: tuple[str, ...]
    diffs: tuple[FileDiffEntry, ...]
    parent_id: str | None = None
    error: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize inspection result to a plain JSON-safe dictionary."""
        return {
            "node": self.node.to_dict(),
            "verified": self.verified,
            "computed_digest": self.computed_digest,
            "files": list(self.files),
            "diffs": [d.to_dict() for d in self.diffs],
            "parent_id": self.parent_id,
            "error": self.error,
        }


@dataclass(frozen=True)
class ForkResult:
    """Outcome of forking an isolated CoW workspace and optional Run/Whisper from Step k."""

    fork_id: str
    source_checkpoint_id: str
    source_run_id: str
    new_run_id: str
    fork_workspace_dir: str
    tree_digest: str
    strategy: str
    whisper: str = ""
    model_hint: str = ""
    created_run_id: str | None = None
    whisper_message_id: str | None = None
    created_at: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize fork result to a plain JSON-safe dictionary."""
        return asdict(self)


def _row_to_node(r: sqlite3.Row) -> CheckpointNode:
    raw_meta = json.loads(str(r["metadata_json"]))
    return CheckpointNode(
        str(r["checkpoint_id"]), str(r["run_id"]), int(r["step_seq"]), str(r["tree_digest"]),
        str(r["snapshot_path"]), None if r["parent_id"] is None else str(r["parent_id"]),
        str(r["label"]), str(r["strategy"]), int(r["file_count"]),
        raw_meta if isinstance(raw_meta, dict) else {}, str(r["created_at"]),
    )


def _row_to_fork(r: sqlite3.Row) -> ForkResult:
    return ForkResult(
        str(r["fork_id"]), str(r["source_checkpoint_id"]), str(r["source_run_id"]),
        str(r["new_run_id"]), str(r["fork_workspace_dir"]), str(r["tree_digest"]),
        str(r["strategy"]), str(r["whisper"]), str(r["model_hint"]),
        None if r["created_run_id"] is None else str(r["created_run_id"]),
        None if r["whisper_message_id"] is None else str(r["whisper_message_id"]),
        str(r["created_at"]),
    )


def _wire_fork_kernel_state(
    node: CheckpointNode, fork_dir: Path, options: ForkTimelineOptions
) -> tuple[str | None, str | None]:
    db, inbox = options.get("db"), options.get("inbox")
    new_run_id = str(options["new_run_id"])
    whisper = str(options.get("whisper", "")).strip()
    model_hint = str(options.get("model_hint", "")).strip()
    actor = str(options.get("actor", "manager") or "manager")
    created_run_id: str | None = None
    whisper_msg_id: str | None = None

    if db is not None:
        tasks, outbox = TaskStore(db), OutboxStore(db)
        stage, autonomy = "plan", AutonomyLevel.SUPERVISED_WRITES
        isolation, source_exists = IsolationTier.TIER_0_WORKTREE, False
        try:
            src_run = tasks.get_run(node.run_id)
            stage, autonomy = src_run.stage, src_run.autonomy_level
            isolation, source_exists = src_run.isolation_tier, True
        except RunNotFoundError:
            pass
        tasks.create_run(
            Run(
                run_id=new_run_id, workspace_root=str(fork_dir), spec_digest=node.tree_digest,
                stage=stage, autonomy_level=autonomy, isolation_tier=isolation,
                state=TaskState.QUEUED,
            )
        )
        created_run_id = new_run_id
        payload = {
            "source_checkpoint_id": node.checkpoint_id, "source_run_id": node.run_id,
            "step_seq": node.step_seq, "fork_workspace_dir": str(fork_dir),
            "model_hint": model_hint,
        }
        outbox.append(OutboxEventInput(new_run_id, "timeline.forked", actor, payload=payload))
        if source_exists:
            outbox.append(
                OutboxEventInput(
                    node.run_id, "timeline.forked", actor,
                    payload={**payload, "new_run_id": new_run_id},
                )
            )
        inbox = inbox if inbox is not None else InboxStore(db, outbox=outbox)

    if whisper and inbox is not None:
        msg = inbox.send(
            InboxMessage(
                message_id=f"msg_{secrets.token_hex(8)}", run_id=new_run_id, sender=actor,
                recipient="builder", direction="manager_to_agent", kind="whisper", body=whisper,
                payload={
                    "source_checkpoint_id": node.checkpoint_id, "source_run_id": node.run_id,
                    "step_seq": node.step_seq, "model_hint": model_hint,
                },
            )
        )
        whisper_msg_id = msg.message_id
    return created_run_id, whisper_msg_id


class CheckpointGraph:
    """Persistent checkpoint DAG under `<state_dir>/checkpoints/` (SQLite STRICT WAL + CoW)."""

    def __init__(self, state_dir: Path | str) -> None:
        self.root_dir = Path(state_dir).resolve() / "checkpoints"
        self.snapshots_dir = self.root_dir / "snapshots"
        self.db_path = self.root_dir / "index.sqlite3"
        set_private_dir(self.root_dir)
        set_private_dir(self.snapshots_dir)
        reject_symlink_or_foreign_owner(self.db_path)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(
            str(self.db_path), timeout=5.0, isolation_level=None, check_same_thread=False
        )
        self._conn.row_factory = sqlite3.Row
        for pragma in (
            "PRAGMA journal_mode=WAL", "PRAGMA synchronous=FULL",
            "PRAGMA foreign_keys=ON", "PRAGMA busy_timeout=5000",
        ):
            self._conn.execute(pragma)
        with self._tx() as conn:
            for stmt in _SCHEMA_STATEMENTS:
                conn.execute(stmt)
        set_private_file(self.db_path)

    @contextmanager
    def _tx(self) -> Iterator[sqlite3.Connection]:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                yield self._conn
            except BaseException:
                self._conn.execute("ROLLBACK")
                raise
            else:
                self._conn.execute("COMMIT")

    def close(self) -> None:
        """Close the checkpoint index SQLite connection."""
        with self._lock:
            self._conn.close()

    def __enter__(self) -> CheckpointGraph:
        return self

    def __exit__(
        self, exc_type: type[BaseException] | None, exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.close()

    def record_checkpoint(
        self, run_id: str, step_seq: int, workspace_dir: Path | str,
        **options: Unpack[RecordCheckpointOptions],
    ) -> CheckpointNode:
        """Capture an immutable CoW workspace snapshot paired with `step_seq` and parent link."""
        unknown = set(options) - _RECORD_KEYS
        if unknown:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
        cleaned_run = run_id.strip()
        if not cleaned_run:
            raise ValueError("run_id must be non-empty")
        if step_seq < 0:
            raise ValueError("step_seq must be >= 0")

        label, parent_id = str(options.get("label", "")), options.get("parent_id")
        metadata = dict(options.get("metadata") or {})
        checkpoint_id = f"chk_{secrets.token_hex(8)}"
        snap_dir = self.snapshots_dir / checkpoint_id
        snap = create_cow_snapshot(workspace_dir, snap_dir, readonly=True)
        if snap.git_tree_oid:
            metadata.setdefault("git_tree_oid", snap.git_tree_oid)
        meta_json = canonical_json_bytes(metadata).decode("utf-8")
        created_at = dt_to_iso(utc_now())
        try:
            with self._tx() as conn:
                resolved_parent = self._resolve_parent_locked(conn, cleaned_run, parent_id)
                conn.execute(
                    "INSERT INTO checkpoints (checkpoint_id, run_id, step_seq, parent_id, "
                    "tree_digest, snapshot_path, strategy, file_count, label, metadata_json, "
                    "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        checkpoint_id, cleaned_run, int(step_seq), resolved_parent,
                        snap.tree_digest, snap.dst_dir, snap.strategy, snap.file_count,
                        label, meta_json, created_at,
                    ),
                )
        except BaseException:
            _rmtree_readonly(snap_dir)
            raise
        return self.get_checkpoint(checkpoint_id)

    @staticmethod
    def _resolve_parent_locked(
        conn: sqlite3.Connection, run_id: str, parent_id: str | None
    ) -> str | None:
        if parent_id is not None:
            row = conn.execute(
                "SELECT 1 FROM checkpoints WHERE checkpoint_id = ?", (parent_id,)
            ).fetchone()
            if row is None:
                raise CheckpointNotFoundError(f"Parent checkpoint not found: {parent_id}")
            return parent_id
        latest = conn.execute(
            "SELECT checkpoint_id FROM checkpoints WHERE run_id = ? "
            "ORDER BY step_seq DESC, created_at DESC, rowid DESC LIMIT 1",
            (run_id,),
        ).fetchone()
        return None if latest is None else str(latest["checkpoint_id"])

    def get_checkpoint(self, checkpoint_id: str) -> CheckpointNode:
        """Fetch a single checkpoint by ID or raise `CheckpointNotFoundError`."""
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM checkpoints WHERE checkpoint_id = ?", (checkpoint_id,)
            ).fetchone()
        if row is None:
            raise CheckpointNotFoundError(f"Checkpoint not found: {checkpoint_id}")
        return _row_to_node(row)

    def list_timeline(self, run_id: str) -> list[CheckpointNode]:
        """Return all checkpoints for `run_id` ordered monotonically by `step_seq`."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM checkpoints WHERE run_id = ? "
                "ORDER BY step_seq ASC, created_at ASC, rowid ASC",
                (run_id,),
            ).fetchall()
        return [_row_to_node(row) for row in rows]

    def list_runs(self) -> list[str]:
        """Return run IDs that have recorded checkpoints, most recent first."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT run_id, MAX(created_at) AS latest FROM checkpoints "
                "GROUP BY run_id ORDER BY latest DESC, run_id ASC"
            ).fetchall()
        return [str(row["run_id"]) for row in rows]

    def list_forks(self, source_run_id: str) -> list[ForkResult]:
        """Return recorded forks branched off `source_run_id`."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM forks WHERE source_run_id = ? ORDER BY created_at ASC, rowid ASC",
                (source_run_id,),
            ).fetchall()
        return [_row_to_fork(row) for row in rows]

    def inspect_checkpoint(self, checkpoint_id: str) -> CheckpointInspection:
        """Verify snapshot `tree_digest`, list files, and compute diffs against parent."""
        node = self.get_checkpoint(checkpoint_id)
        snap_path = Path(node.snapshot_path)
        if not snap_path.is_dir():
            return CheckpointInspection(
                node, False, "", (), (), node.parent_id, f"Snapshot directory missing: {snap_path}"
            )
        if os.name == "posix":
            try:
                if os.lstat(snap_path).st_mode & 0o222:
                    return CheckpointInspection(
                        node,
                        False,
                        "",
                        (),
                        (),
                        node.parent_id,
                        f"Snapshot root directory is writable (immutability violated): {snap_path}",
                    )
            except OSError as exc:
                return CheckpointInspection(node, False, "", (), (), node.parent_id, str(exc))
        try:
            computed = compute_tree_digest(snap_path)
            files = tuple(sorted(list_tree_files(snap_path).keys()))
        except (OSError, SymlinkEscapeError) as exc:
            return CheckpointInspection(node, False, "", (), (), node.parent_id, str(exc))
        verified = computed == node.tree_digest
        err = None if verified else f"Digest mismatch: expected {node.tree_digest}, got {computed}"
        if not verified:
            return CheckpointInspection(node, False, computed, files, (), node.parent_id, err)
        parent_path: Path | None = None
        if node.parent_id is not None:
            candidate = Path(self.get_checkpoint(node.parent_id).snapshot_path)
            if candidate.is_dir():
                parent_path = candidate
        diffs = tuple(diff_trees(parent_path, snap_path))
        return CheckpointInspection(node, True, computed, files, diffs, node.parent_id, None)

    def read_checkpoint_file(
        self, checkpoint_id: str, rel_path: str, *, verify: bool = True
    ) -> str:
        """Safely read UTF-8 text of a file inside a verified immutable checkpoint snapshot."""
        if verify:
            insp = self.inspect_checkpoint(checkpoint_id)
            if not insp.verified:
                raise CheckpointIntegrityError(
                    insp.error or f"Checkpoint {checkpoint_id} failed SHA-256 verification"
                )
            node = insp.node
        else:
            node = self.get_checkpoint(checkpoint_id)
        snap_root = Path(node.snapshot_path).resolve()
        target = (snap_root / rel_path).resolve()
        if not target.is_relative_to(snap_root):
            raise SymlinkEscapeError(f"Path {rel_path!r} escapes checkpoint root {snap_root}")
        if not target.is_file():
            raise FileNotFoundError(f"File {rel_path!r} not found in checkpoint {checkpoint_id}")
        return target.read_text(encoding="utf-8")

    def fork_timeline(
        self, checkpoint_id: str, **options: Unpack[ForkTimelineOptions]
    ) -> ForkResult:
        """Materialize an isolated CoW workspace from Step k without mutating original state."""
        unknown = set(options) - _FORK_KEYS
        if unknown:
            raise TypeError(f"Unexpected keyword argument(s): {', '.join(sorted(unknown))}")
        new_run_id = str(options.get("new_run_id") or "").strip()
        raw_fork_dir = options.get("fork_workspace_dir")
        if not new_run_id or raw_fork_dir is None or not str(raw_fork_dir).strip():
            raise ValueError("fork_timeline requires non-empty new_run_id and fork_workspace_dir")

        inspection = self.inspect_checkpoint(checkpoint_id)
        if not inspection.verified:
            raise CheckpointIntegrityError(
                inspection.error or f"Checkpoint {checkpoint_id} failed SHA-256 verification"
            )
        node = inspection.node
        fork_dir = Path(raw_fork_dir).resolve()
        snap = create_cow_snapshot(Path(node.snapshot_path), fork_dir, readonly=False)
        whisper, model_hint = str(options.get("whisper", "")).strip(), str(
            options.get("model_hint", "")
        ).strip()
        try:
            created_run_id, whisper_msg_id = _wire_fork_kernel_state(node, fork_dir, options)
            fork_id, created_at = f"frk_{secrets.token_hex(8)}", dt_to_iso(utc_now())
            with self._tx() as conn:
                conn.execute(
                    "INSERT INTO forks (fork_id, source_checkpoint_id, source_run_id, "
                    "new_run_id, fork_workspace_dir, tree_digest, strategy, whisper, "
                    "model_hint, created_run_id, whisper_message_id, created_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        fork_id, node.checkpoint_id, node.run_id, new_run_id, str(fork_dir),
                        snap.tree_digest, snap.strategy, whisper, model_hint,
                        created_run_id, whisper_msg_id, created_at,
                    ),
                )
        except BaseException:
            _rmtree_readonly(fork_dir)
            raise
        return ForkResult(
            fork_id, node.checkpoint_id, node.run_id, new_run_id, str(fork_dir),
            snap.tree_digest, snap.strategy, whisper, model_hint,
            created_run_id, whisper_msg_id, created_at,
        )
