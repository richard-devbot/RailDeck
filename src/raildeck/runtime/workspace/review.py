"""Line-anchored inline diff review comments persisted in SQLite WAL with Inbox whisper (L4)."""

from __future__ import annotations

import secrets
import sqlite3
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal

from raildeck.contracts import InboxMessage, utc_now
from raildeck.kernel.db import KernelDatabase, dt_to_iso, ensure_utc, iso_to_dt
from raildeck.kernel.inbox import InboxStore
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore
from raildeck.kernel.tasks import RunNotFoundError

CommentAction = Literal["comment", "whisper", "reject"]
DiffSide = Literal["new", "old"]


class DuplicateCommentError(ValueError):
    """Raised when attempting to persist a comment with an already-existing comment_id."""

_VALID_ACTIONS = frozenset({"comment", "whisper", "reject"})
_VALID_SIDES = frozenset({"new", "old"})

_WORKSPACE_COMMENTS_DDL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS workspace_comments (
        comment_id TEXT PRIMARY KEY,
        run_id TEXT NOT NULL,
        task_id TEXT,
        file_path TEXT NOT NULL,
        line_number INTEGER NOT NULL,
        side TEXT NOT NULL,
        quote TEXT NOT NULL DEFAULT '',
        body TEXT NOT NULL,
        author TEXT NOT NULL,
        action TEXT NOT NULL,
        inbox_message_id TEXT,
        created_at TEXT NOT NULL
    ) STRICT
    """,
    (
        "CREATE INDEX IF NOT EXISTS idx_workspace_comments_run_file "
        "ON workspace_comments(run_id, file_path, line_number, created_at)"
    ),
)


@dataclass(frozen=True)
class DiffComment:
    """Line-anchored review comment attached to a specific file line and diff side."""

    comment_id: str
    run_id: str
    file_path: str
    line_number: int
    side: DiffSide
    body: str
    author: str
    action: CommentAction = "comment"
    created_at: datetime = field(default_factory=utc_now)
    task_id: str | None = None
    quote: str = ""
    inbox_message_id: str | None = None

    def __post_init__(self) -> None:
        if not self.comment_id.strip():
            raise ValueError("comment_id must be non-empty")
        if not self.run_id.strip():
            raise ValueError("run_id must be non-empty")
        if not self.file_path.strip():
            raise ValueError("file_path must be non-empty")
        if self.line_number < 1:
            raise ValueError("line_number must be >= 1")
        if self.side not in _VALID_SIDES:
            raise ValueError(f"Unsupported diff side: {self.side!r}")
        if not self.body.strip():
            raise ValueError("body must be non-empty")
        if not self.author.strip():
            raise ValueError("author must be non-empty")
        if self.action not in _VALID_ACTIONS:
            raise ValueError(f"Unsupported comment action: {self.action!r}")

    def to_dict(self) -> dict[str, object]:
        """Serialize comment for Hub JSON APIs and UI rendering."""
        return {
            "comment_id": self.comment_id,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "file_path": self.file_path,
            "line_number": self.line_number,
            "side": self.side,
            "quote": self.quote,
            "body": self.body,
            "author": self.author,
            "action": self.action,
            "inbox_message_id": self.inbox_message_id,
            "created_at": dt_to_iso(self.created_at),
        }


def _row_to_comment(row: sqlite3.Row) -> DiffComment:
    raw_side = str(row["side"])
    raw_action = str(row["action"])
    if raw_side not in _VALID_SIDES or raw_action not in _VALID_ACTIONS:
        raise ValueError(f"Corrupt workspace comment metadata: {raw_side}/{raw_action}")
    side: DiffSide = "old" if raw_side == "old" else "new"
    action: CommentAction = (
        "whisper" if raw_action == "whisper" else "reject" if raw_action == "reject" else "comment"
    )
    return DiffComment(
        comment_id=str(row["comment_id"]),
        run_id=str(row["run_id"]),
        file_path=str(row["file_path"]),
        line_number=int(row["line_number"]),
        side=side,
        body=str(row["body"]),
        author=str(row["author"]),
        action=action,
        created_at=iso_to_dt(str(row["created_at"])),
        task_id=None if row["task_id"] is None else str(row["task_id"]),
        quote=str(row["quote"]),
        inbox_message_id=None if row["inbox_message_id"] is None else str(row["inbox_message_id"]),
    )


def format_review_whisper(comment: DiffComment) -> str:
    """Format a line-anchored diff comment into a clear builder whisper message."""
    side_note = " (removed line)" if comment.side == "old" else ""
    header = f"[Review {comment.file_path}:{comment.line_number}{side_note}]"
    quote = comment.quote.strip()
    if quote:
        return f"{header}\n> {quote}\n{comment.body.strip()}"
    return f"{header} {comment.body.strip()}"


class WorkspaceReviewStore:
    """SQLite WAL store for inline diff comments with Inbox whisper & Outbox dispatch."""

    def __init__(
        self,
        db: KernelDatabase,
        inbox: InboxStore | None = None,
        outbox: OutboxStore | None = None,
    ) -> None:
        self._db = db
        self._outbox = outbox if outbox is not None else OutboxStore(db)
        self._inbox = inbox if inbox is not None else InboxStore(db, outbox=self._outbox)
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._db.transaction() as conn:
            for stmt in _WORKSPACE_COMMENTS_DDL:
                conn.execute(stmt)

    def _resolve_target_task(self, conn: sqlite3.Connection, comment: DiffComment) -> str:
        if comment.task_id and comment.task_id.strip():
            return comment.task_id.strip()
        row = conn.execute(
            """
            SELECT task_id FROM tasks
            WHERE run_id = ?
            ORDER BY
                CASE state
                    WHEN 'running' THEN 0
                    WHEN 'leased' THEN 1
                    WHEN 'queued' THEN 2
                    WHEN 'input_required' THEN 3
                    ELSE 4
                END ASC,
                CASE WHEN role = 'builder' THEN 0 ELSE 1 END ASC,
                updated_at DESC
            LIMIT 1
            """,
            (comment.run_id,),
        ).fetchone()
        return str(row["task_id"]) if row is not None else "builder"

    def _run_exists(self, conn: sqlite3.Connection, run_id: str) -> bool:
        row = conn.execute("SELECT 1 FROM runs WHERE run_id = ? LIMIT 1", (run_id,)).fetchone()
        return row is not None

    def _dispatch_whisper(
        self,
        conn: sqlite3.Connection,
        comment: DiffComment,
        run_exists: bool,
    ) -> tuple[str, str]:
        if not run_exists:
            raise RunNotFoundError(
                f"Cannot whisper comment for unknown run_id: {comment.run_id}"
            )
        target_task = self._resolve_target_task(conn, comment)
        msg = InboxMessage(
            message_id=f"msg_{secrets.token_hex(8)}",
            run_id=comment.run_id,
            sender=comment.author,
            recipient=target_task,
            direction="manager_to_agent",
            kind="whisper",
            body=format_review_whisper(comment),
            payload={
                "comment_id": comment.comment_id,
                "file_path": comment.file_path,
                "line_number": comment.line_number,
                "side": comment.side,
                "action": comment.action,
            },
        )
        saved_msg = self._inbox.send(msg)
        return target_task, saved_msg.message_id

    def add_comment(self, comment: DiffComment) -> DiffComment:
        """Persist `comment`, whisper into `InboxStore` when `action=='whisper'`, emit outbox."""
        created_iso = dt_to_iso(ensure_utc(comment.created_at))
        with self._db.transaction() as conn:
            existing = conn.execute(
                "SELECT 1 FROM workspace_comments WHERE comment_id = ? LIMIT 1",
                (comment.comment_id,),
            ).fetchone()
            if existing is not None:
                raise DuplicateCommentError(f"Duplicate comment_id: {comment.comment_id}")
            run_exists = self._run_exists(conn, comment.run_id)
            target_task = comment.task_id
            inbox_msg_id: str | None = None
            if comment.action == "whisper":
                target_task, inbox_msg_id = self._dispatch_whisper(conn, comment, run_exists)
            conn.execute(
                """
                INSERT INTO workspace_comments (
                    comment_id, run_id, task_id, file_path, line_number, side,
                    quote, body, author, action, inbox_message_id, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    comment.comment_id,
                    comment.run_id,
                    target_task,
                    comment.file_path,
                    comment.line_number,
                    comment.side,
                    comment.quote,
                    comment.body,
                    comment.author,
                    comment.action,
                    inbox_msg_id,
                    created_iso,
                ),
            )
            if run_exists:
                self._outbox.append(
                    OutboxEventInput(
                        run_id=comment.run_id,
                        task_id=target_task,
                        event_type="workspace.comment",
                        actor=comment.author,
                        payload={
                            "comment_id": comment.comment_id,
                            "file_path": comment.file_path,
                            "line_number": comment.line_number,
                            "side": comment.side,
                            "action": comment.action,
                            "inbox_message_id": inbox_msg_id,
                        },
                    )
                )
        row = self._db.query_one(
            "SELECT * FROM workspace_comments WHERE comment_id = ?",
            (comment.comment_id,),
        )
        assert row is not None
        return _row_to_comment(row)

    def list_comments(
        self,
        run_id: str,
        *,
        file_path: str | None = None,
    ) -> list[DiffComment]:
        """List persisted diff comments for `run_id`, optionally filtered by `file_path`."""
        if file_path is not None and file_path.strip():
            rows = self._db.query_all(
                """
                SELECT * FROM workspace_comments
                WHERE run_id = ? AND file_path = ?
                ORDER BY line_number ASC, created_at ASC, rowid ASC
                """,
                (run_id, file_path.strip()),
            )
        else:
            rows = self._db.query_all(
                """
                SELECT * FROM workspace_comments
                WHERE run_id = ?
                ORDER BY file_path ASC, line_number ASC, created_at ASC, rowid ASC
                """,
                (run_id,),
            )
        return [_row_to_comment(row) for row in rows]


__all__ = [
    "CommentAction",
    "DiffComment",
    "DiffSide",
    "DuplicateCommentError",
    "WorkspaceReviewStore",
    "format_review_whisper",
]
