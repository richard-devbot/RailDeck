"""SQLite-backed Definition-of-Ready Decision Queue store (Layer 3)."""

from __future__ import annotations

import sqlite3

from raildeck.contracts import utc_now
from raildeck.contracts.stages import DecisionQuestion
from raildeck.kernel.db import KernelDatabase, dt_to_iso, iso_to_dt
from raildeck.kernel.outbox import OutboxEventInput, OutboxStore

_CREATE_DECISIONS_TABLE_SQL = """
CREATE TABLE IF NOT EXISTS decision_questions (
    question_id TEXT PRIMARY KEY,
    run_id TEXT NOT NULL REFERENCES runs(run_id) ON DELETE CASCADE,
    stage TEXT NOT NULL,
    asked_by TEXT NOT NULL,
    question TEXT NOT NULL,
    blocking INTEGER NOT NULL,
    answer TEXT,
    answered_by TEXT,
    created_at TEXT NOT NULL,
    answered_at TEXT
) STRICT
"""

_CREATE_DECISIONS_INDEX_SQL = (
    "CREATE INDEX IF NOT EXISTS idx_decision_questions_run_stage "
    "ON decision_questions(run_id, stage)"
)


class DecisionQuestionNotFoundError(KeyError):
    """Raised when a requested decision question_id does not exist."""


def _row_to_question(row: sqlite3.Row) -> DecisionQuestion:
    answered_raw = row["answered_at"]
    return DecisionQuestion(
        question_id=str(row["question_id"]),
        run_id=str(row["run_id"]),
        stage=str(row["stage"]),
        asked_by=str(row["asked_by"]),
        question=str(row["question"]),
        blocking=bool(int(row["blocking"])),
        answer=None if row["answer"] is None else str(row["answer"]),
        answered_by=None if row["answered_by"] is None else str(row["answered_by"]),
        created_at=iso_to_dt(str(row["created_at"])),
        answered_at=None if answered_raw is None else iso_to_dt(str(answered_raw)),
    )


class DecisionQueueStore:
    """Persistent Definition-of-Ready decision queue separated strictly from approvals."""

    def __init__(self, db: KernelDatabase, outbox: OutboxStore | None = None) -> None:
        self._db = db
        self._outbox = outbox if outbox is not None else OutboxStore(db)
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        with self._db.transaction() as conn:
            conn.execute(_CREATE_DECISIONS_TABLE_SQL)
            conn.execute(_CREATE_DECISIONS_INDEX_SQL)

    def ask(self, question: DecisionQuestion) -> DecisionQuestion:
        """Persist a new decision question and emit `decision.asked` atomically."""
        with self._db.transaction() as conn:
            conn.execute(
                """
                INSERT INTO decision_questions (
                    question_id, run_id, stage, asked_by, question,
                    blocking, answer, answered_by, created_at, answered_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    question.question_id,
                    question.run_id,
                    question.stage,
                    question.asked_by,
                    question.question,
                    int(question.blocking),
                    question.answer,
                    question.answered_by,
                    dt_to_iso(question.created_at),
                    None if question.answered_at is None else dt_to_iso(question.answered_at),
                ),
            )
            self._outbox.append(
                OutboxEventInput(
                    run_id=question.run_id,
                    event_type="decision.asked",
                    actor=question.asked_by,
                    payload={
                        "question_id": question.question_id,
                        "stage": question.stage,
                        "blocking": question.blocking,
                    },
                ),
            )
        return self.get_question(question.question_id)

    def answer(
        self,
        question_id: str,
        *,
        answer: str,
        answered_by: str,
    ) -> DecisionQuestion:
        """Record a human/operator answer and emit `decision.answered` atomically."""
        cleaned_answer = answer.strip()
        cleaned_actor = answered_by.strip()
        if not cleaned_answer or not cleaned_actor:
            raise ValueError("answer and answered_by must be non-empty")
        now = utc_now()
        with self._db.transaction() as conn:
            row = conn.execute(
                "SELECT run_id, stage FROM decision_questions WHERE question_id = ?",
                (question_id,),
            ).fetchone()
            if row is None:
                raise DecisionQuestionNotFoundError(f"Decision question not found: {question_id}")
            conn.execute(
                """
                UPDATE decision_questions
                SET answer = ?, answered_by = ?, answered_at = ?
                WHERE question_id = ?
                """,
                (cleaned_answer, cleaned_actor, dt_to_iso(now), question_id),
            )
            self._outbox.append(
                OutboxEventInput(
                    run_id=str(row["run_id"]),
                    event_type="decision.answered",
                    actor=cleaned_actor,
                    payload={
                        "question_id": question_id,
                        "stage": str(row["stage"]),
                        "answered_by": cleaned_actor,
                    },
                ),
            )
        return self.get_question(question_id)

    def get_question(self, question_id: str) -> DecisionQuestion:
        """Fetch a single decision question by ID."""
        row = self._db.query_one(
            "SELECT * FROM decision_questions WHERE question_id = ?",
            (question_id,),
        )
        if row is None:
            raise DecisionQuestionNotFoundError(f"Decision question not found: {question_id}")
        return _row_to_question(row)

    def list_questions(
        self,
        run_id: str,
        *,
        only_open: bool = False,
        stage: str | None = None,
    ) -> list[DecisionQuestion]:
        """List decision questions for a run, optionally filtered by open status and stage."""
        clauses = ["run_id = ?"]
        params: list[object] = [run_id]
        if only_open:
            clauses.append("answer IS NULL")
        if stage is not None:
            clauses.append("stage = ?")
            params.append(stage)
        where_sql = " AND ".join(clauses)
        rows = self._db.query_all(
            f"SELECT * FROM decision_questions WHERE {where_sql} "
            "ORDER BY created_at ASC, question_id ASC",
            tuple(params),
        )
        return [_row_to_question(row) for row in rows]

    def is_stage_blocked(self, run_id: str, stage: str) -> bool:
        """Return True iff any unanswered blocking question holds `stage`."""
        row = self._db.query_one(
            """
            SELECT 1 FROM decision_questions
            WHERE run_id = ? AND stage = ? AND blocking = 1 AND answer IS NULL
            LIMIT 1
            """,
            (run_id, stage),
        )
        return row is not None
