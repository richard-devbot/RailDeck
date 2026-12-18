"""Deterministic code-diff evidence gate and fail-dominant verdict parser (Layer 4, A4)."""

from __future__ import annotations

import asyncio
import contextlib
import difflib
import json
import os
import re
import subprocess
import unicodedata
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from raildeck.contracts import (
    EvidenceAuthority,
    EvidenceRecord,
    ValidationVerdict,
    reduce_verdicts,
    sha256_hex,
    utc_now,
)
from raildeck.governance.secrets import SecretRedactor
from raildeck.kernel.evidence import AccessScope, EvidenceStore
from raildeck.runtime.loop._semantic_diff import (
    EMPTY_SEMANTIC_DIGEST,
    collect_blob_references,
    collect_ev_ids,
    extract_declared_paths,
    find_unreferenced_paths,
    has_semantic_diff,
    semantic_digest,
)
from raildeck.runtime.process_tree import run_process_tree

GateCheckTuple = tuple[str, ValidationVerdict, str, tuple[str, ...]]


class _DiffReqLike(Protocol):
    @property
    def run_id(self) -> str: ...
    @property
    def task_id(self) -> str: ...
    @property
    def stage_id(self) -> str: ...
    @property
    def builder_output(self) -> Mapping[str, Any]: ...
    @property
    def workspace_dir(self) -> Path | str | None: ...
    @property
    def baseline_commit(self) -> str | None: ...
    @property
    def baseline_files(self) -> Mapping[str, str] | None: ...
    @property
    def execution_mode(self) -> str: ...

_V = ValidationVerdict
_GIT_TIMEOUT_S = 10.0
_MAX_SCAN_FILES = 10_000
_MAX_HASH_BYTES = 2 * 1024 * 1024
_MAX_DIFF_PREVIEW_BYTES = 32_768
_SKIP_DIRS = frozenset({
    ".git", ".raildeck", "__pycache__", ".venv", "venv", "node_modules",
    ".mypy_cache", ".pytest_cache", ".ruff_cache",
})
_BLOCK_TOKENS = frozenset({"block", "blocked", "reject", "rejected", "deny", "denied",
                           "changes_requested"})
_FAIL_TOKENS = frozenset({"fail", "failed"}) | _BLOCK_TOKENS
_UNAVAIL_TOKENS = frozenset({"unavailable", "needs_context", "inconclusive", "error", "errored",
                             "aborted"})
_WARN_TOKENS = frozenset({"warn", "warning", "done_with_concerns"})
_PASS_TOKENS = frozenset({"pass", "passed", "approve", "approved", "done", "ok", "none"})
_VERDICT_KEYS = frozenset({
    "verdict", "validation_verdict", "adjudicator_verdict", "decision", "retry_recommendation",
})
_STATUS_NEG_TOKENS = _FAIL_TOKENS | _UNAVAIL_TOKENS | _WARN_TOKENS
_FENCED_JSON_RE = re.compile(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", re.IGNORECASE)
_VERDICT_LINE_RE = re.compile(
    r"^\s*(?:[>*#\-_`\[\(]+\s*)*(?:(?:FINAL|STAGE|VALIDATOR|ADJUDICATOR|REVIEW)\s+)?"
    r"(?:VERDICT|DECISION|ADJUDICATION)[*_`\"'\]]*\s*[:=]\s*[*_`\"'\[]*"
    r"(FAIL|FAILED|BLOCK|BLOCKED|REJECT|REJECTED|DENY|DENIED|CHANGES_REQUESTED|"
    r"UNAVAILABLE|WARN|WARNING|PASS|PASSED|APPROVE|APPROVED)\b",
    re.IGNORECASE,
)
_STATUS_LINE_RE = re.compile(
    r"^\s*(?:[>*#\-_`\[\(]+\s*)*STATUS[*_`\"'\]]*\s*[:=]\s*[*_`\"'\[]*"
    r"(BLOCKED|BLOCK|FAIL|FAILED|REJECTED|UNAVAILABLE|NEEDS_CONTEXT|DONE_WITH_CONCERNS|DONE)\b",
    re.IGNORECASE,
)
_STANDALONE_NEG_RE = re.compile(
    r"^\s*(?:[>*#\-\[]+\s*)*(FAIL|BLOCK|BLOCKED|REJECT|REJECTED)\s*(?:\]|\s*[:\-—]|$)"
)
_FIELD_TOKEN_RE = re.compile(r"^\s*[*_`\"'\[]*([A-Za-z_]+)\b")
_SKIP_MARKERS = (
    "@pytest.mark.skip", "@unittest.skip", "pytest.skip(", "unittest.skip(",
    "xit(", "test.skip(", "it.skip(",
)


@dataclass(frozen=True)
class WorkspaceBaseline:
    """Immutable baseline captured at run start for non-empty code-diff verification."""

    git_commit: str | None = None
    baseline_files: Mapping[str, str] = field(default_factory=dict)


def count_skip_markers(text: str) -> int:
    """Count explicit test-skip markers in source text for tamper detection."""
    lower = text.lower()
    return sum(lower.count(marker) for marker in _SKIP_MARKERS)


def _is_code_rel_path(rel_posix: str) -> bool:
    cleaned = rel_posix.strip().replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    if not cleaned:
        return False
    parts = [unicodedata.normalize("NFKC", p).casefold() for p in cleaned.split("/") if p]
    return bool(parts) and parts[0] not in {".raildeck", ".git"}


def _hash_regular_file(path: Path, rel_posix: str = "") -> str | None:
    try:
        st = path.lstat()
        if path.is_symlink() or not path.is_file():
            return None
        if st.st_size > _MAX_HASH_BYTES:
            return f"size:{st.st_size}:{st.st_mtime_ns}"
        return semantic_digest(rel_posix or path.name, path.read_bytes())
    except OSError:
        return None


def snapshot_workspace_files(ws: Path) -> dict[str, str]:
    """Snapshot regular non-`.raildeck`/`.git` files under `ws` as `{rel_posix: semantic_sha}`."""
    snap: dict[str, str] = {}
    if not ws.is_dir():
        return snap
    root = ws.resolve()
    count = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        cur = Path(dirpath)
        for name in sorted(filenames):
            if count >= _MAX_SCAN_FILES:
                return snap
            path = cur / name
            rel = path.relative_to(root).as_posix()
            if not _is_code_rel_path(rel):
                continue
            digest = _hash_regular_file(path, rel)
            if digest is None:
                continue
            snap[rel] = digest
            count += 1
    return snap


def _probe_git_head_sync(ws: Path) -> str | None:
    if not ws.is_dir():
        return None
    root = ws.resolve()
    try:
        top = subprocess.run(
            ("git", "-c", "core.hooksPath=/dev/null", "rev-parse", "--show-toplevel"),
            cwd=root, capture_output=True, text=True, timeout=5, check=False,
        )
        if top.returncode != 0 or Path(top.stdout.strip()).resolve() != root:
            return None
        head = subprocess.run(
            ("git", "-c", "core.hooksPath=/dev/null", "rev-parse", "--verify", "HEAD"),
            cwd=root, capture_output=True, text=True, timeout=5, check=False,
        )
        sha = head.stdout.strip()
        return sha if head.returncode == 0 and len(sha) >= 7 else None
    except (OSError, subprocess.SubprocessError):
        return None


def capture_workspace_baseline(ws: Path) -> WorkspaceBaseline:
    """Capture baseline git HEAD commit (if git worktree root) and file hash manifest."""
    if not ws.is_dir():
        return WorkspaceBaseline()
    return WorkspaceBaseline(
        git_commit=_probe_git_head_sync(ws),
        baseline_files=snapshot_workspace_files(ws),
    )


async def _run_git(ws: Path, *args: str) -> tuple[int | None, str]:
    try:
        proc = await run_process_tree(
            ("git", "-c", "core.hooksPath=/dev/null", "-c", "core.quotepath=off", *args),
            cwd=ws, timeout_seconds=_GIT_TIMEOUT_S,
        )
        return proc.returncode, proc.stdout
    except OSError:
        return None, ""


async def _is_git_root(ws: Path) -> bool:
    rc, out = await _run_git(ws, "rev-parse", "--show-toplevel")
    if rc != 0 or not out.strip():
        return False
    try:
        return Path(out.strip()).resolve() == ws.resolve()
    except OSError:
        return False


def _untracked_unified_diff(ws: Path, rel_paths: Sequence[str]) -> str:
    chunks: list[str] = []
    for rel in rel_paths:
        target = ws / rel
        if target.is_symlink() or not target.is_file():
            continue
        try:
            raw = target.read_bytes()[:65_536]
        except OSError:
            continue
        if b"\x00" in raw:
            chunks.append(f"diff --git a/{rel} b/{rel}\nBinary file {rel} added\n")
            continue
        lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
        diff = "".join(difflib.unified_diff([], lines, fromfile="/dev/null", tofile=f"b/{rel}"))
        chunks.append(diff or f"--- /dev/null\n+++ b/{rel}\n")
    return "".join(chunks)


async def _run_git_bytes(ws: Path, *args: str) -> tuple[int | None, bytes]:
    try:
        proc = await asyncio.create_subprocess_exec(
            "git", "-c", "core.hooksPath=/dev/null", "-c", "core.quotepath=off", *args,
            cwd=ws, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        )
        stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=_GIT_TIMEOUT_S)
        return proc.returncode, stdout
    except TimeoutError:
        with contextlib.suppress(ProcessLookupError, UnboundLocalError):
            proc.kill()
            await proc.wait()
        return None, b""
    except OSError:
        return None, b""


def _read_new_or_large(target: Path) -> tuple[bytes, bool]:
    if target.is_symlink():
        return b"", False
    if not target.exists():
        return b"", True
    try:
        if not target.is_file():
            return b"", False
        if target.lstat().st_size > _MAX_HASH_BYTES:
            return b"__large__", True
        return target.read_bytes(), True
    except OSError:
        return b"", False


async def _filter_semantic_git(
    ws: Path, base: str, tracked: Sequence[str], untracked: Sequence[str]
) -> tuple[list[str], list[str]]:
    sem_t: list[str] = []
    for rel in tracked:
        new_raw, ok = _read_new_or_large(ws / rel)
        if not ok:
            continue
        if new_raw == b"__large__":
            sem_t.append(rel)
            continue
        rc, old_raw = await _run_git_bytes(ws, "show", f"{base}:{rel}") if base else (1, b"")
        if has_semantic_diff(rel, old_raw if rc == 0 else b"", new_raw):
            sem_t.append(rel)
    sem_u = [
        rel for rel in untracked
        if (pair := _read_new_or_large(ws / rel))[1]
        and (pair[0] == b"__large__" or has_semantic_diff(rel, b"", pair[0]))
    ]
    return sem_t, sem_u


def _filter_unchanged_from_baseline(
    ws: Path, candidates: Sequence[str], baseline_files: Mapping[str, str] | None
) -> list[str]:
    if baseline_files is None:
        return list(candidates)
    changed: list[str] = []
    for rel in candidates:
        cur_sha = _hash_regular_file(ws / rel, rel) or EMPTY_SEMANTIC_DIGEST
        base_sha = baseline_files.get(rel, EMPTY_SEMANTIC_DIGEST)
        if cur_sha != base_sha:
            changed.append(rel)
    return changed


async def _collect_git_diff(
    ws: Path, baseline_commit: str | None, baseline_files: Mapping[str, str] | None
) -> tuple[str, list[str], str, bool]:
    base = baseline_commit
    if not base:
        rc_h, out_h = await _run_git(ws, "rev-parse", "--verify", "HEAD")
        base = out_h.strip() if rc_h == 0 and out_h.strip() else ""
    tracked: list[str] = []
    if base:
        rc_n, out_n = await _run_git(ws, "diff", "--name-only", base)
        if rc_n == 0:
            tracked = [ln.strip() for ln in out_n.splitlines() if _is_code_rel_path(ln.strip())]
    rc_u, out_u = await _run_git(ws, "ls-files", "--others", "--exclude-standard", "-z")
    untracked = (
        [p for p in out_u.split("\x00") if _is_code_rel_path(p)] if rc_u == 0 else []
    )
    tracked_kept = _filter_unchanged_from_baseline(ws, tracked, baseline_files)
    untracked_kept = _filter_unchanged_from_baseline(ws, untracked, baseline_files)
    had_raw = bool(tracked_kept or untracked_kept)
    sem_tracked, sem_untracked = await _filter_semantic_git(ws, base, tracked_kept, untracked_kept)
    diff_parts: list[str] = []
    if base and sem_tracked:
        rc_d, out_d = await _run_git(ws, "diff", "--no-color", base, "--", *sem_tracked)
        if rc_d == 0 and out_d:
            diff_parts.append(out_d)
    if sem_untracked:
        diff_parts.append(_untracked_unified_diff(ws, sem_untracked))
    changed = sorted(dict.fromkeys((*sem_tracked, *sem_untracked)))
    return base, changed, "".join(diff_parts), had_raw


def _collect_non_git_diff(
    ws: Path, baseline_files: Mapping[str, str]
) -> tuple[list[str], str]:
    current = snapshot_workspace_files(ws)
    all_keys = sorted(set(baseline_files) | set(current))
    changed = [
        k for k in all_keys
        if baseline_files.get(k, EMPTY_SEMANTIC_DIGEST) != current.get(k, EMPTY_SEMANTIC_DIGEST)
    ]
    if not changed:
        return [], ""
    added_or_mod = [k for k in changed if k in current]
    deleted = [k for k in changed if k not in current]
    parts = [_untracked_unified_diff(ws, added_or_mod)]
    parts.extend(f"--- a/{rel}\n+++ /dev/null\n" for rel in deleted)
    return changed, "".join(parts)


def _has_verified_diff_evidence(
    output: Mapping[str, Any], store: EvidenceStore | None, run_id: str
) -> str | None:
    if store is None:
        return None
    refs = output.get("evidence_refs")
    ev_ids = (
        [refs.strip()] if isinstance(refs, str) and refs.strip()
        else [str(x).strip() for x in refs if str(x).strip()] if isinstance(refs, Sequence) else []
    )
    for ev_id in ev_ids:
        try:
            rec = store.get_record(ev_id)
        except Exception:  # noqa: BLE001
            continue
        if (
            rec.predicate_type != "raildeck.code_diff.v1"
            or rec.provider != "raildeck.runtime.loop.code_diff_gate"
            or rec.subject.get("run_id") != run_id
            or rec.subject.get("role") != "validator"
            or rec.subject.get("visibility") != "validator_only"
        ):
            continue
        norm = rec.normalized_result
        files = norm.get("changed_files")
        digest = str(norm.get("diff_sha256") or "")
        if isinstance(files, list) and files and len(digest) == 64:
            return ev_id
    return None


def _find_unreferenced_changed(
    req: _DiffReqLike, store: EvidenceStore | None, ws: Path, changed: Sequence[str]
) -> list[str]:
    declared = extract_declared_paths(req.builder_output, ws)
    texts: list[str] = []
    if store is not None:
        for ev_id in collect_ev_ids(req.builder_output):
            try:
                raw = store.get_bytes(ev_id)
            except Exception:  # noqa: BLE001
                continue
            blob_paths, blob_texts = collect_blob_references(raw, req.run_id, ws)
            declared.update(blob_paths)
            texts.extend(blob_texts)
    return find_unreferenced_paths(changed, declared, texts)


def _seal_diff_evidence(
    req: _DiffReqLike,
    store: EvidenceStore | None,
    redactor: SecretRedactor,
    meta: tuple[str, list[str], str],
) -> tuple[str, str | None]:
    base_ref, changed, diff_text = meta
    redacted = redactor.redact(diff_text)
    diff_sha = sha256_hex(redacted.encode("utf-8"))
    if store is None:
        return diff_sha, None
    rec = EvidenceRecord(
        subject={
            "run_id": req.run_id, "task_id": req.task_id, "stage": req.stage_id,
            "role": "validator", "visibility": "validator_only",
        },
        provider="raildeck.runtime.loop.code_diff_gate",
        predicate_type="raildeck.code_diff.v1",
        operation=f"code_diff:{req.stage_id}",
        parameters={"baseline_commit": base_ref or "snapshot"},
        normalized_result={
            "baseline_commit": base_ref or "snapshot",
            "changed_files": list(changed),
            "semantic_diff": True,
            "diff_sha256": diff_sha,
            "diff_bytes": len(redacted.encode("utf-8")),
            "diff_preview": redacted[:_MAX_DIFF_PREVIEW_BYTES],
        },
        authority=EvidenceAuthority.CONTROLLED_REPLAY,
        recorded_at=utc_now(),
    )
    stored = store.put_record(
        rec,
        run_id=req.run_id,
        scope=AccessScope(visibility="validator_only", owner_role="validator"),
    )
    return diff_sha, stored.evidence_id


def _pass_or_unref_fail(
    req: _DiffReqLike,
    deps: tuple[EvidenceStore | None, SecretRedactor, Path],
    meta: tuple[str, list[str], str],
    label: str,
) -> GateCheckTuple:
    store, redactor, ws = deps
    _, changed, _ = meta
    if unref := _find_unreferenced_changed(req, store, ws, changed):
        msg = "Unreferenced semantically changed file(s): " + ", ".join(unref[:5])
        return (
            "code_diff_present", _V.FAIL, msg, tuple(f"unreferenced_code_diff:{r}" for r in unref)
        )
    sha, ev_id = _seal_diff_evidence(req, store, redactor, meta)
    tag = f", ev={ev_id}" if ev_id else ""
    msg = f"Verified {label} diff ({len(changed)} file(s), sha256={sha[:12]}{tag})"
    return ("code_diff_present", _V.PASS, msg, ())


async def evaluate_code_diff(
    req: _DiffReqLike, store: EvidenceStore | None, redactor: SecretRedactor
) -> GateCheckTuple:
    """Enforce semantic code-diff + evidence reference vs baseline for code stages (A4/A4b)."""
    if req.execution_mode == "dry-run":
        return ("code_diff_present", _V.PASS, "Simulated dry-run mode: code diff check skipped", ())
    ws = Path(req.workspace_dir).resolve() if req.workspace_dir is not None else None
    if ws is not None and ws.is_dir():
        if await _is_git_root(ws):
            base_ref, changed, diff_text, had_raw = await _collect_git_diff(
                ws, req.baseline_commit, req.baseline_files
            )
            if changed and diff_text.strip():
                return _pass_or_unref_fail(
                    req, (store, redactor, ws), (base_ref, changed, diff_text), "git"
                )
            code = f"non_semantic_code_diff:{req.stage_id}" if had_raw else f"empty_code_diff:{req.stage_id}"  # noqa: E501
            msg = (
                "Code-producing stage produced only comment/whitespace changes"
                if had_raw else "Code-producing stage produced empty git diff vs baseline commit"
            )
            return ("code_diff_present", _V.FAIL, msg, (code,))
        if req.baseline_files is not None:
            changed, diff_text = _collect_non_git_diff(ws, req.baseline_files)
            if changed and diff_text.strip():
                return _pass_or_unref_fail(
                    req, (store, redactor, ws), ("snapshot", changed, diff_text), "workspace"
                )
            return (
                "code_diff_present", _V.FAIL,
                "Code-producing stage produced empty workspace diff vs baseline",
                (f"empty_code_diff:{req.stage_id}",),
            )
    if (existing_ev := _has_verified_diff_evidence(req.builder_output, store, req.run_id)) is not None:  # noqa: E501
        return ("code_diff_present", _V.PASS, f"Verified diff evidence {existing_ev}", ())
    return (
        "code_diff_present", _V.FAIL,
        "Code-producing stage missing non-empty workspace git diff vs baseline",
        (f"empty_code_diff:{req.stage_id}",),
    )


def _classify_token(raw_token: str) -> tuple[ValidationVerdict, bool, str] | None:
    tok = raw_token.strip().lower()
    if tok in _BLOCK_TOKENS:
        return (_V.FAIL, True, tok)
    if tok in _FAIL_TOKENS:
        return (_V.FAIL, False, tok)
    if tok in _UNAVAIL_TOKENS:
        return (_V.UNAVAILABLE, False, tok)
    if tok in _WARN_TOKENS:
        return (_V.WARN, False, tok)
    if tok in _PASS_TOKENS:
        return (_V.PASS, False, tok)
    return None


def _scan_text_signals(text: str, out: list[tuple[ValidationVerdict, bool, str]]) -> None:
    for match in _FENCED_JSON_RE.finditer(text):
        try:
            parsed = json.loads(match.group(1))
        except ValueError:
            continue
        if isinstance(parsed, Mapping):
            _walk_signals(parsed, out, depth=1)
    for line in text.splitlines():
        for regex in (_VERDICT_LINE_RE, _STATUS_LINE_RE, _STANDALONE_NEG_RE):
            m = regex.match(line)
            if m is not None and (sig := _classify_token(m.group(1))) is not None:
                out.append(sig)
                break


def _scan_field_value(
    val: str, out: list[tuple[ValidationVerdict, bool, str]], *, neg_only: bool
) -> None:
    if (sig := _classify_token(val)) is not None:
        if not neg_only or sig[2] in _STATUS_NEG_TOKENS:
            out.append(sig)
        return
    if (
        (m := _FIELD_TOKEN_RE.match(val)) is not None
        and (sig := _classify_token(m.group(1))) is not None
        and (not neg_only or sig[2] in _STATUS_NEG_TOKENS)
    ):
        out.append(sig)
    _scan_text_signals(val, out)


def _walk_signals(
    obj: Any, out: list[tuple[ValidationVerdict, bool, str]], *, depth: int = 0
) -> None:
    if depth > 8:
        return
    if isinstance(obj, str):
        _scan_text_signals(obj, out)
        return
    if isinstance(obj, Mapping):
        for raw_k, val in obj.items():
            key = str(raw_k).strip().lower()
            if key in _VERDICT_KEYS and isinstance(val, str):
                _scan_field_value(val, out, neg_only=False)
            elif key == "status" and isinstance(val, str):
                _scan_field_value(val, out, neg_only=True)
            elif isinstance(val, (Mapping, list, tuple, str)):
                _walk_signals(val, out, depth=depth + 1)
        return
    if isinstance(obj, (list, tuple)):
        for item in obj:
            _walk_signals(item, out, depth=depth + 1)


def parse_explicit_verdict(
    payload: Mapping[str, Any] | Sequence[Any] | str,
) -> tuple[ValidationVerdict, bool, tuple[str, ...]]:
    """Parse structured & anchored verdicts fail-dominantly (FAIL > UNAVAIL > WARN > PASS)."""
    signals: list[tuple[ValidationVerdict, bool, str]] = []
    _walk_signals(payload, signals, depth=0)
    if not signals:
        return (_V.PASS, False, ())
    worst = reduce_verdicts(s[0] for s in signals)
    is_block = any(s[1] for s in signals if s[0] in {_V.FAIL, _V.UNAVAILABLE})
    neg_tokens = tuple(dict.fromkeys(s[2] for s in signals if s[0] in {_V.FAIL, _V.UNAVAILABLE}))
    return (worst, is_block, neg_tokens)


def evaluate_verdict_signals(output: Mapping[str, Any]) -> GateCheckTuple:
    """Return a fail-dominant check tuple from explicit validator/adjudicator verdicts."""
    verdict, is_block, tokens = parse_explicit_verdict(output)
    if verdict in {_V.PASS, _V.WARN}:
        detail = (
            f"Explicit verdict parsed: {verdict.value}"
            if verdict is _V.WARN
            else "No negative verdict directives detected"
        )
        return ("verdict_parse", verdict, detail, ())
    prefix = "explicit_verdict_block" if is_block else f"explicit_verdict_{verdict.value}"
    issues = tuple(f"{prefix}:{tok}" for tok in (tokens or (verdict.value,)))
    msg = f"Negative verdict directive detected: {', '.join(tokens)}"
    return ("verdict_parse", verdict, msg, issues)
