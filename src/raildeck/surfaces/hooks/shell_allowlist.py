"""Strict Tier-1 read-only shell & Tier-2 trusted-workspace test-runner classifiers (Layer 5)."""

from __future__ import annotations

import os
import re
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from raildeck.governance.paths import fold_path_text, is_host_protected
from raildeck.surfaces.hooks.shell_scan import detect_shell_obfuscation

ShellClass = Literal["read_only", "test_runner", "mutating"]

_CMD_KEYS = frozenset({
    "command", "commandline", "cmd", "command_line", "script", "code",
    "shell_command", "shellcommand", "input",
})
_METACHARS = frozenset(";|&><`$\n\r\x00{}()")
_SHELL_WRAPPERS = frozenset({
    "env", "sudo", "xargs", "sh", "bash", "zsh", "dash", "ksh", "ash",
    "nohup", "timeout", "command", "exec", "eval", "time", "nice", "stdbuf",
})
_SENSITIVE_SEGMENTS = frozenset({
    ".raildeck", ".claude", ".git", ".ssh", ".aws", ".gnupg", ".kube",
    ".codex", ".cursor", ".gemini", ".opencode", ".docker", ".netrc",
    ".npmrc", ".pypirc", ".env", "hook_policy.json", "trusted_workspaces.json",
    "operator.json", "operator.enc.json", "operator.pub.json", "attestation.json",
})
_GIT_SHOW_SAFE_REV_RE = re.compile(
    r"^(?:(?:HEAD|FETCH_HEAD|ORIG_HEAD|MERGE_HEAD)"
    r"|refs/(?:heads|remotes)/[A-Za-z0-9._/@+-]+)(?:[~^]\d*)*$"
)
_GIT_META_ONLY_SUBCMDS = frozenset({
    "rev-parse", "describe", "ls-files", "ls-tree", "rev-list", "merge-base", "shortlog",
})
_GIT_FORBIDDEN_FLAGS = frozenset({
    "-c", "--config-env", "--exec-path", "--git-dir", "--work-tree",
    "--namespace", "--super-prefix", "--upload-pack", "--ext-diff",
    "--textconv", "--output", "--no-index", "--exec", "-O",
    "--open-files-in-pager", "--paginate", "--stdin",
})
_GIT_CONTENT_FLAGS = frozenset({
    "-p", "--patch", "--patch-with-stat", "--patch-with-raw", "--no-no-patch",
    "-u", "-U", "--unified", "-L", "--raw", "-W", "--function-context",
    "-c", "--cc", "--dd", "-m", "--remerge-diff", "--diff-merges", "--combined-all-paths",
    "-S", "-G", "--pickaxe-all", "--pickaxe-regex",
    "--word-diff", "--word-diff-regex", "--color-words",
    "--check", "--full-diff", "--binary", "--text", "-a",
    "--inter-hunk-context", "--output-indicator-new",
    "--output-indicator-old", "--output-indicator-context",
})
_GIT_DIFF_META_FLAGS = frozenset({
    "--stat", "--name-only", "--name-status", "--numstat", "--shortstat", "--summary",
})
_GIT_SHOW_META_FLAGS = _GIT_DIFF_META_FLAGS | frozenset({"--no-patch", "-s"})
_GIT_STATUS_SAFE_FLAGS = frozenset({
    "-s", "--short", "-b", "--branch", "--show-stash", "--porcelain", "--long",
    "-u", "--untracked-files", "--ignored", "-z",
    "--renames", "--no-renames", "--ahead-behind", "--no-ahead-behind",
    "--no-column", "--column",
})
_GIT_STATUS_SHORT_CHARS = frozenset("sbuz")
_GIT_BRANCH_SAFE_FLAGS = frozenset({
    "-a", "--all", "-r", "--remotes", "--list", "--show-current", "-v", "-vv", "--verbose",
})
_PYTEST_BAD_FLAGS = frozenset({
    "-c", "--config-file", "--confcutdir", "-p", "-o", "--override-ini",
    "--rootdir", "--basetemp", "--import-mode",
})
_RUNNER_BAD_FLAGS: dict[str, frozenset[str]] = {
    "npm": frozenset({"--script-shell", "--prefix", "--userconfig", "--globalconfig"}),
    "go": frozenset({
        "-exec", "--exec", "-toolexec", "--toolexec", "-c", "-o", "-modfile", "-overlay",
    }),
    "cargo": frozenset({"--config", "--manifest-path", "--target-dir", "-Z"}),
    "jest": frozenset({
        "-c", "--config", "--setupfiles", "--setupfilesafterenv",
        "--globalsetup", "--globalteardown", "--runner", "--testrunner", "--preset",
    }),
    "vitest": frozenset({
        "-c", "--config", "--setupfiles", "--globalsetup", "--globalteardown", "--environment",
    }),
    "ruff": frozenset({
        "--fix", "--unsafe-fixes", "--fix-only", "--add-noqa", "--config", "-o", "--output-file",
    }),
    "mypy": frozenset({"--config-file", "--python-executable", "--custom-typeshed-dir"}),
}


def _single_clean_cmd(arguments: Mapping[str, Any]) -> str | None:
    cmds = [
        v.strip()
        for k, v in arguments.items()
        if isinstance(k, str) and k.lower() in _CMD_KEYS and isinstance(v, str) and v.strip()
    ]
    if len(cmds) != 1:
        return None
    raw = cmds[0]
    if any(ch in _METACHARS for ch in raw) or any(ch in _METACHARS for ch in fold_path_text(raw)):
        return None
    return raw


def _touches_sensitive_path(token: str, ws_str: str | None) -> bool:
    candidates = [token]
    if ":" in token and not (len(token) >= 2 and token[1] == ":" and token[0].isalpha()):
        candidates.append(token.split(":", 1)[1])
    for cand in candidates:
        if not cand:
            continue
        folded = fold_path_text(cand).replace("\\", "/")
        if folded.startswith("~") or ".." in folded.split("/"):
            return True
        if any(seg in _SENSITIVE_SEGMENTS or seg.startswith(".env.") for seg in folded.split("/")):
            return True
        if is_host_protected(cand, ws_str):
            return True
    return False


def _has_forbidden_flag(tokens: list[str], bad: frozenset[str]) -> bool:
    for tok in tokens:
        head = tok.split("=", 1)[0]
        head_low = head.lower()
        short_hit = (
            len(head) > 1
            and head.startswith("-")
            and not head.startswith("--")
            and any(f"-{ch}" in bad for ch in head[1:])
        )
        if head in bad or head_low in bad or short_hit:
            return True
    return False


def _split_git_args(args: list[str]) -> tuple[list[str], list[str]]:
    if "--" in args:
        cut = args.index("--")
        return args[:cut], args[cut + 1 :]
    return args, []


def _is_git_status_safe(opt_args: list[str]) -> bool:
    for tok in opt_args:
        if not tok.startswith("-"):
            continue
        head = tok.split("=", 1)[0]
        if head in _GIT_STATUS_SAFE_FLAGS:
            continue
        if tok.startswith("-u") and tok[2:] in {"no", "normal", "all"}:
            continue
        if (
            not tok.startswith("--")
            and len(tok) > 1
            and all(ch in _GIT_STATUS_SHORT_CHARS for ch in tok[1:])
        ):
            continue
        return False
    return True


def _has_git_meta_flag(opt_args: list[str], meta_flags: frozenset[str]) -> bool:
    return any(tok in meta_flags or tok.startswith("--stat=") for tok in opt_args)


def _are_git_show_revs_safe(opt_args: list[str]) -> bool:
    for tok in opt_args:
        if tok.startswith("-"):
            continue
        if ":" in tok or ".." in tok or not _GIT_SHOW_SAFE_REV_RE.match(tok):
            return False
    return True


def _classify_git(rest: list[str], ws_str: str | None) -> ShellClass:
    idx = 0
    while idx < len(rest) and rest[idx].startswith("-"):
        if rest[idx] != "--no-pager":
            return "mutating"
        idx += 1
    if idx >= len(rest):
        return "mutating"
    sub, args = rest[idx].lower(), rest[idx + 1 :]
    opt_args, path_args = _split_git_args(args)
    if _has_forbidden_flag(opt_args, _GIT_FORBIDDEN_FLAGS) or any(
        a.lower().startswith("--no-no-") for a in opt_args
    ):
        return "mutating"
    if any(_touches_sensitive_path(a, ws_str) for a in path_args) or any(
        _touches_sensitive_path(a, ws_str) for a in opt_args if not a.startswith("-")
    ):
        return "mutating"
    if sub == "status":
        return "read_only" if _is_git_status_safe(opt_args) else "mutating"
    if sub == "branch":
        return "read_only" if all(a in _GIT_BRANCH_SAFE_FLAGS for a in args) else "mutating"
    if _has_forbidden_flag(opt_args, _GIT_CONTENT_FLAGS):
        return "mutating"
    if sub in {"log"} | _GIT_META_ONLY_SUBCMDS:
        return "read_only"
    if sub == "diff":
        return "read_only" if _has_git_meta_flag(opt_args, _GIT_DIFF_META_FLAGS) else "mutating"
    if sub == "show":
        ok = _has_git_meta_flag(opt_args, _GIT_SHOW_META_FLAGS)
        return "read_only" if (ok and _are_git_show_revs_safe(opt_args)) else "mutating"
    return "mutating"


def _classify_read_only(exe: str, rest: list[str], ws_str: str | None) -> ShellClass:
    if exe == "git":
        return _classify_git(rest, ws_str)
    if exe == "pwd":
        return "read_only" if all(a in {"-L", "-P"} for a in rest) else "mutating"
    if exe == "ls":
        bad_arg = any(_touches_sensitive_path(a, ws_str) for a in rest if not a.startswith("-"))
        return "mutating" if bad_arg else "read_only"
    if exe in {"wc", "head", "tail"}:
        if exe == "tail" and any(a in {"-f", "-F", "--follow"} for a in rest):
            return "mutating"
        pos = [a for a in rest if not a.startswith("-")]
        if not pos or any(_touches_sensitive_path(a, ws_str) for a in pos):
            return "mutating"
        return "read_only"
    return "mutating"


def _exe_allowed_location(raw_exe: str, ws: Path | None) -> bool:
    if "/" not in raw_exe and "\\" not in raw_exe:
        return True
    if ws is None:
        return False
    try:
        ws_real = os.path.realpath(str(ws))
        cand = os.path.realpath(
            raw_exe if os.path.isabs(raw_exe) else os.path.join(ws_real, raw_exe)
        )
    except OSError:
        return False
    return cand.startswith(ws_real + os.sep)


def _classify_test_runner(raw_exe: str, exe: str, rest: list[str], ws: Path | None) -> str | None:
    if not _exe_allowed_location(raw_exe, ws):
        return None
    if exe in {"pytest", "py.test"}:
        return None if _has_forbidden_flag(rest, _PYTEST_BAD_FLAGS) else "pytest"
    if exe in {"python", "python3"} or exe.startswith("python3."):
        if len(rest) >= 2 and rest[0] == "-m" and rest[1] in {"pytest", "unittest"}:
            ok = not _has_forbidden_flag(rest[2:], _PYTEST_BAD_FLAGS)
            return f"python -m {rest[1]}" if ok else None
        return None
    if _has_forbidden_flag(rest, _RUNNER_BAD_FLAGS.get(exe, frozenset())):
        return None
    if exe == "npm":
        return "npm test" if (rest[:1] == ["test"] or rest[:2] == ["run", "test"]) else None
    if exe in {"pnpm", "yarn", "cargo", "go", "dotnet", "mvn"} and rest[:1] == ["test"]:
        return f"{exe} test"
    if exe == "vitest" and rest[:1] == ["run"]:
        return "vitest run"
    if exe == "ruff" and rest[:1] == ["check"]:
        return "ruff check"
    return exe if exe in {"jest", "mypy"} else None


def classify_shell_command(
    arguments: Mapping[str, Any], *, workspace_root: Path | None = None
) -> tuple[ShellClass, str]:
    """Classify a single-command shell invocation into read_only / test_runner / mutating."""
    raw = _single_clean_cmd(arguments)
    if raw is None or detect_shell_obfuscation(arguments, is_exec=True) is not None:
        return ("mutating", "")
    try:
        tokens = shlex.split(raw, posix=True)
    except ValueError:
        return ("mutating", "")
    if not tokens or "=" in tokens[0]:
        return ("mutating", "")
    raw_exe = tokens[0]
    exe = raw_exe.rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
    if exe in _SHELL_WRAPPERS:
        return ("mutating", "")
    ws_str = str(workspace_root) if workspace_root is not None else None
    rest = tokens[1:]
    is_bare = "/" not in raw_exe and "\\" not in raw_exe
    if is_bare and _classify_read_only(exe, rest, ws_str) == "read_only":
        return ("read_only", exe)
    if runner := _classify_test_runner(raw_exe, exe, rest, workspace_root):
        return ("test_runner", runner)
    return ("mutating", "")
