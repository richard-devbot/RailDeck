"""Shell, URL, patch path/host extraction and shell obfuscation scanner for hooks."""

from __future__ import annotations

import ipaddress
import re
import shlex
from collections.abc import Mapping
from typing import Any
from urllib.parse import urlparse

_PATH_SCALAR_KEYS = (
    "Path", "path", "file_path", "filePath", "target_file", "TargetFile", "TargetPath",
    "target_path", "AbsolutePath", "absolute_path", "DirectoryPath", "directory_path",
    "SearchPath", "search_path", "notebook_path", "notebookPath", "NotebookPath",
    "filename", "file", "destination", "dest", "source", "src",
)
_PATH_LIST_KEYS = ("paths", "Paths", "files", "Files", "target_paths")
_CMD_KEYS = ("command", "CommandLine", "cmd", "command_line", "script")
_PATCH_KEYS = ("patch", "diff", "input", "raw_patch", "patch_text", "patchText")
_URL_KEYS = ("url", "Url", "URL", "uri", "endpoint")
_HOST_KEYS = ("host", "Host", "hostname", "Hostname")
_REDIR_OPS = frozenset({">", ">>", "<", "<>", ">|", "&>", "&>>"})
_SHELL_SEPS = frozenset({";", "&", "&&", "|", "||", "(", ")"})
_SHELL_OPS = _SHELL_SEPS | _REDIR_OPS
_SCHEME_URL_RE = re.compile(r"(?:https?|ftp|sftp|wss?)://[^\s'\"`<>|;()]+", re.I)
_VAR_SCHEME_URL_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?://([^\s'\"`<>|;()/]+)")
_VAR_SCHEME_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?://")
_ENV_HOME_RE = re.compile(r"^(?:\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%)([\\/])", re.I)
_WIN_DRIVE_RE = re.compile(r"^[A-Za-z]:[\\/]")
_PATCH_SINGLE_RES = (
    (re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$"), False),
    (re.compile(r"^\*\*\*\s+Move\s+to:\s*(.+?)\s*$"), False),
    (re.compile(r"^(?:---|\+\+\+)\s+(.+?)(?:\t.*)?$"), True),
    (re.compile(r"^(?:rename|copy)\s+(?:from|to)\s+(.+?)\s*$"), False),
)
_PATCH_DIFF_GIT_RE = re.compile(r"^diff\s+--git\s+a/(.+?)\s+b/(.+?)\s*$")
_DOMAIN_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_PROTECTED_SUBSTR_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:(?:~|\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%|[A-Za-z]:)[\\/])?"
    r"(?:\.git(?:[\\/][^\s'\"`<>|;(),]+)?|\.github[\\/]workflows(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.raildeck(?:[\\/][^\s'\"`<>|;(),]+)?|\.ssh(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.aws(?:[\\/][^\s'\"`<>|;(),]+)?|\.gnupg(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.kube(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.gemini[\\/](?:config|antigravity[\\/]mcp_config\.json)(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.config[\\/]gh(?:[\\/][^\s'\"`<>|;(),]+)?|\.docker[\\/]config\.json|\.codex[\\/]config\.toml|"
    r"\.cursor[\\/]mcp\.json|\.mcp\.json|\.claude\.json|\.netrc|\.npmrc|\.pypirc|"
    r"\.env(?:\.[A-Za-z0-9_.-]+)?)(?=$|[\s'\"`<>|;(),:\]}])", re.I,
)
_NETWORK_CLIS = frozenset({
    "curl", "wget", "http", "xh", "nc", "ncat", "netcat",
    "ssh", "scp", "rsync", "ftp", "sftp", "telnet", "dig", "nslookup", "host",
})
_COLON_REMOTE_CLIS, _CMD_WRAPPERS = (
    frozenset({"scp", "rsync"}), frozenset({"sudo", "env", "timeout", "time", "command", "nohup"})
)
_NET_VALUE_FLAGS = frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii",
    "-H", "--header", "-o", "--output", "-X", "--request", "-A", "--user-agent",
    "-e", "--referer", "-F", "--form", "-T", "--upload-file", "-u", "--user",
    "-b", "--cookie", "-c", "--cookie-jar", "-K", "--config", "-w", "--write-out",
    "-m", "--max-time", "--connect-timeout", "-E", "--cert", "--key", "--cacert",
    "-p", "-P", "-i", "-l", "-W",
})
_INLINE_INTERP_RE = re.compile(
    r"(?:^|[;&|(\s])(?:[^\s;&|()]*[\\/])?(?:python(?:\d+(?:\.\d+)*)?|node(?:js)?|ruby|perl|php)\s+"
    r"(?:(?:-[A-Za-z0-9_-]+\s+)*(?:-[A-Za-z]*[ceEp]|--eval|--print)(?:\s|$|['\"])|[^\n;&|]*(?:<<|<<<))",
    re.I,
)
_INTERP_PRIMITIVES = (
    "chr(", "bytes.fromhex", "b64decode", "fromcharcode", "eval(", "exec(", "open(",
    "os.environ", "os.getenv", "process.env", "__import__", "readfilesync", "file.read",
    "io.read", "codecs.decode", "buffer.from", "atob(", "read_text(", "read_bytes(",
    "urllib.request", "http.client", "os.system(", "os.popen(",
)
_OBF_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(
        r"(?:base64\s+(?:[^\n|;&]*\s)?(?:-[A-Za-z]*[dD]\b|--decode\b)|"
        r"xxd\s+(?:[^\n|;&]*\s)?-r\b|openssl\s+(?:enc|base64)\s+(?:[^\n|;&]*\s)?-d\b)"
        r"[^\n;&]*\|\s*(?:(?:env|xargs)\s+)?(?:[^\s|;&]*[\\/])?"
        r"(?:(?:ba|z|da|k|a)?sh|fish|python(?:\d+(?:\.\d+)*)?|node(?:js)?|ruby|perl|eval|source)\b",
        re.I,
    ), "Blocked decode-to-shell/interpreter execution pipe."),
    (re.compile(
        r"(?:\beval\b|\bsource\b|\b(?:ba|z|da)?sh\s+-[A-Za-z]*c\b)"
        r"[^\n]*base64\s+(?:[^\n]*\s)?(?:-[A-Za-z]*[dD]\b|--decode\b)", re.I,
    ), "Blocked decode-to-shell/interpreter execution pipe."),
    (_VAR_SCHEME_RE, "Blocked variable-constructed URL scheme in shell command."),
    (re.compile(r"(?:^|[;&|(\s])eval\s+[^\n;&|]*(?:\$|`|\\x|\\0)"),
     "Blocked dynamic shell eval expression."),
    (re.compile(
        r"(?:\$\(|`)[^)`\n]*(?:base64\b|printf\b|\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\brev\b|\bxxd\b|"
        r"\bpython(?:\d+(?:\.\d+)*)?\b|\bnode\b|\bruby\b|\bperl\b|\btr\b)", re.I,
    ), "Blocked obfuscated command substitution in shell command."),
)
_VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_VAR_REF_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|([A-Za-z_][A-Za-z0-9_]*))")
_OBF_SENTINEL_HOST = "__obfuscated_scheme_host__"


def _add(items: list[str], seen: set[str], value: str) -> None:
    if (s := value.strip()) and s not in seen:
        seen.add(s)
        items.append(s)


def _norm_cand(raw: str) -> str:
    s = raw.strip().rstrip(",;")
    return _ENV_HOME_RE.sub(r"~\1", s[1:] if s.startswith("@") else s)


def _tokenize(cmd: str) -> list[str] | None:
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return None


def _looks_like_path(cand: str, after_redir: bool) -> bool:
    if not cand or cand in {".", "..", "/dev/null"} or _SCHEME_URL_RE.match(cand):
        return False
    return (
        cand[0] not in ";&|<>()" if after_redir else (
            cand.startswith(("~", "/", "./", "../")) or bool(_WIN_DRIVE_RE.match(cand))
            or "/" in cand or "\\" in cand or (cand.startswith(".") and len(cand) > 1)
        )
    )


def _unwrap_tok(tok: str, after_redir: bool) -> list[str]:
    if tok in _SHELL_OPS:
        return []
    if tok.startswith("-"):
        sep = "=" if "=" in tok else ("@" if "@" in tok else "")
        return [tok.split(sep, 1)[1]] if sep else []
    if "=" in tok and not after_redir:
        lhs, rhs = tok.split("=", 1)
        return [rhs, tok] if ("/" in lhs or "\\" in lhs) else [rhs]
    return [tok]


def _extract_shell_paths(cmd: str, paths: list[str], seen: set[str]) -> None:
    for m in _PROTECTED_SUBSTR_RE.finditer(cmd):
        _add(paths, seen, _norm_cand(m.group(0)))
    tokens = _tokenize(cmd)
    if tokens is None:
        for m in _PROTECTED_SUBSTR_RE.finditer(re.sub(r"['\"]", "", cmd)):
            _add(paths, seen, _norm_cand(m.group(0)))
        return
    after_redir = False
    for tok in tokens:
        if tok in _SHELL_OPS:
            after_redir = tok in _REDIR_OPS
            continue
        for raw in _unwrap_tok(tok, after_redir):
            if _looks_like_path(cand := _norm_cand(raw), after_redir):
                _add(paths, seen, cand)
        after_redir = False


def _clean_diff(raw: str, strip_ab: bool) -> str | None:
    s = raw.strip().strip('"').strip("'")
    s = s[2:] if strip_ab and s.startswith(("a/", "b/")) else s
    return s if s and s != "/dev/null" else None


def _extract_patch_paths(patch_text: str, paths: list[str], seen: set[str]) -> None:
    for line in patch_text.splitlines():
        if git_m := _PATCH_DIFF_GIT_RE.match(line):
            for grp in (git_m.group(1), git_m.group(2)):
                if cand := _clean_diff(grp, False):
                    _add(paths, seen, cand)
            continue
        for pat, strip_ab in _PATCH_SINGLE_RES:
            if m := pat.match(line):
                if cand := _clean_diff(m.group(1), strip_ab):
                    _add(paths, seen, cand)
                break


def extract_target_paths(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target file/directory paths from path keys, shell commands, and patch diffs."""
    paths, seen = list[str](), set[str]()
    for key in _PATH_SCALAR_KEYS:
        if isinstance(val := arguments.get(key), str):
            _add(paths, seen, val)
    for key in _PATH_LIST_KEYS:
        if isinstance(raw_list := arguments.get(key), list):
            for entry in raw_list:
                if isinstance(entry, str):
                    _add(paths, seen, entry)
    for key in _CMD_KEYS:
        if isinstance(val := arguments.get(key), str) and val.strip():
            _extract_shell_paths(val, paths, seen)
    for key in _PATCH_KEYS:
        if isinstance(val := arguments.get(key), str) and val.strip():
            _extract_patch_paths(val, paths, seen)
    return tuple(paths)


def _is_valid_host(host: str) -> bool:
    s = host.strip().lower().rstrip(".")
    if not s or s == "localhost":
        return bool(s)
    try:
        ipaddress.ip_address(s)
    except ValueError:
        return bool(_DOMAIN_HOST_RE.match(s))
    return True


def _parse_schemeless_host(token: str, *, require_colon: bool = False) -> str | None:
    cand = token.strip().strip("'\"")
    if not cand or cand.startswith(("/", "./", "../", "~")) or _WIN_DRIVE_RE.match(cand):
        return None
    cand = cand[1:] if cand.startswith("@") else cand
    if _SCHEME_URL_RE.match(cand):
        return urlparse(cand).hostname
    if require_colon:
        if ":" not in cand:
            return None
        cand = cand.split(":", 1)[0]
    if "@" in cand and "/" not in cand.split("@", 1)[0]:
        cand = cand.split("@", 1)[1]
    if _is_valid_host(cand):
        return cand.lower().rstrip(".")
    try:
        parsed = urlparse(f"http://{cand}").hostname
        return parsed if parsed and _is_valid_host(parsed) else None
    except ValueError:
        return None


def _scan_network_segment(seg: list[str], hosts: list[str], seen: set[str]) -> None:
    idx = 0
    while idx < len(seg) and (
        _VAR_ASSIGN_RE.match(seg[idx]) or seg[idx].rsplit("/", 1)[-1].lower() in _CMD_WRAPPERS
    ):
        idx += 1
    cmd = seg[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() if idx < len(seg) else ""
    if cmd not in _NETWORK_CLIS:
        return
    req_colon, skip = cmd in _COLON_REMOTE_CLIS, False
    for tok in seg[idx + 1 :]:
        if skip or tok in _REDIR_OPS or tok in _NET_VALUE_FLAGS:
            skip = not skip
            continue
        raw = tok.split("=", 1)[1] if tok.startswith(("--url=", "--proxy=")) else (
            "" if tok.startswith("-") else tok
        )
        if raw and (host := _parse_schemeless_host(raw, require_colon=req_colon)):
            _add(hosts, seen, host)


def _extract_cmd_hosts(val: str, hosts: list[str], seen: set[str]) -> None:
    for match in _SCHEME_URL_RE.finditer(val):
        if h := urlparse(match.group(0)).hostname:
            _add(hosts, seen, h)
    for match in _VAR_SCHEME_URL_RE.finditer(val):
        _add(hosts, seen, _parse_schemeless_host(match.group(1)) or _OBF_SENTINEL_HOST)
    seg: list[str] = []
    for tok in (*(_tokenize(val) or re.sub(r"['\"]", "", val).split()), ";"):
        if tok not in _SHELL_SEPS:
            seg.append(tok)
        elif seg:
            _scan_network_segment(seg, hosts, seen)
            seg = []


def extract_target_hosts(arguments: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract target hostnames from URL/host args, shell URLs, and schemeless network CLIs."""
    hosts, seen = list[str](), set[str]()
    for key in _HOST_KEYS:
        if isinstance(val := arguments.get(key), str):
            _add(hosts, seen, val)
    for key in _URL_KEYS:
        if isinstance(val := arguments.get(key), str) and (h := urlparse(val.strip()).hostname):
            _add(hosts, seen, h)
    for key in _CMD_KEYS:
        if isinstance(val := arguments.get(key), str) and val.strip():
            _extract_cmd_hosts(val, hosts, seen)
    return tuple(hosts)


def _has_var_constructed_exec(cmd: str) -> bool:
    assigned: set[str] = set()
    for tok in (t for seg in re.split(r"[;\n|&()]+", cmd) for t in seg.split()):
        if tok in {"export", "local", "declare", "readonly", "typeset"}:
            continue
        if assign_m := _VAR_ASSIGN_RE.match(tok):
            vn, rhs = assign_m.group(1), assign_m.group(2)
            if any(v in assigned and v != vn for pair in _VAR_REF_RE.findall(rhs) for v in pair):
                return True
            assigned.add(vn)
        elif (
            assigned and not (len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'")
            and ({m.group(1) or m.group(2) for m in _VAR_REF_RE.finditer(tok)} & assigned)
        ):
            return True
    return False


def detect_shell_obfuscation(arguments: Mapping[str, Any]) -> str | None:
    """Return a deny reason if any shell command argument uses obfuscation/evasion, else None."""
    for key in _CMD_KEYS:
        if not (isinstance(val := arguments.get(key), str) and val.strip()):
            continue
        if _INLINE_INTERP_RE.search(val):
            lowered = val.lower()
            for prim in _INTERP_PRIMITIVES:
                if prim in lowered:
                    return f"Blocked inline interpreter obfuscation/probing primitive '{prim}'."
        for pat, msg in _OBF_RULES:
            if pat.search(val):
                return msg
        if _has_var_constructed_exec(val):
            return "Blocked variable-constructed command/path expansion in shell command."
    return None
