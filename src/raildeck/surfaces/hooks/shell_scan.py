"""Shell, URL, patch path/host extraction and shell obfuscation scanner for hooks.

`shell_scan.py` (<= 400 LOC budget) is a high-signal Tier-2 host-hook defense-in-depth guardrail.
Because POSIX shells and dynamic interpreters are Turing-complete, static inspection cannot
substitute for OS containment against a determined adversary under `auto_pilot`. True containment
requires Tier-1 sandbox isolation (container/microVM, RO mounts, network namespace, `scrub_env`)
and `SUPERVISED_WRITES` approval gates.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping
from itertools import groupby
from typing import Any

_PATH_SCALAR_KEYS = (
    "Path", "path", "file_path", "filePath", "target_file", "TargetFile", "TargetPath",
    "target_path", "AbsolutePath", "absolute_path", "DirectoryPath", "directory_path",
    "SearchPath", "search_path", "SearchDirectory", "search_directory", "dir_path", "dirPath",
    "DirPath", "directory", "Directory", "root", "Root", "root_dir", "rootDir", "ScriptPath",
    "script_path", "cwd", "workdir", "working_directory", "notebook_path", "notebookPath",
    "NotebookPath", "filename", "file", "destination", "dest", "source", "src",
)
_PATH_LIST_KEYS = ("paths", "Paths", "files", "Files", "target_paths")
_CMD_KEYS = ("command", "CommandLine", "cmd", "command_line", "script",
             "Script", "code", "Code", "shell_command", "ShellCommand")
_EXEC_INPUT_KEYS, _HOST_KEYS = ("Input", "input"), ("host", "Host", "hostname", "Hostname")
_PATCH_KEYS = ("patch", "diff", "input", "Input", "raw_patch", "patch_text", "patchText")
_URL_KEYS = ("url", "Url", "URL", "uri", "Uri", "URI", "endpoint", "Endpoint")
_REDIR_OPS = frozenset({">", ">>", "<", "<>", ">|", "&>", "&>>"})
_SHELL_SEPS = frozenset({";", "&", "&&", "|", "||", "(", ")"})
_SHELL_OPS = _SHELL_SEPS | _REDIR_OPS
_SCHEME_URL_RE = re.compile(r"(?:https?|ftp|sftp|wss?)://[^\s'\"`<>|;()]+", re.I)
_FILE_URI_RE = re.compile(r"file://[^\s'\"`<>|;()]+", re.I)
_DURATION_RE = re.compile(r"^\d+(?:\.\d+)?[smhd]?$", re.I)
_WIN_URI_PATH_RE, _WIN_DRIVE_RE = re.compile(r"^/[A-Za-z]:[\\/]"), re.compile(r"^[A-Za-z]:[\\/]")
_VAR_SCHEME_URL_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?://([^\s'\"`<>|;()/]+)")
_VAR_SCHEME_RE = re.compile(r"\$\{?[A-Za-z_][A-Za-z0-9_]*\}?://")
_ENV_HOME_RE = re.compile(r"^(?:\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%)([\\/])", re.I)
_STRIP_QUOTED_RE = re.compile(r"""'[^']*'|"(?:\\.|[^"\\])*"|\\.""")
_PATCH_DIFF_GIT_RE = re.compile(r"^diff\s+--git\s+a/(.+?)\s+b/(.+?)\s*$")
_DOMAIN_HOST_RE = re.compile(r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$", re.I)
_VAR_ASSIGN_RE = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=(.*)$")
_VAR_REF_RE = re.compile(r"\$(?:\{([A-Za-z_][A-Za-z0-9_]*)[^}]*\}|([A-Za-z_][A-Za-z0-9_]*))")
_RAW_SHELL_SPLIT_RE = re.compile(r"""(?:'[^']*'|"[^"]*"|[^\s;&|<>()])+""")
_OBF_SENTINEL_HOST = "__obfuscated_scheme_host__"
_PATCH_SINGLE_RES = (
    (re.compile(r"^\*\*\*\s+(?:(?:Update|Add|Delete)\s+File|Move\s+to):\s*(.+?)\s*$"), False),
    (re.compile(r"^(?:---|\+\+\+)\s+(.+?)(?:\t.*)?$"), True),
    (re.compile(r"^(?:rename|copy)\s+(?:from|to)\s+(.+?)\s*$"), False))
_PROTECTED_SUBSTR_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])(?:(?:~|\$\{?(?:HOME|USERPROFILE)\}?|%USERPROFILE%|[A-Za-z]:)[\\/])?"
    r"(?:\.git(?:[\\/][^\s'\"`<>|;(),]+)?|\.github[\\/]workflows(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.raildeck(?:[\\/][^\s'\"`<>|;(),]+)?|\.ssh(?:[\\/][^\s'\"`<>|;(),]+)?|\.aws(?:[\\/]"
    r"[^\s'\"`<>|;(),]+)?|\.gnupg(?:[\\/][^\s'\"`<>|;(),]+)?|\.kube(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"\.opencode(?:[\\/][^\s'\"`<>|;(),]+)?|\.gemini[\\/](?:config(?:[\\/][^\s'\"`<>|;(),]+)?|"
    r"settings\.json|antigravity[\\/](?:mcp_config|hooks)\.json)|\.claude[\\/]settings"
    r"[A-Za-z0-9_.-]*|\.codex[\\/](?:config\.toml|hooks\.json)|\.cursor[\\/](?:mcp|hooks)\.json|"
    r"\.config[\\/]gh(?:[\\/][^\s'\"`<>|;(),]+)?|\.docker[\\/]config\.json|\.mcp\.json|"
    r"\.claude\.json|\.netrc|\.npmrc|\.pypirc|\.env(?:\.[A-Za-z0-9_.-]+)?)"
    r"(?=$|[\s'\"`<>|;(),:\]}])", re.I,
)
_PROTECTED_GLOB_ANCHORS = (
    ".git/config", ".ssh/id_rsa", ".aws/credentials", ".env", ".env.local", ".git", ".ssh", ".aws",
    ".gnupg", ".kube", ".netrc", ".npmrc", ".pypirc", ".raildeck", ".claude", ".cursor", ".codex",
    ".gemini", ".opencode")
_NETWORK_CLIS = frozenset({
    "curl", "wget", "http", "xh", "nc", "ncat", "netcat", "ssh", "scp", "rsync", "ftp", "sftp",
    "telnet", "dig", "nslookup", "host"})
_COLON_REMOTE_CLIS, _CMD_WRAPPERS = frozenset({"scp", "rsync"}), frozenset({
    "sudo", "env", "timeout", "time", "command", "nohup", "nice", "exec", "stdbuf", "xargs"})
_WRAPPER_VAL_FLAGS: dict[str, frozenset[str]] = {
    "sudo": frozenset({"-u", "--user", "-g", "--group", "-h", "--host", "-p", "-C", "-D"}),
    "env": frozenset({"-u", "--unset", "-C", "--chdir", "-S", "--split-string"}),
    "timeout": frozenset({"-k", "--kill-after", "-s", "--signal"}), "exec": frozenset({"-a"}),
    "nice": frozenset({"-n", "--adjustment"}),
    "stdbuf": frozenset({"-i", "--input", "-o", "--output", "-e", "--error"}),
    "xargs": frozenset({"-I", "-L", "-n", "-P", "-s", "-d", "--delimiter", "-a", "-E"})}
_NET_VALUE_FLAGS = frozenset({
    "-d", "--data", "--data-raw", "--data-binary", "--data-urlencode", "--data-ascii", "-H",
    "--header", "-o", "--output", "-X", "--request", "-A", "--user-agent", "-e", "--referer",
    "-F", "--form", "-T", "--upload-file", "-u", "--user", "-b", "--cookie", "-c", "--cookie-jar",
    "-w", "--write-out", "-m", "--max-time", "--connect-timeout", "-E", "--cert", "--key",
    "--cacert", "-p", "-P", "-i", "-l", "-W"})
_INLINE_INTERP_RE = re.compile(
    r"(?:^|[;&|(\s])(?:[^\s;&|()]*[\\/])?(?:python(?:\d+(?:\.\d+)*)?|node(?:js)?|ruby|perl|php)\s+"
    r"(?:(?:-[A-Za-z0-9_-]+\s+)*(?:-[A-Za-z]*[ceEp]|--eval|--print)(?:\s|$|['\"])|[^\n;&|]*(?:<<|<<<))",
    re.I)
_INTERP_PRIMITIVES = (
    "chr(", "bytes.fromhex", "b64decode", "fromcharcode", "eval(", "exec(", "open(", "os.environ",
    "os.getenv", "process.env", "__import__", "readfilesync", "file.read", "io.read",
    "codecs.decode", "buffer.from", "atob(", "read_text(", "read_bytes(", "urllib.request",
    "http.client", "os.system(", "os.popen(", "io.fileio", "fileio(", "socket.", "import socket",
    "from socket", "os.open(", "subprocess.", "ctypes", "importlib", "getattr(", "linecache")
_OBF_RULES: tuple[tuple[re.Pattern[str], str], ...] = tuple((re.compile(p, f), m) for p, f, m in (
    (r"(?:(?:base64\s+(?:[^\n|;&]*\s)?(?:-[A-Za-z]*[dD]\b|--decode\b)|xxd\s+(?:[^\n|;&]*\s)?"
     r"-r\b|openssl\s+(?:enc|base64)\s+(?:[^\n|;&]*\s)?-d\b)[^\n;&]*\|\s*(?:(?:env|xargs)\s+)?"
     r"(?:[^\s|;&]*[\\/])?(?:(?:ba|z|da|k|a)?sh|fish|python(?:\d+(?:\.\d+)*)?|node(?:js)?|ruby|"
     r"perl|eval|source)\b|(?:\beval\b|\bsource\b|\b(?:ba|z|da)?sh\s+-[A-Za-z]*c\b)[^\n]*"
     r"base64\s+(?:[^\n]*\s)?(?:-[A-Za-z]*[dD]\b|--decode\b))", re.I,
     "Blocked decode-to-shell/interpreter execution pipe."),
    (_VAR_SCHEME_RE.pattern, 0, "Blocked variable-constructed URL scheme in shell command."),
    (r"(?:^|[;&|(\s])eval\s+[^\n;&|]*(?:\$|`|\\x|\\0)", 0, "Blocked dynamic shell eval."),
    (r"(?:\$\(|`)[^)`\n]*(?:base64\b|printf\b|\\x[0-9a-fA-F]{2}|\\[0-7]{3}|\brev\b|\bxxd\b|"
     r"\bpython(?:\d+(?:\.\d+)*)?\b|\bnode\b|\bruby\b|\bperl\b|\btr\b)", re.I,
     "Blocked obfuscated command substitution in shell command."),
    (r"\$'[^']*\\(?:x[0-9a-fA-F]{1,2}|[0-7]{1,3}|u[0-9a-fA-F]{4}|U[0-9a-fA-F]{8})", 0,
     "Blocked ANSI-C encoded escape sequence in shell command."),
    (r"(?:^|[;&|(\s])printf\s+(?:-[^\s]*\s+)*-v\s+[A-Za-z_][A-Za-z0-9_]*", 0,
     "Blocked printf -v dynamic variable construction in shell command."),
    (r"(?<!\|)\|&?\s*(?:(?:sudo|env|nohup|command|xargs)\s+(?:-[^\s]+\s+)*)?(?:[^\s|;&]*[\\/])?"
     r"(?:(?:ba|z|da|k|a)?sh|fish|python(?:\d+(?:\.\d+)*)?|node(?:js)?|ruby|perl|php)\b"
     r"(?:\s+(?:-[^\s]*\s*)*)?(?=$|[;&|)\n])", re.I, "Blocked piped shell/interpreter execution."),
    (r"(?:^|[;&|(`])\s*(?:(?:sudo|command|nohup|time)\s+(?:-[^\s]+\s+)*)?(?:[^\s;&|()]*[\\/])?"
     r"(?:printenv\b|env(?=\s*(?:$|[;&|)\n>`])))", 0, "Blocked environment dump command in shell."),
    (r"(?:^|[;&|(\s])(?:[^\s;&|()]*[\\/])?[gmna]?awk\b[^\n;&|]*(?:\bENVIRON\b|\bsystem\s*\(|"
     r'\bgetline\b|"[^"]{1,8}"\s*"[^"]{1,8}"|\\"[^"\\]{1,8}\\"\s*\\"[^"\\]{1,8}\\")', 0,
     "Blocked awk string-concatenation/probing expression."),
    (r"(?:^|[;&|(\s])(?:[^\s;&|()]*[\\/])?(?:rdk|raildeck|python(?:\d+(?:\.\d+)*)?\s+"
     r"(?:-[A-Za-z]+\s+)*-m\s+raildeck\.surfaces\.cli\.app)\s+(?:skill\s+(?:approve|reject)\b|"
     r"trust\b|principal\s+(?:register|deactivate)\b|setup\b)", re.I,
     "Blocked human-only Raildeck governance CLI invocation via shell."),
))


def _add(items: list[str], seen: set[str], value: str) -> None:
    if (s := value.strip()) and s not in seen:
        seen.add(s)
        items.append(s)


def _norm_cand(raw: str) -> str:
    return _ENV_HOME_RE.sub(r"~\1", raw.strip().rstrip(",;").lstrip("@"))


def _cmd_vals(arguments: Mapping[str, Any], is_exec: bool) -> list[str]:
    keys = (*_CMD_KEYS, *_EXEC_INPUT_KEYS) if is_exec else _CMD_KEYS
    return [v for k in keys if isinstance(v := arguments.get(k), str) and v.strip()]


def _decode_file_uri(raw: str) -> str | None:
    if not (cleaned := raw.strip().strip("'\"")).lower().startswith("file://"):
        return None
    from urllib.parse import unquote, urlparse
    p = urlparse(cleaned)
    path, net = unquote(p.path), unquote(p.netloc)
    if net and net.lower() != "localhost":
        path = f"{net}{path}" if net in {"~", ".", ".."} or net[0] == "." else f"//{net}{path}"
    return (path[1:] if _WIN_URI_PATH_RE.match(path) else path) or None


def _tokenize(cmd: str) -> list[str] | None:
    import shlex
    try:
        lex = shlex.shlex(cmd, posix=True, punctuation_chars=";&|<>()")
        lex.whitespace_split = True
        return list(lex)
    except ValueError:
        return None


def _match_protected_glob(raw_tok: str) -> tuple[str, bool] | None:
    if not any(c in _STRIP_QUOTED_RE.sub("", raw_tok) for c in "*?["):
        return None
    unq = _norm_cand(raw_tok.replace("'", "").replace('"', ""))
    if unq.startswith("-"):
        unq = unq.split("=" if "=" in unq else "@", 1)[1] if ("=" in unq or "@" in unq) else ""
    norm = unq.replace("\\", "/")
    has_home, parts = norm.startswith("~/"), [p for p in norm.split("/") if p]
    for idx, seg in enumerate(parts):
        if seg.startswith((".", "[.")):
            sub, sl = "/".join(parts[idx:]).lower(), seg.lower()
            sw, gw = any(c in sub for c in "*?["), any(c in sl for c in "*?[")
            if hit := next((a for a in _PROTECTED_GLOB_ANCHORS
                            if (sw and fnmatch.fnmatchcase(a, sub))
                            or ("/" not in a and gw and fnmatch.fnmatchcase(a, sl))), None):
                return (hit, has_home)
    return None


def _skip_wrappers(seg: list[str]) -> tuple[int, bool]:
    idx, used_xargs, active = 0, False, ""
    while idx < len(seg):
        tok, base = seg[idx], seg[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower()
        if _VAR_ASSIGN_RE.match(tok) or (active == "timeout" and _DURATION_RE.match(tok)):
            idx += 1
        elif base in _CMD_WRAPPERS:
            active, used_xargs, idx = base, used_xargs or base == "xargs", idx + 1
        elif active and tok.startswith("-"):
            idx += 2 if (tok in _WRAPPER_VAL_FLAGS.get(active, ()) and idx + 1 < len(seg)) else 1
        else:
            break
    return (idx, used_xargs)


def _curl_config_arg(seg: list[str], pos: int) -> tuple[bool, str | None, int]:
    tok, nxt = seg[pos], (seg[pos + 1] if pos + 1 < len(seg) else None)
    if tok in {"-K", "--config"}:
        return (True, nxt, 2 if nxt is not None else 1)
    if tok.startswith("--config="):
        return (True, tok.split("=", 1)[1], 1)
    if tok.startswith("-") and not tok.startswith("--") and "K" in tok[1:]:
        rest = tok[tok.index("K") + 1 :]
        return (True, rest, 1) if rest else (True, nxt, 2 if nxt is not None else 1)
    return (False, None, 0)


def _extract_token_paths(tokens: list[str], paths: list[str], seen: set[str]) -> None:
    for seg in (list(g) for k, g in groupby(tokens, key=lambda t: t not in _SHELL_SEPS) if k):
        idx, _ = _skip_wrappers(seg)
        pos = idx + 1
        while (idx < len(seg) and seg[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() == "curl"
               and pos < len(seg)):
            m, cfg, step = _curl_config_arg(seg, pos)
            if m and cfg and cfg != "-":
                _add(paths, seen, _norm_cand(cfg))
            pos += step if m else 1
    after_redir = False
    for tok in tokens:
        if tok in _SHELL_OPS:
            after_redir = tok in _REDIR_OPS
            continue
        raws = (([tok.split("=" if "=" in tok else "@", 1)[1]] if "=" in tok or "@" in tok else [])
                if tok.startswith("-") else ([tok.split("=", 1)[1], tok]
                if any(c in tok.split("=", 1)[0] for c in "/\\") else [tok.split("=", 1)[1]])
                if ("=" in tok and not after_redir) else [tok])
        for c in (_norm_cand(r) for r in raws):
            if c and c not in {".", "..", "/dev/null"} and not (
                _SCHEME_URL_RE.match(c) or c.lower().startswith("file://")
            ) and (c[0] not in ";&|<>()" if after_redir else (
                c.startswith(("~", "/", "./", "../")) or bool(_WIN_DRIVE_RE.match(c))
                or "/" in c or "\\" in c or (c.startswith(".") and len(c) > 1)
            )):
                _add(paths, seen, c)
        after_redir = False


def _extract_shell_paths(cmd: str, paths: list[str], seen: set[str]) -> None:
    for c in (
        *(d for m in _FILE_URI_RE.finditer(cmd) if (d := _decode_file_uri(m.group(0)))),
        *(_norm_cand(m.group(0)) for m in _PROTECTED_SUBSTR_RE.finditer(cmd)),
        *(f"~/{g[0]}" if g[1] else g[0]
          for t in _RAW_SHELL_SPLIT_RE.findall(cmd) if (g := _match_protected_glob(t))),
    ):
        _add(paths, seen, c)
    if (tokens := _tokenize(cmd)) is None:
        for m in _PROTECTED_SUBSTR_RE.finditer(re.sub(r"['\"]", "", cmd)):
            _add(paths, seen, _norm_cand(m.group(0)))
    else:
        _extract_token_paths(tokens, paths, seen)


def _extract_patch_paths(patch_text: str, paths: list[str], seen: set[str]) -> None:
    for line in patch_text.splitlines():
        if git_m := _PATCH_DIFF_GIT_RE.match(line):
            for c in (g.strip().strip("\"'") for g in (git_m.group(1), git_m.group(2))):
                if c and c != "/dev/null":
                    _add(paths, seen, c)
            continue
        for pat, strip_ab in _PATCH_SINGLE_RES:
            if not (m := pat.match(line)):
                continue
            c = m.group(1).strip().strip("\"'")
            c = c[2:] if strip_ab and c.startswith(("a/", "b/")) else c
            if c and c != "/dev/null":
                _add(paths, seen, c)
            break


def extract_target_paths(arguments: Mapping[str, Any], *, is_exec: bool = False) -> tuple[str, ...]:
    """Extract target file/directory paths from path/URL keys, shell commands, and patch diffs."""
    paths, seen = list[str](), set[str]()
    for val in (arguments.get(k) for k in (*_PATH_SCALAR_KEYS, *_PATH_LIST_KEYS)):
        for s in ([val] if isinstance(val, str) else val if isinstance(val, list) else ()):
            if isinstance(s, str):
                _add(paths, seen, _decode_file_uri(s) or s)
    for d in (_decode_file_uri(v) for k in _URL_KEYS if isinstance(v := arguments.get(k), str)):
        if d:
            _add(paths, seen, d)
    for v in _cmd_vals(arguments, is_exec):
        _extract_shell_paths(v, paths, seen)
    for v in (x for k in _PATCH_KEYS if isinstance(x := arguments.get(k), str) and x.strip()):
        _extract_patch_paths(v, paths, seen)
    return tuple(paths)


def _parse_schemeless_host(token: str, *, require_colon: bool = False) -> str | None:
    from urllib.parse import urlparse
    def _valid(h: str) -> bool:
        if not (s := h.strip().lower().rstrip(".")) or s == "localhost" or _DOMAIN_HOST_RE.match(s):
            return bool(s)
        import ipaddress
        try:
            ipaddress.ip_address(s)
        except ValueError:
            return False
        return True
    cand = token.strip().strip("'\"")
    if not cand or cand.startswith(("/", "./", "../", "~")) or _WIN_DRIVE_RE.match(cand):
        return None
    cand = cand[1:] if cand.startswith("@") else cand
    if _SCHEME_URL_RE.match(cand):
        return urlparse(cand).hostname
    if require_colon and ":" not in cand:
        return None
    cand = cand.split(":", 1)[0] if require_colon else cand
    cand = cand.split("@", 1)[1] if ("@" in cand and "/" not in cand.split("@", 1)[0]) else cand
    if _valid(cand):
        return cand.lower().rstrip(".")
    try:
        return h if (h := urlparse(f"http://{cand}").hostname) and _valid(h) else None
    except ValueError:
        return None


def _scan_network_segment(seg: list[str], hosts: list[str], seen: set[str]) -> None:
    idx, used_xargs = _skip_wrappers(seg)
    cmd = seg[idx].rsplit("/", 1)[-1].rsplit("\\", 1)[-1].lower() if idx < len(seg) else ""
    if cmd not in _NETWORK_CLIS:
        return
    req_colon, before_len, pos = cmd in _COLON_REMOTE_CLIS, len(hosts), idx + 1
    while pos < len(seg):
        tok = seg[pos]
        is_cfg, _, step = _curl_config_arg(seg, pos) if cmd == "curl" else (False, None, 0)
        if is_cfg:
            _add(hosts, seen, _OBF_SENTINEL_HOST)
            pos += step
        elif tok in _REDIR_OPS or tok in _NET_VALUE_FLAGS:
            pos += 2
        else:
            raw = (tok.split("=", 1)[1] if tok.startswith(("--url=", "--proxy="))
                   else ("" if tok.startswith("-") else tok))
            if raw and (host := _parse_schemeless_host(raw, require_colon=req_colon)):
                _add(hosts, seen, host)
            pos += 1
    if used_xargs and len(hosts) == before_len:
        _add(hosts, seen, _OBF_SENTINEL_HOST)


def extract_target_hosts(arguments: Mapping[str, Any], *, is_exec: bool = False) -> tuple[str, ...]:
    """Extract target hostnames from URL/host args, shell URLs, and schemeless network CLIs."""
    hosts, seen = list[str](), set[str]()
    for host_v in (x for k in _HOST_KEYS if isinstance(x := arguments.get(k), str)):
        _add(hosts, seen, host_v)
    urls = [u.strip() for k in _URL_KEYS if isinstance(u := arguments.get(k), str)
            and not u.strip().lower().startswith("file://")]
    cmds = _cmd_vals(arguments, is_exec)
    if urls or any(_SCHEME_URL_RE.search(v) for v in cmds):
        from urllib.parse import urlparse
        for u in (*urls, *(m.group(0) for v in cmds for m in _SCHEME_URL_RE.finditer(v))):
            if h := urlparse(u).hostname:
                _add(hosts, seen, h)
    for val in cmds:
        for m in _VAR_SCHEME_URL_RE.finditer(val):
            _add(hosts, seen, _parse_schemeless_host(m.group(1)) or _OBF_SENTINEL_HOST)
        toks = _tokenize(val) or re.sub(r"['\"]", "", val).split()
        for seg in (list(g) for k, g in groupby(toks, key=lambda t: t not in _SHELL_SEPS) if k):
            _scan_network_segment(seg, hosts, seen)
    return tuple(hosts)


def _has_var_constructed_exec(cmd: str) -> bool:
    assigned: set[str] = set()
    for tok in (t for seg in re.split(r"[;\n|&()]+", cmd) for t in seg.split()):
        if tok in {"export", "local", "declare", "readonly", "typeset"}:
            continue
        if m := _VAR_ASSIGN_RE.match(tok):
            if any(v in assigned and v != m.group(1)
                   for pair in _VAR_REF_RE.findall(m.group(2)) for v in pair):
                return True
            assigned.add(m.group(1))
        elif (assigned and not (len(tok) >= 2 and tok[0] == "'" and tok[-1] == "'")
              and ({r.group(1) or r.group(2) for r in _VAR_REF_RE.finditer(tok)} & assigned)):
            return True
    return False


def detect_shell_obfuscation(arguments: Mapping[str, Any], *, is_exec: bool = False) -> str | None:
    """Return a deny reason if any shell command argument uses obfuscation/evasion, else None."""
    for val in _cmd_vals(arguments, is_exec):
        if _INLINE_INTERP_RE.search(val) and (
            prim := next((p for p in _INTERP_PRIMITIVES if p in val.lower()), None)
        ):
            return f"Blocked inline interpreter obfuscation/probing primitive '{prim}'."
        if msg := next((m for pat, m in _OBF_RULES if pat.search(val)), None):
            return msg
        if hit := next((g for t in _RAW_SHELL_SPLIT_RE.findall(val)
                        if (g := _match_protected_glob(t))), None):
            return f"Blocked protected-path glob wildcard matching '{hit[0]}'."
        if _has_var_constructed_exec(val):
            return "Blocked variable-constructed command/path expansion in shell command."
    return None
