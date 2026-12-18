"""Pure-stdlib Layer 1 path/host containment and lattice meet for Rule R8 ceilings."""

from __future__ import annotations

import os
import posixpath
import re
import unicodedata

_WIN_DRIVE_RE = re.compile(r"^([A-Za-z]):(?:/|$)")
_EXTRA_INVISIBLE: frozenset[str] = frozenset({"\u034f", "\u180e"})


def _nfkc_strip_cf(text: str) -> str:
    cleaned = "".join(
        ch for ch in text if unicodedata.category(ch) != "Cf" and ch not in _EXTRA_INVISIBLE
    )
    return "".join(
        ch
        for ch in unicodedata.normalize("NFKC", cleaned)
        if unicodedata.category(ch) != "Cf" and ch not in _EXTRA_INVISIBLE
    )


def _fold_nfkc(text: str) -> str:
    return _nfkc_strip_cf(_nfkc_strip_cf(text).casefold())


def _is_win_drive(path_str: str) -> bool:
    return bool(_WIN_DRIVE_RE.match(path_str))


def _norm_lexical(raw: str) -> str:
    slashed = raw.replace("\\", "/")
    drive = _WIN_DRIVE_RE.match(slashed)
    if drive:
        rest = posixpath.normpath(slashed[2:] or "/")
        if not rest.startswith("/"):
            rest = f"/{rest}"
        return f"{drive.group(1).lower()}:{rest}"
    return posixpath.normpath(slashed)


def is_safe_workspace_relpath(raw: str) -> bool:
    """Return True iff `raw` is a non-empty relative path that never escapes workspace root."""
    if not raw or "\x00" in raw:
        return False
    for variant in (raw, _fold_nfkc(raw)):
        slashed = variant.replace("\\", "/")
        if not slashed or slashed.startswith(("/", "~")) or _is_win_drive(slashed):
            return False
        norm = posixpath.normpath(slashed)
        if norm == ".." or norm.startswith("../") or norm.startswith("/"):
            return False
    return True


def _resolve_abs(raw: str) -> str:
    expanded = os.path.expanduser(raw.replace("\\", "/")).replace("\\", "/")
    lex = _norm_lexical(expanded)
    if _is_win_drive(lex) and os.name != "nt":
        return lex
    resolved = os.path.realpath(lex).replace("\\", "/")
    drive = _WIN_DRIVE_RE.match(resolved)
    return f"{drive.group(1).lower()}:{resolved[2:]}" if drive else resolved


def _resolve_under_ws(raw: str, ws_real: str) -> str:
    expanded = os.path.expanduser(raw.replace("\\", "/")).replace("\\", "/")
    lex = _norm_lexical(expanded)
    if not (lex.startswith("/") or _is_win_drive(lex)):
        lex = _norm_lexical(f"{ws_real.rstrip('/')}/{lex}")
    return _resolve_abs(lex)


def _is_same_or_child(candidate: str, root: str) -> bool:
    cand = candidate.rstrip("/") or "/"
    base = root.rstrip("/") or "/"
    if os.name == "nt" or _is_win_drive(cand) or _is_win_drive(base):
        cand, base = cand.lower(), base.lower()
    if base == "/":
        return cand.startswith("/")
    return cand == base or cand.startswith(f"{base}/")


def _split_tilde(slashed: str) -> tuple[str, str] | None:
    if not slashed.startswith("~"):
        return None
    head, _, rest = slashed.partition("/")
    norm_rest = posixpath.normpath(rest) if rest else "."
    if norm_rest == ".." or norm_rest.startswith("../"):
        return ("", "")
    return (head, "" if norm_rest == "." else norm_rest)


def _tilde_matches_root(cand_tilde: tuple[str, str], root: str) -> bool:
    if not cand_tilde[0]:
        return False
    root_tilde = _split_tilde(root.replace("\\", "/"))
    if root_tilde is None or root_tilde[0] != cand_tilde[0]:
        return False
    if not root_tilde[1]:
        return True
    return _is_same_or_child(cand_tilde[1], root_tilde[1])


def _lexical_variant_within_roots(variant: str, roots: tuple[str, ...]) -> bool:
    slashed = variant.replace("\\", "/")
    cand_tilde = _split_tilde(slashed)
    if cand_tilde is not None:
        return any(_tilde_matches_root(cand_tilde, r) for r in roots)
    cand = _norm_lexical(slashed)
    if cand == ".." or cand.startswith("../"):
        return False
    cand_abs, cand_win = cand.startswith("/"), _is_win_drive(cand)
    for root in roots:
        if root.replace("\\", "/").startswith("~"):
            continue
        norm_r = _norm_lexical(root)
        if (
            cand_abs == norm_r.startswith("/")
            and cand_win == _is_win_drive(norm_r)
            and _is_same_or_child(cand, norm_r)
        ):
            return True
    return False


def _lexical_within_roots(raw_path: str, roots: tuple[str, ...]) -> bool:
    if raw_path in roots:
        return True
    variants = (raw_path, _nfkc_strip_cf(raw_path))
    return all(_lexical_variant_within_roots(v, roots) for v in variants)


def path_within_roots(
    raw_path: str, roots: tuple[str, ...], workspace_root: str | None = None
) -> bool:
    """Return True iff `raw_path` stays within `roots` (empty `roots` = workspace root only)."""
    if not raw_path or "\x00" in raw_path:
        return False
    if workspace_root is None:
        return is_safe_workspace_relpath(raw_path) if not roots else _lexical_within_roots(
            raw_path, roots
        )
    try:
        ws_real = _resolve_abs(workspace_root)
        eff_roots = tuple(_resolve_under_ws(r, ws_real) for r in (roots if roots else (ws_real,)))
        for variant in (raw_path, _nfkc_strip_cf(raw_path)):
            cand = _resolve_under_ws(variant, ws_real)
            if not any(_is_same_or_child(cand, r) for r in eff_roots):
                return False
    except (OSError, ValueError):
        return False
    return True


def paths_fit_within(
    child_paths: tuple[str, ...],
    parent_paths: tuple[str, ...],
    workspace_root: str | None = None,
) -> bool:
    """Return True iff `child_paths` never widens `parent_paths` under unified empty-scope R8."""
    if not parent_paths:
        return not child_paths or all(
            path_within_roots(p, (), workspace_root) for p in child_paths
        )
    if not child_paths:
        return workspace_root is not None and path_within_roots(
            workspace_root, parent_paths, workspace_root
        )
    return all(path_within_roots(p, parent_paths, workspace_root) for p in child_paths)


def _valid_host_pattern(host: str) -> bool:
    probe = host[2:] if host.startswith("*.") else host
    return bool(probe) and "*" not in probe and not probe.startswith(".") and ".." not in probe


def host_fits_within(child_host: str, parent_host: str) -> bool:
    """Return True iff `child_host` is equal to or a strict subdomain of `parent_host`."""
    ch = _fold_nfkc(child_host).strip().rstrip(".")
    ph = _fold_nfkc(parent_host).strip().rstrip(".")
    if not _valid_host_pattern(ch) or not _valid_host_pattern(ph):
        return False
    if ch == ph:
        return True
    if ph.startswith("*."):
        suffix = ph[1:]
        probe = ch[2:] if ch.startswith("*.") else ch
        return probe.endswith(suffix) and len(probe) > len(suffix)
    return False


def hosts_fit_within(child_hosts: tuple[str, ...], parent_hosts: tuple[str, ...]) -> bool:
    """Return True iff `child_hosts` fits within `parent_hosts` (empty = no hosts allowed)."""
    if not child_hosts:
        return True
    if not parent_hosts:
        return False
    return all(any(host_fits_within(ch, ph) for ph in parent_hosts) for ch in child_hosts)


def meet_allowed_paths(
    left: tuple[str, ...], right: tuple[str, ...]
) -> tuple[tuple[str, ...], bool]:
    """Intersect path scopes without widening empty workspace-only scope; flag disjoint sets."""
    if not left and not right:
        return ((), False)
    if not left:
        kept_r = tuple(p for p in right if is_safe_workspace_relpath(p))
        return (kept_r, not kept_r)
    if not right:
        kept_l = tuple(p for p in left if is_safe_workspace_relpath(p))
        return (kept_l, not kept_l)
    kept = [p for p in left if path_within_roots(p, right, None)]
    kept.extend(p for p in right if p not in kept and path_within_roots(p, left, None))
    if kept:
        return (tuple(dict.fromkeys(kept)), False)
    return (left, True)


def meet_allowed_hosts(left: tuple[str, ...], right: tuple[str, ...]) -> tuple[str, ...]:
    """Intersect host scopes without widening empty (no-hosts) scope."""
    if not left or not right:
        return ()
    kept = [h for h in left if any(host_fits_within(h, r) for r in right)]
    kept.extend(h for h in right if h not in kept and any(host_fits_within(h, lv) for lv in left))
    return tuple(dict.fromkeys(kept))
