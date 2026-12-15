"""User-home trust boundary (`~/.raildeck/`), autonomy precedence, and signed approvals (L3)."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import stat
from collections.abc import Mapping
from contextlib import closing, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from raildeck.contracts._canonical import canonical_json_bytes, utc_now
from raildeck.contracts._enums import AutonomyLevel
from raildeck.governance.paths import normalize_path

if TYPE_CHECKING:
    from raildeck.kernel.ed25519 import Ed25519KeyPair

TRUST_SCHEMA_VERSION = 1
APPROVAL_SIG_DOMAIN = b"raildeck.approval.v1\x00"
_APPROVAL_BUSY_MS = 250
_CONFIG_AUTONOMY_KEYS: tuple[str, ...] = ("autonomy", "autonomy_profile", "autonomy_level")
_AUTONOMY_RANK: dict[AutonomyLevel, int] = {
    AutonomyLevel.READ_ONLY_RECON: 0,
    AutonomyLevel.SUPERVISED_WRITES: 1,
    AutonomyLevel.AUTO_PILOT: 2,
}
_APPROVAL_SIG_FIELDS: tuple[str, ...] = (
    "approval_id", "run_id", "gate_id", "principal_id", "role",
    "artifact_digest", "decision", "workspace_root", "created_at", "expires_at",
)


class TrustedWorkspaceEntry(NamedTuple):
    """Operator-granted workspace trust record stored in `~/.raildeck/trusted_workspaces.json`."""

    workspace: str
    autonomy: AutonomyLevel
    allow_repo_config: bool = False
    trusted_at: str = ""
    trusted_by: str = "operator"
    note: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "autonomy": self.autonomy.value, "allow_repo_config": self.allow_repo_config,
            "trusted_at": self.trusted_at, "trusted_by": self.trusted_by, "note": self.note,
        }


class AutonomyResolution(NamedTuple):
    """Effective autonomy decision plus audit provenance for `rdk trust status` and hooks."""

    level: AutonomyLevel
    source: str
    trusted_entry: TrustedWorkspaceEntry | None = None
    ignored_repo_config: AutonomyLevel | None = None


def _reject_symlink_or_foreign_owner_fast(path: Path) -> None:
    if os.path.islink(path):
        raise PermissionError(f"Refusing symlinked trust path: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PermissionError(f"Refusing symlinked trust path: {path}")
    if os.name != "posix":
        return
    if st.st_uid != os.geteuid():
        raise PermissionError(f"Refusing foreign-owned trust path {path} (uid={st.st_uid})")
    is_reg, is_dir = stat.S_ISREG(st.st_mode), stat.S_ISDIR(st.st_mode)
    if is_reg and path.name == "operator.json" and path.parent.name == "keys":
        if st.st_mode & 0o077:
            raise PermissionError(
                f"Refusing overly permissive operator key {path} "
                f"(mode={stat.S_IMODE(st.st_mode):04o})"
            )
    elif (is_reg or is_dir) and (st.st_mode & 0o022):
        raise PermissionError(
            f"Refusing group/world-writable trust path {path} "
            f"(mode={stat.S_IMODE(st.st_mode):04o})"
        )


def _check_home_chain(home: Path, target: Path) -> None:
    _reject_symlink_or_foreign_owner_fast(home)
    try:
        rel_parts = target.relative_to(home).parts
    except ValueError:
        _reject_symlink_or_foreign_owner_fast(target)
        return
    cursor = home
    for part in rel_parts:
        cursor = cursor / part
        _reject_symlink_or_foreign_owner_fast(cursor)


def resolve_raildeck_home() -> Path:
    """Resolve `~/.raildeck/` or `RDK_HOME` while rejecting a symlinked root leaf."""
    env_home = os.environ.get("RDK_HOME", "").strip()
    raw = Path(env_home).expanduser() if env_home else (Path.home() / ".raildeck")
    _reject_symlink_or_foreign_owner_fast(raw)
    return raw.resolve() if env_home else raw


def trusted_workspaces_path(home: Path | None = None) -> Path:
    return (resolve_raildeck_home() if home is None else home) / "trusted_workspaces.json"


def operator_key_path(home: Path | None = None) -> Path:
    return (resolve_raildeck_home() if home is None else home) / "keys" / "operator.json"


def _ensure_private_dir_fast(path: Path) -> None:
    _reject_symlink_or_foreign_owner_fast(path)
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    _reject_symlink_or_foreign_owner_fast(path)
    if os.name == "posix":
        os.chmod(path, 0o700)


def _atomic_write_json_fast(home: Path, target: Path, payload: Mapping[str, Any]) -> None:
    _ensure_private_dir_fast(home)
    if target.parent != home:
        _ensure_private_dir_fast(target.parent)
    _check_home_chain(home, target)
    raw = (json.dumps(payload, indent=2, sort_keys=True, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = target.parent / f".{target.name}.{os.getpid()}.{os.urandom(6).hex()}.tmp"
    fd = os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if os.name == "posix":
            os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, target)
        if os.name == "posix":
            os.chmod(target, 0o600)
    except BaseException:
        with suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def _read_checked_json_dict(home: Path, target: Path) -> dict[str, Any] | None:
    _check_home_chain(home, target)
    if not target.is_file():
        return None
    loaded = json.loads(target.read_text(encoding="utf-8"))
    return loaded if isinstance(loaded, dict) else None


def _parse_entry(canonical_ws: str, raw: object) -> TrustedWorkspaceEntry | None:
    if not isinstance(raw, dict):
        return None
    raw_autonomy, allow_repo = raw.get("autonomy"), raw.get("allow_repo_config", False)
    if not isinstance(raw_autonomy, str) or not isinstance(allow_repo, bool):
        return None
    try:
        autonomy = AutonomyLevel(raw_autonomy.strip().lower())
    except ValueError:
        return None
    return TrustedWorkspaceEntry(
        workspace=canonical_ws, autonomy=autonomy, allow_repo_config=allow_repo,
        trusted_at=str(raw.get("trusted_at", "")),
        trusted_by=str(raw.get("trusted_by", "operator")), note=str(raw.get("note", "")),
    )


def _load_trust_registry_raw(home: Path) -> dict[str, dict[str, Any]] | None:
    path = trusted_workspaces_path(home)
    try:
        _check_home_chain(home, path)
        if not path.is_file():
            return {}
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, PermissionError, ValueError):
        return None
    if not isinstance(data, dict) or data.get("schema_version") != TRUST_SCHEMA_VERSION:
        return None
    workspaces = data.get("workspaces")
    if not isinstance(workspaces, dict):
        return None
    return {str(k): v for k, v in workspaces.items() if isinstance(v, dict)}


def _write_trust_registry(home: Path, workspaces: Mapping[str, dict[str, Any]]) -> None:
    payload = {"schema_version": TRUST_SCHEMA_VERSION, "workspaces": dict(workspaces)}
    _atomic_write_json_fast(home, trusted_workspaces_path(home), payload)


def get_trusted_workspace(
    workspace_root: Path | str, *, home: Path | None = None
) -> TrustedWorkspaceEntry | None:
    """Return the trusted workspace entry for `workspace_root`, or None (fail-closed)."""
    try:
        root = resolve_raildeck_home() if home is None else home
        canonical_ws = normalize_path(str(workspace_root))
    except (OSError, PermissionError, ValueError):
        return None
    registry = _load_trust_registry_raw(root)
    return None if registry is None else _parse_entry(canonical_ws, registry.get(canonical_ws))


def list_trusted_workspaces(*, home: Path | None = None) -> list[TrustedWorkspaceEntry]:
    """Return all valid trusted workspace entries sorted by canonical path (fail-closed)."""
    try:
        root = resolve_raildeck_home() if home is None else home
    except (OSError, PermissionError, ValueError):
        return []
    registry = _load_trust_registry_raw(root)
    return (
        []
        if registry is None
        else [e for k in sorted(registry) if (e := _parse_entry(k, registry[k])) is not None]
    )


def trust_workspace(
    workspace_root: Path | str,
    *,
    autonomy: AutonomyLevel = AutonomyLevel.SUPERVISED_WRITES,
    allow_repo_config: bool = False,
    note: str = "",
) -> TrustedWorkspaceEntry:
    """Grant operator trust to `workspace_root` atomically and ensure operator key exists."""
    home = resolve_raildeck_home()
    canonical_ws = normalize_path(str(workspace_root))
    if not os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip():
        ensure_operator_key()
    _check_home_chain(home, trusted_workspaces_path(home))
    existing = _load_trust_registry_raw(home)
    workspaces: dict[str, dict[str, Any]] = {} if existing is None else dict(existing)
    entry = TrustedWorkspaceEntry(
        workspace=canonical_ws, autonomy=autonomy, allow_repo_config=bool(allow_repo_config),
        trusted_at=utc_now().strftime("%Y-%m-%dT%H:%M:%SZ"), trusted_by="operator", note=note,
    )
    workspaces[canonical_ws] = entry.to_dict()
    _write_trust_registry(home, workspaces)
    return entry


def revoke_workspace(workspace_root: Path | str) -> bool:
    """Revoke operator trust for `workspace_root`; returns True iff an entry was removed."""
    home = resolve_raildeck_home()
    canonical_ws = normalize_path(str(workspace_root))
    path = trusted_workspaces_path(home)
    _check_home_chain(home, path)
    existing = _load_trust_registry_raw(home) if path.is_file() else None
    if existing is None or canonical_ws not in existing:
        return False
    _write_trust_registry(home, {k: v for k, v in existing.items() if k != canonical_ws})
    return True


def read_yaml_autonomy(cfg_path: Path) -> AutonomyLevel | None:
    """Read top-level autonomy setting from a YAML file (fail-closed on symlinks/errors)."""
    if cfg_path.parent.is_symlink() or cfg_path.is_symlink() or not cfg_path.is_file():
        return None
    try:
        lines = cfg_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return None
    found: dict[str, str] = {}
    for line in lines:
        if not line or line[0].isspace() or line.startswith(("#", "-")) or ":" not in line:
            continue
        key, raw_val = line.split(":", maxsplit=1)
        if val := raw_val.split("#", maxsplit=1)[0].strip().strip("'\""):
            found[key.strip()] = val
    for key in _CONFIG_AUTONOMY_KEYS:
        if key in found:
            with suppress(ValueError):
                return AutonomyLevel(found[key].lower())
    return None


def _read_home_config_autonomy() -> AutonomyLevel | None:
    try:
        home = resolve_raildeck_home()
        cfg = home / "config.yaml"
        _check_home_chain(home, cfg)
        return read_yaml_autonomy(cfg)
    except (OSError, PermissionError, ValueError):
        return None


def resolve_effective_autonomy(workspace_root: Path | str | None = None) -> AutonomyResolution:
    """Resolve effective autonomy enforcing the zero-untrusted-escalation precedence contract."""
    repo_cfg = (
        read_yaml_autonomy(Path(workspace_root) / ".raildeck" / "config.yaml")
        if workspace_root is not None
        else None
    )
    trusted = get_trusted_workspace(workspace_root) if workspace_root is not None else None
    raw_env = os.environ.get("RDK_AUTONOMY_LEVEL")
    if raw_env is not None and raw_env.strip():
        env_level = AutonomyLevel(raw_env.strip().lower())
        if trusted is not None and _AUTONOMY_RANK[env_level] > _AUTONOMY_RANK[trusted.autonomy]:
            return AutonomyResolution(trusted.autonomy, "env_clamped", trusted, repo_cfg)
        return AutonomyResolution(
            env_level, "env", trusted,
            repo_cfg if trusted is None else None,
        )
    if trusted is not None:
        if trusted.allow_repo_config and repo_cfg is not None:
            if _AUTONOMY_RANK[repo_cfg] <= _AUTONOMY_RANK[trusted.autonomy]:
                return AutonomyResolution(repo_cfg, "repo_config_clamped", trusted, None)
            return AutonomyResolution(trusted.autonomy, "repo_config_clamped", trusted, repo_cfg)
        return AutonomyResolution(trusted.autonomy, "trusted_workspace", trusted, repo_cfg)
    home_cfg = _read_home_config_autonomy()
    if home_cfg is not None:
        return AutonomyResolution(home_cfg, "user_home_config", None, repo_cfg)
    return AutonomyResolution(AutonomyLevel.SUPERVISED_WRITES, "default", None, repo_cfg)


def ensure_operator_key() -> Ed25519KeyPair:
    """Load or lazily generate the operator Ed25519 keypair in `~/.raildeck/keys/operator.json`."""
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    home = resolve_raildeck_home()
    key_path = operator_key_path(home)
    loaded = _read_checked_json_dict(home, key_path)
    if loaded is not None:
        seed_hex = loaded.get("seed_hex")
        if loaded.get("alg") != "ed25519" or not isinstance(seed_hex, str):
            raise ValueError("Invalid operator Ed25519 key format")
        kp = Ed25519KeyPair.from_seed(bytes.fromhex(seed_hex))
        declared = loaded.get("public_key_hex")
        if isinstance(declared, str) and not hmac.compare_digest(
            declared.lower(), kp.public_key_hex
        ):
            raise ValueError("Operator key public_key_hex does not match derived seed")
        return kp
    if key_path.exists():
        raise ValueError("Invalid operator Ed25519 key file")
    kp = Ed25519KeyPair.generate()
    _atomic_write_json_fast(
        home, key_path,
        {
            "alg": "ed25519", "key_id": kp.key_id,
            "public_key_hex": kp.public_key_hex, "seed_hex": kp._seed.hex(),  # noqa: SLF001
        },
    )
    return kp


def _invoke_external_signer(signer_cmd: str, payload: bytes) -> tuple[str, str]:
    import base64
    import shlex
    import subprocess

    argv = shlex.split(signer_cmd, posix=os.name != "nt")
    if not argv:
        raise ValueError("RDK_OPERATOR_SIGNER_CMD is empty")
    proc = subprocess.run(
        argv,
        input=base64.b64encode(payload),
        capture_output=True,
        check=False,
        timeout=15,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"External operator signer failed (rc={proc.returncode})")
    parsed = json.loads(proc.stdout.decode("utf-8"))
    kid, sig = parsed.get("key_id"), parsed.get("sig_hex")
    if not isinstance(kid, str) or not isinstance(sig, str) or not kid or not sig:
        raise ValueError("External operator signer returned invalid JSON payload")
    pub_hex = parsed.get("public_key_hex")
    if isinstance(pub_hex, str) and len(pub_hex) == 64:
        home = resolve_raildeck_home()
        pub_path = home / "keys" / "operator.pub.json"
        if not pub_path.exists():
            _atomic_write_json_fast(
                home, pub_path, {"alg": "ed25519", "key_id": kid, "public_key_hex": pub_hex.lower()}
            )
    return kid, sig


def load_operator_public_key() -> tuple[str, str] | None:
    """Pure-stdlib read of `(key_id, public_key_hex)` from operator pub/key file under RDK_HOME."""
    try:
        home = resolve_raildeck_home()
        pub_only = home / "keys" / "operator.pub.json"
        loaded = _read_checked_json_dict(home, pub_only)
        if loaded is None:
            loaded = _read_checked_json_dict(home, operator_key_path(home))
        if loaded is None or loaded.get("alg") != "ed25519":
            return None
        pub_hex, key_id = loaded.get("public_key_hex"), loaded.get("key_id")
        if not isinstance(pub_hex, str) or not isinstance(key_id, str):
            return None
        pub_bytes = bytes.fromhex(pub_hex)
    except (OSError, PermissionError, ValueError):
        return None
    expected_id = f"ed25519:{hashlib.sha256(pub_bytes).hexdigest()[:16]}"
    if len(pub_bytes) != 32 or not hmac.compare_digest(key_id, expected_id):
        return None
    return key_id, pub_hex.lower()


def canonical_approval_signing_bytes(record: Mapping[str, str]) -> bytes:
    """Build domain-separated canonical bytes binding approval to exact workspace & digest."""
    return APPROVAL_SIG_DOMAIN + canonical_json_bytes({k: record[k] for k in _APPROVAL_SIG_FIELDS})


def sign_approval_record(
    record: Mapping[str, str], *, operator_key: Ed25519KeyPair | None = None
) -> tuple[str, str]:
    """Sign a canonical approval record and return `(operator_key_id, operator_sig_hex)`."""
    signing_bytes = canonical_approval_signing_bytes(record)
    if operator_key is None and (ext_cmd := os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip()):
        return _invoke_external_signer(ext_cmd, signing_bytes)
    kp = ensure_operator_key() if operator_key is None else operator_key
    return kp.key_id, kp.sign(signing_bytes).hex()


_WS_SKILL_SIG_DOMAIN = b"raildeck.ws_skill.sig.v1\n"


def canonical_ws_skill_signing_bytes(
    skill_id: str, sha256: str, workspace_root: Path | str, approved_by: str
) -> bytes:
    """Build domain-separated canonical bytes binding workspace skill approval to workspace."""
    return _WS_SKILL_SIG_DOMAIN + canonical_json_bytes({
        "skill_id": skill_id,
        "sha256": sha256,
        "workspace_root": normalize_path(str(workspace_root)),
        "approved_by": approved_by,
    })


def sign_workspace_skill_approval(
    skill_id: str,
    sha256: str,
    workspace_root: Path | str,
    approved_by: str,
) -> tuple[str, str]:
    """Sign an approved workspace skill binding `(skill_id, sha256, workspace, approver)`."""
    signing_bytes = canonical_ws_skill_signing_bytes(skill_id, sha256, workspace_root, approved_by)
    if ext_cmd := os.environ.get("RDK_OPERATOR_SIGNER_CMD", "").strip():
        return _invoke_external_signer(ext_cmd, signing_bytes)
    kp = ensure_operator_key()
    return kp.key_id, kp.sign(signing_bytes).hex()


def verify_workspace_skill_row(
    row: Mapping[str, Any] | sqlite3.Row,
    workspace_root: Path | str,
    *,
    operator_public_keys: tuple[tuple[str, str], ...] | None = None,
) -> bool:
    """Verify Ed25519 operator signature in `metadata_json` of an approved workspace skill row."""
    from raildeck.kernel.ed25519 import verify_signature

    try:
        meta_raw = row["metadata_json"]
        meta = json.loads(str(meta_raw)) if isinstance(meta_raw, str) else {}
        if not isinstance(meta, dict):
            return False
        row_key_id = meta.get("operator_key_id")
        sig_hex = meta.get("operator_sig_hex")
        skill_id = str(row["skill_id"])
        sha256 = str(row["sha256"])
        approved_by = str(row["approved_by"])
    except (KeyError, IndexError, TypeError, ValueError):
        return False
    if (
        not isinstance(row_key_id, str)
        or not row_key_id
        or not isinstance(sig_hex, str)
        or not sig_hex
    ):
        return False
    candidates = operator_public_keys
    if candidates is None:
        loaded = load_operator_public_key()
        candidates = (loaded,) if loaded is not None else ()
    matched_pub = next(
        (pub for kid, pub in candidates if hmac.compare_digest(kid, row_key_id)), None
    )
    if matched_pub is None:
        return False
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        payload = canonical_ws_skill_signing_bytes(skill_id, sha256, workspace_root, approved_by)
    except (ValueError, OSError):
        return False
    return verify_signature(matched_pub, payload, sig_bytes)


def _is_approval_unexpired(raw_expires: object, now: datetime) -> bool:
    if not isinstance(raw_expires, str) or not raw_expires.strip():
        return False
    try:
        parsed = datetime.fromisoformat(raw_expires.strip())
    except ValueError:
        return False
    exp_utc = parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    now_utc = now.replace(tzinfo=UTC) if now.tzinfo is None else now.astimezone(UTC)
    return exp_utc > now_utc


def verify_approval_row(
    row: Mapping[str, Any] | sqlite3.Row,
    workspace_root: Path | str,
    *,
    operator_public_keys: tuple[tuple[str, str], ...] | None = None,
) -> bool:
    """Verify Ed25519 operator signature and workspace binding on a persisted approval row."""
    from raildeck.kernel.ed25519 import verify_signature

    try:
        row_key_id = row["operator_key_id"]
        sig_hex = row["operator_sig_hex"]
    except (KeyError, IndexError, TypeError):
        return False
    if (
        not isinstance(row_key_id, str)
        or not row_key_id
        or not isinstance(sig_hex, str)
        or not sig_hex
    ):
        return False
    candidates = operator_public_keys
    if candidates is None:
        loaded = load_operator_public_key()
        candidates = (loaded,) if loaded is not None else ()
    matched_pub = next(
        (pub for kid, pub in candidates if hmac.compare_digest(kid, row_key_id)), None
    )
    if matched_pub is None:
        return False
    try:
        sig_bytes = bytes.fromhex(sig_hex)
        ws_norm = normalize_path(str(workspace_root))
        rec = {k: str(row[k]) for k in _APPROVAL_SIG_FIELDS if k != "workspace_root"}
    except (KeyError, IndexError, TypeError, ValueError, OSError):
        return False
    rec["workspace_root"] = ws_norm
    return verify_signature(matched_pub, canonical_approval_signing_bytes(rec), sig_bytes)


def _verify_candidate_rows(
    rows: list[sqlite3.Row], pub: tuple[str, str], ws_norm: str, check_now: datetime
) -> bool:
    if not rows:
        return False
    keys = (pub,)
    for row in rows:
        if not _is_approval_unexpired(row["expires_at"], check_now):
            continue
        if verify_approval_row(row, ws_norm, operator_public_keys=keys):
            return True
    return False


def has_verified_approval(
    workspace_root: Path | str, action_digest_hex: str, *, now: datetime | None = None
) -> bool:
    """Return True iff `<ws>/.raildeck/kernel.sqlite3` has an unexpired Ed25519-signed approval."""
    pub = load_operator_public_key()
    ws_path = Path(workspace_root)
    raildeck_dir, db_path = ws_path / ".raildeck", ws_path / ".raildeck" / "kernel.sqlite3"
    if pub is None or not action_digest_hex or raildeck_dir.is_symlink() or db_path.is_symlink():
        return False
    if not db_path.is_file():
        return False
    op_key_id = pub[0]
    try:
        ws_norm = normalize_path(str(ws_path))
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True, timeout=_APPROVAL_BUSY_MS / 1000.0)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute(f"PRAGMA busy_timeout={_APPROVAL_BUSY_MS}")
            conn.execute("PRAGMA query_only=ON")
            cols = {str(r[1]) for r in conn.execute("PRAGMA table_info(approvals)").fetchall()}
            if "operator_key_id" not in cols or "operator_sig_hex" not in cols:
                return False
            rows = conn.execute(
                "SELECT approval_id, run_id, gate_id, principal_id, role, artifact_digest, "
                "decision, created_at, expires_at, operator_key_id, operator_sig_hex "
                "FROM approvals WHERE LOWER(decision) = 'approved' AND artifact_digest = ? "
                "AND operator_key_id = ? AND operator_sig_hex IS NOT NULL "
                "ORDER BY created_at DESC LIMIT 8",
                (action_digest_hex, op_key_id),
            ).fetchall()
    except (OSError, sqlite3.Error, ValueError):
        return False
    return _verify_candidate_rows(rows, pub, ws_norm, utc_now() if now is None else now)
