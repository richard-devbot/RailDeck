"""User-home trust boundary (`~/.raildeck/`), autonomy precedence, and signed approvals (L3)."""

from __future__ import annotations

import hmac
import json
import os
import sqlite3
from collections.abc import Mapping
from contextlib import closing, suppress
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, NamedTuple

from raildeck.contracts._canonical import canonical_json_bytes, utc_now
from raildeck.contracts._enums import AutonomyLevel
from raildeck.governance.paths import normalize_path
from raildeck.kernel._system_pin import (
    load_pinned_operator_public_key,
    require_pinned_operator_public_key,
)
from raildeck.kernel.operator_custody import (
    OperatorCustodyError,
    _decrypt_seed_record,
    _read_tty_passphrase,
    legacy_operator_key_path,
    operator_enc_path,
    require_human_presence_signer,
    sign_operator_payload,
    verify_operator_signature,
)
from raildeck.kernel.operator_custody import (
    atomic_write_json_fast as _atomic_write_json_fast,
)
from raildeck.kernel.operator_custody import (
    check_home_chain as _check_home_chain,
)
from raildeck.kernel.operator_custody import (
    read_checked_json_dict as _read_checked_json_dict,
)
from raildeck.kernel.operator_custody import (
    reject_symlink_or_foreign_owner_fast as _reject_symlink_or_foreign_owner_fast,
)

if TYPE_CHECKING:
    from raildeck.kernel.ed25519 import Ed25519KeyPair

TRUST_SCHEMA_VERSION = 1
TRUST_ENTRY_SIG_DOMAIN = b"raildeck.trusted_workspace.v1\x00"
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


def resolve_raildeck_home() -> Path:
    """Resolve `~/.raildeck/` or `RDK_HOME` while rejecting a symlinked root leaf."""
    env_home = os.environ.get("RDK_HOME", "").strip()
    raw = Path(env_home).expanduser() if env_home else (Path.home() / ".raildeck")
    _reject_symlink_or_foreign_owner_fast(raw)
    return raw.resolve() if env_home else raw


def trusted_workspaces_path(home: Path | None = None) -> Path:
    return (resolve_raildeck_home() if home is None else home) / "trusted_workspaces.json"


def operator_key_path(home: Path | None = None) -> Path:
    return legacy_operator_key_path(resolve_raildeck_home() if home is None else home)


def canonical_trust_entry_signing_bytes(
    workspace: str,
    autonomy: str,
    allow_repo_config: bool,
    trusted_at: str,
) -> bytes:
    """Build domain-separated canonical bytes binding a trust entry to exact workspace & level."""
    return TRUST_ENTRY_SIG_DOMAIN + canonical_json_bytes({
        "workspace": normalize_path(workspace),
        "autonomy": autonomy,
        "allow_repo_config": bool(allow_repo_config),
        "trusted_at": trusted_at,
    })


def verify_trust_entry_dict(canonical_ws: str, raw: object) -> bool:
    """Verify a `trusted_workspaces.json` entry's Ed25519/SSHSIG signature against the root pin."""
    if not isinstance(raw, dict):
        return False
    raw_autonomy, allow_repo = raw.get("autonomy"), raw.get("allow_repo_config", False)
    trusted_at = raw.get("trusted_at")
    key_id, sig_hex = raw.get("operator_key_id"), raw.get("operator_sig_hex")
    if (
        not isinstance(raw_autonomy, str)
        or not isinstance(allow_repo, bool)
        or not isinstance(trusted_at, str)
        or not isinstance(key_id, str)
        or not key_id
        or not isinstance(sig_hex, str)
        or not sig_hex
    ):
        return False
    try:
        autonomy = AutonomyLevel(raw_autonomy.strip().lower())
    except ValueError:
        return False
    pinned = load_operator_public_key()
    if pinned is None or not hmac.compare_digest(pinned[0], key_id):
        return False
    try:
        payload = canonical_trust_entry_signing_bytes(
            canonical_ws, autonomy.value, allow_repo, trusted_at
        )
    except (OSError, ValueError):
        return False
    return verify_operator_signature(key_id, pinned[1], payload, sig_hex)


def _parse_entry(canonical_ws: str, raw: object) -> TrustedWorkspaceEntry | None:
    if not isinstance(raw, dict) or not verify_trust_entry_dict(canonical_ws, raw):
        return None
    autonomy = AutonomyLevel(str(raw["autonomy"]).strip().lower())
    return TrustedWorkspaceEntry(
        workspace=canonical_ws, autonomy=autonomy,
        allow_repo_config=bool(raw.get("allow_repo_config", False)),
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


def _has_tampered_trust_entry(workspace_root: Path | str, *, home: Path | None = None) -> bool:
    """Return True if `trusted_workspaces.json` exists and is corrupt or has an invalid entry."""
    try:
        root = resolve_raildeck_home() if home is None else home
        path = trusted_workspaces_path(root)
        if not os.path.lexists(path):
            return False
        canonical_ws = normalize_path(str(workspace_root))
    except (OSError, PermissionError, ValueError):
        return True
    registry = _load_trust_registry_raw(root)
    if registry is None:
        return True
    if canonical_ws in registry and _parse_entry(canonical_ws, registry[canonical_ws]) is None:
        return True
    return any(
        normalize_path(k) == canonical_ws and _parse_entry(canonical_ws, v) is None
        for k, v in registry.items()
    )


def trust_workspace(
    workspace_root: Path | str,
    *,
    autonomy: AutonomyLevel = AutonomyLevel.SUPERVISED_WRITES,
    allow_repo_config: bool = False,
    note: str = "",
) -> TrustedWorkspaceEntry:
    """Grant and sign operator workspace trust atomically (verified against root-owned pin)."""
    home = resolve_raildeck_home()
    canonical_ws = normalize_path(str(workspace_root))
    require_human_presence_signer(home, context=autonomy.value)
    pinned = require_pinned_operator_public_key(context=autonomy.value)
    _check_home_chain(home, trusted_workspaces_path(home))
    existing = _load_trust_registry_raw(home)
    workspaces: dict[str, dict[str, Any]] = {} if existing is None else dict(existing)
    trusted_at = utc_now().strftime("%Y-%m-%dT%H:%M:%SZ")
    payload = canonical_trust_entry_signing_bytes(
        canonical_ws, autonomy.value, bool(allow_repo_config), trusted_at
    )
    kid, sig_hex = sign_operator_payload(payload, home=home)
    if not hmac.compare_digest(pinned[0], kid) or not verify_operator_signature(
        kid, pinned[1], payload, sig_hex
    ):
        raise OperatorCustodyError(
            "Operator signer key does not match root-owned system pin for workspace trust grant"
        )
    entry = TrustedWorkspaceEntry(
        workspace=canonical_ws, autonomy=autonomy, allow_repo_config=bool(allow_repo_config),
        trusted_at=trusted_at, trusted_by="operator", note=note,
    )
    workspaces[canonical_ws] = {
        **entry.to_dict(),
        "operator_key_id": kid,
        "operator_sig_hex": sig_hex,
    }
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
    if workspace_root is not None and trusted is None and _has_tampered_trust_entry(workspace_root):
        return AutonomyResolution(
            AutonomyLevel.READ_ONLY_RECON, "invalid_trust_entry", None, repo_cfg
        )
    pin_ready: bool | None = None

    def _has_root_pin() -> bool:
        nonlocal pin_ready
        if pin_ready is None:
            pin_ready = load_pinned_operator_public_key() is not None
        return pin_ready

    raw_env = os.environ.get("RDK_AUTONOMY_LEVEL")
    if raw_env is not None and raw_env.strip():
        env_level = AutonomyLevel(raw_env.strip().lower())
        if trusted is not None:
            ceil = (
                AutonomyLevel.SUPERVISED_WRITES
                if trusted.autonomy is AutonomyLevel.AUTO_PILOT and not _has_root_pin()
                else trusted.autonomy
            )
            if _AUTONOMY_RANK[env_level] > _AUTONOMY_RANK[ceil]:
                return AutonomyResolution(ceil, "env_clamped", trusted, repo_cfg)
        return AutonomyResolution(
            env_level, "env", trusted,
            repo_cfg if trusted is None else None,
        )
    if trusted is not None:
        if trusted.autonomy is AutonomyLevel.AUTO_PILOT and not _has_root_pin():
            return AutonomyResolution(
                AutonomyLevel.SUPERVISED_WRITES, "pin_missing_clamped", trusted, repo_cfg
            )
        if trusted.allow_repo_config and repo_cfg is not None:
            if _AUTONOMY_RANK[repo_cfg] <= _AUTONOMY_RANK[trusted.autonomy]:
                return AutonomyResolution(repo_cfg, "repo_config_clamped", trusted, None)
            return AutonomyResolution(trusted.autonomy, "repo_config_clamped", trusted, repo_cfg)
        return AutonomyResolution(trusted.autonomy, "trusted_workspace", trusted, repo_cfg)
    home_cfg = _read_home_config_autonomy()
    if home_cfg is not None:
        if home_cfg is AutonomyLevel.AUTO_PILOT:
            return AutonomyResolution(
                AutonomyLevel.SUPERVISED_WRITES, "user_home_config_clamped", None, repo_cfg
            )
        return AutonomyResolution(home_cfg, "user_home_config", None, repo_cfg)
    return AutonomyResolution(AutonomyLevel.SUPERVISED_WRITES, "default", None, repo_cfg)


def ensure_operator_key() -> Ed25519KeyPair:
    """Check key hygiene and unlock encrypted TTY key; refuse plaintext `operator.json`."""
    from raildeck.kernel.ed25519 import Ed25519KeyPair

    home = resolve_raildeck_home()
    legacy_path = operator_key_path(home)
    enc_path = operator_enc_path(home)
    _check_home_chain(home, legacy_path)
    _check_home_chain(home, enc_path)
    if enc_path.is_file():
        loaded = _read_checked_json_dict(home, enc_path)
        if loaded is None:
            raise OperatorCustodyError(f"Invalid encrypted operator key file: {enc_path}")
        pw = _read_tty_passphrase("Raildeck operator passphrase: ")
        return Ed25519KeyPair.from_seed(_decrypt_seed_record(loaded, pw))
    if legacy_path.exists():
        raise OperatorCustodyError(
            "Refusing legacy plaintext operator.json. Run 'rdk trust migrate-key' "
            "or configure RDK_OPERATOR_SIGNER_CMD."
        )
    raise OperatorCustodyError(
        "Plaintext operator.json creation is disabled. Set RDK_OPERATOR_SIGNER_CMD, "
        "set RDK_OPERATOR_SSH_KEY, or run 'rdk trust init-key'."
    )


def load_operator_public_key() -> tuple[str, str] | None:
    """Load `(key_id, public_key_hex)` strictly from the root-owned system pin (fail-closed)."""
    pinned = load_pinned_operator_public_key()
    if pinned is None:
        return None
    # Fail closed if RDK_HOME holds an unmigrated plaintext key or overly-permissive encrypted key.
    try:
        home = resolve_raildeck_home()
        enc_path, legacy_path = operator_enc_path(home), legacy_operator_key_path(home)
        _check_home_chain(home, enc_path)
        _check_home_chain(home, legacy_path)
    except (OSError, PermissionError, ValueError):
        return None
    if legacy_path.exists():
        return None
    return pinned


def canonical_approval_signing_bytes(record: Mapping[str, str]) -> bytes:
    """Build domain-separated canonical bytes binding approval to exact workspace & digest."""
    return APPROVAL_SIG_DOMAIN + canonical_json_bytes({k: record[k] for k in _APPROVAL_SIG_FIELDS})


def sign_approval_record(
    record: Mapping[str, str], *, operator_key: Ed25519KeyPair | None = None
) -> tuple[str, str]:
    """Sign a canonical approval record using human-presence custody or explicit key."""
    signing_bytes = canonical_approval_signing_bytes(record)
    if operator_key is not None:
        return operator_key.key_id, operator_key.sign(signing_bytes).hex()
    return sign_operator_payload(signing_bytes, home=resolve_raildeck_home())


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
    """Sign an approved workspace skill using human-presence custody."""
    signing_bytes = canonical_ws_skill_signing_bytes(skill_id, sha256, workspace_root, approved_by)
    return sign_operator_payload(signing_bytes, home=resolve_raildeck_home())


def verify_workspace_skill_row(
    row: Mapping[str, Any] | sqlite3.Row,
    workspace_root: Path | str,
    *,
    operator_public_keys: tuple[tuple[str, str], ...] | None = None,
) -> bool:
    """Verify Ed25519/SSHSIG operator signature in `metadata_json` of an approved skill row."""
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
        payload = canonical_ws_skill_signing_bytes(skill_id, sha256, workspace_root, approved_by)
    except (ValueError, OSError):
        return False
    return verify_operator_signature(row_key_id, matched_pub, payload, sig_hex)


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
    """Verify Ed25519/SSHSIG operator signature and workspace binding on an approval row."""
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
        ws_norm = normalize_path(str(workspace_root))
        rec = {k: str(row[k]) for k in _APPROVAL_SIG_FIELDS if k != "workspace_root"}
    except (KeyError, IndexError, TypeError, ValueError, OSError):
        return False
    rec["workspace_root"] = ws_norm
    return verify_operator_signature(
        row_key_id, matched_pub, canonical_approval_signing_bytes(rec), sig_hex
    )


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
