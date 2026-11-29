"""Option A local drop-in GLB asset loader for Raildeck Studio 3D (0 bytes in wheel)."""

from __future__ import annotations

import hashlib
import json
import os
import struct
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any, Final

GLTF_BINARY_MAGIC: Final[bytes] = b"glTF"
GLTF_VERSION_2: Final[int] = 2
GLTF_HEADER_BYTES: Final[int] = 12
MAX_GLB_BYTES: Final[int] = 64 * 1024 * 1024  # 64 MiB safety ceiling
MAX_ATTRIBUTIONS_BYTES: Final[int] = 256 * 1024
ASSET_DIR_ENV_VAR: Final[str] = "RAILDECK_STUDIO3D_ASSETS"
MANIFEST_FILENAME: Final[str] = "manifest.json"
ATTRIBUTIONS_FILENAME: Final[str] = "ATTRIBUTIONS.md"
MANIFEST_SCHEMA_VERSION: Final[int] = 1
ASSET_URL_PREFIX: Final[str] = "/api/studio3d/assets"

_SLOT_TUPLES: Final[tuple[tuple[str, str, str, str, str, str], ...]] = (
    ("manager", "manager.glb", "Orchestrator", "orchestrator_hq",
     "CC-BY-4.0", "Jolie Morris (jolie-g)"),
    ("worker", "worker.glb", "Builder / Validator session pod", "builder_bullpen",
     "CC-BY-4.0", "Agor_2012 (Agor_)"),
    ("librarian", "librarian.glb", "Skills Library attendant", "skills_library",
     "CC-BY-4.0", "yanix (yanix)"),
    ("manager-desk", "manager-desk.glb", "Orchestrator HQ battlestation", "orchestrator_hq",
     "CC-BY-4.0", "sugaa (sugaa)"),
    ("manager-chair", "manager-chair.glb", "Orchestrator HQ chair", "orchestrator_hq",
     "Apache-2.0", "Richardson Gunde (FurniMesh)"),
    ("human-approver", "human-approver.glb", "Human approver at Orchestrator HQ strategy table",
     "orchestrator_hq", "CC-BY-4.0", "crimsongcat (crimsongcat)"),
)

CANONICAL_GLB_SLOTS: Final[dict[str, dict[str, str]]] = {
    slot: {
        "slot": slot, "filename": fname, "role": role,
        "room_id": room_id, "license": lic, "author": author,
    }
    for slot, fname, role, room_id, lic, author in _SLOT_TUPLES
}
_FILENAME_TO_SLOT: Final[dict[str, str]] = {
    spec["filename"]: slot for slot, spec in CANONICAL_GLB_SLOTS.items()
}

# Stat-keyed SHA-256 cache: resolved_path -> (mtime_ns, size, inode, sha256).
_STAT_SHA_CACHE: dict[str, tuple[int, int, int, str]] = {}
_STAT_CACHE_MAX: Final[int] = 128


def resolve_asset_dir(asset_dir: Path | None = None) -> Path:
    """Resolve the local Studio3D GLB cache directory (explicit > env > ~/.raildeck)."""
    if asset_dir is not None:
        return Path(asset_dir).expanduser()
    env_override = os.environ.get(ASSET_DIR_ENV_VAR, "").strip()
    if env_override:
        return Path(env_override).expanduser()
    return Path.home() / ".raildeck" / "studio3d" / "assets"


def _assert_safe_child(root: Path, child: Path) -> Path:
    """Reject symlinks and path traversal escapes outside root."""
    if child.is_symlink():
        raise ValueError(f"Symlink asset rejected: {child.name}")
    if ".." in child.parts:
        raise ValueError(f"Path traversal rejected: {child}")
    root_res, child_res = root.resolve(), child.resolve()
    if not child_res.is_relative_to(root_res) or child_res.parent != root_res:
        raise ValueError(f"Path traversal outside asset directory rejected: {child}")
    return child_res


def _validate_glb_bytes(path: Path, max_bytes: int = MAX_GLB_BYTES) -> tuple[int, str]:
    """Validate binary glTF 2.0 header, size ceiling, and return stat-cached (size, sha256)."""
    if path.is_symlink():
        raise ValueError(f"Symlink GLB rejected: {path.name}")
    if not path.is_file():
        raise ValueError(f"GLB asset is not a regular file: {path.name}")
    st = path.stat()
    size = st.st_size
    if size < GLTF_HEADER_BYTES or size > max_bytes:
        raise ValueError(f"GLB asset size {size} B outside [12, {max_bytes}] ceiling: {path.name}")
    cache_key = str(path.resolve())
    cached = _STAT_SHA_CACHE.get(cache_key)
    if cached is not None and cached[:3] == (st.st_mtime_ns, size, st.st_ino):
        return size, cached[3]

    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        header = handle.read(GLTF_HEADER_BYTES)
        if len(header) < GLTF_HEADER_BYTES:
            raise ValueError(f"Truncated GLB header: {path.name}")
        magic = header[:4]
        version, _total_len = struct.unpack("<II", header[4:12])
        if magic != GLTF_BINARY_MAGIC or version != GLTF_VERSION_2:
            raise ValueError(
                f"Invalid binary glTF 2.0 header in {path.name} "
                f"(magic={magic!r}, version={version})."
            )
        hasher.update(header)
        while chunk := handle.read(65536):
            hasher.update(chunk)
    digest = hasher.hexdigest()
    if len(_STAT_SHA_CACHE) >= _STAT_CACHE_MAX:
        _STAT_SHA_CACHE.clear()
    _STAT_SHA_CACHE[cache_key] = (st.st_mtime_ns, size, st.st_ino, digest)
    return size, digest


def _atomic_write_chunks(target_path: Path, chunks: Iterable[bytes]) -> None:
    tmp_name: str | None = None
    try:
        with tempfile.NamedTemporaryFile(
            dir=target_path.parent, prefix=f".{target_path.name}.", suffix=".tmp", delete=False
        ) as tmp:
            tmp_name = tmp.name
            for chunk in chunks:
                tmp.write(chunk)
            tmp.flush()
            os.fsync(tmp.fileno())
        os.replace(tmp_name, target_path)
        tmp_name = None
    finally:
        if tmp_name is not None and os.path.exists(tmp_name):
            os.unlink(tmp_name)


def _iter_file_chunks(source: Path) -> Iterable[bytes]:
    with source.open("rb") as handle:
        while chunk := handle.read(65536):
            yield chunk


def _copy_attributions_if_present(src_root: Path, dst_root: Path) -> bool:
    attr_src = src_root / ATTRIBUTIONS_FILENAME
    if not attr_src.exists() and not attr_src.is_symlink():
        return False
    safe_src = _assert_safe_child(src_root, attr_src)
    if not safe_src.is_file() or safe_src.stat().st_size > MAX_ATTRIBUTIONS_BYTES:
        raise ValueError(f"Invalid or oversized {ATTRIBUTIONS_FILENAME}")
    attr_dst = dst_root / ATTRIBUTIONS_FILENAME
    if attr_dst.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink target: {attr_dst}")
    _atomic_write_chunks(attr_dst, _iter_file_chunks(safe_src))
    return True


def import_glb_assets(
    source_dir: Path, target_dir: Path | None = None, *, max_bytes: int = MAX_GLB_BYTES
) -> dict[str, Any]:
    """Validate and atomically import canonical Studio3D GLB assets into local cache."""
    src_root = Path(source_dir).expanduser()
    if src_root.is_symlink():
        raise ValueError(f"Symlink source directory rejected: {src_root}")
    if not src_root.is_dir():
        raise ValueError(f"Source directory does not exist: {src_root}")
    dst_root = resolve_asset_dir(target_dir)
    if dst_root.exists() and dst_root.is_symlink():
        raise ValueError(f"Symlink target directory rejected: {dst_root}")

    staged: list[tuple[str, Path, int, str]] = []
    for entry in sorted(src_root.iterdir(), key=lambda p: p.name):
        slot = _FILENAME_TO_SLOT.get(entry.name)
        if slot is None:
            continue
        safe_path = _assert_safe_child(src_root, entry)
        size, sha256 = _validate_glb_bytes(safe_path, max_bytes=max_bytes)
        staged.append((slot, safe_path, size, sha256))
    if not staged:
        raise ValueError(
            f"No canonical Studio3D .glb files found in {src_root} "
            f"(expected any of: {', '.join(sorted(_FILENAME_TO_SLOT))})."
        )

    dst_root.mkdir(parents=True, exist_ok=True)
    assets: dict[str, dict[str, Any]] = {}
    for slot, safe_path, size, sha256 in staged:
        spec = CANONICAL_GLB_SLOTS[slot]
        dst_file = dst_root / spec["filename"]
        if dst_file.is_symlink():
            raise ValueError(f"Refusing to overwrite symlink target: {dst_file}")
        _atomic_write_chunks(dst_file, _iter_file_chunks(safe_path))
        st = dst_file.stat()
        _STAT_SHA_CACHE[str(dst_file.resolve())] = (st.st_mtime_ns, size, st.st_ino, sha256)
        assets[slot] = {**spec, "sha256": sha256, "size_bytes": size}

    attributions_copied = _copy_attributions_if_present(src_root, dst_root)
    manifest_doc: dict[str, Any] = {
        "schema_version": MANIFEST_SCHEMA_VERSION, "mode": "local_glb", "assets": assets,
    }
    encoded = (json.dumps(manifest_doc, indent=2, sort_keys=True) + "\n").encode("utf-8")
    _atomic_write_chunks(dst_root / MANIFEST_FILENAME, (encoded,))
    return {
        "mode": "local_glb", "asset_dir": str(dst_root), "imported_count": len(assets),
        "total_slots": len(CANONICAL_GLB_SLOTS), "attributions_copied": attributions_copied,
        "assets": assets,
    }


def _read_manifest_assets(target: Path) -> dict[str, Any] | None:
    if not target.exists() or target.is_symlink() or not target.is_dir():
        return None
    manifest_path = target / MANIFEST_FILENAME
    if not manifest_path.exists() or manifest_path.is_symlink():
        return None
    try:
        raw = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None
    raw_assets = raw.get("assets") if isinstance(raw, dict) else None
    return raw_assets if isinstance(raw_assets, dict) else None


def _verify_cached_entry(
    target: Path, slot: str, entry: Mapping[str, Any]
) -> tuple[Path, dict[str, Any]] | None:
    spec = CANONICAL_GLB_SLOTS.get(slot)
    if spec is None or entry.get("filename") != spec["filename"]:
        return None
    expected_sha, expected_size = entry.get("sha256"), entry.get("size_bytes")
    if not isinstance(expected_sha, str) or not isinstance(expected_size, int):
        return None
    try:
        safe_path = _assert_safe_child(target, target / spec["filename"])
        actual_size, actual_sha = _validate_glb_bytes(safe_path)
    except (OSError, ValueError):
        return None
    if actual_size != expected_size or actual_sha != expected_sha:
        return None
    return safe_path, {
        **spec, "sha256": actual_sha, "size_bytes": actual_size,
        "license": str(entry.get("license", spec["license"])),
        "author": str(entry.get("author", spec["author"])),
    }


def resolve_verified_glb_path(
    slot: str, asset_dir: Path | None = None
) -> tuple[Path, str] | None:
    """Return `(real_path, sha256)` ONLY for an allowlisted, jailed, SHA-256-verified GLB."""
    if slot not in CANONICAL_GLB_SLOTS:
        return None
    target = resolve_asset_dir(asset_dir)
    raw_assets = _read_manifest_assets(target)
    entry = raw_assets.get(slot) if raw_assets is not None else None
    if not isinstance(entry, Mapping):
        return None
    verified = _verify_cached_entry(target, slot, entry)
    return (verified[0], str(verified[1]["sha256"])) if verified is not None else None


def load_glb_manifest(asset_dir: Path | None = None) -> dict[str, Any]:
    """Verify local GLB manifest + SHA-256 on disk; fall back cleanly to procedural mode."""
    procedural: dict[str, Any] = {"mode": "procedural", "assets": {}}
    target = resolve_asset_dir(asset_dir)
    raw_assets = _read_manifest_assets(target)
    if raw_assets is None:
        return procedural
    verified: dict[str, dict[str, Any]] = {}
    for slot, entry in raw_assets.items():
        if isinstance(slot, str) and isinstance(entry, Mapping):
            checked = _verify_cached_entry(target, slot, entry)
            if checked is not None:
                verified[slot] = checked[1]
    if not verified:
        return procedural
    return {"mode": "local_glb", "assets": verified, "asset_dir": str(target)}


def load_attributions_text(asset_dir: Path | None = None) -> str:
    """Return cached ATTRIBUTIONS.md safely or a built-in canonical license summary."""
    target = resolve_asset_dir(asset_dir)
    if target.exists() and not target.is_symlink() and target.is_dir():
        attr_path = target / ATTRIBUTIONS_FILENAME
        try:
            if attr_path.exists() and not attr_path.is_symlink():
                safe = _assert_safe_child(target, attr_path)
                if safe.is_file() and safe.stat().st_size <= MAX_ATTRIBUTIONS_BYTES:
                    return safe.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError, ValueError):
            pass
    header = [
        "# Raildeck Studio 3D Model Attributions", "",
        "| File | Role | Author | License |", "|---|---|---|---|",
    ]
    rows = [
        f"| `{s['filename']}` | {s['role']} | {s['author']} | {s['license']} |"
        for s in CANONICAL_GLB_SLOTS.values()
    ]
    return "\n".join(header + rows) + "\n"


def build_scene_glb_manifest(
    base_manifest: Mapping[str, Any], *, asset_dir: Path | None = None
) -> dict[str, Any]:
    """Merge optional local GLB cache into scene.py glb_manifest without breaking defaults."""
    local = load_glb_manifest(asset_dir)
    raw_assets = dict(local.get("assets", {}))
    assets = {
        slot: {**dict(meta), "url": f"{ASSET_URL_PREFIX}/{slot}.glb"}
        for slot, meta in raw_assets.items()
    }
    mode = str(local.get("mode", "procedural"))
    slots = [
        {**dict(s), "url": f"{ASSET_URL_PREFIX}/{s['slot']}.glb",
         "local_available": str(s["slot"]) in assets}
        for s in base_manifest.get("slots", ())
    ]
    return {
        "bundle_status": (
            "local_drop_in" if mode == "local_glb" else str(base_manifest["bundle_status"])
        ),
        "fallback_renderer": str(base_manifest["fallback_renderer"]),
        "mode": mode, "loaded_count": len(assets), "total_slots": len(CANONICAL_GLB_SLOTS),
        "assets": assets, "slots": slots,
    }


def clear_glb_assets(asset_dir: Path | None = None) -> dict[str, Any]:
    """Remove cached local GLB files, manifest, and attributions from local asset dir."""
    target = resolve_asset_dir(asset_dir)
    if not target.exists() or target.is_symlink() or not target.is_dir():
        return {"cleared": True, "removed_files": [], "asset_dir": str(target)}
    removed: list[str] = []
    allowed = set(_FILENAME_TO_SLOT) | {MANIFEST_FILENAME, ATTRIBUTIONS_FILENAME}
    for entry in sorted(target.iterdir(), key=lambda p: p.name):
        is_target = entry.name in allowed or entry.suffix.lower() == ".glb"
        if is_target and (entry.is_file() or entry.is_symlink()):
            if not entry.is_symlink():
                _STAT_SHA_CACHE.pop(str(entry.resolve()), None)
            entry.unlink()
            removed.append(entry.name)
    return {"cleared": True, "removed_files": removed, "asset_dir": str(target)}
