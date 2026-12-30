"""Unit tests for Option A Studio3D local GLB drop-in loader and CLI integration."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest
from raildeck_studio3d import (
    CANONICAL_GLB_SLOTS,
    build_scene_graph,
    clear_glb_assets,
    import_glb_assets,
    inspect_glb_status,
    load_glb_manifest,
    resolve_asset_dir,
)

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PACKAGE_ROOT.parents[1]


def _make_valid_glb(payload_size: int = 64, *, asset_version: str = "2.0") -> bytes:
    """Build a valid binary glTF 2.0 file with chunk 0 JSON + exact total length."""
    json_doc = json.dumps({"asset": {"version": asset_version}}, separators=(",", ":")).encode()
    pad = (-len(json_doc)) % 4
    json_chunk = json_doc + (b" " * pad)
    base = 12 + 8 + len(json_chunk)
    bin_chunk = b""
    if payload_size > base + 8:
        bin_len = payload_size - base - 8
        bin_chunk = struct.pack("<I4s", bin_len, b"BIN\x00") + (b"\x00" * bin_len)
    total_len = 12 + 8 + len(json_chunk) + len(bin_chunk)
    return (
        b"glTF"
        + struct.pack("<II", 2, total_len)
        + struct.pack("<I4s", len(json_chunk), b"JSON")
        + json_chunk
        + bin_chunk
    )


def test_empty_manifest_returns_procedural_fallback(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty-assets"
    manifest = load_glb_manifest(empty_dir)
    assert manifest == {"mode": "procedural", "assets": {}}

    scene = build_scene_graph({"run_id": "run-proc"}, asset_dir=empty_dir)
    glb = scene["glb_manifest"]
    assert glb["mode"] == "procedural"
    assert glb["assets"] == {}
    assert glb["bundle_status"] == "optional_local_drop_in"
    assert len(glb["slots"]) == 6
    assert all(slot["local_available"] is False for slot in glb["slots"])
    assert all(slot["bundled"] is False for slot in glb["slots"])
    assert CANONICAL_GLB_SLOTS["manager-chair"]["license"] == "Project asset"


def test_import_merge_replace_verify_diagnostics_and_clear_roundtrip(tmp_path: Path) -> None:
    src_dir = tmp_path / "source"
    src_dir2 = tmp_path / "source2"
    dst_dir = tmp_path / "cache"
    src_dir.mkdir()
    src_dir2.mkdir()
    for slot in ("manager", "worker", "human-approver"):
        (src_dir / CANONICAL_GLB_SLOTS[slot]["filename"]).write_bytes(_make_valid_glb(64))
    (src_dir / "README.txt").write_text("attribution", encoding="utf-8")

    imported = import_glb_assets(src_dir, target_dir=dst_dir)
    assert imported["mode"] == "local_glb"
    assert imported["imported_count"] == 3
    assert imported["loaded_count"] == 3
    assert imported["merged"] is False
    assert set(imported["assets"]) == {"manager", "worker", "human-approver"}
    for meta in imported["assets"].values():
        assert meta["license"] == "CC-BY-4.0"
        assert len(meta["sha256"]) == 64
        assert meta["size_bytes"] == 64

    # Partial import merges into existing verified manifest entries (GAP-B2).
    (src_dir2 / "librarian.glb").write_bytes(_make_valid_glb(72))
    merged = import_glb_assets(src_dir2, target_dir=dst_dir)
    assert merged["imported_count"] == 1
    assert merged["loaded_count"] == 4
    assert merged["merged"] is True
    assert set(merged["assets"]) == {"manager", "worker", "human-approver", "librarian"}

    loaded = load_glb_manifest(dst_dir)
    assert loaded["mode"] == "local_glb"
    assert set(loaded["assets"]) == {"manager", "worker", "human-approver", "librarian"}

    scene = build_scene_graph({"run_id": "run-glb"}, asset_dir=dst_dir)
    glb = scene["glb_manifest"]
    assert glb["mode"] == "local_glb"
    assert glb["bundle_status"] == "local_drop_in"
    by_slot = {s["slot"]: s for s in glb["slots"]}
    assert by_slot["manager"]["local_available"] is True
    assert by_slot["librarian"]["local_available"] is True
    assert by_slot["manager-desk"]["local_available"] is False

    # Tampering reports invalid_slots & missing_slots in inspect_glb_status (GAP-B4).
    (dst_dir / "worker.glb").write_bytes(_make_valid_glb(80))
    (dst_dir / "librarian.glb").unlink()
    diag = inspect_glb_status(dst_dir)
    assert set(diag["assets"]) == {"manager", "human-approver"}
    assert diag["invalid_slots"]["worker"] == "size_mismatch"
    assert diag["invalid_slots"]["librarian"] == "missing_file"
    assert diag["missing_slots"] == ["manager-chair", "manager-desk"]

    # --replace wipes prior entries and un-imported canonical files.
    replaced = import_glb_assets(src_dir2, target_dir=dst_dir, replace=True)
    assert replaced["merged"] is False
    assert set(replaced["assets"]) == {"librarian"}
    assert not (dst_dir / "manager.glb").exists()

    cleared = clear_glb_assets(dst_dir)
    assert cleared["cleared"] is True
    assert "manifest.json" in cleared["removed_files"]
    assert "librarian.glb" in cleared["removed_files"]
    assert load_glb_manifest(dst_dir) == {"mode": "procedural", "assets": {}}


def test_import_rejects_corrupt_chunks_length_mismatch_symlinks_and_gives_raw_hint(
    tmp_path: Path,
) -> None:
    dst_dir = tmp_path / "cache"

    # Bad magic bytes.
    bad_magic = tmp_path / "bad_magic"
    bad_magic.mkdir()
    (bad_magic / "manager.glb").write_bytes(b"NOPE" + struct.pack("<II", 2, 24) + b"\x00" * 12)
    with pytest.raises(ValueError, match="Invalid binary glTF 2.0 header"):
        import_glb_assets(bad_magic, target_dir=dst_dir)

    # Wrong glTF header version (1 instead of 2).
    bad_ver = tmp_path / "bad_ver"
    bad_ver.mkdir()
    (bad_ver / "manager.glb").write_bytes(b"glTF" + struct.pack("<II", 1, 24) + b"\x00" * 12)
    with pytest.raises(ValueError, match="Invalid binary glTF 2.0 header"):
        import_glb_assets(bad_ver, target_dir=dst_dir)

    # Header total_len mismatch (GAP-B3).
    bad_len = tmp_path / "bad_len"
    bad_len.mkdir()
    valid = _make_valid_glb(64)
    (bad_len / "manager.glb").write_bytes(valid + b"\x00\x00\x00\x00")
    with pytest.raises(ValueError, match="GLB length mismatch"):
        import_glb_assets(bad_len, target_dir=dst_dir)

    # Chunk 0 not JSON (GAP-B3).
    bad_chunk = tmp_path / "bad_chunk"
    bad_chunk.mkdir()
    (bad_chunk / "manager.glb").write_bytes(
        b"glTF" + struct.pack("<II", 2, 28) + struct.pack("<I4s", 8, b"BIN\x00") + b"\x00" * 8
    )
    with pytest.raises(ValueError, match="Invalid glTF chunk 0"):
        import_glb_assets(bad_chunk, target_dir=dst_dir)

    # Wrong glTF asset.version in JSON chunk (GAP-B3).
    bad_asset_ver = tmp_path / "bad_asset_ver"
    bad_asset_ver.mkdir()
    (bad_asset_ver / "manager.glb").write_bytes(_make_valid_glb(64, asset_version="1.0"))
    with pytest.raises(ValueError, match="Unsupported glTF asset.version"):
        import_glb_assets(bad_asset_ver, target_dir=dst_dir)

    # Exceeds max_bytes ceiling.
    oversize = tmp_path / "oversize"
    oversize.mkdir()
    (oversize / "manager.glb").write_bytes(_make_valid_glb(128))
    with pytest.raises(ValueError, match="ceiling"):
        import_glb_assets(oversize, target_dir=dst_dir, max_bytes=64)


def test_import_raw_folder_hint_soft_warning_and_symlink_rejection(tmp_path: Path) -> None:
    dst_dir = tmp_path / "cache"

    # Raw non-canonical folder emits optimized runtime directory hint (GAP-A5).
    raw_dir = tmp_path / "assetsglb"
    raw_dir.mkdir()
    (raw_dir / "X83k0AUMN7H8kHHo6FwWg.glb").write_bytes(_make_valid_glb(64))
    with pytest.raises(ValueError, match="ui/studio3d/models/"):
        import_glb_assets(raw_dir, target_dir=dst_dir)

    # > 5 MiB soft warning emitted without failing import (GAP-A5).
    big_dir = tmp_path / "big_src"
    big_dir.mkdir()
    (big_dir / "manager.glb").write_bytes(_make_valid_glb(5 * 1024 * 1024 + 64))
    res_big = import_glb_assets(big_dir, target_dir=dst_dir)
    assert len(res_big["warnings"]) == 1
    assert "> 5 MiB" in res_big["warnings"][0]

    # Symlink asset & source dir rejected.
    outside = tmp_path / "outside.glb"
    outside.write_bytes(_make_valid_glb(64))
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    (sym_dir / "manager.glb").symlink_to(outside)
    with pytest.raises(ValueError, match="Symlink"):
        import_glb_assets(sym_dir, target_dir=dst_dir)

    sym_src = tmp_path / "sym_src"
    sym_src.symlink_to(big_dir)
    with pytest.raises(ValueError, match="Symlink"):
        import_glb_assets(sym_src, target_dir=dst_dir)


def test_env_workspace_fallback_and_studio3d_wheel_zero_glb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    ws = tmp_path / "workspace"
    ws_assets = ws / ".raildeck" / "studio3d" / "assets"
    ws_assets.mkdir(parents=True)
    monkeypatch.delenv("RAILDECK_STUDIO3D_ASSETS", raising=False)
    assert resolve_asset_dir(workspace_root=ws) == ws_assets

    custom = tmp_path / "env-assets"
    monkeypatch.setenv("RAILDECK_STUDIO3D_ASSETS", str(custom))
    assert resolve_asset_dir(workspace_root=ws) == custom

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "build",
            "--wheel",
            "--no-isolation",
            "--outdir",
            str(tmp_path),
            str(PACKAGE_ROOT),
        ],
        check=False,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    wheels = list(tmp_path.glob("raildeck_studio3d-*.whl"))
    assert len(wheels) == 1
    assert wheels[0].stat().st_size < 512 * 1024
    with zipfile.ZipFile(wheels[0]) as zf:
        names = zf.namelist()
        assert "raildeck_studio3d/glb_assets.py" in names
        assert "raildeck_studio3d/client/boot.js" in names
        assert "raildeck_studio3d/client/cast-assets.js" in names
        assert "raildeck_studio3d/client/glb-loader.js" in names
        assert "raildeck_studio3d/vendor/three/three.module.min.js" in names
        assert not any(n.lower().endswith(".glb") for n in names)


def test_cli_studio3d_assets_installed_and_uninstalled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    sys.path.insert(0, str(REPO_ROOT / "src"))
    from raildeck.surfaces.cli import app as cli_app
    from raildeck.surfaces.cli import studio3d_cmd

    src_dir = tmp_path / "cli_src"
    cache_dir = tmp_path / "cli_cache"
    src_dir.mkdir()
    (src_dir / "librarian.glb").write_bytes(_make_valid_glb(64))

    # Status empty reports all 6 missing_slots.
    assert cli_app.main(["studio3d", "assets", "status", "--dir", str(cache_dir), "--json"]) == 0
    status_empty: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert status_empty["mode"] == "procedural"
    assert status_empty["loaded_count"] == 0
    assert len(status_empty["missing_slots"]) == 6
    assert status_empty["invalid_slots"] == {}

    # Import -> status -> --replace -> clear.
    rc = cli_app.main(
        ["studio3d", "assets", "import", str(src_dir), "--dir", str(cache_dir), "--json"]
    )
    assert rc == 0
    imp_out = json.loads(capsys.readouterr().out)
    assert imp_out["ok"] is True
    assert imp_out["imported_count"] == 1

    assert cli_app.main(["studio3d", "assets", "status", "--dir", str(cache_dir), "--json"]) == 0
    st_out = json.loads(capsys.readouterr().out)
    assert st_out["mode"] == "local_glb"
    assert st_out["slots"] == ["librarian"]
    assert len(st_out["missing_slots"]) == 5

    rc_rep = cli_app.main(
        [
            "studio3d", "assets", "import", str(src_dir), "--replace",
            "--dir", str(cache_dir), "--json",
        ]
    )
    assert rc_rep == 0
    assert json.loads(capsys.readouterr().out)["merged"] is False

    assert cli_app.main(["studio3d", "assets", "clear", "--dir", str(cache_dir), "--json"]) == 0
    clr_out = json.loads(capsys.readouterr().out)
    assert clr_out["cleared"] is True

    # Actionable exit code 2 when raildeck_studio3d is unavailable.
    monkeypatch.setattr(studio3d_cmd, "_load_glb_module", lambda: None)
    rc_missing = cli_app.main(["studio3d", "assets", "status", "--dir", str(cache_dir)])
    assert rc_missing == 2
    assert "pip install raildeck[studio3d]" in capsys.readouterr().err
