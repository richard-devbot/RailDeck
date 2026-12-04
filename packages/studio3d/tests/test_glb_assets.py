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
    load_glb_manifest,
    resolve_asset_dir,
)

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
REPO_ROOT = PACKAGE_ROOT.parents[1]


def _make_valid_glb(payload_size: int = 32) -> bytes:
    body = b"\x00" * max(0, payload_size - 12)
    total_len = 12 + len(body)
    return b"glTF" + struct.pack("<II", 2, total_len) + body


def test_empty_manifest_returns_procedural_fallback(tmp_path: Path) -> None:
    empty_dir = tmp_path / "empty-assets"
    manifest = load_glb_manifest(empty_dir)
    assert manifest == {"mode": "procedural", "assets": {}}

    scene = build_scene_graph({"run_id": "run-proc"}, asset_dir=empty_dir)
    glb = scene["glb_manifest"]
    assert glb["mode"] == "procedural"
    assert glb["assets"] == {}
    assert glb["bundle_status"] == "deferred_phase_8"
    assert len(glb["slots"]) == 6
    assert all(slot["local_available"] is False for slot in glb["slots"])
    assert all(slot["bundled"] is False for slot in glb["slots"])


def test_import_verify_scene_hook_and_clear_roundtrip(tmp_path: Path) -> None:
    src_dir = tmp_path / "source"
    dst_dir = tmp_path / "cache"
    src_dir.mkdir()
    for slot in ("manager", "worker", "human-approver"):
        (src_dir / CANONICAL_GLB_SLOTS[slot]["filename"]).write_bytes(_make_valid_glb(64))
    # Non-canonical file should be safely ignored.
    (src_dir / "README.txt").write_text("attribution", encoding="utf-8")

    imported = import_glb_assets(src_dir, target_dir=dst_dir)
    assert imported["mode"] == "local_glb"
    assert imported["imported_count"] == 3
    assert set(imported["assets"]) == {"manager", "worker", "human-approver"}
    for meta in imported["assets"].values():
        assert meta["license"] == "CC-BY-4.0"
        assert len(meta["sha256"]) == 64
        assert meta["size_bytes"] == 64

    loaded = load_glb_manifest(dst_dir)
    assert loaded["mode"] == "local_glb"
    assert set(loaded["assets"]) == {"manager", "worker", "human-approver"}

    scene = build_scene_graph({"run_id": "run-glb"}, asset_dir=dst_dir)
    glb = scene["glb_manifest"]
    assert glb["mode"] == "local_glb"
    assert glb["bundle_status"] == "local_drop_in"
    assert set(glb["assets"]) == {"manager", "worker", "human-approver"}
    by_slot = {s["slot"]: s for s in glb["slots"]}
    assert by_slot["manager"]["local_available"] is True
    assert by_slot["librarian"]["local_available"] is False

    # Tampering with a cached GLB invalidates its SHA-256 and drops it cleanly.
    (dst_dir / "worker.glb").write_bytes(_make_valid_glb(80))
    tampered_manifest = load_glb_manifest(dst_dir)
    assert set(tampered_manifest["assets"]) == {"manager", "human-approver"}

    cleared = clear_glb_assets(dst_dir)
    assert cleared["cleared"] is True
    assert "manifest.json" in cleared["removed_files"]
    assert "manager.glb" in cleared["removed_files"]
    assert load_glb_manifest(dst_dir) == {"mode": "procedural", "assets": {}}


def test_import_rejects_bad_magic_bad_version_oversize_and_symlinks(tmp_path: Path) -> None:
    dst_dir = tmp_path / "cache"

    # Bad magic bytes.
    bad_magic = tmp_path / "bad_magic"
    bad_magic.mkdir()
    (bad_magic / "manager.glb").write_bytes(b"NOPE" + struct.pack("<II", 2, 16) + b"\x00" * 4)
    with pytest.raises(ValueError, match="Invalid binary glTF 2.0 header"):
        import_glb_assets(bad_magic, target_dir=dst_dir)

    # Wrong glTF version (1 instead of 2).
    bad_ver = tmp_path / "bad_ver"
    bad_ver.mkdir()
    (bad_ver / "manager.glb").write_bytes(b"glTF" + struct.pack("<II", 1, 16) + b"\x00" * 4)
    with pytest.raises(ValueError, match="Invalid binary glTF 2.0 header"):
        import_glb_assets(bad_ver, target_dir=dst_dir)

    # Exceeds max_bytes ceiling.
    oversize = tmp_path / "oversize"
    oversize.mkdir()
    (oversize / "manager.glb").write_bytes(_make_valid_glb(128))
    with pytest.raises(ValueError, match="ceiling"):
        import_glb_assets(oversize, target_dir=dst_dir, max_bytes=64)

    # Symlink asset rejected.
    outside = tmp_path / "outside.glb"
    outside.write_bytes(_make_valid_glb(32))
    sym_dir = tmp_path / "sym"
    sym_dir.mkdir()
    (sym_dir / "manager.glb").symlink_to(outside)
    with pytest.raises(ValueError, match="Symlink"):
        import_glb_assets(sym_dir, target_dir=dst_dir)

    # Symlink source directory rejected.
    sym_src = tmp_path / "sym_src"
    sym_src.symlink_to(oversize)
    with pytest.raises(ValueError, match="Symlink"):
        import_glb_assets(sym_src, target_dir=dst_dir)


def test_env_override_and_studio3d_wheel_zero_glb(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    custom = tmp_path / "env-assets"
    monkeypatch.setenv("RAILDECK_STUDIO3D_ASSETS", str(custom))
    assert resolve_asset_dir() == custom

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
    (src_dir / "librarian.glb").write_bytes(_make_valid_glb(48))

    # Status empty.
    assert cli_app.main(["studio3d", "assets", "status", "--dir", str(cache_dir), "--json"]) == 0
    status_empty: dict[str, Any] = json.loads(capsys.readouterr().out)
    assert status_empty["mode"] == "procedural"
    assert status_empty["loaded_count"] == 0

    # Import -> status -> clear.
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

    assert cli_app.main(["studio3d", "assets", "clear", "--dir", str(cache_dir), "--json"]) == 0
    clr_out = json.loads(capsys.readouterr().out)
    assert clr_out["cleared"] is True

    # Actionable exit code 2 when raildeck_studio3d is unavailable.
    monkeypatch.setattr(studio3d_cmd, "_load_glb_module", lambda: None)
    rc_missing = cli_app.main(["studio3d", "assets", "status", "--dir", str(cache_dir)])
    assert rc_missing == 2
    assert "pip install raildeck[studio3d]" in capsys.readouterr().err
