"""Optional Raildeck Studio 3D cutaway glass-office renderer (0 bytes in core wheel)."""

from raildeck_studio3d.glb_assets import (
    CANONICAL_GLB_SLOTS,
    clear_glb_assets,
    import_glb_assets,
    load_glb_manifest,
    resolve_asset_dir,
)
from raildeck_studio3d.renderer import render_studio3d_html
from raildeck_studio3d.scene import STUDIO3D_SCHEMA_VERSION, build_scene_graph

__all__ = [
    "CANONICAL_GLB_SLOTS",
    "STUDIO3D_SCHEMA_VERSION",
    "build_scene_graph",
    "clear_glb_assets",
    "import_glb_assets",
    "load_glb_manifest",
    "render_studio3d_html",
    "resolve_asset_dir",
]
