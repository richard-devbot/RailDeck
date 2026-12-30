"""Optional Raildeck Studio 3D cutaway glass-office renderer (0 bytes in core wheel)."""

from raildeck_studio3d.glb_assets import (
    ATTRIBUTIONS_FILENAME,
    CANONICAL_GLB_SLOTS,
    clear_glb_assets,
    import_glb_assets,
    inspect_glb_status,
    load_attributions_text,
    load_glb_manifest,
    resolve_asset_dir,
    resolve_verified_glb_path,
)
from raildeck_studio3d.renderer import build_studio3d_csp, render_studio3d_html
from raildeck_studio3d.scene import STUDIO3D_SCHEMA_VERSION, build_scene_graph

__all__ = [
    "ATTRIBUTIONS_FILENAME",
    "CANONICAL_GLB_SLOTS",
    "STUDIO3D_SCHEMA_VERSION",
    "build_scene_graph",
    "build_studio3d_csp",
    "clear_glb_assets",
    "import_glb_assets",
    "inspect_glb_status",
    "load_attributions_text",
    "load_glb_manifest",
    "render_studio3d_html",
    "resolve_asset_dir",
    "resolve_verified_glb_path",
]
