"""Optional Raildeck Studio 3D cutaway glass-office renderer (0 bytes in core wheel)."""

from raildeck_studio3d.renderer import render_studio3d_html
from raildeck_studio3d.scene import STUDIO3D_SCHEMA_VERSION, build_scene_graph

__all__ = [
    "STUDIO3D_SCHEMA_VERSION",
    "build_scene_graph",
    "render_studio3d_html",
]
