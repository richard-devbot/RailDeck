"""Raildeck Hot/Cold Progressive MCP Server (Layer 5)."""

from __future__ import annotations

from typing import Any

from raildeck.surfaces.mcp._runtime import GATE_REVIEW_UI_URI, LazyMcpRuntime
from raildeck.surfaces.mcp.catalog import (
    DISCOVERY_REFRESH_GUIDANCE,
    CatalogConfig,
    CatalogIntegrityError,
    CatalogToolEntry,
    DeferredMcpCatalog,
    DiscoveryResult,
    ProgressiveCatalog,
)
from raildeck.surfaces.mcp.registry import (
    HOT_TOOL_NAMES,
    HUMAN_ONLY_FORBIDDEN_TOOLS,
    TOOL_FAMILIES,
    TOOL_REGISTRY,
    TOOL_SPECS,
    McpToolSpec,
)
from raildeck.surfaces.mcp.server import (
    HttpResponse,
    McpServerOptions,
    RaildeckMcpServer,
    RunningMcpHttpServer,
    StreamableHttpApp,
    run_http_server,
    run_stdio_server,
    serve_stdio_streams,
    start_http_server,
)
from raildeck.surfaces.mcp.transport import ErrorRecoveryTransport

_LAZY_TASK_EXPORTS = frozenset({"McpTaskManager", "map_task_state_to_mcp", "serialize_mcp_task"})


def __getattr__(name: str) -> Any:
    """Lazily expose MCP task helpers so initialize/tools/list never import kernel modules."""
    if name in _LAZY_TASK_EXPORTS:
        from raildeck.surfaces.mcp import tasks as mcp_tasks

        return getattr(mcp_tasks, name)
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


__all__ = [
    "DISCOVERY_REFRESH_GUIDANCE",
    "GATE_REVIEW_UI_URI",
    "HOT_TOOL_NAMES",
    "HUMAN_ONLY_FORBIDDEN_TOOLS",
    "TOOL_FAMILIES",
    "TOOL_REGISTRY",
    "TOOL_SPECS",
    "CatalogConfig",
    "CatalogIntegrityError",
    "CatalogToolEntry",
    "DeferredMcpCatalog",
    "DiscoveryResult",
    "ErrorRecoveryTransport",
    "HttpResponse",
    "LazyMcpRuntime",
    "McpServerOptions",
    "McpToolSpec",
    "ProgressiveCatalog",
    "RaildeckMcpServer",
    "RunningMcpHttpServer",
    "StreamableHttpApp",
    "run_http_server",
    "run_stdio_server",
    "serve_stdio_streams",
    "start_http_server",
]
