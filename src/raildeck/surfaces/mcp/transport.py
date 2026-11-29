"""ErrorRecoveryTransport and JSON-RPC 2.0 MCP dispatcher with -32602 self-healing."""

from __future__ import annotations

import json
from typing import Any

from raildeck import __version__
from raildeck.surfaces.mcp._runtime import GATE_REVIEW_UI_URI, LazyMcpRuntime
from raildeck.surfaces.mcp.apps_ui import (
    MCP_APP_MIME_TYPE,
    OFFICE_MINI_UI_URI,
    list_mcp_app_resources,
    read_mcp_app_resource,
)
from raildeck.surfaces.mcp.catalog import CatalogToolEntry, ProgressiveCatalog
from raildeck.surfaces.mcp.registry import HUMAN_ONLY_FORBIDDEN_TOOLS

MCP_PROTOCOL_VERSION = "2025-03-26"
SERVER_NAME = "raildeck"
SERVER_VERSION = __version__

JSONRPC_PARSE_ERROR = -32700
JSONRPC_INVALID_REQUEST = -32600
JSONRPC_METHOD_NOT_FOUND = -32601
JSONRPC_INVALID_PARAMS = -32602
JSONRPC_INTERNAL_ERROR = -32603

_TASK_RPC_EFFECTS: dict[str, str] = {
    "tasks/create": "write",
    "tasks/get": "read",
    "tasks/list": "read",
    "tasks/cancel": "write",
}


def _ok(req_id: Any, result: dict[str, Any]) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _err(
    req_id: Any,
    code: int,
    message: str,
    data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    err: dict[str, Any] = {"code": code, "message": message}
    if data is not None:
        err["data"] = data
    return {"jsonrpc": "2.0", "id": req_id, "error": err}


def _cold_tool_message(tool_name: str) -> str:
    return (
        f"MCP tool {tool_name} is in scope but not loaded on this connection. "
        f'Call discover_tools with names: ["{tool_name}"] to load it and read its '
        "input schema, then call it again."
    )


def _plain_result(payload: dict[str, Any], *, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload, separators=(",", ":"))}],
        "structuredContent": payload,
        "isError": is_error,
    }


def _resource_templates() -> list[dict[str, Any]]:
    return [
        {
            "uriTemplate": "raildeck://evidence/{evidence_id}",
            "name": "Evidence",
            "mimeType": "application/json",
        },
        {
            "uriTemplate": "raildeck://run/{run_id}/status",
            "name": "Run Status",
            "mimeType": "application/json",
        },
        {
            "uriTemplate": OFFICE_MINI_UI_URI,
            "name": "Mini Visual Office UI",
            "mimeType": MCP_APP_MIME_TYPE,
        },
        {
            "uriTemplate": GATE_REVIEW_UI_URI,
            "name": "Gate Review UI",
            "mimeType": MCP_APP_MIME_TYPE,
        },
    ]


class ErrorRecoveryTransport:
    """JSON-RPC 2.0 MCP dispatcher with -32602 self-healing, broker gate, and 32 KiB delivery."""

    def __init__(self, catalog: ProgressiveCatalog, runtime: LazyMcpRuntime) -> None:
        self.catalog = catalog
        self.runtime = runtime

    def handle_message(
        self,
        message: dict[str, Any],
    ) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
        """Dispatch one JSON-RPC 2.0 message, returning (response_or_none, notifications)."""
        if not isinstance(message, dict) or message.get("jsonrpc") != "2.0":
            return _err(None, JSONRPC_INVALID_REQUEST, "Invalid JSON-RPC 2.0 request."), []
        method = message.get("method")
        if not isinstance(method, str) or not method:
            return _err(message.get("id"), JSONRPC_INVALID_REQUEST, "Missing JSON-RPC method."), []
        if "id" not in message:
            return None, []
        req_id = message["id"]
        params = message.get("params")
        pdict: dict[str, Any] = params if isinstance(params, dict) else {}
        try:
            return self._dispatch(req_id, method, pdict)
        except (ValueError, KeyError) as exc:
            return _err(req_id, JSONRPC_INVALID_PARAMS, str(exc)), []
        except Exception as exc:  # noqa: BLE001
            return _err(req_id, JSONRPC_INTERNAL_ERROR, str(exc)), []

    def _dispatch(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        if method == "initialize":
            proto = params.get("protocolVersion")
            return _ok(
                req_id,
                {
                    "protocolVersion": proto if isinstance(proto, str) else MCP_PROTOCOL_VERSION,
                    "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                    "capabilities": {
                        "tools": {"listChanged": True},
                        "resources": {"subscribe": False, "listChanged": False},
                        "experimental": {
                            "io.modelcontextprotocol/tasks": {},
                            "io.modelcontextprotocol/apps": {"sep": "SEP-1865"},
                        },
                    },
                },
            ), []
        if method == "ping":
            return _ok(req_id, {}), []
        if method == "tools/list":
            cur = params.get("cursor")
            page = self.catalog.list_tools_page(cursor=cur if isinstance(cur, str) else None)
            return _ok(req_id, page), []
        if method == "tools/call":
            return self._handle_tool_call(req_id, params)
        if method == "resources/list":
            return _ok(req_id, {"resources": list_mcp_app_resources()}), []
        if method == "resources/templates/list":
            return _ok(req_id, {"resourceTemplates": _resource_templates()}), []
        if method == "resources/read":
            uri = params.get("uri")
            if not isinstance(uri, str) or not uri:
                return _err(req_id, JSONRPC_INVALID_PARAMS, "Missing resource 'uri'."), []
            if uri.startswith("ui://raildeck/"):
                return _ok(req_id, read_mcp_app_resource(uri, self.runtime)), []
            return _ok(req_id, self.runtime.read_resource(uri)), []
        if method.startswith("tasks/"):
            return self._handle_task_rpc(req_id, method, params)
        return _err(req_id, JSONRPC_METHOD_NOT_FOUND, f"Unknown method: {method}"), []

    def _handle_task_rpc(
        self,
        req_id: Any,
        method: str,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        effect = _TASK_RPC_EFFECTS.get(method)
        if effect is None:
            return _err(req_id, JSONRPC_METHOD_NOT_FOUND, f"Unknown method: {method}"), []
        registered = self.catalog.in_scope_tools() | frozenset(_TASK_RPC_EFFECTS)
        dec = self.runtime.authorize_tool(method, effect, params, registered)
        if not dec.is_allowed:
            return _err(
                req_id,
                JSONRPC_INVALID_PARAMS,
                f"Task RPC '{method}' denied ({dec.rule_id}): {dec.reason}",
                data={"rule_id": dec.rule_id, "decision": dec.model_dump(mode="json")},
            ), []
        return _ok(req_id, self.runtime.handle_task_rpc(method, params)), []

    def _handle_tool_call(
        self,
        req_id: Any,
        params: dict[str, Any],
    ) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        raw_name = params.get("name")
        if not isinstance(raw_name, str) or not raw_name.strip():
            return _err(req_id, JSONRPC_INVALID_PARAMS, "Missing tool 'name'."), []
        name = raw_name.strip()
        raw_args = params.get("arguments")
        args: dict[str, Any] = raw_args if isinstance(raw_args, dict) else {}

        if name in HUMAN_ONLY_FORBIDDEN_TOOLS:
            dec = self.runtime.authorize_tool(name, "meta", args, self.catalog.in_scope_tools())
            return _err(
                req_id,
                JSONRPC_INVALID_PARAMS,
                f"Tool '{name}' is banned from model MCP ({dec.rule_id}): {dec.reason}",
                data={"rule_id": dec.rule_id, "human_only": True},
            ), []
        if self.catalog.is_unloaded_cold(name):
            recovery = {"tool": "discover_tools", "arguments": {"names": [name]}}
            return _err(
                req_id,
                JSONRPC_INVALID_PARAMS,
                _cold_tool_message(name),
                data={"tool": name, "recovery": recovery},
            ), []
        if not self.catalog.is_enabled(name):
            sug = self.catalog.suggest_advertised_tools(name)
            hint = f" Closest advertised tools: {', '.join(sug)}." if sug else ""
            return _err(
                req_id,
                JSONRPC_INVALID_PARAMS,
                f"Unknown or out-of-scope MCP tool '{name}'.{hint}",
                data={"tool": name, "suggestions": sug},
            ), []
        entry: CatalogToolEntry | None = self.catalog.get_in_scope(name)
        assert entry is not None
        dec = self.runtime.authorize_tool(name, entry.effect, args, self.catalog.in_scope_tools())
        if not dec.is_allowed:
            denied = {"denied": True, "decision": dec.model_dump(mode="json")}
            return _ok(req_id, _plain_result(denied, is_error=True)), []
        if name == "discover_tools":
            disc = self.catalog.discover_tools(args)
            notes = (
                [{"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}]
                if self.catalog.consume_list_changed()
                else []
            )
            return _ok(req_id, _plain_result(disc.payload)), notes
        res = self.runtime.execute_tool(name, args, self.catalog.result_budget_bytes)
        return _ok(req_id, res), []
