"""Auto-discovered Hub routes for A2A Agent Card, peer discovery, and JSON-RPC 2.0."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from raildeck.contracts import AutonomyLevel, BudgetCeiling, ToolEffect
from raildeck.kernel.ed25519 import Ed25519KeyPair
from raildeck.kernel.trust import resolve_effective_autonomy, resolve_raildeck_home
from raildeck.runtime.federation import FederationCoordinator
from raildeck.surfaces.a2a import A2ADispatcherConfig, A2ARpcDispatcher
from raildeck.surfaces.hub.auth import is_valid_host_header
from raildeck.surfaces.hub.routes import HttpRequest, HttpResponse, RouteTable, json_response

_NO_STORE: dict[str, str] = {"Cache-Control": "no-store"}
_ERR_PARSE = -32700


def attach_a2a_state(
    hub: Any,
    *,
    dispatcher: A2ARpcDispatcher | None = None,
    coordinator: FederationCoordinator | None = None,
) -> None:
    """Attach explicit `A2ARpcDispatcher` and/or `FederationCoordinator` to a `HubServer`."""
    if dispatcher is not None:
        hub.a2a_dispatcher = dispatcher
    if coordinator is not None:
        hub.federation_coordinator = coordinator


def _node_key_path(workspace_root: Path) -> Path:
    ws_hash = hashlib.sha256(str(workspace_root.resolve()).encode("utf-8")).hexdigest()[:16]
    return resolve_raildeck_home() / "keys" / f"a2a_node_{ws_hash}.json"


def _load_or_create_node_key(workspace_root: Path, *, create: bool = True) -> Ed25519KeyPair:
    key_path = _node_key_path(workspace_root)
    if key_path.is_file():
        return Ed25519KeyPair.load_private_key(key_path)
    pair = Ed25519KeyPair.generate()
    if create:
        pair.save_private_key(key_path)
    return pair


def _resolve_coordinator(hub: Any, *, allow_create_key: bool = True) -> FederationCoordinator:
    attached = getattr(hub, "federation_coordinator", None)
    if isinstance(attached, FederationCoordinator):
        return attached
    disp = getattr(hub, "a2a_dispatcher", None)
    if isinstance(disp, A2ARpcDispatcher) and disp.coordinator is not None:
        return disp.coordinator
    workspace = Path(hub.workspace_root)
    key = _load_or_create_node_key(workspace, create=allow_create_key)
    coord = FederationCoordinator(source_repo=workspace.name or "raildeck", signing_key=key)
    if allow_create_key or _node_key_path(workspace).is_file():
        hub.federation_coordinator = coord
    return coord


def _resolve_base_url(
    hub: Any,
    req: HttpRequest,
    fallback: str = "http://127.0.0.1:8770",
) -> str:
    bound = getattr(hub, "bound_base_url", None)
    if isinstance(bound, str) and bound.strip():
        return bound.strip()
    host = req.header("host").strip()
    if host and is_valid_host_header(host):
        return f"http://{host}"
    return fallback


def _derive_node_ceiling(workspace: Path, autonomy: AutonomyLevel) -> BudgetCeiling:
    effects = (
        frozenset({ToolEffect.READ, ToolEffect.META})
        if autonomy is AutonomyLevel.READ_ONLY_RECON
        else frozenset({ToolEffect.READ, ToolEffect.META, ToolEffect.WRITE})
    )
    return BudgetCeiling(allowed_effects=effects, allowed_paths=(str(workspace.resolve()),))


def _resolve_dispatcher(
    hub: Any, req: HttpRequest, *, allow_create_key: bool = True
) -> A2ARpcDispatcher:
    attached = getattr(hub, "a2a_dispatcher", None)
    if isinstance(attached, A2ARpcDispatcher):
        return attached
    coord = _resolve_coordinator(hub, allow_create_key=allow_create_key)
    workspace = Path(hub.workspace_root)
    autonomy = resolve_effective_autonomy(workspace).level
    cfg = A2ADispatcherConfig(
        repo_id=coord.source_repo,
        url=_resolve_base_url(hub, req),
        signing_key=coord.signing_key,
        workspace_root=str(workspace),
        autonomy_level=autonomy,
        node_ceiling=_derive_node_ceiling(workspace, autonomy),
    )
    dispatcher = A2ARpcDispatcher(hub.stores.tasks, cfg, coordinator=coord)
    if allow_create_key or _node_key_path(workspace).is_file():
        hub.a2a_dispatcher = dispatcher
    return dispatcher


def _route_agent_card(hub: Any, req: HttpRequest) -> HttpResponse:
    dispatcher = _resolve_dispatcher(hub, req, allow_create_key=False)
    url = _resolve_base_url(hub, req, fallback=dispatcher.config.url)
    return json_response(dispatcher.agent_card(url=url), headers=_NO_STORE)


def _route_federation_peers(hub: Any, _req: HttpRequest) -> HttpResponse:
    coord = _resolve_coordinator(hub, allow_create_key=False)
    peers = [card.model_dump(mode="json") for card in coord.list_peers()]
    return json_response(
        {"repo_id": coord.source_repo, "peers": peers, "count": len(peers)},
        headers=_NO_STORE,
    )


async def _route_a2a_rpc(hub: Any, req: HttpRequest) -> HttpResponse:
    # Defense-in-depth fail-closed approver verification on top of RouteTable auth_tier="approver".
    approver = hub.auth.verify_request_approver(req.headers)
    if approver is None:
        return json_response({"error": "Approver token required"}, status=403, headers=_NO_STORE)
    try:
        payload = req.json_body()
    except (UnicodeDecodeError, ValueError) as exc:
        return json_response(
            {
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": _ERR_PARSE, "message": f"Parse error: {exc}"},
            },
            status=400,
            headers=_NO_STORE,
        )
    dispatcher = _resolve_dispatcher(hub, req)
    caller_actor = f"approver:{approver.principal_id}"
    result = await dispatcher.handle_request(payload, caller_actor=caller_actor)
    return json_response(result, headers=_NO_STORE)


def register_routes(router: RouteTable) -> None:
    """Register A2A Agent Card, peer discovery, and fail-closed JSON-RPC routes on Hub."""
    router.add("GET", "/.well-known/agent.json", _route_agent_card, auth_tier="read")
    router.add("GET", "/api/federation/peers", _route_federation_peers, auth_tier="read")
    router.add("POST", "/a2a/rpc", _route_a2a_rpc, auth_tier="approver")


__all__ = ["attach_a2a_state", "register_routes"]
