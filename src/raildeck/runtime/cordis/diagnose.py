"""Cordis microkernel diagnostics: active fibers, leaks, dangling services, and cycles."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol

from raildeck.runtime.cordis.fiber import Fiber, FiberState
from raildeck.runtime.cordis.scope import ScopeRegistry


@dataclass(frozen=True)
class ResourceProbe:
    """Tracks an external handle (DB connection, file lock, socket) for leak detection."""

    label: str
    owner_fiber_id: str
    is_open: Callable[[], bool]


class DiagnosableContext(Protocol):
    """Minimal read-only surface inspected by `diagnose_context` without circular imports."""

    @property
    def registry(self) -> ScopeRegistry:
        """Return the per-runtime service registry."""

    @property
    def is_disposed(self) -> bool:
        """Return True if the root context fiber is disposed."""

    def all_fibers(self) -> tuple[Fiber, ...]:
        """Return every fiber created in this context kernel."""

    def tracked_resources(self) -> tuple[ResourceProbe, ...]:
        """Return every registered resource liveness probe."""

    def active_listener_count(self) -> int:
        """Return the number of currently registered event listeners."""


@dataclass(frozen=True)
class DiagnosisReport:
    """Structured health and leak-audit snapshot for one Cordis `Context`."""

    ok: bool
    active_fibers: int
    disposed_fibers: int
    pending_fibers: tuple[str, ...]
    failed_fibers: tuple[str, ...]
    leaked_disposers: tuple[str, ...]
    dangling_services: tuple[str, ...]
    leaked_resources: tuple[str, ...]
    cycles: tuple[tuple[str, ...], ...]
    warnings: tuple[str, ...]


def _collect_leaked_disposers(fibers: tuple[Fiber, ...]) -> tuple[str, ...]:
    leaked: list[str] = []
    for fiber in fibers:
        if fiber.state is not FiberState.DISPOSED:
            continue
        for eff in fiber.active_effects:
            leaked.append(f"{fiber.name}:{eff.label}")
        for label in fiber.unrun_async_effects:
            leaked.append(f"{fiber.name}:unawaited:{label}")
        for label, exc in fiber.disposal_errors:
            leaked.append(f"{fiber.name}:error:{label}:{type(exc).__name__}")
    return tuple(leaked)


def _collect_dangling_services(
    registry: ScopeRegistry,
    fiber_by_id: dict[str, Fiber],
) -> tuple[str, ...]:
    dangling: list[str] = []
    for entry in registry.all_entries():
        owner = fiber_by_id.get(entry.owner_fiber_id)
        if owner is None or owner.state in {FiberState.DISPOSED, FiberState.FAILED}:
            dangling.append(f"{entry.name}@{entry.scope_id}")
    return tuple(dangling)


def _probe_is_open(probe: ResourceProbe) -> bool:
    try:
        return bool(probe.is_open())
    except Exception:  # noqa: BLE001
        # Fail-closed: an unreadable resource probe counts as potentially leaked.
        return True


def _collect_leaked_resources(
    probes: tuple[ResourceProbe, ...],
    fiber_by_id: dict[str, Fiber],
) -> tuple[str, ...]:
    leaked: list[str] = []
    for probe in probes:
        owner = fiber_by_id.get(probe.owner_fiber_id)
        is_closed_owner = owner is None or owner.state in {FiberState.DISPOSED, FiberState.FAILED}
        if is_closed_owner and _probe_is_open(probe):
            leaked.append(probe.label)
    return tuple(leaked)


def _build_dependency_graph(fibers: tuple[Fiber, ...]) -> dict[Fiber, list[Fiber]]:
    # Exclude the root host fiber (parent is None) so host provide()+inject() is not a false cycle.
    live = [
        f
        for f in fibers
        if f.parent is not None and f.state not in {FiberState.DISPOSED, FiberState.FAILED}
    ]
    providers: dict[str, list[Fiber]] = {}
    for fiber in live:
        for svc in (*fiber.declared_provide, *fiber.provided_services):
            providers.setdefault(svc, []).append(fiber)

    edges: dict[Fiber, list[Fiber]] = {fiber: [] for fiber in live}
    for fiber in live:
        needed = (*fiber.declared_inject, *fiber.dependencies)
        for svc in needed:
            for target in providers.get(svc, ()):
                if target not in edges[fiber]:
                    edges[fiber].append(target)
    return edges


def _find_sccs(edges: dict[Fiber, list[Fiber]]) -> list[list[Fiber]]:
    """Return strongly connected components containing at least one cycle."""
    index: dict[Fiber, int] = {}
    low: dict[Fiber, int] = {}
    stack: list[Fiber] = []
    on_stack: set[Fiber] = set()
    sccs: list[list[Fiber]] = []
    counter = 0

    def pop_component(root: Fiber) -> list[Fiber]:
        members: list[Fiber] = []
        while True:
            member = stack.pop()
            on_stack.discard(member)
            members.append(member)
            if member is root:
                return members

    def visit(node: Fiber) -> None:
        nonlocal counter
        index[node] = low[node] = counter
        counter += 1
        stack.append(node)
        on_stack.add(node)
        for nxt in edges[node]:
            if nxt not in index:
                visit(nxt)
                low[node] = min(low[node], low[nxt])
            elif nxt in on_stack:
                low[node] = min(low[node], index[nxt])
        if low[node] == index[node]:
            members = pop_component(node)
            if len(members) > 1 or node in edges[node]:
                sccs.append(members)

    for node in edges:
        if node not in index:
            visit(node)
    return sccs


def _extract_ring(
    start: Fiber,
    edges: dict[Fiber, list[Fiber]],
    within: set[Fiber],
) -> tuple[str, ...] | None:
    def walk(node: Fiber, path: list[Fiber]) -> list[Fiber] | None:
        for nxt in edges[node]:
            if nxt is start:
                return [*path, start]
            if nxt in within and nxt not in path:
                found = walk(nxt, [*path, nxt])
                if found is not None:
                    return found
        return None

    ring = walk(start, [start])
    return None if ring is None else tuple(f.name for f in ring)


def _detect_cycles(fibers: tuple[Fiber, ...]) -> tuple[tuple[str, ...], ...]:
    edges = _build_dependency_graph(fibers)
    cycles: list[tuple[str, ...]] = []
    for comp in _find_sccs(edges):
        start = min(comp, key=lambda f: f.fiber_id)
        ring = _extract_ring(start, edges, set(comp))
        if ring is not None:
            cycles.append(ring)
    return tuple(cycles)


def _build_warnings(
    report_items: tuple[
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[str, ...],
        tuple[tuple[str, ...], ...],
        int,
    ],
) -> tuple[str, ...]:
    pending, failed, disposers, dangling, resources, cycles, leaked_listeners = report_items
    warnings: list[str] = []
    if pending:
        warnings.append(f"Pending fibers waiting on missing services: {', '.join(pending)}")
    if failed:
        warnings.append(f"Failed fibers: {', '.join(failed)}")
    if disposers:
        warnings.append(f"Leaked or errored disposers: {', '.join(disposers)}")
    if dangling:
        warnings.append(f"Dangling services owned by disposed fibers: {', '.join(dangling)}")
    if resources:
        warnings.append(f"Leaked open resources after disposal: {', '.join(resources)}")
    for cycle in cycles:
        warnings.append(f"Dependency cycle detected: {' -> '.join(cycle)}")
    if leaked_listeners > 0:
        warnings.append(f"Leaked event listeners remaining after disposal: {leaked_listeners}")
    return tuple(warnings)


def diagnose_context(ctx: DiagnosableContext) -> DiagnosisReport:
    """Inspect a Cordis context for active fibers, leaks, dangling services, and cycles."""
    fibers = ctx.all_fibers()
    fiber_by_id = {f.fiber_id: f for f in fibers}
    active_states = {FiberState.ACTIVE, FiberState.PENDING, FiberState.DISPOSING}
    active_fibers = sum(1 for f in fibers if f.state in active_states)
    disposed_fibers = sum(1 for f in fibers if f.state is FiberState.DISPOSED)
    pending_fibers = tuple(f.name for f in fibers if f.state is FiberState.PENDING)
    failed_fibers = tuple(f.name for f in fibers if f.state is FiberState.FAILED)
    leaked_disposers = _collect_leaked_disposers(fibers)
    dangling_services = _collect_dangling_services(ctx.registry, fiber_by_id)
    leaked_resources = _collect_leaked_resources(ctx.tracked_resources(), fiber_by_id)
    cycles = _detect_cycles(fibers)
    leaked_listeners = ctx.active_listener_count() if ctx.is_disposed else 0

    warnings = _build_warnings(
        (
            pending_fibers,
            failed_fibers,
            leaked_disposers,
            dangling_services,
            leaked_resources,
            cycles,
            leaked_listeners,
        )
    )
    ok = not warnings
    return DiagnosisReport(
        ok=ok,
        active_fibers=active_fibers,
        disposed_fibers=disposed_fibers,
        pending_fibers=pending_fibers,
        failed_fibers=failed_fibers,
        leaked_disposers=leaked_disposers,
        dangling_services=dangling_services,
        leaked_resources=leaked_resources,
        cycles=cycles,
        warnings=warnings,
    )
