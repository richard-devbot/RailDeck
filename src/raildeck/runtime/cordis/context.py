"""Cordis microkernel root Context with scoped DI, plugins, events, and async disposal."""

from __future__ import annotations

import inspect
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from typing import Any

from raildeck.runtime.cordis.diagnose import DiagnosisReport, ResourceProbe, diagnose_context
from raildeck.runtime.cordis.fiber import Disposer, EffectHandle, Fiber, FiberState
from raildeck.runtime.cordis.scope import Layers, ScopeRegistry, ServiceScope

PluginFn = Callable[["Context"], Any]
EventHandler = Callable[[Any], Any]


class CordisError(RuntimeError):
    """Base error raised by the Cordis microkernel."""


class ContextDisposedError(CordisError):
    """Raised when mutating or injecting from an already-disposed context."""


class ServiceNotFoundError(KeyError):
    """Raised when `inject(name)` cannot locate a service in the active scope chain."""


class ServiceAccessDeniedError(PermissionError):
    """Raised when a service is blocked by `Layers.restrict` or `Layers.hide`."""


@dataclass
class _PendingPlugin:
    fiber: Fiber
    ctx: Context
    fn: PluginFn


@dataclass
class _KernelCore:
    """Per-root isolated kernel state; zero global mutable singletons."""

    root_fiber: Fiber
    registry: ScopeRegistry = field(default_factory=ScopeRegistry)
    fibers: list[Fiber] = field(default_factory=list)
    resources: list[ResourceProbe] = field(default_factory=list)
    listeners: dict[str, list[tuple[str, EventHandler]]] = field(default_factory=dict)
    pending_plugins: list[_PendingPlugin] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.fibers.append(self.root_fiber)


class Context:
    """Composable microkernel root and fiber-scoped capability container."""

    def __init__(
        self,
        name: str = "root",
        *,
        _core: _KernelCore | None = None,
        _fiber: Fiber | None = None,
        _scope: ServiceScope | None = None,
    ) -> None:
        if _core is None:
            root_fiber = Fiber(name)
            root_fiber.state = FiberState.ACTIVE
            self._core = _KernelCore(root_fiber=root_fiber)
            self._fiber = root_fiber
            self._scope = ServiceScope(scope_id=f"root-{root_fiber.fiber_id}")
        else:
            assert _fiber is not None and _scope is not None
            self._core = _core
            self._fiber = _fiber
            self._scope = _scope

    @property
    def name(self) -> str:
        """Return the owning fiber's human-readable name."""
        return self._fiber.name

    @property
    def fiber(self) -> Fiber:
        """Return the fiber owning effects and plugins registered on this context."""
        return self._fiber

    @property
    def scope(self) -> ServiceScope:
        """Return the active service scope for this context."""
        return self._scope

    @property
    def registry(self) -> ScopeRegistry:
        """Return this microkernel's isolated per-runtime `ScopeRegistry`."""
        return self._core.registry

    @property
    def is_disposed(self) -> bool:
        """Return True once this context's fiber has been disposed."""
        return self._fiber.is_disposed

    def _assert_open(self) -> None:
        if self._fiber.state in {FiberState.DISPOSING, FiberState.DISPOSED}:
            raise ContextDisposedError(f"Context '{self.name}' has already been disposed.")

    def _derive_scope(self, new_scope: ServiceScope) -> Context:
        return Context(self.name, _core=self._core, _fiber=self._fiber, _scope=new_scope)

    def isolate(self, name: str) -> Context:
        """Return a derived context isolating service `name` from parent bindings."""
        return self._derive_scope(self._scope.isolate(name))

    def shadow(self, names: Iterable[str]) -> Context:
        """Return a derived context shadowing all listed service names."""
        return self._derive_scope(self._scope.shadow(names))

    def restrict(self, allowed: Iterable[str]) -> Context:
        """Return an attenuated context restricted strictly to `allowed` services."""
        return self._derive_scope(self._scope.restrict(allowed))

    def hide(self, hidden: Iterable[str]) -> Context:
        """Return an attenuated context hiding every service in `hidden`."""
        return self._derive_scope(self._scope.hide(hidden))

    def with_layers(self, layers: Layers) -> Context:
        """Return a derived context applying `layers` monotonically."""
        return self._derive_scope(self._scope.apply_layers(layers))

    def intercept(self, name: str, config: Any) -> Context:
        """Return a derived context attaching scope-local interception config for `name`."""
        return self._derive_scope(self._scope.intercept(name, config))

    def intercept_configs(self, name: str) -> tuple[Any, ...]:
        """Return all intercepted configs for `name` from outermost to innermost."""
        return self._scope.intercept_configs(name)

    def effect(self, disposer: Disposer, *, label: str = "effect") -> EffectHandle:
        """Register a reversible LIFO cleanup hook on this context's fiber."""
        self._assert_open()
        return self._fiber.effect(disposer, label=label)

    def track_resource(self, label: str, is_open: Callable[[], bool]) -> ResourceProbe:
        """Register an open-handle liveness probe checked by `diagnose_context`."""
        self._assert_open()
        probe = ResourceProbe(label=label, owner_fiber_id=self._fiber.fiber_id, is_open=is_open)
        self._core.resources.append(probe)
        return probe

    def provide(
        self,
        name: str,
        service: Any,
        *,
        disposer: Disposer | None = None,
    ) -> EffectHandle:
        """Register `service` in this scope with an automatic reversible unload hook."""
        self._assert_open()
        entry = self._core.registry.register(self._scope, name, service, self._fiber.fiber_id)
        self._fiber.record_service(name)

        def _unregister() -> None:
            self._core.registry.unregister(entry.scope_id, entry.name, entry.owner_fiber_id)
            self._fiber.unrecord_service(name)

        if disposer is not None and inspect.iscoroutinefunction(disposer):

            async def _cleanup_async() -> None:
                _unregister()
                await disposer()

            handle = self._fiber.effect(_cleanup_async, label=f"provide:{name}")
        else:

            def _cleanup() -> Any:
                _unregister()
                return disposer() if disposer is not None else None

            handle = self._fiber.effect(_cleanup, label=f"provide:{name}")
        self._try_activate_pending()
        return handle

    def inject(self, name: str) -> Any:
        """Resolve `name` in the current scope, enforcing `Layers` capability attenuation."""
        self._assert_open()
        if not self._scope.allows(name):
            raise ServiceAccessDeniedError(
                f"Service '{name}' is denied by scope attenuation layers on '{self.name}'."
            )
        self._fiber.record_dependency(name)
        entry = self._core.registry.resolve(self._scope, name)
        if entry is None:
            raise ServiceNotFoundError(
                f"Service '{name}' is not available in scope '{self._scope.scope_id}'."
            )
        return entry.service

    def get(self, name: str, default: Any = None) -> Any:
        """Resolve `name` or return `default` when absent or attenuated."""
        if self.is_disposed or not self._scope.allows(name):
            return default
        entry = self._core.registry.resolve(self._scope, name)
        return default if entry is None else entry.service

    def plugin(
        self,
        fn: PluginFn,
        *,
        name: str | None = None,
        inject: Iterable[str] = (),
        provide: Iterable[str] = (),
    ) -> Fiber:
        """Mount `fn(child_ctx)` in a child fiber with isolated child scope and LIFO cleanup."""
        self._assert_open()
        raw_name = name if name is not None else getattr(fn, "__name__", type(fn).__name__)
        plugin_name = str(raw_name)
        req_inject = tuple(inject)
        req_provide = tuple(provide)
        child_fiber = Fiber(
            plugin_name,
            parent=self._fiber,
            declared_inject=req_inject,
            declared_provide=req_provide,
        )
        child_ctx = Context(plugin_name, _core=self._core, _fiber=child_fiber, _scope=self._scope)
        self._core.fibers.append(child_fiber)
        self._fiber.add_child(child_fiber)

        if self._deps_ready(self._scope, req_inject):
            self._activate_plugin(child_fiber, child_ctx, fn)
        else:
            self._core.pending_plugins.append(_PendingPlugin(child_fiber, child_ctx, fn))
        return child_fiber

    def _deps_ready(self, scope: ServiceScope, deps: tuple[str, ...]) -> bool:
        return all(self._core.registry.resolve(scope, dep) is not None for dep in deps)

    def _activate_plugin(self, fiber: Fiber, ctx: Context, fn: PluginFn) -> None:
        try:
            fn(ctx)
        except Exception as exc:
            fiber.error = exc
            fiber.dispose()
            fiber.state = FiberState.FAILED
            raise
        fiber.state = FiberState.ACTIVE
        self._try_activate_pending()

    def _try_activate_pending(self) -> None:
        while True:
            ready: list[_PendingPlugin] = []
            remaining: list[_PendingPlugin] = []
            for item in self._core.pending_plugins:
                if item.fiber.state is not FiberState.PENDING:
                    continue
                if self._deps_ready(item.ctx.scope, item.fiber.declared_inject):
                    ready.append(item)
                else:
                    remaining.append(item)
            # Commit remaining before activating so re-entrant provide() never double-activates.
            self._core.pending_plugins = remaining
            if not ready:
                return
            for item in ready:
                if item.fiber.state is FiberState.PENDING:
                    self._activate_plugin(item.fiber, item.ctx, item.fn)

    def on(self, event: str, handler: EventHandler) -> EffectHandle:
        """Subscribe `handler(payload)` to `event` with automatic unsubscribe on unload."""
        self._assert_open()
        record = (self._fiber.fiber_id, handler)
        bucket = self._core.listeners.setdefault(event, [])
        bucket.append(record)

        def _unsubscribe() -> None:
            entries = self._core.listeners.get(event)
            if entries is not None and record in entries:
                entries.remove(record)
                if not entries:
                    self._core.listeners.pop(event, None)

        return self._fiber.effect(_unsubscribe, label=f"on:{event}")

    def emit(self, event: str, payload: Any = None) -> list[Any]:
        """Synchronously emit `event` with `payload` to all listeners on this kernel."""
        results: list[Any] = []
        for _, handler in list(self._core.listeners.get(event, ())):
            results.append(handler(payload))
        return results

    async def emit_async(self, event: str, payload: Any = None) -> list[Any]:
        """Emit `event` with `payload`, awaiting any async handlers in registration order."""
        results: list[Any] = []
        for _, handler in list(self._core.listeners.get(event, ())):
            outcome = handler(payload)
            if inspect.isawaitable(outcome):
                outcome = await outcome
            results.append(outcome)
        return results

    def dispose(self) -> tuple[tuple[str, BaseException], ...]:
        """Synchronously dispose this context's fiber and all child fibers/effects."""
        return self._fiber.dispose()

    async def dispose_async(self) -> tuple[tuple[str, BaseException], ...]:
        """Asynchronously dispose this context's fiber and all child fibers/effects."""
        return await self._fiber.dispose_async()

    def all_fibers(self) -> tuple[Fiber, ...]:
        """Return every fiber tracked by this microkernel root."""
        return tuple(self._core.fibers)

    def tracked_resources(self) -> tuple[ResourceProbe, ...]:
        """Return every open-handle resource probe tracked by this microkernel root."""
        return tuple(self._core.resources)

    def active_listener_count(self) -> int:
        """Return total number of active event listeners registered on this kernel."""
        return sum(len(entries) for entries in self._core.listeners.values())

    def diagnose(self) -> DiagnosisReport:
        """Return a `DiagnosisReport` inspecting active fibers, leaks, and cycles."""
        return diagnose_context(self)
