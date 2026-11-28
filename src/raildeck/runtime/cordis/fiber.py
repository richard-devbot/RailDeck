"""Cordis Fiber lifecycle unit with deterministic LIFO reversible effects (Layer 4)."""

from __future__ import annotations

import enum
import inspect
import itertools
import logging
from collections.abc import Callable
from typing import Any

log = logging.getLogger("raildeck.runtime.cordis")

Disposer = Callable[[], Any]
_FIBER_IDS = itertools.count(1)


class FiberState(enum.StrEnum):
    """Lifecycle states for a Cordis fiber."""

    PENDING = "pending"
    ACTIVE = "active"
    DISPOSING = "disposing"
    DISPOSED = "disposed"
    FAILED = "failed"


class EffectHandle:
    """Idempotent handle to a reversible side-effect disposer registered on a fiber."""

    __slots__ = ("_disposed", "_disposer", "_on_done", "label")

    def __init__(
        self,
        disposer: Disposer,
        *,
        label: str = "effect",
        on_done: Callable[[EffectHandle], None] | None = None,
    ) -> None:
        self._disposer = disposer
        self.label = label
        self._on_done = on_done
        self._disposed = False

    @property
    def disposed(self) -> bool:
        """Return True once this effect has been disposed."""
        return self._disposed

    @property
    def is_async(self) -> bool:
        """Return True if the registered disposer is an async coroutine function."""
        return inspect.iscoroutinefunction(self._disposer)

    def _mark_done(self) -> None:
        self._disposed = True
        if self._on_done is not None:
            self._on_done(self)

    def dispose(self) -> BaseException | None:
        """Run a synchronous disposer once, catching and returning any exception."""
        if self._disposed:
            return None
        if self.is_async:
            return RuntimeError(
                f"Async disposer '{self.label}' cannot run synchronously; use dispose_async()."
            )
        self._mark_done()
        try:
            result = self._disposer()
        except Exception as exc:  # noqa: BLE001
            log.exception("Disposer '%s' raised during sync dispose", self.label)
            return exc
        if inspect.isawaitable(result):
            # Close unawaited coroutine cleanly so Python never emits a leak warning.
            if inspect.iscoroutine(result):
                result.close()
            return RuntimeError(
                f"Disposer '{self.label}' returned an awaitable during sync dispose."
            )
        return None

    async def dispose_async(self) -> BaseException | None:
        """Run a sync or async disposer once, catching and returning any exception."""
        if self._disposed:
            return None
        self._mark_done()
        try:
            result = self._disposer()
            if inspect.isawaitable(result):
                await result
        except Exception as exc:  # noqa: BLE001
            log.exception("Disposer '%s' raised during async dispose", self.label)
            return exc
        return None

    def __call__(self) -> BaseException | None:
        return self.dispose()

    def __repr__(self) -> str:
        status = "disposed" if self._disposed else "active"
        return f"<EffectHandle {self.label!r} {status}>"


class Fiber:
    """Lifecycle unit owning child fibers, services, dependencies, and LIFO effects."""

    def __init__(
        self,
        name: str,
        *,
        parent: Fiber | None = None,
        declared_inject: tuple[str, ...] = (),
        declared_provide: tuple[str, ...] = (),
    ) -> None:
        self.fiber_id: str = f"fiber-{next(_FIBER_IDS)}"
        self.name: str = name
        self.parent: Fiber | None = parent
        self.state: FiberState = FiberState.PENDING
        self.error: BaseException | None = None
        self._declared_inject: tuple[str, ...] = tuple(declared_inject)
        self._declared_provide: tuple[str, ...] = tuple(declared_provide)
        self._children: list[Fiber] = []
        self._effects: list[EffectHandle] = []
        self._cleanup_stack: list[Fiber | EffectHandle] = []
        self._services: list[str] = []
        self._dependencies: list[str] = []
        self._disposal_errors: list[tuple[str, BaseException]] = []
        self._unrun_async_effects: list[str] = []

    @property
    def children(self) -> tuple[Fiber, ...]:
        """Return child fibers owned by this fiber in registration order."""
        return tuple(self._children)

    @property
    def provided_services(self) -> tuple[str, ...]:
        """Return service names currently registered by this fiber."""
        return tuple(self._services)

    @property
    def dependencies(self) -> tuple[str, ...]:
        """Return service names injected or declared as dependencies by this fiber."""
        return tuple(self._dependencies)

    @property
    def declared_inject(self) -> tuple[str, ...]:
        """Return service names declared as required before plugin activation."""
        return self._declared_inject

    @property
    def declared_provide(self) -> tuple[str, ...]:
        """Return service names declared as provided by this fiber."""
        return self._declared_provide

    @property
    def active_effects(self) -> tuple[EffectHandle, ...]:
        """Return registered effects that have not yet been disposed."""
        return tuple(eff for eff in self._effects if not eff.disposed)

    @property
    def disposal_errors(self) -> tuple[tuple[str, BaseException], ...]:
        """Return `(label, exception)` pairs captured while disposing this fiber."""
        return tuple(self._disposal_errors)

    @property
    def unrun_async_effects(self) -> tuple[str, ...]:
        """Return labels of async effects skipped during a synchronous `dispose()`."""
        return tuple(self._unrun_async_effects)

    @property
    def is_disposed(self) -> bool:
        """Return True if this fiber has finished disposal."""
        return self.state is FiberState.DISPOSED

    def add_child(self, child: Fiber) -> None:
        """Attach a child fiber to the unified LIFO cleanup stack."""
        if self.state in {FiberState.DISPOSING, FiberState.DISPOSED}:
            raise RuntimeError(f"Cannot add child '{child.name}' to disposed fiber '{self.name}'.")
        self._children.append(child)
        self._cleanup_stack.append(child)

    def effect(self, disposer: Disposer, *, label: str = "effect") -> EffectHandle:
        """Register a reversible cleanup hook executed in LIFO order on unload."""
        if self.state in {FiberState.DISPOSING, FiberState.DISPOSED}:
            raise RuntimeError(f"Cannot register effect '{label}' on disposed fiber '{self.name}'.")
        handle = EffectHandle(disposer, label=label)
        self._effects.append(handle)
        self._cleanup_stack.append(handle)
        return handle

    def record_service(self, name: str) -> None:
        """Track a service name registered by this fiber."""
        if name not in self._services:
            self._services.append(name)

    def unrecord_service(self, name: str) -> None:
        """Remove a service name once its registration effect is undone."""
        if name in self._services:
            self._services.remove(name)

    def record_dependency(self, name: str) -> None:
        """Track a service dependency requested by this fiber."""
        if name not in self._dependencies:
            self._dependencies.append(name)

    def dispose(self) -> tuple[tuple[str, BaseException], ...]:
        """Synchronously dispose child fibers and effects in strict LIFO order."""
        if self.state is FiberState.DISPOSED:
            return tuple(self._disposal_errors)
        self.state = FiberState.DISPOSING
        entries = list(reversed(self._cleanup_stack))
        self._cleanup_stack.clear()
        for entry in entries:
            self._dispose_entry_sync(entry)
        self.state = FiberState.DISPOSED
        return tuple(self._disposal_errors)

    def _dispose_entry_sync(self, entry: Fiber | EffectHandle) -> None:
        if isinstance(entry, Fiber):
            child_errors = entry.dispose()
            self._disposal_errors.extend(child_errors)
            return
        if entry.disposed:
            return
        if entry.is_async:
            self._unrun_async_effects.append(entry.label)
            return
        err = entry.dispose()
        if err is not None:
            self._disposal_errors.append((entry.label, err))

    async def dispose_async(self) -> tuple[tuple[str, BaseException], ...]:
        """Asynchronously dispose child fibers and effects in strict LIFO order."""
        if self.state is FiberState.DISPOSED:
            return tuple(self._disposal_errors)
        self.state = FiberState.DISPOSING
        entries = list(reversed(self._cleanup_stack))
        self._cleanup_stack.clear()
        for entry in entries:
            await self._dispose_entry_async(entry)
        self.state = FiberState.DISPOSED
        return tuple(self._disposal_errors)

    async def _dispose_entry_async(self, entry: Fiber | EffectHandle) -> None:
        if isinstance(entry, Fiber):
            child_errors = await entry.dispose_async()
            self._disposal_errors.extend(child_errors)
            return
        if entry.disposed:
            return
        err = await entry.dispose_async()
        if err is not None:
            self._disposal_errors.append((entry.label, err))

    def __repr__(self) -> str:
        return f"<Fiber {self.name!r} id={self.fiber_id} state={self.state.value}>"
