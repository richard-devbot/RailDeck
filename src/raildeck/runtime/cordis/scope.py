"""Isolated service scopes, capability attenuation layers, and per-runtime registry."""

from __future__ import annotations

import itertools
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any

_SCOPE_IDS = itertools.count(1)


class ServiceRegistrationError(RuntimeError):
    """Raised when registering a service fails validation or collides in the same scope."""


@dataclass(frozen=True)
class Layers:
    """Monotonic capability attenuation filter (`restrict` / `hide`) for a service scope."""

    allowed: frozenset[str] | None = None
    hidden: frozenset[str] = frozenset()

    @classmethod
    def restrict(cls, allowed: Iterable[str]) -> Layers:
        """Create a layer permitting only the listed service names."""
        return cls(allowed=frozenset(allowed))

    @classmethod
    def hide(cls, hidden: Iterable[str]) -> Layers:
        """Create a layer hiding the listed service names from resolution."""
        return cls(hidden=frozenset(hidden))

    def compose(self, other: Layers) -> Layers:
        """Combine two layers monotonically so child scopes can only narrow capabilities."""
        merged_hidden = self.hidden | other.hidden
        if self.allowed is not None and other.allowed is not None:
            merged_allowed: frozenset[str] | None = self.allowed & other.allowed
        elif self.allowed is not None:
            merged_allowed = self.allowed
        else:
            merged_allowed = other.allowed
        return Layers(allowed=merged_allowed, hidden=merged_hidden)

    def allows(self, name: str) -> bool:
        """Return True iff `name` is neither hidden nor excluded by an allowlist."""
        if name in self.hidden:
            return False
        return self.allowed is None or name in self.allowed


@dataclass(frozen=True)
class ServiceEntry:
    """Single registered service binding owned by one fiber inside one scope."""

    name: str
    service: Any
    owner_fiber_id: str
    scope_id: str


@dataclass(frozen=True)
class ServiceScope:
    """Immutable scope chain supporting lexical shadowing, isolation, interception, and layers."""

    scope_id: str = field(default_factory=lambda: f"scope-{next(_SCOPE_IDS)}")
    parent: ServiceScope | None = None
    layers: Layers = field(default_factory=Layers)
    isolated: frozenset[str] = frozenset()
    intercepts: Mapping[str, Any] = field(default_factory=dict)

    def child(self, name: str | None = None) -> ServiceScope:
        """Create a child scope inheriting this scope's layers and parent resolution chain."""
        scope_id = f"scope-{next(_SCOPE_IDS)}" if name is None else f"{name}-{next(_SCOPE_IDS)}"
        return ServiceScope(scope_id=scope_id, parent=self, layers=self.layers)

    def isolate(self, name: str) -> ServiceScope:
        """Return a child scope where `name` cannot fall through to parent bindings."""
        return ServiceScope(
            scope_id=f"iso-{name}-{next(_SCOPE_IDS)}",
            parent=self,
            layers=self.layers,
            isolated=frozenset({name}),
        )

    def shadow(self, names: Iterable[str]) -> ServiceScope:
        """Return a child scope isolating every name in `names` from parent bindings."""
        return ServiceScope(
            scope_id=f"shadow-{next(_SCOPE_IDS)}",
            parent=self,
            layers=self.layers,
            isolated=frozenset(names),
        )

    def apply_layers(self, layers: Layers) -> ServiceScope:
        """Return a child scope with monotonically composed capability attenuation layers."""
        return ServiceScope(
            scope_id=f"layer-{next(_SCOPE_IDS)}",
            parent=self,
            layers=self.layers.compose(layers),
        )

    def restrict(self, allowed: Iterable[str]) -> ServiceScope:
        """Return a child scope restricted strictly to `allowed` service names."""
        return self.apply_layers(Layers.restrict(allowed))

    def hide(self, hidden: Iterable[str]) -> ServiceScope:
        """Return a child scope hiding every service name in `hidden`."""
        return self.apply_layers(Layers.hide(hidden))

    def intercept(self, name: str, config: Any) -> ServiceScope:
        """Return a child scope attaching interception configuration for `name`."""
        return ServiceScope(
            scope_id=f"intercept-{name}-{next(_SCOPE_IDS)}",
            parent=self,
            layers=self.layers,
            intercepts={name: config},
        )

    def intercept_configs(self, name: str) -> tuple[Any, ...]:
        """Collect all intercepted configs for `name` from outermost to innermost scope."""
        collected: list[Any] = []
        cur: ServiceScope | None = self
        while cur is not None:
            if name in cur.intercepts:
                collected.append(cur.intercepts[name])
            cur = cur.parent
        collected.reverse()
        return tuple(collected)

    def allows(self, name: str) -> bool:
        """Return True iff every layer in the scope chain permits accessing `name`."""
        cur: ServiceScope | None = self
        while cur is not None:
            if not cur.layers.allows(name):
                return False
            cur = cur.parent
        return True


class ScopeRegistry:
    """Per-runtime isolated service registry with zero global mutable state."""

    def __init__(self) -> None:
        self._entries: dict[tuple[str, str], ServiceEntry] = {}

    def register(
        self,
        scope: ServiceScope,
        name: str,
        service: Any,
        owner_fiber_id: str,
    ) -> ServiceEntry:
        """Bind `service` under `(scope.scope_id, name)` owned by `owner_fiber_id`."""
        if not name or not name.strip():
            raise ServiceRegistrationError("Service name must be a non-empty string.")
        key = (scope.scope_id, name)
        if key in self._entries:
            existing = self._entries[key]
            raise ServiceRegistrationError(
                f"Service '{name}' is already registered in scope '{scope.scope_id}' "
                f"by fiber '{existing.owner_fiber_id}'."
            )
        entry = ServiceEntry(
            name=name,
            service=service,
            owner_fiber_id=owner_fiber_id,
            scope_id=scope.scope_id,
        )
        self._entries[key] = entry
        return entry

    def unregister(
        self,
        scope_id: str,
        name: str,
        owner_fiber_id: str | None = None,
    ) -> bool:
        """Remove the binding at `(scope_id, name)` if present and owned by `owner_fiber_id`."""
        key = (scope_id, name)
        entry = self._entries.get(key)
        if entry is None:
            return False
        if owner_fiber_id is not None and entry.owner_fiber_id != owner_fiber_id:
            return False
        del self._entries[key]
        return True

    def resolve(self, scope: ServiceScope, name: str) -> ServiceEntry | None:
        """Resolve `name` walking `scope` upward while honoring attenuation and isolation."""
        if not scope.allows(name):
            return None
        cur: ServiceScope | None = scope
        while cur is not None:
            if not cur.layers.allows(name):
                return None
            entry = self._entries.get((cur.scope_id, name))
            if entry is not None:
                return entry
            if name in cur.isolated:
                return None
            cur = cur.parent
        return None

    def entries_for_fiber(self, fiber_id: str) -> tuple[ServiceEntry, ...]:
        """Return every currently registered service owned by `fiber_id`."""
        return tuple(e for e in self._entries.values() if e.owner_fiber_id == fiber_id)

    def all_entries(self) -> tuple[ServiceEntry, ...]:
        """Return all service bindings currently held in this registry."""
        return tuple(self._entries.values())

    def __len__(self) -> int:
        return len(self._entries)
