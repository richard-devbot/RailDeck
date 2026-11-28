"""Stable semantic ref registry (`aN`/`wN`/`rN`) for governed computer-use (Layer 4)."""

from __future__ import annotations

import math
from collections import OrderedDict
from collections.abc import Hashable
from dataclasses import dataclass
from typing import Any, Literal

RefKind = Literal["a", "w", "r"]

_DEFAULT_TABLE_CAPACITY = 4096


@dataclass(frozen=True)
class ElementTarget:
    """Resolved interactive DOM/AX target anchored to a semantic `rN` ref and bounding box."""

    ref: str
    backend_node_id: int
    role: str
    name: str
    bounds: tuple[float, float, float, float]

    @property
    def center(self) -> tuple[float, float]:
        """Return the exact `(cx, cy)` center coordinate for this target's bounding box."""
        x, y, width, height = self.bounds
        return (x + width / 2.0, y + height / 2.0)

    def to_dict(self) -> dict[str, Any]:
        """Serialize target to a finite JSON-safe dict for `DesktopObservation.elements`."""
        x, y, width, height = self.bounds
        return {
            "ref": self.ref,
            "backend_node_id": self.backend_node_id,
            "role": self.role,
            "name": self.name,
            "bounds": [round(x, 2), round(y, 2), round(width, 2), round(height, 2)],
        }


def _validate_bounds(
    bounds: tuple[float, float, float, float],
) -> tuple[float, float, float, float]:
    x, y, width, height = (float(v) for v in bounds)
    if not all(math.isfinite(v) for v in (x, y, width, height)):
        raise ValueError(f"Element bounds must be finite numbers, got {bounds!r}.")
    if width <= 0.0 or height <= 0.0:
        raise ValueError(f"Element bounds must have positive width and height, got {bounds!r}.")
    return (x, y, width, height)


class SemanticRefTable:
    """Assigns monotonic `aN`/`wN`/`rN` refs and resolves `rN` element click centers."""

    def __init__(self, *, capacity: int = _DEFAULT_TABLE_CAPACITY) -> None:
        if capacity <= 0:
            raise ValueError("SemanticRefTable capacity must be positive.")
        self._capacity = capacity
        self._next: dict[RefKind, int] = {"a": 1, "w": 1, "r": 1}
        self._refs: dict[RefKind, OrderedDict[Hashable, str]] = {
            "a": OrderedDict(),
            "w": OrderedDict(),
            "r": OrderedDict(),
        }
        self._elements: OrderedDict[str, ElementTarget] = OrderedDict()

    def assign(self, kind: RefKind, handle: Hashable) -> str:
        """Return the stable ref for `handle`, issuing the next monotonic number if unseen."""
        bucket = self._refs[kind]
        existing = bucket.get(handle)
        if existing is not None:
            bucket.move_to_end(handle)
            return existing
        ref = f"{kind}{self._next[kind]}"
        self._next[kind] += 1
        bucket[handle] = ref
        if len(bucket) > self._capacity:
            _, evicted_ref = bucket.popitem(last=False)
            if kind == "r":
                self._elements.pop(evicted_ref, None)
        return ref

    def bind_element(
        self,
        backend_node_id: int,
        role: str,
        name: str,
        bounds: tuple[float, float, float, float],
    ) -> ElementTarget:
        """Assign or reuse an `rN` ref for `backend_node_id` and store its current target."""
        valid_bounds = _validate_bounds(bounds)
        ref = self.assign("r", backend_node_id)
        target = ElementTarget(
            ref=ref,
            backend_node_id=backend_node_id,
            role=role,
            name=name,
            bounds=valid_bounds,
        )
        self._elements[ref] = target
        self._elements.move_to_end(ref)
        return target

    def register(self, target: ElementTarget) -> ElementTarget:
        """Store an explicitly constructed `ElementTarget` under its `ref`."""
        valid_bounds = _validate_bounds(target.bounds)
        clean = ElementTarget(
            ref=target.ref,
            backend_node_id=target.backend_node_id,
            role=target.role,
            name=target.name,
            bounds=valid_bounds,
        )
        self._refs["r"][clean.backend_node_id] = clean.ref
        self._elements[clean.ref] = clean
        self._elements.move_to_end(clean.ref)
        return clean

    def get(self, ref: str) -> ElementTarget | None:
        """Look up a currently visible `ElementTarget` by `rN` ref."""
        return self._elements.get(ref)

    def resolve_center(self, ref: str) -> tuple[float, float]:
        """Resolve exact `(cx, cy)` center for `ref`, failing closed when unknown or invalid."""
        target = self._elements.get(ref)
        if target is None:
            raise ValueError(f"Unknown or stale semantic element ref: {ref!r}")
        _validate_bounds(target.bounds)
        return target.center

    def elements(self) -> tuple[ElementTarget, ...]:
        """Return all active registered element targets in observation order."""
        return tuple(self._elements.values())

    def begin_capture(self) -> None:
        """Clear active screen targets before a new capture while preserving stable handle refs."""
        self._elements.clear()

    def reset(self) -> None:
        """Deterministically clear all counters, handle mappings, and registered elements."""
        self._next = {"a": 1, "w": 1, "r": 1}
        for bucket in self._refs.values():
            bucket.clear()
        self._elements.clear()

    def __len__(self) -> int:
        return len(self._elements)
