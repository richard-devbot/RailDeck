"""Virtual desktop backends (Tier 4 CDP + explicit simulated test backend) & PiP store."""

from __future__ import annotations

import base64
import html
import json
import threading
import time
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Protocol, runtime_checkable

from raildeck.contracts import (
    ComputerActionKind,
    ComputerProposal,
    DesktopObservation,
    sha256_hex,
    utc_now,
)
from raildeck.kernel.os_compat import atomic_write_bytes, set_private_dir
from raildeck.runtime.computer_use.cdp import HeadlessChromiumSession


@dataclass(frozen=True)
class VirtualDesktopSnapshot:
    """Bundled virtual desktop observation paired with raw PNG/SVG frame bytes."""

    observation: DesktopObservation
    frame_bytes: bytes
    frame_mime: str
    current_url: str


@runtime_checkable
class VirtualDesktopBackend(Protocol):
    """Synchronous Tier 4 virtual desktop protocol (offloaded via `asyncio.to_thread`)."""

    @property
    def backend_name(self) -> str: ...

    def observe(self) -> VirtualDesktopSnapshot: ...

    def execute(self, proposal: ComputerProposal) -> None: ...


@runtime_checkable
class AsyncVirtualDesktopBackend(Protocol):
    """Native async Tier 4 virtual desktop protocol (used by CDP headless Chromium)."""

    @property
    def backend_name(self) -> str: ...

    async def aobserve(self) -> VirtualDesktopSnapshot: ...

    async def aexecute(self, proposal: ComputerProposal) -> None: ...


@dataclass(frozen=True)
class PipSessionSnapshot:
    """Live PiP preview snapshot rendered by the Hub Virtual-Desktop monitor grid."""

    desk_id: str
    run_id: str
    task_id: str
    display_backend: str
    active_app: str
    window_title: str
    current_url: str
    step_status: str
    frame_sha256: str
    frame_mime: str
    frame_b64: str
    updated_at: str
    ambiguous_entry_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize snapshot to a plain JSON-safe dictionary."""
        return asdict(self)


class PipFrameStore:
    """Thread-safe live frame snapshot store with optional workspace JSON persistence."""

    def __init__(self, snapshot_path: Path | str | None = None) -> None:
        self._lock = threading.Lock()
        self._path = None if snapshot_path is None else Path(snapshot_path).resolve()
        self._sessions: dict[str, PipSessionSnapshot] = {}
        if self._path is not None:
            set_private_dir(self._path.parent)
            self._load_unlocked()

    def _load_unlocked(self) -> None:
        if self._path is None or not self._path.is_file():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if not isinstance(raw, list):
            return
        for item in raw:
            if isinstance(item, dict) and isinstance(item.get("desk_id"), str):
                snap = PipSessionSnapshot(
                    desk_id=str(item["desk_id"]),
                    run_id=str(item.get("run_id", "")),
                    task_id=str(item.get("task_id", "")),
                    display_backend=str(item.get("display_backend", "")),
                    active_app=str(item.get("active_app", "")),
                    window_title=str(item.get("window_title", "")),
                    current_url=str(item.get("current_url", "")),
                    step_status=str(item.get("step_status", "idle")),
                    frame_sha256=str(item.get("frame_sha256", "")),
                    frame_mime=str(item.get("frame_mime", "image/svg+xml")),
                    frame_b64=str(item.get("frame_b64", "")),
                    updated_at=str(item.get("updated_at", "")),
                    ambiguous_entry_id=(
                        None
                        if item.get("ambiguous_entry_id") is None
                        else str(item["ambiguous_entry_id"])
                    ),
                )
                self._sessions[snap.desk_id] = snap

    def _persist_unlocked(self) -> None:
        if self._path is None:
            return
        payload = json.dumps(
            [s.to_dict() for s in self._sessions.values()],
            separators=(",", ":"),
        ).encode("utf-8")
        atomic_write_bytes(self._path, payload, readonly=False)

    def update(self, snapshot: PipSessionSnapshot) -> None:
        """Store and persist the latest live PiP snapshot for a desk."""
        with self._lock:
            self._sessions[snapshot.desk_id] = snapshot
            self._persist_unlocked()

    def clear_ambiguous(self, entry_id: str) -> None:
        """Mark any desk blocked on `entry_id` as reconciled."""
        with self._lock:
            changed = False
            for desk_id, snap in list(self._sessions.items()):
                if snap.ambiguous_entry_id == entry_id:
                    self._sessions[desk_id] = PipSessionSnapshot(
                        **{
                            **snap.to_dict(),
                            "step_status": "reconciled",
                            "ambiguous_entry_id": None,
                        }
                    )
                    changed = True
            if changed:
                self._persist_unlocked()

    def list_sessions(self) -> tuple[PipSessionSnapshot, ...]:
        """Return all current PiP session snapshots ordered by desk_id."""
        with self._lock:
            if self._path is not None and not self._sessions:
                self._load_unlocked()
            return tuple(self._sessions[k] for k in sorted(self._sessions))


def _render_simulated_svg(
    app: str,
    title: str,
    url: str,
    status_line: str,
) -> bytes:
    """Render deterministic SVG preview bytes for `SimulatedVirtualDesktop`."""
    svg = (
        '<svg xmlns="http://www.w3.org/2000/svg" width="480" height="270" viewBox="0 0 480 270">'
        '<rect width="480" height="270" fill="#0d1420"/>'
        '<rect x="0" y="0" width="480" height="32" fill="#162133"/>'
        f'<text x="12" y="21" fill="#38bdf8" font-family="monospace" font-size="12">'
        f"{html.escape(app)} — {html.escape(title)}</text>"
        f'<text x="12" y="56" fill="#9fb0c7" font-family="monospace" font-size="11">'
        f"URL: {html.escape(url)}</text>"
        '<rect x="12" y="72" width="456" height="148" rx="6" fill="#131a26" stroke="#253349"/>'
        f'<text x="24" y="110" fill="#e6edf7" font-family="monospace" font-size="12">'
        f"{html.escape(status_line)}</text>"
        '<text x="24" y="246" fill="#34d399" font-family="monospace" font-size="10">'
        "Tier 4 simulated-virtual-desktop</text></svg>"
    )
    return svg.encode("utf-8")


class SimulatedVirtualDesktop:
    """Deterministic in-memory Tier 4 test backend (explicitly `simulated-virtual-desktop`)."""

    backend_name = "simulated-virtual-desktop"

    def __init__(
        self,
        *,
        active_app: str = "chromium-virtual",
        current_url: str = "https://app.local/dashboard",
        io_delay_s: float = 0.0,
    ) -> None:
        self.active_app = active_app
        self.window_title = "Raildeck QA Virtual Desktop"
        self.current_url = current_url
        self.signed_identity = "tier4:simulated-virtual-desktop"
        self.occluded = False
        self.io_delay_s = io_delay_s
        self.scroll_y = 0
        self.typed_values: dict[str, str] = {}
        self.action_log: list[str] = []
        self._step_counter = 0
        self._elements: list[dict[str, Any]] = [
            {
                "ref": "btn-submit",
                "role": "button",
                "label": "Submit",
                "bounds": [24, 130, 120, 34],
            },
            {
                "ref": "input-email",
                "role": "textbox",
                "label": "Email",
                "bounds": [24, 86, 260, 32],
            },
            {"ref": "link-docs", "role": "link", "label": "Docs", "bounds": [160, 130, 90, 34]},
        ]

    def _simulate_blocking_io(self) -> None:
        # Runs strictly on worker thread via asyncio.to_thread; never inside async def.
        if self.io_delay_s > 0.0:
            time.sleep(self.io_delay_s)

    def observe(self) -> VirtualDesktopSnapshot:
        """Capture deterministic SVG frame bytes and semantic element tree."""
        self._simulate_blocking_io()
        self._step_counter += 1
        last = self.action_log[-1] if self.action_log else "ready"
        status_line = f"Step #{self._step_counter} | last={last} | scroll={self.scroll_y}"
        frame = _render_simulated_svg(
            self.active_app,
            self.window_title,
            self.current_url,
            status_line,
        )
        digest = sha256_hex(frame)
        obs = DesktopObservation(
            observation_id=f"obs-{self._step_counter}-{uuid.uuid4().hex[:8]}",
            display_backend=self.backend_name,
            active_app=self.active_app,
            window_title=self.window_title,
            signed_identity=self.signed_identity,
            occluded=self.occluded,
            elements=tuple(dict(el) for el in self._elements),
            frame_sha256=digest,
            observed_at=utc_now(),
        )
        return VirtualDesktopSnapshot(
            observation=obs,
            frame_bytes=frame,
            frame_mime="image/svg+xml",
            current_url=self.current_url,
        )

    def execute(self, proposal: ComputerProposal) -> None:
        """Apply one authorized proposal to the simulated virtual desktop state."""
        self._simulate_blocking_io()
        if proposal.kind is ComputerActionKind.CLICK:
            self.action_log.append(f"click:{proposal.target_ref or 'viewport'}")
        elif proposal.kind is ComputerActionKind.TYPE_TEXT:
            ref = proposal.target_ref or "active"
            self.typed_values[ref] = proposal.text or ""
            self.action_log.append(f"type:{ref}:{len(proposal.text or '')}ch")
        elif proposal.kind is ComputerActionKind.HOTKEY:
            self.action_log.append(f"hotkey:{proposal.shortcut or ''}")
        elif proposal.kind is ComputerActionKind.SCROLL:
            self.scroll_y += 240
            self.action_log.append(f"scroll:{self.scroll_y}")
        elif proposal.kind is ComputerActionKind.NAVIGATE and proposal.url:
            self.current_url = proposal.url
            self.window_title = f"Virtual Browser — {proposal.url}"
            self.action_log.append(f"navigate:{proposal.url}")
        elif proposal.kind is ComputerActionKind.SCREENSHOT:
            self.action_log.append("screenshot")


class HeadlessBrowserDesktop:
    """Tier 4 primary headless Chromium CDP virtual desktop backend."""

    backend_name = "cdp-headless-chromium"

    def __init__(self, session: HeadlessChromiumSession) -> None:
        self._session = session
        self._obs_seq = 0

    @classmethod
    async def start(
        cls,
        *,
        binary_path: Path | None = None,
        timeout: float = 10.0,
    ) -> HeadlessBrowserDesktop:
        """Launch headless Chromium and return a connected Tier 4 desktop backend."""
        session = await HeadlessChromiumSession.launch(binary_path=binary_path, timeout=timeout)
        await session.client.send_command("Page.enable")
        await session.client.send_command("Runtime.enable")
        return cls(session)

    async def aobserve(self) -> VirtualDesktopSnapshot:
        """Capture real PNG screenshot + page title/URL via Chrome DevTools Protocol."""
        self._obs_seq += 1
        meta_res = await self._session.client.send_command(
            "Runtime.evaluate",
            {
                "expression": "JSON.stringify({title: document.title, url: location.href})",
                "returnByValue": True,
            },
        )
        raw_val = str(meta_res.get("result", {}).get("value", "{}"))
        meta = json.loads(raw_val) if raw_val.startswith("{") else {}
        title = str(meta.get("title") or "Headless Chromium")
        url = str(meta.get("url") or "about:blank")
        shot = await self._session.client.send_command("Page.captureScreenshot", {"format": "png"})
        frame = base64.b64decode(str(shot.get("data", "")))
        obs = DesktopObservation(
            observation_id=f"cdp-{self._obs_seq}-{uuid.uuid4().hex[:8]}",
            display_backend=self.backend_name,
            active_app="chromium-headless",
            window_title=title,
            signed_identity="tier4:cdp-headless-chromium",
            occluded=False,
            elements=(),
            frame_sha256=sha256_hex(frame),
            observed_at=utc_now(),
        )
        return VirtualDesktopSnapshot(
            observation=obs,
            frame_bytes=frame,
            frame_mime="image/png",
            current_url=url,
        )

    async def aexecute(self, proposal: ComputerProposal) -> None:
        """Dispatch one authorized proposal via CDP commands."""
        client = self._session.client
        if proposal.kind is ComputerActionKind.NAVIGATE and proposal.url:
            await client.send_command("Page.navigate", {"url": proposal.url})
        elif proposal.kind is ComputerActionKind.TYPE_TEXT and proposal.text:
            await client.send_command("Input.insertText", {"text": proposal.text})
        elif proposal.kind is ComputerActionKind.SCROLL:
            await client.send_command(
                "Input.dispatchMouseEvent",
                {"type": "mouseWheel", "x": 100, "y": 100, "deltaX": 0, "deltaY": 240},
            )
        elif proposal.kind is ComputerActionKind.CLICK:
            await client.send_command(
                "Input.dispatchMouseEvent",
                {"type": "mousePressed", "x": 100, "y": 100, "button": "left", "clickCount": 1},
            )
            await client.send_command(
                "Input.dispatchMouseEvent",
                {"type": "mouseReleased", "x": 100, "y": 100, "button": "left", "clickCount": 1},
            )
        elif proposal.kind is ComputerActionKind.HOTKEY and proposal.shortcut:
            await client.send_command(
                "Input.dispatchKeyEvent",
                {"type": "keyDown", "key": proposal.shortcut},
            )
            await client.send_command(
                "Input.dispatchKeyEvent",
                {"type": "keyUp", "key": proposal.shortcut},
            )

    async def close(self) -> None:
        """Terminate headless Chromium and close CDP socket."""
        await self._session.close()
