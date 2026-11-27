"""Pure-stdlib RFC 6455 WebSocket handshake, frame codec, and persisted Outbox EventHub."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import secrets
import struct
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from raildeck.contracts import OutboxEvent

WS_MAGIC_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
OP_CONTINUATION = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

_WS_FRAME_BOUND = 1_048_576
_SUB_QUEUE_BOUND = 256


@dataclass(frozen=True)
class WsFrame:
    """Decoded RFC 6455 WebSocket frame."""

    opcode: int
    payload: bytes
    fin: bool = True

    def text(self) -> str:
        """Decode frame payload as UTF-8 text."""
        return self.payload.decode("utf-8")


@dataclass(frozen=True)
class WsSessionConfig:
    """Configuration for a live WebSocket event streaming session."""

    run_id: str | None = None
    initial_events: tuple[dict[str, Any], ...] = ()
    send_connected_frame: bool = True


def compute_accept_key(sec_websocket_key: str) -> str:
    """Compute RFC 6455 `Sec-WebSocket-Accept` digest for a client handshake key."""
    combined = (sec_websocket_key.strip() + WS_MAGIC_GUID).encode("ascii")
    return base64.b64encode(hashlib.sha1(combined).digest()).decode("ascii")


def is_websocket_upgrade(headers: Mapping[str, str]) -> bool:
    """Return True iff HTTP headers request a valid RFC 6455 WebSocket upgrade."""
    norm = {k.lower(): v for k, v in headers.items()}
    upgrade = norm.get("upgrade", "").lower()
    connection = norm.get("connection", "").lower()
    version = norm.get("sec-websocket-version", "").strip()
    key = norm.get("sec-websocket-key", "").strip()
    return "websocket" in upgrade and "upgrade" in connection and version == "13" and bool(key)


def build_handshake_response(sec_websocket_key: str) -> bytes:
    """Build raw HTTP/1.1 101 Switching Protocols response bytes for RFC 6455."""
    accept = compute_accept_key(sec_websocket_key)
    lines = [
        "HTTP/1.1 101 Switching Protocols",
        "Upgrade: websocket",
        "Connection: Upgrade",
        f"Sec-WebSocket-Accept: {accept}",
        "",
        "",
    ]
    return "\r\n".join(lines).encode("ascii")


def _xor_mask(data: bytes, mask_key: bytes) -> bytes:
    return bytes(b ^ mask_key[idx & 3] for idx, b in enumerate(data))


def encode_frame(
    payload: bytes | str,
    *,
    opcode: int = OP_TEXT,
    mask: bool = False,
) -> bytes:
    """Encode a single FIN RFC 6455 frame (unmasked server-to-client by default)."""
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    length = len(raw)
    if length > _WS_FRAME_BOUND:
        raise ValueError(f"WebSocket payload exceeds bound ({length} > {_WS_FRAME_BOUND})")
    first_byte = 0x80 | (opcode & 0x0F)
    mask_bit = 0x80 if mask else 0x00
    header = bytearray([first_byte])
    if length < 126:
        header.append(mask_bit | length)
    elif length <= 65_535:
        header.append(mask_bit | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(mask_bit | 127)
        header.extend(struct.pack("!Q", length))
    if mask:
        mask_key = secrets.token_bytes(4)
        header.extend(mask_key)
        return bytes(header) + _xor_mask(raw, mask_key)
    return bytes(header) + raw


async def read_frame(
    reader: asyncio.StreamReader,
    *,
    require_masked: bool = True,
) -> WsFrame | None:
    """Read and unmask one RFC 6455 frame from `reader`, returning None on EOF."""
    try:
        head = await reader.readexactly(2)
    except asyncio.IncompleteReadError as exc:
        if not exc.partial:
            return None
        raise ValueError("Truncated WebSocket frame header") from exc
    b0, b1 = head[0], head[1]
    fin = bool(b0 & 0x80)
    opcode = b0 & 0x0F
    masked = bool(b1 & 0x80)
    if require_masked and not masked:
        raise ValueError("RFC 6455 requires masked client frames")
    length = b1 & 0x7F
    if length == 126:
        length = int(struct.unpack("!H", await reader.readexactly(2))[0])
    elif length == 127:
        length = int(struct.unpack("!Q", await reader.readexactly(8))[0])
    if length > _WS_FRAME_BOUND:
        raise ValueError(f"WebSocket frame too large: {length}")
    mask_key = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length) if length > 0 else b""
    if masked:
        data = _xor_mask(data, mask_key)
    return WsFrame(opcode=opcode, payload=data, fin=fin)


class EventHub:
    """In-process pub/sub fanout streaming persisted OutboxEvent JSON to WS clients."""

    def __init__(self) -> None:
        self._subs: dict[str, tuple[str | None, asyncio.Queue[str]]] = {}

    @property
    def subscriber_count(self) -> int:
        """Return the number of active WebSocket subscribers."""
        return len(self._subs)

    def subscribe(self, run_id: str | None = None) -> tuple[str, asyncio.Queue[str]]:
        """Register a WebSocket subscriber optionally filtered to `run_id`."""
        sub_id = f"ws_{secrets.token_hex(8)}"
        queue: asyncio.Queue[str] = asyncio.Queue(maxsize=_SUB_QUEUE_BOUND)
        self._subs[sub_id] = (run_id, queue)
        return sub_id, queue

    def unsubscribe(self, sub_id: str) -> None:
        """Remove a subscriber queue cleanly."""
        self._subs.pop(sub_id, None)

    def publish_json(self, payload: dict[str, Any], *, run_id: str | None = None) -> int:
        """Publish a JSON message to all subscribers matching `run_id`."""
        text = json.dumps(payload, separators=(",", ":"))
        delivered = 0
        for sub_run_id, queue in list(self._subs.values()):
            if sub_run_id is not None and run_id is not None and sub_run_id != run_id:
                continue
            if queue.full():
                with contextlib.suppress(asyncio.QueueEmpty):
                    queue.get_nowait()
            queue.put_nowait(text)
            delivered += 1
        return delivered

    def publish_event(self, event: OutboxEvent | dict[str, Any]) -> int:
        """Publish a persisted `OutboxEvent` to matching WebSocket clients."""
        event_dict = (
            event.model_dump(mode="json") if isinstance(event, OutboxEvent) else dict(event)
        )
        target_run = event_dict.get("run_id")
        frame_obj = {
            "type": "outbox_event",
            "seq": event_dict.get("seq"),
            "event_id": event_dict.get("event_id"),
            "run_id": target_run,
            "task_id": event_dict.get("task_id"),
            "event_type": event_dict.get("event_type"),
            "actor": event_dict.get("actor"),
            "payload": event_dict.get("payload", {}),
            "occurred_at": event_dict.get("occurred_at"),
            "event": event_dict,
        }
        return self.publish_json(
            frame_obj,
            run_id=str(target_run) if isinstance(target_run, str) else None,
        )


async def _send_outbound(
    writer: asyncio.StreamWriter,
    queue: asyncio.Queue[str],
) -> None:
    while True:
        msg = await queue.get()
        writer.write(encode_frame(msg, opcode=OP_TEXT))
        await writer.drain()


async def _read_inbound(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
) -> None:
    while True:
        frame = await read_frame(reader, require_masked=True)
        if frame is None:
            return
        if frame.opcode == OP_PING:
            writer.write(encode_frame(frame.payload, opcode=OP_PONG))
            await writer.drain()
        elif frame.opcode == OP_CLOSE:
            writer.write(encode_frame(b"", opcode=OP_CLOSE))
            await writer.drain()
            return


async def serve_ws_session(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    hub: EventHub,
    config: WsSessionConfig | None = None,
) -> None:
    """Serve one authenticated RFC 6455 WebSocket connection until close or EOF."""
    cfg = WsSessionConfig() if config is None else config
    sub_id, queue = hub.subscribe(run_id=cfg.run_id)
    try:
        if cfg.send_connected_frame:
            hello = json.dumps({"type": "connected", "run_id": cfg.run_id}, separators=(",", ":"))
            writer.write(encode_frame(hello, opcode=OP_TEXT))
        for evt in cfg.initial_events:
            wire_obj = {
                "type": "outbox_event",
                "seq": evt.get("seq"),
                "event_id": evt.get("event_id"),
                "run_id": evt.get("run_id"),
                "task_id": evt.get("task_id"),
                "event_type": evt.get("event_type"),
                "actor": evt.get("actor"),
                "payload": evt.get("payload", {}),
                "occurred_at": evt.get("occurred_at"),
                "event": evt,
            }
            wire = json.dumps(wire_obj, separators=(",", ":"))
            writer.write(encode_frame(wire, opcode=OP_TEXT))
        await writer.drain()

        out_task = asyncio.create_task(_send_outbound(writer, queue))
        in_task = asyncio.create_task(_read_inbound(reader, writer))
        done, pending = await asyncio.wait(
            {out_task, in_task},
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        for task in done:
            _ = task.exception() if not task.cancelled() else None
    finally:
        hub.unsubscribe(sub_id)
