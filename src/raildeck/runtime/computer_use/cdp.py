"""Lightweight stdlib Chromium CDP RFC 6455 client and headless browser launcher (Layer 4)."""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import struct
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse
from urllib.request import urlopen

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_DEVTOOLS_WS_RE = re.compile(rb"DevTools listening on (ws://[^\s]+)")
_OP_CONTINUATION = 0x0
_OP_TEXT = 0x1
_OP_CLOSE = 0x8
_OP_PING = 0x9
_OP_PONG = 0xA
_CDP_FRAME_BOUND = 33_554_432


class DesktopUnavailableError(RuntimeError):
    """Raised cleanly when headless Chromium cannot be located or launched in this environment."""


def _candidate_playwright_binaries() -> list[Path]:
    roots = [
        Path.home() / ".cache" / "ms-playwright",
        Path.home() / "Library" / "Caches" / "ms-playwright",
    ]
    globs = (
        "chromium_headless_shell-*/**/chrome-headless-shell",
        "chromium_headless_shell-*/**/headless_shell",
        "chromium-*/**/Chromium.app/Contents/MacOS/Chromium",
        "chromium-*/**/chrome",
    )
    found: list[Path] = []
    for root in roots:
        if not root.is_dir():
            continue
        for pattern in globs:
            found.extend(sorted(root.glob(pattern), reverse=True))
    return found


def find_chromium_binary() -> Path | None:
    """Detect Playwright headless shell or system Chromium/Chrome binary without launching."""
    for env_name in ("CHROME_BIN", "CHROMIUM_BIN"):
        env_val = os.environ.get(env_name, "").strip()
        if env_val and Path(env_val).is_file():
            return Path(env_val)
    for candidate in _candidate_playwright_binaries():
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return candidate
    system_paths = (
        Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        Path("/Applications/Chromium.app/Contents/MacOS/Chromium"),
        Path("/usr/bin/chromium"),
        Path("/usr/bin/chromium-browser"),
        Path("/usr/bin/google-chrome"),
    )
    for sys_path in system_paths:
        if sys_path.is_file() and os.access(sys_path, os.X_OK):
            return sys_path
    for cmd in ("chromium", "chromium-browser", "google-chrome", "chrome"):
        located = shutil.which(cmd)
        if located:
            return Path(located)
    return None


def _encode_client_frame(opcode: int, payload: bytes) -> bytes:
    """Encode one RFC 6455 masked client-to-server WebSocket frame."""
    header = bytearray([0x80 | (opcode & 0x0F)])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65_536:
        header.append(0x80 | 126)
        header.extend(struct.pack("!H", length))
    else:
        header.append(0x80 | 127)
        header.extend(struct.pack("!Q", length))
    mask_key = os.urandom(4)
    header.extend(mask_key)
    masked = bytes(b ^ mask_key[idx & 3] for idx, b in enumerate(payload))
    return bytes(header) + masked


async def _read_server_frame(reader: asyncio.StreamReader) -> tuple[int, bool, bytes]:
    """Read one RFC 6455 server-to-client WebSocket frame."""
    head = await reader.readexactly(2)
    fin = bool(head[0] & 0x80)
    opcode = head[0] & 0x0F
    masked = bool(head[1] & 0x80)
    length = head[1] & 0x7F
    if length == 126:
        (length,) = struct.unpack("!H", await reader.readexactly(2))
    elif length == 127:
        (length,) = struct.unpack("!Q", await reader.readexactly(8))
    if length > _CDP_FRAME_BOUND:
        raise DesktopUnavailableError(f"CDP frame exceeds safety bound: {length} bytes")
    mask_key = await reader.readexactly(4) if masked else b""
    data = await reader.readexactly(length)
    if masked:
        data = bytes(b ^ mask_key[idx & 3] for idx, b in enumerate(data))
    return opcode, fin, data


def _expected_accept(ws_key: str) -> str:
    digest = hashlib.sha1((ws_key + _WS_GUID).encode("ascii"), usedforsecurity=False).digest()
    return base64.b64encode(digest).decode("ascii")


class CdpWebSocketClient:
    """Minimal pure-stdlib async RFC 6455 JSON-RPC client for Chrome DevTools Protocol."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self._reader = reader
        self._writer = writer
        self._next_id = 0
        self._lock = asyncio.Lock()

    @classmethod
    async def handshake(
        cls,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        *,
        host: str = "127.0.0.1",
        target: str = "/",
    ) -> CdpWebSocketClient:
        """Complete RFC 6455 client handshake over an already-open stream pair."""
        ws_key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {target} HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            "Upgrade: websocket\r\n"
            "Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {ws_key}\r\n"
            "Sec-WebSocket-Version: 13\r\n\r\n"
        ).encode("ascii")
        writer.write(req)
        await writer.drain()
        raw_head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=5.0)
        status_line, *header_lines = raw_head.decode("iso-8859-1").split("\r\n")
        if " 101 " not in status_line:
            writer.close()
            raise DesktopUnavailableError(f"CDP WebSocket upgrade failed: {status_line}")
        headers = {
            k.strip().lower(): v.strip()
            for line in header_lines
            if ":" in line
            for k, v in [line.split(":", maxsplit=1)]
        }
        if headers.get("sec-websocket-accept") != _expected_accept(ws_key):
            writer.close()
            raise DesktopUnavailableError("CDP WebSocket Sec-WebSocket-Accept mismatch")
        return cls(reader, writer)

    @classmethod
    async def connect(cls, ws_url: str, *, timeout: float = 5.0) -> CdpWebSocketClient:
        """Open a loopback WebSocket connection and complete RFC 6455 handshake."""
        parsed = urlparse(ws_url)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port or 80
        target = parsed.path or "/"
        if parsed.query:
            target = f"{target}?{parsed.query}"
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(host, port),
                timeout=timeout,
            )
        except OSError as exc:
            msg = f"Cannot connect to CDP endpoint {ws_url}: {exc}"
            raise DesktopUnavailableError(msg) from exc
        return await cls.handshake(reader, writer, host=f"{host}:{port}", target=target)

    async def _read_text_message(self) -> str:
        chunks: list[bytes] = []
        while True:
            opcode, fin, payload = await _read_server_frame(self._reader)
            if opcode == _OP_PING:
                self._writer.write(_encode_client_frame(_OP_PONG, payload))
                await self._writer.drain()
                continue
            if opcode == _OP_CLOSE:
                raise DesktopUnavailableError("CDP WebSocket closed by browser")
            if opcode in {_OP_TEXT, _OP_CONTINUATION}:
                chunks.append(payload)
                if fin:
                    return b"".join(chunks).decode("utf-8")

    async def send_command(
        self,
        method: str,
        params: dict[str, Any] | None = None,
        *,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        """Send one CDP JSON-RPC command and await its matching response."""
        async with self._lock:
            self._next_id += 1
            call_id = self._next_id
            wire = json.dumps(
                {"id": call_id, "method": method, "params": params or {}},
                separators=(",", ":"),
            ).encode("utf-8")
            self._writer.write(_encode_client_frame(_OP_TEXT, wire))
            await self._writer.drain()

            async def _await_reply() -> dict[str, Any]:
                while True:
                    msg = json.loads(await self._read_text_message())
                    if msg.get("id") != call_id:
                        continue
                    if "error" in msg:
                        raise DesktopUnavailableError(f"CDP error for {method}: {msg['error']}")
                    result = msg.get("result")
                    return result if isinstance(result, dict) else {}

            return await asyncio.wait_for(_await_reply(), timeout=timeout)

    async def close(self) -> None:
        """Send WebSocket close frame and release transport."""
        with contextlib.suppress(OSError, ConnectionError):
            self._writer.write(_encode_client_frame(_OP_CLOSE, b""))
            await self._writer.drain()
        self._writer.close()
        with contextlib.suppress(OSError, ConnectionError):
            await self._writer.wait_closed()


def _fetch_page_ws_url(debug_host: str, debug_port: int) -> str | None:
    with urlopen(f"http://{debug_host}:{debug_port}/json/list", timeout=3.0) as resp:  # noqa: S310
        targets = json.loads(resp.read().decode("utf-8"))
    for target in targets:
        if isinstance(target, dict) and target.get("type") == "page":
            ws_url = target.get("webSocketDebuggerUrl")
            if isinstance(ws_url, str) and ws_url.startswith("ws://"):
                return ws_url
    return None


class HeadlessChromiumSession:
    """Manages one headless Chromium process and its page-scoped CDP WebSocket."""

    def __init__(
        self,
        proc: asyncio.subprocess.Process,
        client: CdpWebSocketClient,
        ws_url: str,
        user_data_dir: tempfile.TemporaryDirectory[str],
    ) -> None:
        self._proc = proc
        self._client = client
        self.ws_url = ws_url
        self._user_data_dir = user_data_dir

    @property
    def client(self) -> CdpWebSocketClient:
        """Return the active CDP WebSocket JSON-RPC client."""
        return self._client

    @classmethod
    async def launch(
        cls,
        *,
        binary_path: Path | None = None,
        timeout: float = 10.0,
    ) -> HeadlessChromiumSession:
        """Launch headless Chromium with `--remote-debugging-port=0` and attach via CDP."""
        binary = binary_path if binary_path is not None else find_chromium_binary()
        if binary is None:
            raise DesktopUnavailableError("No Chromium or Chrome binary found on host.")
        profile_dir = tempfile.TemporaryDirectory(prefix="raildeck-cdp-")
        args = [
            str(binary),
            "--headless=new",
            "--remote-debugging-port=0",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-background-networking",
            f"--user-data-dir={profile_dir.name}",
            "about:blank",
        ]
        try:
            proc = await asyncio.create_subprocess_exec(
                *args,
                stdout=asyncio.subprocess.DEVNULL,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            profile_dir.cleanup()
            raise DesktopUnavailableError(f"Failed to launch Chromium ({binary}): {exc}") from exc

        try:
            browser_ws = await _wait_for_devtools_ws(proc, timeout=timeout)
            parsed = urlparse(browser_ws)
            page_ws = await asyncio.to_thread(
                _fetch_page_ws_url,
                parsed.hostname or "127.0.0.1",
                parsed.port or 9222,
            )
            ws_target = page_ws or browser_ws
            client = await CdpWebSocketClient.connect(ws_target, timeout=timeout)
            return cls(proc, client, ws_target, profile_dir)
        except Exception as exc:
            with contextlib.suppress(ProcessLookupError, OSError):
                proc.terminate()
            with contextlib.suppress(Exception):
                await asyncio.wait_for(proc.wait(), timeout=2.0)
            profile_dir.cleanup()
            if isinstance(exc, DesktopUnavailableError):
                raise
            raise DesktopUnavailableError(f"Headless Chromium CDP startup failed: {exc}") from exc

    async def close(self) -> None:
        """Close CDP socket, terminate browser process, and remove temp profile."""
        await self._client.close()
        with contextlib.suppress(ProcessLookupError, OSError):
            self._proc.terminate()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self._proc.wait(), timeout=3.0)
        self._user_data_dir.cleanup()


async def _wait_for_devtools_ws(proc: asyncio.subprocess.Process, *, timeout: float) -> str:
    if proc.stderr is None:
        raise DesktopUnavailableError("Chromium stderr pipe unavailable.")

    async def _scan() -> str:
        assert proc.stderr is not None
        while True:
            line = await proc.stderr.readline()
            if not line:
                code = await proc.wait()
                raise DesktopUnavailableError(
                    f"Chromium exited early (code {code}) before opening DevTools socket."
                )
            match = _DEVTOOLS_WS_RE.search(line)
            if match is not None:
                return match.group(1).decode("ascii")

    return await asyncio.wait_for(_scan(), timeout=timeout)
