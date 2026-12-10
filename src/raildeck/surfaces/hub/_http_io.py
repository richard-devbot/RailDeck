"""HTTP/1.1 wire I/O, outbox tail loop, and env notification pump helpers for HubServer."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from typing import Any
from urllib.parse import parse_qs, urlsplit

import raildeck.surfaces.hub.auth as hub_auth
import raildeck.surfaces.hub.projection as hub_proj
import raildeck.surfaces.hub.ws as hub_ws
from raildeck.kernel.db import KernelDatabase
from raildeck.surfaces.hub.routes import (
    HttpRequest,
    HttpResponse,
    json_response,
    text_response,
)

HTTP_BODY_GUARD = 4_194_304
HTTP_READ_TIMEOUT_SECONDS = 15.0


async def read_http_request(reader: asyncio.StreamReader) -> HttpRequest | None:
    """Parse one HTTP/1.1 request head + bounded body from an asyncio stream."""
    raw_head = await reader.readuntil(b"\r\n\r\n")
    lines = raw_head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", maxsplit=2)
    if len(parts) < 2:
        return None
    parsed = urlsplit(parts[1])
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            key, val = line.split(":", maxsplit=1)
            headers[key.strip().lower()] = val.strip()
    length = int(headers.get("content-length", "0"))
    if length < 0 or length > HTTP_BODY_GUARD:
        raise ValueError("Invalid or oversized Content-Length")
    body = await reader.readexactly(length) if length > 0 else b""
    return HttpRequest(
        method=parts[0].upper(),
        path=parsed.path or "/",
        headers=headers,
        body=body,
        query=parse_qs(parsed.query, keep_blank_values=True),
    )


def etag_matches(if_none_match: str, etag: str) -> bool:
    """Return True if an `If-None-Match` header matches `etag` (strong, weak, or `*`)."""
    return any(t.strip() in {"*", etag, f"W/{etag}"} for t in if_none_match.split(","))


async def safe_write(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Write wire bytes suppressing peer-reset connection errors."""
    with contextlib.suppress(ConnectionError, OSError):
        writer.write(data)
        await writer.drain()


async def write_err(writer: asyncio.StreamWriter, msg: str, status: int) -> None:
    """Serialize and write a JSON error response onto `writer`."""
    await safe_write(writer, json_response({"error": msg}, status=status).to_wire_bytes())


async def write_resp(writer: asyncio.StreamWriter, resp: HttpResponse) -> None:
    """Serialize and write an `HttpResponse` onto `writer`."""
    await safe_write(writer, resp.to_wire_bytes())


async def tail_outbox_loop(hub: Any, interval: float = 1.0) -> None:
    """Tail cross-process SQLite outbox rows and push them live to WebSocket subscribers."""
    last_seq = hub.stores.outbox.latest_seq()
    sql = (
        "SELECT seq, event_id, run_id, task_id, event_type, actor, payload_json, occurred_at "
        "FROM outbox WHERE seq > ? ORDER BY seq ASC LIMIT 100"
    )
    while True:
        await asyncio.sleep(interval)
        try:
            rows = hub.db.query_all(sql, (last_seq,))
        except Exception:  # noqa: BLE001
            continue
        for row in rows:
            seq = int(row["seq"])
            last_seq = seq
            if seq in hub._published_seqs:
                hub._published_seqs.discard(seq)
                continue
            try:
                payload = json.loads(str(row["payload_json"]))
            except ValueError:
                payload = {}
            hub.event_hub.publish_event(
                {
                    "seq": seq,
                    "event_id": str(row["event_id"]),
                    "run_id": str(row["run_id"]),
                    "task_id": row["task_id"],
                    "event_type": str(row["event_type"]),
                    "actor": str(row["actor"]),
                    "payload": payload if isinstance(payload, dict) else {},
                    "occurred_at": str(row["occurred_at"]),
                }
            )
        if hub._published_seqs:
            hub._published_seqs.difference_update(
                {s for s in hub._published_seqs if s <= last_seq}
            )


def build_env_notification_pump(db: KernelDatabase, outbox: Any) -> Any | None:
    """Instantiate OutboxNotificationPump when webhook env vars are configured."""
    env = os.environ
    slack = env.get("RDK_SLACK_WEBHOOK", "").strip()
    teams = env.get("RDK_TEAMS_WEBHOOK", "").strip()
    discord = env.get("RDK_DISCORD_WEBHOOK", "").strip()
    tg_tok = env.get("RDK_TELEGRAM_BOT_TOKEN", "").strip()
    tg_chat = env.get("RDK_TELEGRAM_CHAT_ID", "").strip()
    if not any((slack, teams, discord, tg_tok and tg_chat)):
        return None
    import raildeck.runtime.notifications as notif

    channels: list[notif.NotificationChannel] = []
    pairs = (
        (slack, notif.SlackWebhookChannel),
        (teams, notif.TeamsWebhookChannel),
        (discord, notif.DiscordWebhookChannel),
    )
    for url, cls in pairs:
        if url:
            with contextlib.suppress(ValueError):
                channels.append(cls(url))
    if tg_tok and tg_chat:
        with contextlib.suppress(ValueError):
            channels.append(notif.TelegramBotChannel(tg_tok, tg_chat))
    return notif.OutboxNotificationPump(db, outbox, channels) if channels else None


async def notification_pump_loop(pump: Any, interval: float = 1.0) -> None:
    """Background tick draining durable SQLite outbox events into configured webhooks."""
    while True:
        await asyncio.sleep(interval)
        with contextlib.suppress(Exception):
            await pump.pump_once()


async def handle_ws_upgrade(
    hub: Any, req: HttpRequest, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """Validate loopback + Tier-1 session and run a live WebSocket event session."""
    loop_err = hub_auth.check_loopback_request(req.headers)
    if loop_err is not None:
        await write_err(writer, loop_err[1], loop_err[0])
        return
    if hub.auth.verify_request_session(req.headers) is None:
        await write_err(writer, "Authentication required", 401)
        return
    if not hub_ws.is_websocket_upgrade(req.headers):
        await write_err(writer, "WebSocket upgrade required", 400)
        return
    writer.write(hub_ws.build_handshake_response(req.header("sec-websocket-key")))
    await writer.drain()
    run_id, raw_after = req.query_one("run_id"), req.query_one("after_seq")
    initial: tuple[dict[str, Any], ...] = ()
    if raw_after is not None:
        after_seq = max(0, int(raw_after)) if raw_after.isdigit() else 0
        ev_slice = hub_proj.list_events_slice(hub.db, run_id, after_seq=after_seq)
        initial = tuple(ev_slice["events"])
    await hub_ws.serve_ws_session(reader, writer, hub.event_hub, hub_ws.WsSessionConfig(run_id, initial))  # noqa: E501


async def handle_stream_client(
    hub: Any, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    """Accept one raw HTTP/1.1 or RFC 6455 WebSocket stream connection for `hub`."""
    try:
        req = await asyncio.wait_for(read_http_request(reader), timeout=hub._read_timeout_seconds)
        if req is None:
            await write_resp(writer, text_response("Bad Request", status=400))
        elif req.method == "GET" and req.path == "/ws/events":
            await handle_ws_upgrade(hub, req, reader, writer)
        else:
            await write_resp(writer, await hub.handle_http_request(req))
    except TimeoutError:
        await write_resp(writer, text_response("Request Timeout", status=408))
    except asyncio.LimitOverrunError:
        await write_resp(writer, text_response("Headers too large", status=431))
    except (asyncio.IncompleteReadError, ValueError):
        await write_resp(writer, text_response("Malformed request", status=400))
    except ConnectionError:
        pass
    finally:
        writer.close()
        with contextlib.suppress(ConnectionError, OSError):
            await writer.wait_closed()


__all__ = [
    "HTTP_BODY_GUARD",
    "HTTP_READ_TIMEOUT_SECONDS",
    "build_env_notification_pump",
    "etag_matches",
    "handle_stream_client",
    "handle_ws_upgrade",
    "notification_pump_loop",
    "read_http_request",
    "safe_write",
    "tail_outbox_loop",
    "write_err",
    "write_resp",
]
