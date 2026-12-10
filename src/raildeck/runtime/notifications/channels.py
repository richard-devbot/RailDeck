"""Pluggable NotificationChannel protocol and 6 stdlib webhook adapters (Layer 4)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

from raildeck.governance.secrets import SecretRedactor
from raildeck.runtime.notifications._transport import (
    DnsResolver,
    WebhookPostConfig,
    WebhookSender,
    WebhookUrlError,
    _NoRedirectHandler,
    _urllib_post,
    post_webhook_json,
    validate_webhook_url,
)
from raildeck.runtime.notifications.coalescer import IncidentSeverity, NotificationAlert

_DISCORD_COLORS: dict[IncidentSeverity, int] = {
    "critical": 0xDC2626,
    "high": 0xEA580C,
    "medium": 0xD97706,
    "low": 0x2563EB,
    "info": 0x059669,
}


@dataclass(frozen=True)
class DeliveryResult:
    """Result of formatting or dispatching a redacted notification payload."""

    channel_name: str
    ok: bool
    status_code: int
    payload: dict[str, Any]
    error: str | None = None
    dry_run: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize delivery result into a JSON-safe dictionary."""
        return {
            "channel_name": self.channel_name,
            "ok": self.ok,
            "status_code": self.status_code,
            "payload": self.payload,
            "error": self.error,
            "dry_run": self.dry_run,
        }


@runtime_checkable
class NotificationChannel(Protocol):
    """Protocol implemented by all Raildeck outbound notification adapters."""

    @property
    def name(self) -> str:
        """Stable channel adapter identifier."""

    def format_payload(
        self,
        alert: NotificationAlert,
        *,
        redactor: SecretRedactor | None = None,
    ) -> dict[str, Any]:
        """Build a secret-scrubbed, channel-native JSON payload for `alert`."""

    async def send(
        self,
        alert: NotificationAlert,
        *,
        redactor: SecretRedactor | None = None,
        dry_run: bool = False,
    ) -> DeliveryResult:
        """Redact and dispatch `alert` without blocking the asyncio event loop."""


def _scrub_alert_fields(
    alert: NotificationAlert,
    redactor: SecretRedactor,
) -> tuple[str, str, dict[str, Any]]:
    title = redactor.redact(alert.title)
    body = redactor.redact(alert.body)
    meta, _ = redactor.redact_data(alert.metadata)
    clean_meta = meta if isinstance(meta, dict) else {}
    return title, body, clean_meta


def _summary_footer(alert: NotificationAlert) -> str:
    parts = [f"run={alert.run_id}", f"severity={alert.severity}", f"event={alert.event_type}"]
    if alert.task_id:
        parts.append(f"task={alert.task_id}")
    if alert.suppressed_count > 0:
        parts.append(f"suppressed={alert.suppressed_count}")
    if alert.affected_runs:
        parts.append(f"runs={','.join(alert.affected_runs)}")
    return " | ".join(parts)


class _BaseWebhookChannel:
    """Shared URL validation, SecretRedactor scrubbing, and async thread dispatch."""

    def __init__(
        self,
        webhook_url: str,
        *,
        name: str,
        sender: WebhookSender | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._resolve_dns = sender is None
        self._url = validate_webhook_url(webhook_url, resolve_dns=False)
        self._name = name
        self._sender: WebhookSender = _urllib_post if sender is None else sender
        self._timeout_seconds = float(timeout_seconds)

    @property
    def name(self) -> str:
        """Return channel adapter identifier."""
        return self._name

    @property
    def webhook_url(self) -> str:
        """Return validated target webhook URL."""
        return self._url

    def _build_raw_payload(
        self,
        alert: NotificationAlert,
        title: str,
        body: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        raise NotImplementedError

    def _extra_secrets(self) -> tuple[str, ...]:
        return ()

    def _redact_text(self, text: str, redactor: SecretRedactor | None) -> str:
        out = (SecretRedactor() if redactor is None else redactor).redact(text)
        extra = self._extra_secrets()
        return SecretRedactor(known_secrets=extra).redact(out) if extra else out

    def format_payload(
        self,
        alert: NotificationAlert,
        *,
        redactor: SecretRedactor | None = None,
    ) -> dict[str, Any]:
        """Format and redact outbound payload via `SecretRedactor` before serialization."""
        active_redactor = SecretRedactor() if redactor is None else redactor
        title, body, meta = _scrub_alert_fields(alert, active_redactor)
        raw_payload = self._build_raw_payload(alert, title, body, meta)
        scrubbed, _ = active_redactor.redact_data(raw_payload)
        extra = self._extra_secrets()
        if extra:
            scrubbed, _ = SecretRedactor(known_secrets=extra).redact_data(scrubbed)
        return scrubbed if isinstance(scrubbed, dict) else {}

    async def send(
        self,
        alert: NotificationAlert,
        *,
        redactor: SecretRedactor | None = None,
        dry_run: bool = False,
    ) -> DeliveryResult:
        """Serialize redacted payload and dispatch asynchronously via `asyncio.to_thread`."""
        payload = self.format_payload(alert, redactor=redactor)
        if dry_run:
            return DeliveryResult(
                channel_name=self._name,
                ok=True,
                status_code=200,
                payload=payload,
                dry_run=True,
            )
        try:
            cfg = WebhookPostConfig(
                sender=self._sender,
                resolve_dns=self._resolve_dns,
                timeout_seconds=self._timeout_seconds,
            )
            status_code, resp_text = await post_webhook_json(self._url, payload, cfg)
        except Exception as exc:  # noqa: BLE001
            return DeliveryResult(
                channel_name=self._name,
                ok=False,
                status_code=0,
                payload=payload,
                error=self._redact_text(str(exc), redactor),
            )
        ok = 200 <= status_code < 300
        return DeliveryResult(
            channel_name=self._name,
            ok=ok,
            status_code=status_code,
            payload=payload,
            error=None if ok else self._redact_text(resp_text[:240], redactor),
        )


class SlackWebhookChannel(_BaseWebhookChannel):
    """Slack Incoming Webhook adapter (Block Kit + plain fallback text)."""

    def __init__(
        self, webhook_url: str, *, name: str = "slack",
        sender: WebhookSender | None = None, timeout_seconds: float = 10.0,
    ) -> None:
        super().__init__(webhook_url, name=name, sender=sender, timeout_seconds=timeout_seconds)

    def _build_raw_payload(
        self, alert: NotificationAlert, title: str, body: str, metadata: dict[str, Any],
    ) -> dict[str, Any]:
        del metadata
        footer = _summary_footer(alert)
        return {
            "text": f"[{alert.severity.upper()}] {title}: {body}",
            "blocks": [
                {"type": "header", "text": {"type": "plain_text", "text": title[:150]}},
                {"type": "section", "text": {"type": "mrkdwn", "text": body}},
                {"type": "context", "elements": [{"type": "mrkdwn", "text": footer}]},
            ],
        }


class TeamsWebhookChannel(_BaseWebhookChannel):
    """Microsoft Teams Incoming Webhook adapter (Adaptive Card v1.4)."""

    def __init__(
        self, webhook_url: str, *, name: str = "teams",
        sender: WebhookSender | None = None, timeout_seconds: float = 10.0,
    ) -> None:
        super().__init__(webhook_url, name=name, sender=sender, timeout_seconds=timeout_seconds)

    def _build_raw_payload(
        self, alert: NotificationAlert, title: str, body: str, metadata: dict[str, Any],
    ) -> dict[str, Any]:
        del metadata
        facts = [
            {"title": "Severity", "value": alert.severity.upper()},
            {"title": "Run", "value": alert.run_id},
            {"title": "Event", "value": alert.event_type},
        ]
        if alert.suppressed_count > 0:
            facts.append({"title": "Suppressed", "value": str(alert.suppressed_count)})
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock", "text": title,
                                "weight": "Bolder", "size": "Large",
                            },
                            {"type": "TextBlock", "text": body, "wrap": True},
                            {"type": "FactSet", "facts": facts},
                        ],
                    },
                }
            ],
        }


class DiscordWebhookChannel(_BaseWebhookChannel):
    """Discord Webhook adapter using color-coded rich embeds."""

    def __init__(
        self, webhook_url: str, *, name: str = "discord",
        sender: WebhookSender | None = None, timeout_seconds: float = 10.0,
    ) -> None:
        super().__init__(webhook_url, name=name, sender=sender, timeout_seconds=timeout_seconds)

    def _build_raw_payload(
        self, alert: NotificationAlert, title: str, body: str, metadata: dict[str, Any],
    ) -> dict[str, Any]:
        del metadata
        fields = [
            {"name": "Severity", "value": alert.severity.upper(), "inline": True},
            {"name": "Run", "value": alert.run_id, "inline": True},
            {"name": "Event", "value": alert.event_type, "inline": True},
        ]
        if alert.suppressed_count > 0:
            fields.append(
                {"name": "Suppressed", "value": str(alert.suppressed_count), "inline": True}
            )
        return {
            "content": f"[{alert.severity.upper()}] {title}",
            "embeds": [
                {
                    "title": title[:256],
                    "description": body[:4096],
                    "color": _DISCORD_COLORS[alert.severity],
                    "fields": fields,
                }
            ],
        }


class TelegramBotChannel(_BaseWebhookChannel):
    """Telegram Bot API `sendMessage` adapter."""

    def __init__(
        self,
        bot_token: str,
        chat_id: str,
        *,
        api_base_url: str = "https://api.telegram.org",
        sender: WebhookSender | None = None,
    ) -> None:
        clean_token = bot_token.strip()
        clean_chat = chat_id.strip()
        if not clean_token or not clean_chat:
            raise ValueError("bot_token and chat_id must be non-empty")
        base = validate_webhook_url(api_base_url, resolve_dns=False).rstrip("/")
        self._chat_id = clean_chat
        self._bot_token = clean_token
        super().__init__(
            f"{base}/bot{clean_token}/sendMessage",
            name="telegram",
            sender=sender,
        )

    def _build_raw_payload(
        self,
        alert: NotificationAlert,
        title: str,
        body: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        del metadata
        text = f"[{alert.severity.upper()}] {title}\n{body}\n{_summary_footer(alert)}"
        return {
            "chat_id": self._chat_id,
            "text": text[:4096],
            "disable_web_page_preview": True,
        }

    def _extra_secrets(self) -> tuple[str, ...]:
        return (self._bot_token,)


class WhatsAppWebhookChannel(_BaseWebhookChannel):
    """WhatsApp Cloud API / webhook adapter."""

    def __init__(
        self,
        webhook_url: str,
        recipient: str = "",
        *,
        sender: WebhookSender | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._recipient = recipient.strip()
        super().__init__(
            webhook_url,
            name="whatsapp",
            sender=sender,
            timeout_seconds=timeout_seconds,
        )

    def _build_raw_payload(
        self,
        alert: NotificationAlert,
        title: str,
        body: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        del metadata
        msg = f"[{alert.severity.upper()}] {title}\n{body}\n{_summary_footer(alert)}"
        return {
            "messaging_product": "whatsapp",
            "to": self._recipient,
            "type": "text",
            "text": {"preview_url": False, "body": msg[:4096]},
        }


class EmailWebhookChannel(_BaseWebhookChannel):
    """Email relay HTTP webhook adapter (ACS / SendGrid / Mailgun-compatible JSON)."""

    def __init__(
        self,
        webhook_url: str,
        recipients: tuple[str, ...] = (),
        *,
        sender: WebhookSender | None = None,
        timeout_seconds: float = 10.0,
    ) -> None:
        self._recipients = tuple(r.strip() for r in recipients if r.strip())
        super().__init__(webhook_url, name="email", sender=sender, timeout_seconds=timeout_seconds)

    def _build_raw_payload(
        self,
        alert: NotificationAlert,
        title: str,
        body: str,
        metadata: dict[str, Any],
    ) -> dict[str, Any]:
        return {
            "to": list(self._recipients),
            "subject": f"[Raildeck:{alert.severity.upper()}] {title}",
            "text": f"{body}\n\n{_summary_footer(alert)}",
            "severity": alert.severity,
            "run_id": alert.run_id,
            "event_type": alert.event_type,
            "metadata": metadata,
        }


__all__ = [
    "DeliveryResult",
    "DiscordWebhookChannel",
    "DnsResolver",
    "EmailWebhookChannel",
    "NotificationChannel",
    "SlackWebhookChannel",
    "TeamsWebhookChannel",
    "TelegramBotChannel",
    "WebhookSender",
    "WebhookUrlError",
    "WhatsAppWebhookChannel",
    "_NoRedirectHandler",
    "_urllib_post",
    "validate_webhook_url",
]
