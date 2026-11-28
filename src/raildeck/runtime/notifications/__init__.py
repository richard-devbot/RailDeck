"""Unified SQLite Outbox notifications pump, #485 coalescer, and 6 stdlib channel adapters."""

from __future__ import annotations

from raildeck.runtime.notifications.channels import (
    DeliveryResult,
    DiscordWebhookChannel,
    EmailWebhookChannel,
    NotificationChannel,
    SlackWebhookChannel,
    TeamsWebhookChannel,
    TelegramBotChannel,
    WebhookSender,
    WebhookUrlError,
    WhatsAppWebhookChannel,
    validate_webhook_url,
)
from raildeck.runtime.notifications.coalescer import (
    CoalesceAction,
    CoalesceDecision,
    IncidentCoalescer,
    IncidentSeverity,
    NotificationAlert,
    normalize_severity,
    normalize_signature,
)
from raildeck.runtime.notifications.pump import (
    NOTIFIABLE_EVENT_TYPES,
    OutboxNotificationPump,
    PumpBatchResult,
    PumpOptions,
    ensure_pump_table,
    read_pump_state,
)

__all__ = [
    "NOTIFIABLE_EVENT_TYPES",
    "CoalesceAction",
    "CoalesceDecision",
    "DeliveryResult",
    "DiscordWebhookChannel",
    "EmailWebhookChannel",
    "IncidentCoalescer",
    "IncidentSeverity",
    "NotificationAlert",
    "NotificationChannel",
    "OutboxNotificationPump",
    "PumpBatchResult",
    "PumpOptions",
    "SlackWebhookChannel",
    "TeamsWebhookChannel",
    "TelegramBotChannel",
    "WebhookSender",
    "WebhookUrlError",
    "WhatsAppWebhookChannel",
    "ensure_pump_table",
    "normalize_severity",
    "normalize_signature",
    "read_pump_state",
    "validate_webhook_url",
]
