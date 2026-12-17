"""Real-Time Threat Alerting Engine (WebSocket Broadcaster + Slack/Discord Webhooks).

Pushes instant threat alerts to all connected React Dashboard clients via
WebSockets (`/ws/alerts`), dispatches optional non-blocking Slack Block Kit
and Discord Embed notifications, supports live trigger configuration, and
persists delivery status in the `alert_history` database table.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from collections import deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

import httpx
from fastapi import WebSocket

from backend.db import crud
from backend.db.database import get_session_factory

logger = logging.getLogger("sentinelgate.alerter")


def _mask_webhook_url(url: str) -> str:
    cleaned = (url or "").strip()
    if not cleaned:
        return ""
    if len(cleaned) <= 26:
        return "****"
    return f"{cleaned[:22]}...{cleaned[-6:]}"


@dataclass
class ThreatAlert:
    event_type: str  # "threat_blocked" | "session_banned" | "session_unbanned" | "rate_limited" | "policy_updated" | "audit_event"
    severity: str  # "critical" | "high" | "medium" | "info"
    title: str
    message: str
    session_id: str = "anonymous"
    client_ip: str = "127.0.0.1"
    action: str = "BLOCK"
    threat_category: str = "none"
    risk_score: float = 0.0
    log_id: int | None = None
    details: dict[str, Any] = field(default_factory=dict)
    alert_id: str = field(default_factory=lambda: f"alert-{uuid.uuid4().hex[:10]}")
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "alert_id": self.alert_id,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "action": self.action,
            "threat_category": self.threat_category,
            "risk_score": round(float(self.risk_score), 4),
            "log_id": self.log_id,
            "details": self.details,
        }


class ThreatAlerter:
    """Manages live WebSocket subscribers, runtime alert rules, and Slack/Discord delivery."""

    def __init__(
        self,
        *,
        min_risk_score: float = 0.75,
        slack_webhook_url: str = "",
        discord_webhook_url: str = "",
        max_history: int = 50,
    ) -> None:
        self.min_risk_score = min_risk_score
        self.slack_webhook_url = slack_webhook_url.strip()
        self.discord_webhook_url = discord_webhook_url.strip()
        self.triggers: dict[str, bool] = {
            "auto_ban": True,
            "rate_limit": True,
            "high_risk_block": True,
            "policy_update": False,
        }
        self._connections: set[WebSocket] = set()
        self._recent_alerts: deque[dict[str, Any]] = deque(maxlen=max_history)
        self._lock = asyncio.Lock()

    @property
    def active_subscriber_count(self) -> int:
        return len(self._connections)

    @property
    def configured_webhooks(self) -> list[str]:
        hooks: list[str] = []
        if self.slack_webhook_url:
            hooks.append("slack")
        if self.discord_webhook_url:
            hooks.append("discord")
        return hooks

    def get_config(self, *, mask_urls: bool = True) -> dict[str, Any]:
        return {
            "min_risk_score": round(float(self.min_risk_score), 2),
            "slack_configured": bool(self.slack_webhook_url),
            "discord_configured": bool(self.discord_webhook_url),
            "slack_webhook_preview": (
                _mask_webhook_url(self.slack_webhook_url)
                if mask_urls
                else self.slack_webhook_url
            ),
            "discord_webhook_preview": (
                _mask_webhook_url(self.discord_webhook_url)
                if mask_urls
                else self.discord_webhook_url
            ),
            "triggers": dict(self.triggers),
            "ws_subscribers": self.active_subscriber_count,
        }

    def get_persisted_state(self) -> dict[str, Any]:
        return {
            "min_risk_score": round(float(self.min_risk_score), 2),
            "slack_webhook_url": self.slack_webhook_url,
            "discord_webhook_url": self.discord_webhook_url,
            "triggers": dict(self.triggers),
        }

    def update_config(
        self,
        *,
        min_risk_score: float | None = None,
        slack_webhook_url: str | None = None,
        discord_webhook_url: str | None = None,
        triggers: dict[str, bool] | None = None,
    ) -> dict[str, Any]:
        if min_risk_score is not None:
            self.min_risk_score = min(1.0, max(0.1, float(min_risk_score)))
        if slack_webhook_url is not None and "..." not in slack_webhook_url:
            self.slack_webhook_url = slack_webhook_url.strip()
        if discord_webhook_url is not None and "..." not in discord_webhook_url:
            self.discord_webhook_url = discord_webhook_url.strip()
        if triggers is not None:
            for key in ("auto_ban", "rate_limit", "high_risk_block", "policy_update"):
                if key in triggers:
                    self.triggers[key] = bool(triggers[key])
        return self.get_config(mask_urls=True)

    def _is_trigger_enabled(self, alert: ThreatAlert) -> bool:
        if alert.event_type == "session_banned":
            return self.triggers.get("auto_ban", True)
        if alert.event_type == "rate_limited":
            return self.triggers.get("rate_limit", True)
        if alert.event_type == "policy_updated":
            return self.triggers.get("policy_update", False)
        if alert.event_type == "threat_blocked":
            return self.triggers.get("high_risk_block", True) and (
                alert.risk_score >= self.min_risk_score
                or alert.severity in ("critical", "high")
            )
        return True

    def get_recent_alerts(self, limit: int = 30) -> list[dict[str, Any]]:
        return list(self._recent_alerts)[:limit]

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)
        logger.info("WebSocket alert client connected (total=%d).", len(self._connections))
        await websocket.send_json(
            {
                "type": "connected",
                "subscribers": len(self._connections),
                "recent_alerts": self.get_recent_alerts(20),
            }
        )

    async def disconnect(self, websocket: WebSocket) -> None:
        async with self._lock:
            self._connections.discard(websocket)
        logger.info(
            "WebSocket alert client disconnected (total=%d).", len(self._connections)
        )

    async def broadcast_json(self, payload: dict[str, Any]) -> int:
        async with self._lock:
            targets = list(self._connections)

        if not targets:
            return 0

        dead: list[WebSocket] = []
        sent = 0
        for ws in targets:
            try:
                await ws.send_json(payload)
                sent += 1
            except Exception:
                dead.append(ws)

        if dead:
            async with self._lock:
                for ws in dead:
                    self._connections.discard(ws)

        return sent

    async def _persist_delivery(
        self,
        alert: ThreatAlert,
        *,
        channels: list[str],
        delivery_status: str,
        error_detail: str = "",
    ) -> None:
        try:
            factory = get_session_factory()
            async with factory() as db_sess:
                await crud.create_alert_history(
                    db_sess,
                    alert_id=alert.alert_id,
                    event_type=alert.event_type,
                    severity=alert.severity,
                    title=alert.title,
                    message=alert.message,
                    session_id=alert.session_id,
                    risk_score=alert.risk_score,
                    channels=channels,
                    delivery_status=delivery_status,
                    error_detail=error_detail,
                )
        except Exception as exc:
            logger.debug("Could not persist alert history row: %s", exc)

    async def emit_alert(
        self,
        alert: ThreatAlert,
        *,
        dispatch_webhooks: bool = True,
        persist_history: bool = True,
    ) -> dict[str, Any]:
        """Record alert, push to WebSockets immediately, and dispatch webhooks asynchronously."""
        payload = alert.to_dict()
        self._recent_alerts.appendleft(payload)

        await self.broadcast_json({"type": "alert", "alert": payload})

        should_notify_external = (
            dispatch_webhooks
            and self._is_trigger_enabled(alert)
            and bool(self.slack_webhook_url or self.discord_webhook_url)
        )

        if should_notify_external:
            asyncio.create_task(
                self._dispatch_webhooks_and_record(alert, persist_history=persist_history)
            )
        elif persist_history and alert.event_type in (
            "threat_blocked",
            "session_banned",
            "rate_limited",
            "policy_updated",
            "session_unbanned",
        ):
            await self._persist_delivery(
                alert,
                channels=["websocket"],
                delivery_status="ws_only",
            )

        return payload

    async def notify_dashboard_refresh(
        self, *, reason: str = "audit_logged", log_id: int | None = None
    ) -> None:
        await self.broadcast_json(
            {
                "type": "refresh",
                "reason": reason,
                "log_id": log_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )

    async def _dispatch_webhooks_and_record(
        self, alert: ThreatAlert, *, persist_history: bool = True
    ) -> None:
        channels = ["websocket"]
        errors: list[str] = []
        succeeded = 0
        attempted = 0

        async with httpx.AsyncClient(timeout=8.0) as client:
            if self.slack_webhook_url:
                channels.append("slack")
                attempted += 1
                try:
                    resp = await client.post(
                        self.slack_webhook_url,
                        json=self._build_slack_payload(alert),
                    )
                    if resp.status_code < 400:
                        succeeded += 1
                    else:
                        errors.append(f"Slack HTTP {resp.status_code}")
                except Exception as exc:
                    errors.append(f"Slack: {exc}")
                    logger.warning("Slack webhook dispatch failed: %s", exc)

            if self.discord_webhook_url:
                channels.append("discord")
                attempted += 1
                try:
                    resp = await client.post(
                        self.discord_webhook_url,
                        json=self._build_discord_payload(alert),
                    )
                    if resp.status_code < 400:
                        succeeded += 1
                    else:
                        errors.append(f"Discord HTTP {resp.status_code}")
                except Exception as exc:
                    errors.append(f"Discord: {exc}")
                    logger.warning("Discord webhook dispatch failed: %s", exc)

        if attempted == 0:
            status = "ws_only"
        elif succeeded == attempted:
            status = "sent"
        elif succeeded > 0:
            status = "partial"
        else:
            status = "failed"

        if persist_history:
            await self._persist_delivery(
                alert,
                channels=channels,
                delivery_status=status,
                error_detail="; ".join(errors),
            )

    @staticmethod
    def _build_slack_payload(alert: ThreatAlert) -> dict[str, Any]:
        emoji = ":rotating_light:" if alert.severity == "critical" else ":warning:"
        return {
            "text": f"{emoji} SentinelGate Alert: {alert.title}",
            "blocks": [
                {
                    "type": "header",
                    "text": {
                        "type": "plain_text",
                        "text": f"{alert.title} [{alert.severity.upper()}]",
                    },
                },
                {
                    "type": "section",
                    "fields": [
                        {"type": "mrkdwn", "text": f"*Action:* `{alert.action}`"},
                        {
                            "type": "mrkdwn",
                            "text": f"*Risk Score:* `{alert.risk_score:.2f}`",
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Category:* `{alert.threat_category}`",
                        },
                        {
                            "type": "mrkdwn",
                            "text": f"*Session / IP:* `{alert.session_id}` ({alert.client_ip})",
                        },
                    ],
                },
                {
                    "type": "section",
                    "text": {"type": "mrkdwn", "text": f"*Details:* {alert.message}"},
                },
            ],
        }

    @staticmethod
    def _build_discord_payload(alert: ThreatAlert) -> dict[str, Any]:
        color_map = {
            "critical": 0xE11D48,
            "high": 0xF97316,
            "medium": 0xF59E0B,
            "info": 0x06B6D4,
        }
        return {
            "username": "SentinelGate Firewall",
            "embeds": [
                {
                    "title": f"[{alert.severity.upper()}] {alert.title}",
                    "description": alert.message,
                    "color": color_map.get(alert.severity, 0x06B6D4),
                    "fields": [
                        {"name": "Action", "value": f"`{alert.action}`", "inline": True},
                        {
                            "name": "Risk Score",
                            "value": f"`{alert.risk_score:.2f}`",
                            "inline": True,
                        },
                        {
                            "name": "Category",
                            "value": f"`{alert.threat_category}`",
                            "inline": True,
                        },
                        {
                            "name": "Session / IP",
                            "value": f"`{alert.session_id}` ({alert.client_ip})",
                            "inline": False,
                        },
                    ],
                    "timestamp": alert.timestamp,
                }
            ],
        }
