"""Real-Time Threat Alerting Engine (WebSocket Broadcaster + Slack/Discord Webhooks).

Pushes instant threat alerts to all connected React Dashboard clients via
WebSockets (`/ws/alerts`) and dispatches optional non-blocking Slack Block Kit
and Discord Embed notifications whenever high-severity attacks or auto-bans occur.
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

logger = logging.getLogger("sentinelgate.alerter")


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
    """Manages live WebSocket subscribers and optional Slack/Discord webhook delivery."""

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

    def get_recent_alerts(self, limit: int = 30) -> list[dict[str, Any]]:
        return list(self._recent_alerts)[:limit]

    async def connect(self, websocket: WebSocket) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections.add(websocket)
        logger.info("WebSocket alert client connected (total=%d).", len(self._connections))
        # Send connection handshake + recent alerts snapshot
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
        """Broadcast an arbitrary JSON payload to all active WebSocket clients."""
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

    async def emit_alert(
        self,
        alert: ThreatAlert,
        *,
        dispatch_webhooks: bool = True,
    ) -> dict[str, Any]:
        """Record alert, push to WebSockets immediately, and fire webhooks asynchronously."""
        payload = alert.to_dict()
        self._recent_alerts.appendleft(payload)

        await self.broadcast_json({"type": "alert", "alert": payload})

        should_notify_external = (
            dispatch_webhooks
            and (self.slack_webhook_url or self.discord_webhook_url)
            and (
                alert.severity in ("critical", "high")
                or alert.risk_score >= self.min_risk_score
            )
        )
        if should_notify_external:
            asyncio.create_task(self._dispatch_webhooks(alert))

        return payload

    async def notify_dashboard_refresh(
        self, *, reason: str = "audit_logged", log_id: int | None = None
    ) -> None:
        """Push a lightweight refresh ping so dashboards update instantaneously."""
        await self.broadcast_json(
            {
                "type": "refresh",
                "reason": reason,
                "log_id": log_id,
                "timestamp": datetime.now(timezone.utc).isoformat(),
            }
        )

    async def _dispatch_webhooks(self, alert: ThreatAlert) -> None:
        async with httpx.AsyncClient(timeout=8.0) as client:
            if self.slack_webhook_url:
                try:
                    await client.post(
                        self.slack_webhook_url,
                        json=self._build_slack_payload(alert),
                    )
                except Exception as exc:
                    logger.warning("Slack webhook dispatch failed: %s", exc)

            if self.discord_webhook_url:
                try:
                    await client.post(
                        self.discord_webhook_url,
                        json=self._build_discord_payload(alert),
                    )
                except Exception as exc:
                    logger.warning("Discord webhook dispatch failed: %s", exc)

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
            "critical": 0xE11D48,  # rose-600
            "high": 0xF97316,  # orange-500
            "medium": 0xF59E0B,  # amber-500
            "info": 0x06B6D4,  # cyan-500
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
