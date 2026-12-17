"""SQLAlchemy ORM models for SentinelGate audit logging, bans, settings & alerts.

Compatible with both SQLite (via aiosqlite) and PostgreSQL (via asyncpg).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from sqlalchemy import Boolean, DateTime, Float, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.database import Base


def _utc_iso(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.isoformat()


class AuditLog(Base):
    """Stores every prompt, response, rate-limit, ban, and tool-call decision."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    session_id: Mapped[str] = mapped_column(
        String(128), default="anonymous", index=True, nullable=False
    )
    client_ip: Mapped[str] = mapped_column(
        String(64), default="127.0.0.1", index=True, nullable=False
    )
    source: Mapped[str] = mapped_column(
        String(64), default="proxy", index=True, nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), default="mock", nullable=False)
    model: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)

    prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    redacted_prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    response_preview: Mapped[str] = mapped_column(Text, default="", nullable=False)

    action: Mapped[str] = mapped_column(String(24), index=True, nullable=False)
    threat_category: Mapped[str] = mapped_column(
        String(64), default="none", index=True, nullable=False
    )
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    pii_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked_tools_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reason: Mapped[str] = mapped_column(
        Text, default="Passed all checks", nullable=False
    )
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "request_id": self.request_id,
            "timestamp": _utc_iso(self.timestamp),
            "session_id": self.session_id,
            "client_ip": self.client_ip,
            "source": self.source,
            "provider": self.provider,
            "model": self.model,
            "prompt": self.prompt,
            "redacted_prompt": self.redacted_prompt,
            "response_preview": self.response_preview,
            "action": self.action,
            "threat_category": self.threat_category,
            "risk_score": round(float(self.risk_score), 4),
            "pii_count": self.pii_count,
            "blocked_tools_count": self.blocked_tools_count,
            "reason": self.reason,
            "latency_ms": round(float(self.latency_ms), 2),
            "details": self.details or {},
        }


class BannedSession(Base):
    """Persists auto-banned and manually banned session IDs or client IPs."""

    __tablename__ = "banned_sessions"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    identifier: Mapped[str] = mapped_column(String(128), index=True, nullable=False)
    identifier_type: Mapped[str] = mapped_column(
        String(24), default="session_id", nullable=False
    )
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    violation_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    cumulative_risk: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    banned_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True, index=True
    )
    is_active: Mapped[bool] = mapped_column(
        Boolean, default=True, index=True, nullable=False
    )
    unbanned_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    unbanned_by: Mapped[str | None] = mapped_column(String(64), nullable=True)

    def is_currently_banned(self, now: datetime | None = None) -> bool:
        if not self.is_active:
            return False
        if self.expires_at is None:
            return True
        now_utc = now or datetime.now(timezone.utc)
        exp = self.expires_at
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=timezone.utc)
        return exp > now_utc

    def to_dict(self) -> dict[str, Any]:
        now_utc = datetime.now(timezone.utc)
        active_now = self.is_currently_banned(now_utc)
        remaining_seconds: int | None = None
        if active_now and self.expires_at is not None:
            exp = (
                self.expires_at
                if self.expires_at.tzinfo is not None
                else self.expires_at.replace(tzinfo=timezone.utc)
            )
            remaining_seconds = max(0, int((exp - now_utc).total_seconds()))

        return {
            "id": self.id,
            "identifier": self.identifier,
            "identifier_type": self.identifier_type,
            "reason": self.reason,
            "violation_count": self.violation_count,
            "cumulative_risk": round(float(self.cumulative_risk), 3),
            "banned_at": _utc_iso(self.banned_at),
            "expires_at": _utc_iso(self.expires_at),
            "remaining_seconds": remaining_seconds,
            "is_active": active_now,
            "unbanned_at": _utc_iso(self.unbanned_at),
            "unbanned_by": self.unbanned_by,
        }


class SecuritySetting(Base):
    """Persists runtime-tunable security & alert settings across restarts."""

    __tablename__ = "security_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        nullable=False,
    )

    def to_dict(self) -> dict[str, Any]:
        return {
            "key": self.key,
            "value": self.value or {},
            "updated_at": _utc_iso(self.updated_at),
        }


class AlertHistory(Base):
    """Stores delivery records for WebSocket, Slack, and Discord threat alerts."""

    __tablename__ = "alert_history"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    alert_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    event_type: Mapped[str] = mapped_column(String(48), index=True, nullable=False)
    severity: Mapped[str] = mapped_column(String(16), index=True, nullable=False)
    title: Mapped[str] = mapped_column(String(256), nullable=False)
    message: Mapped[str] = mapped_column(Text, default="", nullable=False)
    session_id: Mapped[str] = mapped_column(String(128), default="anonymous", nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    channels: Mapped[list[str]] = mapped_column(JSON, default=list, nullable=False)
    delivery_status: Mapped[str] = mapped_column(
        String(24), default="ws_only", nullable=False
    )  # "ws_only" | "sent" | "partial" | "failed"
    error_detail: Mapped[str] = mapped_column(Text, default="", nullable=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "alert_id": self.alert_id,
            "timestamp": _utc_iso(self.timestamp),
            "event_type": self.event_type,
            "severity": self.severity,
            "title": self.title,
            "message": self.message,
            "session_id": self.session_id,
            "risk_score": round(float(self.risk_score), 4),
            "channels": self.channels or [],
            "delivery_status": self.delivery_status,
            "error_detail": self.error_detail,
        }
