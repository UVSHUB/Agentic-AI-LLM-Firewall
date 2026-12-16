"""SQLAlchemy ORM models for SentinelGate audit logging."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any
from sqlalchemy import DateTime, Float, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from backend.db.database import Base


class AuditLog(Base):
    """Stores every prompt, response, and tool-call security decision."""

    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        default=lambda: datetime.now(timezone.utc),
        index=True,
        nullable=False,
    )
    source: Mapped[str] = mapped_column(
        String(64), default="proxy", index=True, nullable=False
    )
    provider: Mapped[str] = mapped_column(String(32), default="mock", nullable=False)
    model: Mapped[str] = mapped_column(String(128), default="unknown", nullable=False)

    # Prompt & response snapshots
    prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    redacted_prompt: Mapped[str] = mapped_column(Text, default="", nullable=False)
    response_preview: Mapped[str] = mapped_column(Text, default="", nullable=False)

    # Security verdict: ALLOW | REDACT | BLOCK
    action: Mapped[str] = mapped_column(
        String(16), index=True, nullable=False
    )
    threat_category: Mapped[str] = mapped_column(
        String(64), default="none", index=True, nullable=False
    )
    risk_score: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)
    pii_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    blocked_tools_count: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    reason: Mapped[str] = mapped_column(Text, default="Passed all checks", nullable=False)
    latency_ms: Mapped[float] = mapped_column(Float, default=0.0, nullable=False)

    # Structured forensic details (PII report, injection findings, policy decisions, output scan)
    details: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict, nullable=False)

    def to_dict(self) -> dict[str, Any]:
        ts = self.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        return {
            "id": self.id,
            "request_id": self.request_id,
            "timestamp": ts.isoformat(),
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
