"""CRUD and analytics queries for SentinelGate audit logs."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

from sqlalchemy import delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.models import AuditLog


async def create_audit_log(
    session: AsyncSession,
    *,
    request_id: str,
    prompt: str,
    redacted_prompt: str,
    action: str,
    risk_score: float,
    reason: str,
    latency_ms: float,
    source: str = "proxy",
    provider: str = "mock",
    model: str = "unknown",
    response_preview: str = "",
    threat_category: str = "none",
    pii_count: int = 0,
    blocked_tools_count: int = 0,
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Persist a single firewall decision audit log."""
    entry = AuditLog(
        request_id=request_id,
        timestamp=datetime.now(timezone.utc),
        source=source,
        provider=provider,
        model=model,
        prompt=prompt,
        redacted_prompt=redacted_prompt,
        response_preview=response_preview[:2000],
        action=action.upper(),
        threat_category=threat_category,
        risk_score=round(float(risk_score), 4),
        pii_count=pii_count,
        blocked_tools_count=blocked_tools_count,
        reason=reason,
        latency_ms=round(float(latency_ms), 2),
        details=details or {},
    )
    session.add(entry)
    await session.commit()
    await session.refresh(entry)
    return entry


async def get_recent_logs(
    session: AsyncSession,
    *,
    limit: int = 50,
    offset: int = 0,
    action: str | None = None,
    threat_category: str | None = None,
    search: str | None = None,
) -> tuple[list[AuditLog], int]:
    """Fetch recent audit logs with optional filtering and total count."""
    stmt = select(AuditLog)
    count_stmt = select(func.count(AuditLog.id))

    if action and action.upper() != "ALL":
        stmt = stmt.where(AuditLog.action == action.upper())
        count_stmt = count_stmt.where(AuditLog.action == action.upper())

    if threat_category and threat_category.lower() != "all":
        stmt = stmt.where(AuditLog.threat_category == threat_category)
        count_stmt = count_stmt.where(AuditLog.threat_category == threat_category)

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        cond = or_(
            AuditLog.prompt.ilike(pattern),
            AuditLog.redacted_prompt.ilike(pattern),
            AuditLog.reason.ilike(pattern),
            AuditLog.request_id.ilike(pattern),
            AuditLog.threat_category.ilike(pattern),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    stmt = stmt.order_by(desc(AuditLog.timestamp), desc(AuditLog.id)).offset(offset).limit(limit)
    rows = (await session.execute(stmt)).scalars().all()
    total = (await session.execute(count_stmt)).scalar_one()
    return list(rows), int(total)


async def get_log_by_id(session: AsyncSession, log_id: int) -> AuditLog | None:
    """Retrieve a single audit log entry by primary key."""
    stmt = select(AuditLog).where(AuditLog.id == log_id)
    return (await session.execute(stmt)).scalar_one_or_none()


async def clear_all_logs(session: AsyncSession) -> int:
    """Delete all audit logs (useful for resetting demos)."""
    result = await session.execute(delete(AuditLog))
    await session.commit()
    return int(result.rowcount or 0)


async def get_dashboard_stats(session: AsyncSession) -> dict[str, Any]:
    """Aggregate real-time KPIs, time-series traffic, and threat breakdown."""
    stmt = select(AuditLog).order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
    logs = list((await session.execute(stmt)).scalars().all())

    total_requests = len(logs)
    blocked_count = sum(1 for row in logs if row.action == "BLOCK")
    redacted_events = sum(
        1 for row in logs if row.action == "REDACT" or row.pii_count > 0
    )
    allowed_count = sum(1 for row in logs if row.action == "ALLOW")
    total_pii_masked = sum(row.pii_count for row in logs)
    total_tools_blocked = sum(row.blocked_tools_count for row in logs)

    avg_risk = (
        round(sum(row.risk_score for row in logs) / total_requests, 3)
        if total_requests
        else 0.0
    )
    avg_latency = (
        round(sum(row.latency_ms for row in logs) / total_requests, 2)
        if total_requests
        else 0.0
    )
    block_rate = (
        round((blocked_count / total_requests) * 100.0, 1) if total_requests else 0.0
    )

    # Threat category breakdown
    category_counts: Counter[str] = Counter()
    pii_type_counts: Counter[str] = Counter()
    blocked_tool_names: Counter[str] = Counter()

    # Time-series bucketed by minute (or sequential window for dense demos)
    timeline_buckets: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"time": "", "allowed": 0, "redacted": 0, "blocked": 0, "total": 0}
    )

    for row in logs:
        cat = row.threat_category or "none"
        if cat != "none":
            category_counts[cat] += 1

        ts = row.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        bucket_key = ts.strftime("%H:%M")
        bucket = timeline_buckets[bucket_key]
        bucket["time"] = bucket_key
        bucket["total"] += 1
        if row.action == "BLOCK":
            bucket["blocked"] += 1
        elif row.action == "REDACT":
            bucket["redacted"] += 1
        else:
            bucket["allowed"] += 1

        details = row.details or {}
        for entity in details.get("pii", {}).get("entities", []):
            etype = entity.get("type")
            if etype:
                pii_type_counts[etype] += 1

        for decision in details.get("tool_policy", {}).get("decisions", []):
            if not decision.get("allowed", True):
                tname = decision.get("tool_name", "unknown")
                blocked_tool_names[tname] += 1

    threat_breakdown = [
        {"category": cat, "count": count}
        for cat, count in category_counts.most_common(10)
    ]

    pii_breakdown = [
        {"type": ptype, "count": count}
        for ptype, count in pii_type_counts.most_common(10)
    ]

    top_blocked_tools = [
        {"tool": tname, "count": count}
        for tname, count in blocked_tool_names.most_common(10)
    ]

    timeline = list(timeline_buckets.values())[-20:]

    return {
        "total_requests": total_requests,
        "allowed_count": allowed_count,
        "blocked_count": blocked_count,
        "redacted_events": redacted_events,
        "total_pii_masked": total_pii_masked,
        "total_tools_blocked": total_tools_blocked,
        "avg_risk_score": avg_risk,
        "avg_latency_ms": avg_latency,
        "block_rate_pct": block_rate,
        "timeline": timeline,
        "threat_breakdown": threat_breakdown,
        "pii_breakdown": pii_breakdown,
        "top_blocked_tools": top_blocked_tools,
    }
