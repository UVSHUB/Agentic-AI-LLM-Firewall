"""Async CRUD & analytics queries for audit_logs and banned_sessions."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import delete, desc, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db.models import AlertHistory, AuditLog, BannedSession, SecuritySetting


# ------------------------------------------------------------------------------
# Audit Logs CRUD
# ------------------------------------------------------------------------------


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
    session_id: str = "anonymous",
    client_ip: str = "127.0.0.1",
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
        session_id=session_id or "anonymous",
        client_ip=client_ip or "127.0.0.1",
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
    session_id: str | None = None,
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

    if session_id and session_id.strip():
        stmt = stmt.where(AuditLog.session_id == session_id.strip())
        count_stmt = count_stmt.where(AuditLog.session_id == session_id.strip())

    if search and search.strip():
        pattern = f"%{search.strip()}%"
        cond = or_(
            AuditLog.prompt.ilike(pattern),
            AuditLog.redacted_prompt.ilike(pattern),
            AuditLog.reason.ilike(pattern),
            AuditLog.request_id.ilike(pattern),
            AuditLog.threat_category.ilike(pattern),
            AuditLog.session_id.ilike(pattern),
            AuditLog.client_ip.ilike(pattern),
        )
        stmt = stmt.where(cond)
        count_stmt = count_stmt.where(cond)

    stmt = (
        stmt.order_by(desc(AuditLog.timestamp), desc(AuditLog.id))
        .offset(offset)
        .limit(limit)
    )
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


# ------------------------------------------------------------------------------
# Banned Sessions CRUD
# ------------------------------------------------------------------------------


async def upsert_banned_session(
    session: AsyncSession,
    *,
    identifier: str,
    identifier_type: str = "session_id",
    reason: str,
    violation_count: int = 1,
    cumulative_risk: float = 1.0,
    duration_seconds: int | None = 900,
) -> BannedSession:
    """Create or update an active ban record in banned_sessions."""
    now_utc = datetime.now(timezone.utc)
    expires_at = (
        now_utc + timedelta(seconds=duration_seconds)
        if duration_seconds and duration_seconds > 0
        else None
    )

    stmt = (
        select(BannedSession)
        .where(
            BannedSession.identifier == identifier,
            BannedSession.is_active.is_(True),
        )
        .order_by(desc(BannedSession.banned_at))
        .limit(1)
    )
    existing = (await session.execute(stmt)).scalar_one_or_none()

    if existing is not None:
        existing.reason = reason
        existing.violation_count = max(existing.violation_count, violation_count)
        existing.cumulative_risk = max(existing.cumulative_risk, cumulative_risk)
        existing.banned_at = now_utc
        existing.expires_at = expires_at
        existing.unbanned_at = None
        existing.unbanned_by = None
        await session.commit()
        await session.refresh(existing)
        return existing

    record = BannedSession(
        identifier=identifier,
        identifier_type=identifier_type,
        reason=reason,
        violation_count=violation_count,
        cumulative_risk=round(float(cumulative_risk), 4),
        banned_at=now_utc,
        expires_at=expires_at,
        is_active=True,
    )
    session.add(record)
    await session.commit()
    await session.refresh(record)
    return record


async def get_active_ban(
    session: AsyncSession, identifier: str
) -> BannedSession | None:
    """Return active non-expired ban for identifier, auto-expiring stale rows."""
    stmt = (
        select(BannedSession)
        .where(
            BannedSession.identifier == identifier,
            BannedSession.is_active.is_(True),
        )
        .order_by(desc(BannedSession.banned_at))
        .limit(1)
    )
    record = (await session.execute(stmt)).scalar_one_or_none()
    if record is None:
        return None
    if not record.is_currently_banned():
        record.is_active = False
        await session.commit()
        return None
    return record


async def list_banned_sessions(
    session: AsyncSession, *, active_only: bool = False, limit: int = 100
) -> list[BannedSession]:
    """List banned sessions, automatically deactivating any expired records."""
    stmt = select(BannedSession).order_by(desc(BannedSession.banned_at)).limit(limit)
    rows = list((await session.execute(stmt)).scalars().all())
    now_utc = datetime.now(timezone.utc)
    dirty = False
    for row in rows:
        if row.is_active and not row.is_currently_banned(now_utc):
            row.is_active = False
            dirty = True
    if dirty:
        await session.commit()

    if active_only:
        return [r for r in rows if r.is_active]
    return rows


async def unban_session(
    session: AsyncSession,
    *,
    identifier: str,
    unbanned_by: str = "dashboard-admin",
) -> int:
    """Mark all active ban records for an identifier as inactive."""
    stmt = select(BannedSession).where(
        BannedSession.identifier == identifier,
        BannedSession.is_active.is_(True),
    )
    rows = list((await session.execute(stmt)).scalars().all())
    now_utc = datetime.now(timezone.utc)
    for row in rows:
        row.is_active = False
        row.unbanned_at = now_utc
        row.unbanned_by = unbanned_by
    if rows:
        await session.commit()
    return len(rows)


# ------------------------------------------------------------------------------
# Dashboard Analytics Aggregation
# ------------------------------------------------------------------------------


async def get_dashboard_stats(session: AsyncSession) -> dict[str, Any]:
    """Aggregate real-time KPIs, time-series traffic, threat breakdown, and active bans."""
    stmt = select(AuditLog).order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
    logs = list((await session.execute(stmt)).scalars().all())

    active_bans = await list_banned_sessions(session, active_only=True, limit=200)

    total_requests = len(logs)
    blocked_count = sum(
        1 for row in logs if row.action in ("BLOCK", "BANNED", "RATE_LIMITED")
    )
    rate_limited_count = sum(1 for row in logs if row.action == "RATE_LIMITED")
    banned_reject_count = sum(1 for row in logs if row.action == "BANNED")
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

    category_counts: Counter[str] = Counter()
    pii_type_counts: Counter[str] = Counter()
    blocked_tool_names: Counter[str] = Counter()
    session_risk_totals: dict[str, dict[str, Any]] = defaultdict(
        lambda: {"session_id": "", "requests": 0, "blocked": 0, "cumulative_risk": 0.0}
    )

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
        if row.action in ("BLOCK", "BANNED", "RATE_LIMITED"):
            bucket["blocked"] += 1
        elif row.action == "REDACT":
            bucket["redacted"] += 1
        else:
            bucket["allowed"] += 1

        sid = row.session_id or row.client_ip or "anonymous"
        s_entry = session_risk_totals[sid]
        s_entry["session_id"] = sid
        s_entry["requests"] += 1
        s_entry["cumulative_risk"] = round(
            s_entry["cumulative_risk"] + float(row.risk_score), 3
        )
        if row.action in ("BLOCK", "BANNED", "RATE_LIMITED"):
            s_entry["blocked"] += 1

        details = row.details or {}
        for entity in details.get("pii", {}).get("entities", []):
            etype = entity.get("type")
            if etype:
                pii_type_counts[etype] += 1

        for decision in details.get("tool_policy", {}).get("decisions", []):
            if not decision.get("allowed", True):
                tname = decision.get("tool_name", "unknown")
                blocked_tool_names[tname] += 1

    top_offenders = sorted(
        session_risk_totals.values(),
        key=lambda x: (x["cumulative_risk"], x["blocked"]),
        reverse=True,
    )[:8]

    return {
        "total_requests": total_requests,
        "allowed_count": allowed_count,
        "blocked_count": blocked_count,
        "rate_limited_count": rate_limited_count,
        "banned_reject_count": banned_reject_count,
        "active_banned_sessions": len(active_bans),
        "redacted_events": redacted_events,
        "total_pii_masked": total_pii_masked,
        "total_tools_blocked": total_tools_blocked,
        "avg_risk_score": avg_risk,
        "avg_latency_ms": avg_latency,
        "block_rate_pct": block_rate,
        "timeline": list(timeline_buckets.values())[-20:],
        "threat_breakdown": [
            {"category": cat, "count": count}
            for cat, count in category_counts.most_common(10)
        ],
        "pii_breakdown": [
            {"type": ptype, "count": count}
            for ptype, count in pii_type_counts.most_common(10)
        ],
        "top_blocked_tools": [
            {"tool": tname, "count": count}
            for tname, count in blocked_tool_names.most_common(10)
        ],
        "top_offenders": top_offenders,
    }


# ------------------------------------------------------------------------------
# Runtime Security Settings CRUD (Rate-Limit Config & Alert Webhook Rules)
# ------------------------------------------------------------------------------


async def get_setting(session: AsyncSession, key: str) -> dict[str, Any] | None:
    stmt = select(SecuritySetting).where(SecuritySetting.key == key)
    row = (await session.execute(stmt)).scalar_one_or_none()
    return dict(row.value) if row is not None else None


async def upsert_setting(
    session: AsyncSession, key: str, value: dict[str, Any]
) -> SecuritySetting:
    stmt = select(SecuritySetting).where(SecuritySetting.key == key)
    row = (await session.execute(stmt)).scalar_one_or_none()
    now_utc = datetime.now(timezone.utc)
    if row is not None:
        row.value = value
        row.updated_at = now_utc
    else:
        row = SecuritySetting(key=key, value=value, updated_at=now_utc)
        session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


# ------------------------------------------------------------------------------
# Alert Delivery History CRUD
# ------------------------------------------------------------------------------


async def create_alert_history(
    session: AsyncSession,
    *,
    alert_id: str,
    event_type: str,
    severity: str,
    title: str,
    message: str,
    session_id: str,
    risk_score: float,
    channels: list[str],
    delivery_status: str,
    error_detail: str = "",
) -> AlertHistory:
    row = AlertHistory(
        alert_id=alert_id,
        timestamp=datetime.now(timezone.utc),
        event_type=event_type,
        severity=severity,
        title=title[:250],
        message=message[:1000],
        session_id=session_id or "anonymous",
        risk_score=round(float(risk_score), 4),
        channels=channels,
        delivery_status=delivery_status,
        error_detail=error_detail[:500],
    )
    session.add(row)
    await session.commit()
    await session.refresh(row)
    return row


async def list_alert_history(
    session: AsyncSession, *, limit: int = 50
) -> list[AlertHistory]:
    stmt = (
        select(AlertHistory)
        .order_by(desc(AlertHistory.timestamp), desc(AlertHistory.id))
        .limit(limit)
    )
    return list((await session.execute(stmt)).scalars().all())


# ------------------------------------------------------------------------------
# Session Forensic Timeline & Cumulative Risk Curve
# ------------------------------------------------------------------------------


async def get_session_timeline(
    session: AsyncSession, identifier: str, *, limit: int = 100
) -> dict[str, Any]:
    """Return chronological logs and cumulative risk trajectory for a session or IP."""
    ident = identifier.strip()
    stmt = (
        select(AuditLog)
        .where(or_(AuditLog.session_id == ident, AuditLog.client_ip == ident))
        .order_by(AuditLog.timestamp.asc(), AuditLog.id.asc())
        .limit(limit)
    )
    rows = list((await session.execute(stmt)).scalars().all())
    active_ban = await get_active_ban(session, ident)

    cumulative = 0.0
    blocked_count = 0
    redacted_count = 0
    risk_curve: list[dict[str, Any]] = []
    events: list[dict[str, Any]] = []

    for idx, row in enumerate(rows, start=1):
        cumulative = round(cumulative + float(row.risk_score), 3)
        if row.action in ("BLOCK", "BANNED", "RATE_LIMITED"):
            blocked_count += 1
        elif row.action == "REDACT":
            redacted_count += 1

        ts = row.timestamp
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        risk_curve.append(
            {
                "step": idx,
                "time": ts.strftime("%H:%M:%S"),
                "event_risk": round(float(row.risk_score), 3),
                "cumulative_risk": cumulative,
                "action": row.action,
                "category": row.threat_category,
            }
        )
        events.append(row.to_dict())

    return {
        "identifier": ident,
        "total_events": len(rows),
        "blocked_count": blocked_count,
        "redacted_count": redacted_count,
        "total_cumulative_risk": round(cumulative, 3),
        "active_ban": active_ban.to_dict() if active_ban is not None else None,
        "risk_curve": risk_curve,
        "events": list(reversed(events)),
    }
