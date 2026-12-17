"""Sliding-Window Rate Limiter & Cumulative-Risk Auto-Ban Engine.

Tracks request velocity, cumulative risk scores, and blocked security violations
per session_id (and client IP) using sliding time windows:
- Exceeding request velocity limit -> HTTP 429 Too Many Requests (+ Retry-After)
- Reaching cumulative risk threshold or repeated violations -> Automatic Ban
  persisted to the `banned_sessions` table -> HTTP 403 Forbidden
"""

from __future__ import annotations

import logging
import math
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from backend.db import crud

logger = logging.getLogger("sentinelgate.rate_limiter")


@dataclass
class CachedBan:
    identifier: str
    identifier_type: str
    reason: str
    violation_count: int
    cumulative_risk: float
    banned_at: datetime
    expires_at: datetime | None

    def is_active(self, now: datetime | None = None) -> bool:
        if self.expires_at is None:
            return True
        now_utc = now or datetime.now(timezone.utc)
        exp = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=timezone.utc)
        )
        return exp > now_utc

    def remaining_seconds(self, now: datetime | None = None) -> int | None:
        if self.expires_at is None:
            return None
        now_utc = now or datetime.now(timezone.utc)
        exp = (
            self.expires_at
            if self.expires_at.tzinfo is not None
            else self.expires_at.replace(tzinfo=timezone.utc)
        )
        return max(0, int((exp - now_utc).total_seconds()))


@dataclass
class AccessDecision:
    allowed: bool
    status_code: int  # 200 | 429 | 403
    identifier: str
    identifier_type: str
    reason: str
    retry_after_seconds: int = 0
    requests_in_window: int = 0
    max_requests: int = 30
    cumulative_risk: float = 0.0
    violation_count: int = 0
    is_banned: bool = False
    ban_expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "status_code": self.status_code,
            "identifier": self.identifier,
            "identifier_type": self.identifier_type,
            "reason": self.reason,
            "retry_after_seconds": self.retry_after_seconds,
            "requests_in_window": self.requests_in_window,
            "max_requests": self.max_requests,
            "cumulative_risk": round(self.cumulative_risk, 3),
            "violation_count": self.violation_count,
            "is_banned": self.is_banned,
            "ban_expires_at": self.ban_expires_at,
        }


@dataclass
class RiskRecordResult:
    identifier: str
    identifier_type: str
    cumulative_risk: float
    violation_count: int
    auto_banned: bool
    ban_reason: str | None = None
    ban_expires_at: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "identifier": self.identifier,
            "identifier_type": self.identifier_type,
            "cumulative_risk": round(self.cumulative_risk, 3),
            "violation_count": self.violation_count,
            "auto_banned": self.auto_banned,
            "ban_reason": self.ban_reason,
            "ban_expires_at": self.ban_expires_at,
        }


class RateLimiterAutoBanEngine:
    """Sliding-window rate limiter with cumulative risk scoring and persistent auto-ban."""

    def __init__(
        self,
        *,
        max_requests_per_window: int = 30,
        rate_window_seconds: int = 60,
        risk_window_seconds: int = 300,
        auto_ban_cumulative_risk: float = 2.4,
        auto_ban_max_violations: int = 3,
        auto_ban_duration_seconds: int = 900,
    ) -> None:
        self.max_requests_per_window = max_requests_per_window
        self.rate_window_seconds = rate_window_seconds
        self.risk_window_seconds = risk_window_seconds
        self.auto_ban_cumulative_risk = auto_ban_cumulative_risk
        self.auto_ban_max_violations = auto_ban_max_violations
        self.auto_ban_duration_seconds = auto_ban_duration_seconds

        # Sliding request timestamps per identifier (monotonic clock)
        self._request_windows: dict[str, deque[float]] = defaultdict(deque)
        # Sliding risk events per identifier: (monotonic_ts, risk_score, is_violation)
        self._risk_windows: dict[str, deque[tuple[float, float, bool]]] = defaultdict(deque)
        # Track identifier type ("session_id" | "ip")
        self._identifier_types: dict[str, str] = {}
        # Active ban cache keyed by identifier
        self._active_bans: dict[str, CachedBan] = {}

    @staticmethod
    def resolve_identifier(
        session_id: str | None, client_ip: str | None
    ) -> tuple[str, str]:
        """Resolve primary tracking key: prefer explicit session_id, else client_ip."""
        if session_id and session_id.strip() and session_id.strip().lower() != "anonymous":
            return session_id.strip(), "session_id"
        return (client_ip or "127.0.0.1").strip(), "ip"

    async def load_active_bans_from_db(self, db_session: AsyncSession) -> int:
        """Warm the in-memory ban cache from banned_sessions on startup."""
        rows = await crud.list_banned_sessions(db_session, active_only=True, limit=500)
        self._active_bans.clear()
        for row in rows:
            if row.is_currently_banned():
                self._active_bans[row.identifier] = CachedBan(
                    identifier=row.identifier,
                    identifier_type=row.identifier_type,
                    reason=row.reason,
                    violation_count=row.violation_count,
                    cumulative_risk=row.cumulative_risk,
                    banned_at=row.banned_at,
                    expires_at=row.expires_at,
                )
        logger.info("Loaded %d active session/IP ban(s) from database.", len(self._active_bans))
        return len(self._active_bans)

    def _prune_request_window(self, identifier: str, now_mono: float) -> deque[float]:
        bucket = self._request_windows[identifier]
        cutoff = now_mono - self.rate_window_seconds
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        return bucket

    def _prune_risk_window(
        self, identifier: str, now_mono: float
    ) -> deque[tuple[float, float, bool]]:
        bucket = self._risk_windows[identifier]
        cutoff = now_mono - self.risk_window_seconds
        while bucket and bucket[0][0] < cutoff:
            bucket.popleft()
        return bucket

    def _get_risk_summary(self, identifier: str, now_mono: float) -> tuple[float, int]:
        bucket = self._prune_risk_window(identifier, now_mono)
        cumulative_risk = sum(item[1] for item in bucket)
        violation_count = sum(1 for item in bucket if item[2])
        return round(cumulative_risk, 4), violation_count

    async def _check_ban_cache_or_db(
        self, db_session: AsyncSession, identifier: str
    ) -> CachedBan | None:
        now_utc = datetime.now(timezone.utc)
        cached = self._active_bans.get(identifier)
        if cached is not None:
            if cached.is_active(now_utc):
                return cached
            self._active_bans.pop(identifier, None)
            await crud.get_active_ban(db_session, identifier)  # sync expiry to DB
            return None

        db_ban = await crud.get_active_ban(db_session, identifier)
        if db_ban is not None:
            cached = CachedBan(
                identifier=db_ban.identifier,
                identifier_type=db_ban.identifier_type,
                reason=db_ban.reason,
                violation_count=db_ban.violation_count,
                cumulative_risk=db_ban.cumulative_risk,
                banned_at=db_ban.banned_at,
                expires_at=db_ban.expires_at,
            )
            self._active_bans[identifier] = cached
            return cached
        return None

    async def check_access(
        self,
        db_session: AsyncSession,
        *,
        session_id: str | None = None,
        client_ip: str | None = None,
        consume_quota: bool = True,
    ) -> AccessDecision:
        """Check whether the session/IP is banned (403) or rate-limited (429)."""
        primary_id, id_type = self.resolve_identifier(session_id, client_ip)
        self._identifier_types[primary_id] = id_type
        now_mono = time.monotonic()
        cumulative_risk, violation_count = self._get_risk_summary(primary_id, now_mono)

        # 1. Check active bans on BOTH session_id and client_ip
        candidates: list[tuple[str, str]] = [(primary_id, id_type)]
        if client_ip and client_ip.strip() and client_ip.strip() != primary_id:
            candidates.append((client_ip.strip(), "ip"))

        for cand_id, cand_type in candidates:
            active_ban = await self._check_ban_cache_or_db(db_session, cand_id)
            if active_ban is not None:
                rem = active_ban.remaining_seconds()
                exp_iso = (
                    active_ban.expires_at.isoformat() if active_ban.expires_at else None
                )
                return AccessDecision(
                    allowed=False,
                    status_code=403,
                    identifier=cand_id,
                    identifier_type=cand_type,
                    reason=(
                        f"Access denied: {cand_type} '{cand_id}' is banned — {active_ban.reason}"
                    ),
                    retry_after_seconds=rem or 0,
                    requests_in_window=len(self._prune_request_window(primary_id, now_mono)),
                    max_requests=self.max_requests_per_window,
                    cumulative_risk=max(cumulative_risk, active_ban.cumulative_risk),
                    violation_count=max(violation_count, active_ban.violation_count),
                    is_banned=True,
                    ban_expires_at=exp_iso,
                )

        # 2. Sliding-window rate limit check
        req_bucket = self._prune_request_window(primary_id, now_mono)
        if len(req_bucket) >= self.max_requests_per_window:
            oldest = req_bucket[0]
            retry_after = max(1, math.ceil(self.rate_window_seconds - (now_mono - oldest)))
            return AccessDecision(
                allowed=False,
                status_code=429,
                identifier=primary_id,
                identifier_type=id_type,
                reason=(
                    f"Rate limit exceeded for {id_type} '{primary_id}' "
                    f"({len(req_bucket)}/{self.max_requests_per_window} requests in "
                    f"{self.rate_window_seconds}s window)"
                ),
                retry_after_seconds=retry_after,
                requests_in_window=len(req_bucket),
                max_requests=self.max_requests_per_window,
                cumulative_risk=cumulative_risk,
                violation_count=violation_count,
                is_banned=False,
            )

        if consume_quota:
            req_bucket.append(now_mono)

        return AccessDecision(
            allowed=True,
            status_code=200,
            identifier=primary_id,
            identifier_type=id_type,
            reason="Within rate limit and risk policy",
            requests_in_window=len(req_bucket),
            max_requests=self.max_requests_per_window,
            cumulative_risk=cumulative_risk,
            violation_count=violation_count,
            is_banned=False,
        )

    async def record_outcome(
        self,
        db_session: AsyncSession,
        *,
        session_id: str | None,
        client_ip: str | None,
        risk_score: float,
        is_violation: bool,
        reason: str = "",
    ) -> RiskRecordResult:
        """Update cumulative risk/violation window and auto-ban repeat attackers."""
        primary_id, id_type = self.resolve_identifier(session_id, client_ip)
        self._identifier_types[primary_id] = id_type
        now_mono = time.monotonic()

        risk_bucket = self._prune_risk_window(primary_id, now_mono)
        if risk_score > 0.0 or is_violation:
            risk_bucket.append((now_mono, float(risk_score), bool(is_violation)))

        cumulative_risk, violation_count = self._get_risk_summary(primary_id, now_mono)

        should_ban = False
        triggers: list[str] = []
        if violation_count >= self.auto_ban_max_violations:
            should_ban = True
            triggers.append(
                f"{violation_count} blocked violations (limit: {self.auto_ban_max_violations})"
            )
        if cumulative_risk >= self.auto_ban_cumulative_risk:
            should_ban = True
            triggers.append(
                f"cumulative risk {cumulative_risk:.2f} >= {self.auto_ban_cumulative_risk:.2f}"
            )

        if should_ban:
            ban_reason = (
                f"Auto-banned due to repeat attacks: {', '.join(triggers)}"
                + (f" | Last trigger: {reason}" if reason else "")
            )
            ban_row = await self.ban_identifier(
                db_session,
                identifier=primary_id,
                identifier_type=id_type,
                reason=ban_reason,
                violation_count=violation_count,
                cumulative_risk=cumulative_risk,
                duration_seconds=self.auto_ban_duration_seconds,
            )
            return RiskRecordResult(
                identifier=primary_id,
                identifier_type=id_type,
                cumulative_risk=cumulative_risk,
                violation_count=violation_count,
                auto_banned=True,
                ban_reason=ban_reason,
                ban_expires_at=ban_row["expires_at"],
            )

        return RiskRecordResult(
            identifier=primary_id,
            identifier_type=id_type,
            cumulative_risk=cumulative_risk,
            violation_count=violation_count,
            auto_banned=False,
        )

    async def ban_identifier(
        self,
        db_session: AsyncSession,
        *,
        identifier: str,
        identifier_type: str = "session_id",
        reason: str,
        violation_count: int = 1,
        cumulative_risk: float = 1.0,
        duration_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Persist a ban in banned_sessions and update the in-memory cache."""
        dur = (
            self.auto_ban_duration_seconds
            if duration_seconds is None
            else duration_seconds
        )
        row = await crud.upsert_banned_session(
            db_session,
            identifier=identifier,
            identifier_type=identifier_type,
            reason=reason,
            violation_count=violation_count,
            cumulative_risk=cumulative_risk,
            duration_seconds=dur,
        )
        self._active_bans[identifier] = CachedBan(
            identifier=row.identifier,
            identifier_type=row.identifier_type,
            reason=row.reason,
            violation_count=row.violation_count,
            cumulative_risk=row.cumulative_risk,
            banned_at=row.banned_at,
            expires_at=row.expires_at,
        )
        logger.warning(
            "Session/IP banned | id=%s type=%s violations=%d risk=%.2f",
            identifier,
            identifier_type,
            violation_count,
            cumulative_risk,
        )
        return row.to_dict()

    async def unban_identifier(
        self,
        db_session: AsyncSession,
        *,
        identifier: str,
        unbanned_by: str = "dashboard-admin",
    ) -> int:
        """Unban an identifier and clear its sliding risk & rate-limit counters."""
        updated = await crud.unban_session(
            db_session, identifier=identifier, unbanned_by=unbanned_by
        )
        self._active_bans.pop(identifier, None)
        self._risk_windows.pop(identifier, None)
        self._request_windows.pop(identifier, None)
        logger.info("Session/IP unbanned | id=%s by=%s", identifier, unbanned_by)
        return updated

    def reset_memory_state(self) -> None:
        """Reset all in-memory sliding windows and ban caches."""
        self._request_windows.clear()
        self._risk_windows.clear()
        self._active_bans.clear()
        self._identifier_types.clear()

    def get_config(self) -> dict[str, Any]:
        """Return active runtime rate-limit and auto-ban settings."""
        return {
            "max_requests_per_window": self.max_requests_per_window,
            "rate_window_seconds": self.rate_window_seconds,
            "risk_window_seconds": self.risk_window_seconds,
            "auto_ban_cumulative_risk": round(float(self.auto_ban_cumulative_risk), 2),
            "auto_ban_max_violations": self.auto_ban_max_violations,
            "auto_ban_duration_seconds": self.auto_ban_duration_seconds,
        }

    def update_config(
        self,
        *,
        max_requests_per_window: int | None = None,
        rate_window_seconds: int | None = None,
        risk_window_seconds: int | None = None,
        auto_ban_cumulative_risk: float | None = None,
        auto_ban_max_violations: int | None = None,
        auto_ban_duration_seconds: int | None = None,
    ) -> dict[str, Any]:
        """Hot-update rate-limiting and auto-ban thresholds with zero restart."""
        if max_requests_per_window is not None:
            self.max_requests_per_window = max(1, int(max_requests_per_window))
        if rate_window_seconds is not None:
            self.rate_window_seconds = max(5, int(rate_window_seconds))
        if risk_window_seconds is not None:
            self.risk_window_seconds = max(30, int(risk_window_seconds))
        if auto_ban_cumulative_risk is not None:
            self.auto_ban_cumulative_risk = max(0.5, float(auto_ban_cumulative_risk))
        if auto_ban_max_violations is not None:
            self.auto_ban_max_violations = max(1, int(auto_ban_max_violations))
        if auto_ban_duration_seconds is not None:
            self.auto_ban_duration_seconds = max(0, int(auto_ban_duration_seconds))
        return self.get_config()

    def get_live_session_risks(self) -> list[dict[str, Any]]:
        """Return live telemetry for all recently active or banned sessions/IPs."""
        now_mono = time.monotonic()
        now_utc = datetime.now(timezone.utc)
        all_ids = (
            set(self._request_windows.keys())
            | set(self._risk_windows.keys())
            | set(self._active_bans.keys())
        )
        entries: list[dict[str, Any]] = []
        for ident in all_ids:
            req_bucket = self._prune_request_window(ident, now_mono)
            cum_risk, viol_count = self._get_risk_summary(ident, now_mono)
            ban = self._active_bans.get(ident)
            is_banned = bool(ban and ban.is_active(now_utc))
            if not req_bucket and cum_risk == 0.0 and not is_banned:
                continue

            risk_pct = min(
                100.0,
                round(
                    max(
                        (cum_risk / max(0.01, self.auto_ban_cumulative_risk)) * 100.0,
                        (viol_count / max(1, self.auto_ban_max_violations)) * 100.0,
                    ),
                    1,
                ),
            )
            entries.append(
                {
                    "identifier": ident,
                    "identifier_type": self._identifier_types.get(
                        ident, ban.identifier_type if ban else "session_id"
                    ),
                    "requests_in_window": len(req_bucket),
                    "max_requests": self.max_requests_per_window,
                    "cumulative_risk": round(cum_risk, 3),
                    "auto_ban_risk_threshold": self.auto_ban_cumulative_risk,
                    "violation_count": viol_count,
                    "auto_ban_violation_threshold": self.auto_ban_max_violations,
                    "ban_progress_pct": 100.0 if is_banned else risk_pct,
                    "is_banned": is_banned,
                    "remaining_ban_seconds": ban.remaining_seconds(now_utc)
                    if is_banned and ban
                    else None,
                }
            )

        return sorted(
            entries,
            key=lambda x: (x["is_banned"], x["cumulative_risk"], x["violation_count"]),
            reverse=True,
        )
