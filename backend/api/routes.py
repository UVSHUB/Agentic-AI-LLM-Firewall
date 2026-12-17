"""REST & WebSocket Control Plane API for SentinelGate Dashboard and Ops.

Endpoints:
- GET  /api/stats              -> KPI metrics, time-series, threat breakdown, active bans
- GET  /api/logs               -> Filtered/paginated audit logs (action, category, session_id, search)
- GET  /api/logs/export        -> Export audit logs as CSV or JSON
- GET  /api/logs/{log_id}      -> Detailed forensic audit record
- DELETE /api/logs             -> Clear audit logs
- GET  /api/policies           -> Active policies (parsed JSON + raw YAML)
- PUT  /api/policies           -> Validate, persist to policies.yaml, and hot-reload PolicyEngine
- POST /api/policies/reload    -> Reload policies.yaml from disk
- GET  /api/sessions/banned    -> List active and historical banned sessions/IPs
- GET  /api/sessions/risk      -> Live sliding-window rate-limit & cumulative risk telemetry
- POST /api/sessions/ban       -> Manually ban a session_id or IP
- POST /api/sessions/unban     -> Unban a session_id or IP and clear sliding windows
- GET  /api/alerts/recent      -> Recent high-severity threat alerts
- POST /api/alerts/test        -> Emit a test alert to WebSockets & webhooks
- WS   /ws/alerts              -> Real-time WebSocket threat & refresh stream
"""

from __future__ import annotations

import csv
import io
import json
from typing import Any

import yaml
from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Response,
    WebSocket,
    WebSocketDisconnect,
)
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from backend.db import crud
from backend.db.database import get_db_session
from backend.security.alerter import ThreatAlert

router = APIRouter()


def _get_rt():
    from backend.main import get_runtime

    return get_runtime()


# ------------------------------------------------------------------------------
# Request Schemas
# ------------------------------------------------------------------------------


class PolicyUpdateRequest(BaseModel):
    yaml_content: str | None = None
    policies: dict[str, Any] | None = None


class UnbanSessionRequest(BaseModel):
    identifier: str = Field(..., min_length=1, description="session_id or client IP to unban")
    unbanned_by: str = Field(default="dashboard-admin")


class ManualBanRequest(BaseModel):
    identifier: str = Field(..., min_length=1)
    identifier_type: str = Field(default="session_id")
    reason: str = Field(default="Manually banned by security administrator")
    duration_seconds: int = Field(default=900, ge=0)


class TestAlertRequest(BaseModel):
    title: str = "Test High-Severity Alert"
    message: str = "SentinelGate real-time WebSocket and webhook alerting verified."
    severity: str = "high"


# ------------------------------------------------------------------------------
# Stats & Audit Logs
# ------------------------------------------------------------------------------


@router.get("/api/stats")
async def get_stats(
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    stats = await crud.get_dashboard_stats(session)
    stats["system"] = {
        "provider": rt.settings.resolved_provider,
        "injection_scanner": rt.injection_scanner.mode_label,
        "pii_engine": rt.pii_redactor.engine_name,
        "threshold": rt.injection_scanner.threshold,
        "ws_subscribers": rt.alerter.active_subscriber_count,
        "webhooks": rt.alerter.configured_webhooks,
        "rate_limit": {
            "max_requests": rt.rate_limiter.max_requests_per_window,
            "window_seconds": rt.rate_limiter.rate_window_seconds,
            "auto_ban_risk": rt.rate_limiter.auto_ban_cumulative_risk,
            "auto_ban_violations": rt.rate_limiter.auto_ban_max_violations,
            "ban_duration_seconds": rt.rate_limiter.auto_ban_duration_seconds,
        },
    }
    return stats


@router.get("/api/logs")
async def list_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None),
    threat_category: str | None = Query(default=None),
    session_id: str | None = Query(default=None),
    search: str | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rows, total = await crud.get_recent_logs(
        session,
        limit=limit,
        offset=offset,
        action=action,
        threat_category=threat_category,
        session_id=session_id,
        search=search,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "logs": [row.to_dict() for row in rows],
    }


@router.get("/api/logs/export")
async def export_logs(
    format: str = Query(default="json", pattern="^(json|csv)$"),
    limit: int = Query(default=500, ge=1, le=5000),
    action: str | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
) -> Response:
    rows, _total = await crud.get_recent_logs(session, limit=limit, action=action)
    items = [r.to_dict() for r in rows]

    if format == "csv":
        buf = io.StringIO()
        fieldnames = [
            "id",
            "timestamp",
            "request_id",
            "session_id",
            "client_ip",
            "source",
            "action",
            "threat_category",
            "risk_score",
            "pii_count",
            "blocked_tools_count",
            "latency_ms",
            "reason",
            "prompt",
            "redacted_prompt",
        ]
        writer = csv.DictWriter(buf, fieldnames=fieldnames)
        writer.writeheader()
        for item in items:
            writer.writerow({k: item.get(k, "") for k in fieldnames})
        return Response(
            content=buf.getvalue(),
            media_type="text/csv",
            headers={
                "Content-Disposition": 'attachment; filename="sentinelgate-audit-logs.csv"'
            },
        )

    return Response(
        content=json.dumps(items, indent=2),
        media_type="application/json",
        headers={
            "Content-Disposition": 'attachment; filename="sentinelgate-audit-logs.json"'
        },
    )


@router.get("/api/logs/{log_id}")
async def get_log_detail(
    log_id: int,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    row = await crud.get_log_by_id(session, log_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Audit log not found")
    return row.to_dict()


@router.delete("/api/logs")
async def delete_all_logs(
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    deleted = await crud.clear_all_logs(session)
    rt.policy_engine.reset_rate_limits()
    await rt.alerter.notify_dashboard_refresh(reason="logs_cleared")
    return {"deleted": deleted, "status": "cleared"}


# ------------------------------------------------------------------------------
# Policy Management (GET / PUT / Reload)
# ------------------------------------------------------------------------------


@router.get("/api/policies")
async def get_policies() -> dict[str, Any]:
    rt = _get_rt()
    policy_path = rt.settings.resolved_policy_path
    raw_yaml = (
        policy_path.read_text(encoding="utf-8")
        if policy_path.exists()
        else yaml.safe_dump(rt.policy_engine.config, sort_keys=False)
    )
    return {
        "policy_file": str(policy_path),
        "policies": rt.policy_engine.config,
        "yaml_content": raw_yaml,
    }


@router.put("/api/policies")
async def update_policies(payload: PolicyUpdateRequest) -> dict[str, Any]:
    """Validate and persist updated policies.yaml, then hot-reload PolicyEngine."""
    rt = _get_rt()
    if payload.yaml_content is None and payload.policies is None:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'yaml_content' (YAML string) or 'policies' (JSON object).",
        )

    if payload.yaml_content is not None:
        try:
            parsed = yaml.safe_load(payload.yaml_content)
        except yaml.YAMLError as exc:
            raise HTTPException(
                status_code=422, detail=f"Invalid YAML syntax: {exc}"
            ) from exc
        if not isinstance(parsed, dict):
            raise HTTPException(
                status_code=422, detail="Policy YAML root must be a mapping/object."
            )
        yaml_to_write = payload.yaml_content
    else:
        parsed = payload.policies
        assert isinstance(parsed, dict)
        yaml_to_write = yaml.safe_dump(parsed, sort_keys=False)

    if "tools" not in parsed or not isinstance(parsed["tools"], dict):
        raise HTTPException(
            status_code=422,
            detail="Policy configuration must define a 'tools' mapping.",
        )

    default_action = str(parsed.get("default_action", "block")).lower()
    if default_action not in ("block", "allow"):
        raise HTTPException(
            status_code=422,
            detail="'default_action' must be either 'block' or 'allow'.",
        )

    policy_path = rt.settings.resolved_policy_path
    policy_path.write_text(yaml_to_write, encoding="utf-8")
    reloaded = rt.policy_engine.reload()
    rt.policy_engine.reset_rate_limits()

    await rt.alerter.emit_alert(
        ThreatAlert(
            event_type="policy_updated",
            severity="info",
            title="Tool-Call Security Policies Updated",
            message=f"Updated policies.yaml ({len(reloaded.get('tools', {}))} tool rule(s) active, default_action={default_action}).",
            action="POLICY_UPDATE",
            threat_category="governance",
            risk_score=0.0,
        ),
        dispatch_webhooks=False,
    )

    return {
        "status": "updated",
        "policy_file": str(policy_path),
        "policies": reloaded,
        "yaml_content": yaml_to_write,
    }


@router.post("/api/policies/reload")
async def reload_policies() -> dict[str, Any]:
    rt = _get_rt()
    reloaded = rt.policy_engine.reload()
    rt.policy_engine.reset_rate_limits()
    return {"status": "reloaded", "policies": reloaded}


# ------------------------------------------------------------------------------
# Banned Sessions & Live Session Risk Controls
# ------------------------------------------------------------------------------


@router.get("/api/sessions/banned")
async def get_banned_sessions(
    active_only: bool = Query(default=False),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rows = await crud.list_banned_sessions(session, active_only=active_only, limit=200)
    serialized = [r.to_dict() for r in rows]
    active_count = sum(1 for r in serialized if r["is_active"])
    return {
        "active_count": active_count,
        "total": len(serialized),
        "sessions": serialized,
    }


@router.get("/api/sessions/risk")
async def get_live_session_risks() -> dict[str, Any]:
    rt = _get_rt()
    entries = rt.rate_limiter.get_live_session_risks()
    return {
        "thresholds": {
            "max_requests_per_window": rt.rate_limiter.max_requests_per_window,
            "rate_window_seconds": rt.rate_limiter.rate_window_seconds,
            "risk_window_seconds": rt.rate_limiter.risk_window_seconds,
            "auto_ban_cumulative_risk": rt.rate_limiter.auto_ban_cumulative_risk,
            "auto_ban_max_violations": rt.rate_limiter.auto_ban_max_violations,
            "auto_ban_duration_seconds": rt.rate_limiter.auto_ban_duration_seconds,
        },
        "sessions": entries,
    }


@router.post("/api/sessions/ban")
async def manual_ban_session(
    payload: ManualBanRequest,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    record = await rt.rate_limiter.ban_identifier(
        session,
        identifier=payload.identifier.strip(),
        identifier_type=payload.identifier_type,
        reason=payload.reason,
        violation_count=rt.rate_limiter.auto_ban_max_violations,
        cumulative_risk=rt.rate_limiter.auto_ban_cumulative_risk,
        duration_seconds=payload.duration_seconds,
    )
    await rt.alerter.emit_alert(
        ThreatAlert(
            event_type="session_banned",
            severity="critical",
            title=f"Session Manually Banned: {record['identifier']}",
            message=payload.reason,
            session_id=record["identifier"],
            action="BANNED",
            threat_category="manual_ban",
            risk_score=1.0,
            details=record,
        )
    )
    return {"status": "banned", "ban": record}


@router.post("/api/sessions/unban")
async def unban_session(
    payload: UnbanSessionRequest,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    identifier = payload.identifier.strip()
    updated = await rt.rate_limiter.unban_identifier(
        session,
        identifier=identifier,
        unbanned_by=payload.unbanned_by,
    )
    await rt.alerter.emit_alert(
        ThreatAlert(
            event_type="session_unbanned",
            severity="info",
            title=f"Session Unbanned: {identifier}",
            message=f"Cleared ban and reset sliding risk window for '{identifier}' (by {payload.unbanned_by}).",
            session_id=identifier,
            action="UNBANNED",
            threat_category="governance",
            risk_score=0.0,
        ),
        dispatch_webhooks=False,
    )
    return {
        "status": "unbanned",
        "identifier": identifier,
        "records_updated": updated,
    }


# ------------------------------------------------------------------------------
# Real-Time Alerts & WebSocket Broadcaster
# ------------------------------------------------------------------------------


@router.get("/api/alerts/recent")
async def get_recent_alerts(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
    rt = _get_rt()
    return {
        "subscribers": rt.alerter.active_subscriber_count,
        "webhooks": rt.alerter.configured_webhooks,
        "alerts": rt.alerter.get_recent_alerts(limit=limit),
    }


@router.post("/api/alerts/test")
async def emit_test_alert(payload: TestAlertRequest | None = None) -> dict[str, Any]:
    rt = _get_rt()
    req = payload or TestAlertRequest()
    emitted = await rt.alerter.emit_alert(
        ThreatAlert(
            event_type="threat_blocked",
            severity=req.severity,
            title=req.title,
            message=req.message,
            session_id="test-alert-console",
            action="BLOCK",
            threat_category="alert_test",
            risk_score=0.95,
        )
    )
    return {
        "status": "sent",
        "subscribers_notified": rt.alerter.active_subscriber_count,
        "alert": emitted,
    }


@router.websocket("/ws/alerts")
async def websocket_alerts(websocket: WebSocket) -> None:
    """Real-time WebSocket stream for blocked threats, auto-bans, and live dashboard refreshes."""
    rt = _get_rt()
    await rt.alerter.connect(websocket)
    try:
        while True:
            msg = await websocket.receive_text()
            if msg.strip().lower() == "ping":
                await websocket.send_json({"type": "pong"})
    except WebSocketDisconnect:
        await rt.alerter.disconnect(websocket)
    except Exception:
        await rt.alerter.disconnect(websocket)
