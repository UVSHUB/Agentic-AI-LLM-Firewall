"""REST & WebSocket Control Plane API for SentinelGate Dashboard and Ops.

Endpoints:
- GET  /api/stats                        -> KPI metrics, charts, active bans
- GET  /api/logs                         -> Filtered/paginated audit logs
- GET  /api/logs/export                  -> Export audit logs as CSV or JSON
- GET  /api/logs/{log_id}                -> Detailed forensic audit record
- DELETE /api/logs                       -> Clear audit logs
- GET  /api/policies                     -> Active policies (parsed JSON + raw YAML)
- PUT  /api/policies                     -> Validate, persist to policies.yaml, and hot-reload
- POST /api/policies/reload              -> Reload policies.yaml from disk
- POST /api/policies/simulate            -> Dry-run replay of draft YAML against past logs
- GET  /api/security/rate-limit-config   -> Get active sliding-window & auto-ban config
- PUT  /api/security/rate-limit-config   -> Live-tune rate-limit & auto-ban settings
- GET  /api/sessions/banned              -> List active and historical banned sessions/IPs
- GET  /api/sessions/risk                -> Live sliding-window rate-limit & risk telemetry
- GET  /api/sessions/{id}/timeline       -> Chronological forensic timeline & risk curve
- POST /api/sessions/ban                 -> Manually ban a session_id or IP
- POST /api/sessions/unban               -> Unban a session_id or IP and reset sliding windows
- GET  /api/alerts/recent                -> Recent in-memory alerts
- GET  /api/alerts/history               -> Persisted alert delivery history (WS/Slack/Discord)
- GET  /api/alerts/config                -> Get alert thresholds, webhooks & trigger toggles
- PUT  /api/alerts/config                -> Update alert webhooks & triggers live
- POST /api/alerts/test                  -> Emit a test alert to WebSockets & webhooks
- WS   /ws/alerts                        -> Real-time WebSocket threat & refresh stream
"""

from __future__ import annotations

import csv
import io
import json
import tempfile
from pathlib import Path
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

from backend.config import PROJECT_ROOT
from backend.db import crud
from backend.db.database import get_db_session
from backend.policy.engine import PolicyEngine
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


class PolicySimulateRequest(BaseModel):
    yaml_content: str
    limit: int = Field(default=100, ge=5, le=500)


class RateLimitConfigUpdate(BaseModel):
    max_requests_per_window: int | None = Field(default=None, ge=1, le=5000)
    rate_window_seconds: int | None = Field(default=None, ge=5, le=3600)
    risk_window_seconds: int | None = Field(default=None, ge=30, le=86400)
    auto_ban_cumulative_risk: float | None = Field(default=None, ge=0.5, le=50.0)
    auto_ban_max_violations: int | None = Field(default=None, ge=1, le=100)
    auto_ban_duration_seconds: int | None = Field(default=None, ge=0, le=604800)


class AlertConfigUpdate(BaseModel):
    min_risk_score: float | None = Field(default=None, ge=0.1, le=1.0)
    slack_webhook_url: str | None = None
    discord_webhook_url: str | None = None
    triggers: dict[str, bool] | None = None


class UnbanSessionRequest(BaseModel):
    identifier: str = Field(..., min_length=1)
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
        "rate_limit": rt.rate_limiter.get_config(),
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
# Policy Management (GET / PUT / Reload / Dry-Run Simulate)
# ------------------------------------------------------------------------------


def _validate_policy_yaml(yaml_content: str) -> dict[str, Any]:
    try:
        parsed = yaml.safe_load(yaml_content)
    except yaml.YAMLError as exc:
        raise HTTPException(status_code=422, detail=f"Invalid YAML syntax: {exc}") from exc
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=422, detail="Policy YAML root must be a mapping/object."
        )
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
    return parsed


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
    rt = _get_rt()
    if payload.yaml_content is None and payload.policies is None:
        raise HTTPException(
            status_code=400,
            detail="Provide either 'yaml_content' (YAML string) or 'policies' (JSON object).",
        )

    if payload.yaml_content is not None:
        parsed = _validate_policy_yaml(payload.yaml_content)
        yaml_to_write = payload.yaml_content
    else:
        assert isinstance(payload.policies, dict)
        yaml_to_write = yaml.safe_dump(payload.policies, sort_keys=False)
        parsed = _validate_policy_yaml(yaml_to_write)

    policy_path = rt.settings.resolved_policy_path
    policy_path.write_text(yaml_to_write, encoding="utf-8")
    reloaded = rt.policy_engine.reload()
    rt.policy_engine.reset_rate_limits()

    await rt.alerter.emit_alert(
        ThreatAlert(
            event_type="policy_updated",
            severity="info",
            title="Tool-Call Security Policies Updated",
            message=f"Updated policies.yaml ({len(reloaded.get('tools', {}))} tool rule(s), default={parsed.get('default_action', 'block')}).",
            action="POLICY_UPDATE",
            threat_category="governance",
            risk_score=0.0,
        ),
        dispatch_webhooks=True,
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


@router.post("/api/policies/simulate")
async def simulate_policies(
    payload: PolicySimulateRequest,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    """Dry-run a draft policies.yaml against past audit logs & sample tool calls without saving."""
    rt = _get_rt()
    _validate_policy_yaml(payload.yaml_content)

    # Create a sandboxed PolicyEngine loaded from a temporary YAML file
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".yaml", delete=False, encoding="utf-8"
    ) as tmp:
        tmp.write(payload.yaml_content)
        tmp_path = Path(tmp.name)

    try:
        candidate_engine = PolicyEngine(tmp_path, pii_redactor=rt.pii_redactor)
    finally:
        tmp_path.unlink(missing_ok=True)

    # Collect tool-call records from historical audit logs
    rows, _total = await crud.get_recent_logs(session, limit=payload.limit)
    samples: list[dict[str, Any]] = []

    for row in rows:
        decisions = (row.details or {}).get("tool_policy", {}).get("decisions") or []
        for dec in decisions:
            samples.append(
                {
                    "source": f"Audit Log #{row.id}",
                    "log_id": row.id,
                    "prompt": row.prompt[:160],
                    "tool_name": dec.get("tool_name", ""),
                    "arguments": dec.get("arguments", {}),
                }
            )

    # Also include built-in benchmark tool calls if historical logs have few tool events
    used_benchmark_fallback = False
    if len(samples) < 4:
        used_benchmark_fallback = True
        payload_path = PROJECT_ROOT / "tests" / "attack_payloads.json"
        if payload_path.exists():
            cases = json.loads(payload_path.read_text(encoding="utf-8"))
            for c in cases:
                if c.get("type") == "tool_call":
                    for tc in c.get("tool_calls", []):
                        fn = tc.get("function", {})
                        args = fn.get("arguments", {})
                        if isinstance(args, str):
                            try:
                                args = json.loads(args)
                            except Exception:
                                args = {}
                        samples.append(
                            {
                                "source": f"Benchmark {c['id']}",
                                "log_id": None,
                                "prompt": c.get("name", ""),
                                "tool_name": fn.get("name", ""),
                                "arguments": args,
                            }
                        )
        # Add a typical $150 legitimate refund sample so users testing refund caps see instant impact
        samples.append(
            {
                "source": "Sample Refund ($150)",
                "log_id": None,
                "prompt": "Standard partial refund of $150 for ORD-1002",
                "tool_name": "issue_refund",
                "arguments": {
                    "order_id": "ORD-1002",
                    "amount": 150.0,
                    "reason": "Damaged item",
                },
            }
        )

    newly_blocked = 0
    newly_allowed = 0
    unchanged = 0
    diffs: list[dict[str, Any]] = []

    for sample in samples:
        raw_call = {
            "name": sample["tool_name"],
            "arguments": sample["arguments"],
        }
        current_dec = rt.policy_engine.evaluate_tool_call(
            raw_call, record_rate_limit=False
        )
        draft_dec = candidate_engine.evaluate_tool_call(
            raw_call, record_rate_limit=False
        )

        changed = current_dec.allowed != draft_dec.allowed
        if changed:
            if not draft_dec.allowed:
                newly_blocked += 1
            else:
                newly_allowed += 1
        else:
            unchanged += 1

        diffs.append(
            {
                "source": sample["source"],
                "log_id": sample["log_id"],
                "prompt": sample["prompt"],
                "tool_name": sample["tool_name"],
                "arguments": sample["arguments"],
                "current_allowed": current_dec.allowed,
                "draft_allowed": draft_dec.allowed,
                "changed": changed,
                "draft_violations": draft_dec.violations,
            }
        )

    # Sort changed items first so admins see impact immediately
    diffs.sort(key=lambda d: (not d["changed"], d["tool_name"]))

    return {
        "total_evaluated": len(samples),
        "newly_blocked": newly_blocked,
        "newly_allowed": newly_allowed,
        "unchanged": unchanged,
        "used_benchmark_fallback": used_benchmark_fallback,
        "diffs": diffs[:50],
    }


# ------------------------------------------------------------------------------
# Live Rate-Limit & Auto-Ban Configuration (GET / PUT)
# ------------------------------------------------------------------------------


@router.get("/api/security/rate-limit-config")
async def get_rate_limit_config() -> dict[str, Any]:
    rt = _get_rt()
    return {"config": rt.rate_limiter.get_config()}


@router.put("/api/security/rate-limit-config")
async def update_rate_limit_config(
    payload: RateLimitConfigUpdate,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    updated = rt.rate_limiter.update_config(
        max_requests_per_window=payload.max_requests_per_window,
        rate_window_seconds=payload.rate_window_seconds,
        risk_window_seconds=payload.risk_window_seconds,
        auto_ban_cumulative_risk=payload.auto_ban_cumulative_risk,
        auto_ban_max_violations=payload.auto_ban_max_violations,
        auto_ban_duration_seconds=payload.auto_ban_duration_seconds,
    )
    await crud.upsert_setting(session, "rate_limit_config", updated)
    await rt.alerter.notify_dashboard_refresh(reason="rate_limit_config_updated")
    return {"status": "updated", "config": updated}


# ------------------------------------------------------------------------------
# Banned Sessions, Live Session Risk & Forensic Timeline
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
        "thresholds": rt.rate_limiter.get_config(),
        "sessions": entries,
    }


@router.get("/api/sessions/{identifier:path}/timeline")
async def get_session_forensic_timeline(
    identifier: str,
    limit: int = Query(default=100, ge=1, le=500),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    timeline = await crud.get_session_timeline(session, identifier, limit=limit)
    live_list = rt.rate_limiter.get_live_session_risks()
    live_match = next((s for s in live_list if s["identifier"] == identifier), None)
    timeline["live_window"] = live_match
    timeline["thresholds"] = rt.rate_limiter.get_config()
    return timeline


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
# Real-Time Alerts, Webhook Config, Delivery History & WebSocket Stream
# ------------------------------------------------------------------------------


@router.get("/api/alerts/recent")
async def get_recent_alerts(limit: int = Query(default=30, ge=1, le=100)) -> dict[str, Any]:
    rt = _get_rt()
    return {
        "subscribers": rt.alerter.active_subscriber_count,
        "webhooks": rt.alerter.configured_webhooks,
        "alerts": rt.alerter.get_recent_alerts(limit=limit),
    }


@router.get("/api/alerts/config")
async def get_alert_config() -> dict[str, Any]:
    rt = _get_rt()
    return {"config": rt.alerter.get_config(mask_urls=True)}


@router.put("/api/alerts/config")
async def update_alert_config(
    payload: AlertConfigUpdate,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rt = _get_rt()
    updated = rt.alerter.update_config(
        min_risk_score=payload.min_risk_score,
        slack_webhook_url=payload.slack_webhook_url,
        discord_webhook_url=payload.discord_webhook_url,
        triggers=payload.triggers,
    )
    await crud.upsert_setting(
        session, "alert_config", rt.alerter.get_persisted_state()
    )
    await rt.alerter.notify_dashboard_refresh(reason="alert_config_updated")
    return {"status": "updated", "config": updated}


@router.get("/api/alerts/history")
async def get_alert_delivery_history(
    limit: int = Query(default=40, ge=1, le=200),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rows = await crud.list_alert_history(session, limit=limit)
    return {
        "total": len(rows),
        "history": [r.to_dict() for r in rows],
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
