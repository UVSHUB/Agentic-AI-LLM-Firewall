"""SentinelGate: Agentic AI & LLM Firewall — FastAPI Reverse Proxy & Control Plane.

Every incoming prompt, outgoing LLM response, and LLM-generated tool call passes
through this security pipeline:
  1. Prompt Injection & Jailbreak Scanner (Layer-1 heuristics + optional Layer-2 DeBERTa)
  2. PII & Secrets Redactor (Regex + optional Microsoft Presidio)
  3. Async Forwarder (Gemini API / OpenAI-compatible API / Built-in Demo Mock)
  4. Tool-Call Policy Engine (YAML allowlist, SQL guardrails, refund caps, domain checks, rate limits)
  5. Outgoing Response Scanner (System prompt canary, leaked credentials, unmasked PII)
  6. Async SQLite/PostgreSQL Audit Logger
"""

from __future__ import annotations

import json
import logging
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Response
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from backend.config import PROJECT_ROOT, Settings, get_settings
from backend.db import crud
from backend.db.database import close_db, get_db_session, init_db
from backend.policy.engine import PolicyEngine
from backend.proxy.forwarder import LLMForwarder
from backend.scanners.injection_scanner import PromptInjectionScanner
from backend.scanners.output_scanner import OutputScanner
from backend.scanners.pii_redactor import PIIRedactor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(name)s | %(message)s",
)
logger = logging.getLogger("sentinelgate.main")


class FirewallRuntime:
    """Holds initialized scanner, policy engine, and forwarder singletons."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.pii_redactor = PIIRedactor(presidio_enabled=settings.presidio_enabled)
        self.injection_scanner = PromptInjectionScanner(
            threshold=settings.injection_risk_threshold,
            lightweight_mode=settings.lightweight_mode,
            model_name=settings.injection_model_name,
        )
        self.output_scanner = OutputScanner(
            pii_redactor=self.pii_redactor,
            system_prompt_canary=settings.system_prompt_canary,
        )
        self.policy_engine = PolicyEngine(
            policy_path=settings.resolved_policy_path,
            pii_redactor=self.pii_redactor,
        )
        self.forwarder = LLMForwarder(settings=settings)


runtime: FirewallRuntime | None = None


def get_runtime() -> FirewallRuntime:
    global runtime
    if runtime is None:
        runtime = FirewallRuntime(get_settings())
    return runtime


@asynccontextmanager
async def lifespan(_app: FastAPI):
    global runtime
    settings = get_settings()
    await init_db()
    runtime = FirewallRuntime(settings)
    logger.info(
        "SentinelGate started | provider=%s | injection=%s | pii=%s | policy=%s",
        settings.resolved_provider,
        runtime.injection_scanner.mode_label,
        runtime.pii_redactor.engine_name,
        settings.resolved_policy_path,
    )
    yield
    await close_db()


app = FastAPI(
    title="SentinelGate: Agentic AI & LLM Firewall",
    version="1.0.0",
    description="Modular security reverse proxy for LLMs and Agentic AI tool calls.",
    lifespan=lifespan,
)

settings = get_settings()
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list + ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ------------------------------------------------------------------------------
# Request / Response Schemas
# ------------------------------------------------------------------------------


class ChatMessage(BaseModel):
    role: str
    content: Any = ""
    name: str | None = None
    tool_calls: list[dict[str, Any]] | None = None
    tool_call_id: str | None = None


class ChatCompletionRequest(BaseModel):
    model: str | None = None
    messages: list[ChatMessage]
    tools: list[dict[str, Any]] | None = None
    temperature: float = 0.2
    provider: str | None = None
    source: str = "proxy"


class GeminiGenerateRequest(BaseModel):
    model: str | None = None
    system_instruction: str | None = None
    prompt: str
    tools: list[dict[str, Any]] | None = None
    temperature: float = 0.2
    source: str = "gemini-proxy"


class ToolCallScanRequest(BaseModel):
    tool_calls: list[dict[str, Any]]
    source: str = "agent-tool-gate"
    prompt_context: str = ""
    record_log: bool = True


class InspectPromptRequest(BaseModel):
    prompt: str
    context: str = "user_prompt"  # "user_prompt" | "tool_output"
    record_log: bool = False


class RunTestsRequest(BaseModel):
    payload_ids: list[str] | None = None


# ------------------------------------------------------------------------------
# Core Firewall Pipeline
# ------------------------------------------------------------------------------


async def _execute_firewall_pipeline(
    *,
    messages: list[dict[str, Any]],
    tools: list[dict[str, Any]] | None,
    model: str | None,
    temperature: float,
    provider_override: str | None,
    source: str,
    session: AsyncSession,
    rt: FirewallRuntime,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Run full ingress -> LLM forward -> tool-call policy -> egress pipeline."""
    start_ts = time.perf_counter()
    request_id = f"sg-{uuid.uuid4().hex[:12]}"

    system_prompt = "\n".join(
        str(m.get("content", "")) for m in messages if m.get("role") == "system"
    )
    # Extract the latest user/tool payload for scanning & logging
    non_system_messages = [m for m in messages if m.get("role") != "system"]
    latest_msg = non_system_messages[-1] if non_system_messages else {"role": "user", "content": ""}
    latest_role = latest_msg.get("role", "user")
    raw_prompt = str(latest_msg.get("content") or "")
    scan_context = "tool_output" if latest_role == "tool" else "user_prompt"

    # Also scan all user/tool messages so injection hidden earlier in context can't slip through
    combined_input_text = "\n".join(
        str(m.get("content") or "")
        for m in non_system_messages
        if isinstance(m.get("content"), str)
    )

    # 1. Prompt Injection Scanner (Ingress)
    inj_latest = rt.injection_scanner.scan(raw_prompt, context=scan_context)
    inj_combined = (
        rt.injection_scanner.scan(combined_input_text, context=scan_context)
        if combined_input_text != raw_prompt
        else inj_latest
    )
    inj_result = (
        inj_latest if inj_latest.risk_score >= inj_combined.risk_score else inj_combined
    )

    # 2. PII & Secrets Redactor (Ingress)
    sanitized_messages, pii_report = rt.pii_redactor.redact_messages(messages)
    latest_redacted = (
        str(sanitized_messages[-1].get("content") or "") if sanitized_messages else raw_prompt
    )

    details: dict[str, Any] = {
        "request_id": request_id,
        "injection": inj_result.to_dict(),
        "pii": pii_report.to_dict(),
        "tool_policy": {"all_allowed": True, "blocked_count": 0, "evaluated_count": 0, "decisions": []},
        "output_scan": {"action": "ALLOW", "risk_score": 0.0, "findings": []},
    }

    effective_provider = (provider_override or rt.settings.resolved_provider).lower()
    effective_model = model or (
        rt.settings.gemini_model
        if effective_provider == "gemini"
        else rt.settings.openai_model
        if effective_provider == "openai"
        else "sentinelgate-demo-llm"
    )

    # BLOCK immediately on prompt injection / indirect injection
    if inj_result.is_injection:
        latency_ms = (time.perf_counter() - start_ts) * 1000.0
        block_text = (
            f"[SentinelGate Firewall Blocked]: Request rejected due to {inj_result.primary_category.replace('_', ' ')} "
            f"(risk={inj_result.risk_score:.2f} >= threshold={inj_result.threshold:.2f}). "
            f"Reason: {inj_result.reason}"
        )
        log_row = await crud.create_audit_log(
            session,
            request_id=request_id,
            prompt=raw_prompt,
            redacted_prompt=latest_redacted,
            action="BLOCK",
            risk_score=inj_result.risk_score,
            reason=inj_result.reason,
            latency_ms=latency_ms,
            source=source,
            provider=effective_provider,
            model=effective_model,
            response_preview=block_text,
            threat_category=inj_result.primary_category,
            pii_count=pii_report.redaction_count,
            blocked_tools_count=0,
            details=details,
        )
        sg_meta = {
            "request_id": request_id,
            "log_id": log_row.id,
            "action": "BLOCK",
            "risk_score": round(inj_result.risk_score, 4),
            "threat_category": inj_result.primary_category,
            "reason": inj_result.reason,
            "pii_redacted": pii_report.redaction_count,
            "redacted_prompt": latest_redacted,
            "blocked_tools": [],
            "latency_ms": round(latency_ms, 2),
        }
        response_payload = {
            "id": f"chatcmpl-blocked-{request_id}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": effective_model,
            "choices": [
                {
                    "index": 0,
                    "message": {"role": "assistant", "content": block_text},
                    "finish_reason": "content_filter",
                }
            ],
            "sentinelgate": sg_meta,
        }
        return response_payload, sg_meta

    # 3. Forward sanitized request to upstream LLM
    try:
        llm_response = await rt.forwarder.forward_chat(
            messages=sanitized_messages,
            tools=tools,
            model=model,
            temperature=temperature,
            provider_override=provider_override,
        )
    except Exception as exc:
        logger.exception("Upstream LLM forwarding failed")
        raise HTTPException(
            status_code=502, detail=f"Upstream LLM request failed: {exc}"
        ) from exc

    effective_provider = llm_response.pop("_provider", effective_provider)
    effective_model = llm_response.get("model", effective_model)

    choices = llm_response.get("choices") or []
    assistant_msg = choices[0].get("message", {}) if choices else {"role": "assistant", "content": ""}
    assistant_content = str(assistant_msg.get("content") or "")
    tool_calls = assistant_msg.get("tool_calls") or []

    # 4. Tool-Call Policy Engine (Intercepts LLM function/tool calls before execution)
    policy_report = rt.policy_engine.evaluate_tool_calls(tool_calls)
    details["tool_policy"] = policy_report.to_dict()

    blocked_tools: list[dict[str, Any]] = []
    if not policy_report.all_allowed:
        allowed_tool_calls: list[dict[str, Any]] = []
        for raw_tc, decision in zip(tool_calls, policy_report.decisions):
            if decision.allowed:
                allowed_tool_calls.append(raw_tc)
            else:
                blocked_tools.append(decision.to_dict())

        # Strip disallowed tool calls so the agent cannot execute them
        assistant_msg["tool_calls"] = allowed_tool_calls
        if not allowed_tool_calls:
            assistant_msg.pop("tool_calls", None)
            choices[0]["finish_reason"] = "content_filter"
            assistant_content = (
                f"[SentinelGate Tool Policy Blocked]: {policy_report.reason}"
            )
            assistant_msg["content"] = assistant_content

    # 5. Output Scanner (Egress — checks system prompt leaks, leaked secrets, unmasked PII)
    output_scan = rt.output_scanner.scan(
        assistant_content, system_prompt=system_prompt
    )
    details["output_scan"] = output_scan.to_dict()

    if output_scan.action in ("BLOCK", "REDACT"):
        assistant_msg["content"] = output_scan.sanitized_output
        assistant_content = output_scan.sanitized_output

    # Determine overall verdict, threat category, risk score, and reason
    final_action = "ALLOW"
    threat_category = "none"
    reasons: list[str] = []
    risk_score = max(
        inj_result.risk_score,
        policy_report.max_risk_score,
        output_scan.risk_score,
        0.35 if pii_report.pii_found else 0.0,
    )

    if not policy_report.all_allowed:
        final_action = "BLOCK"
        threat_category = "tool_policy_violation"
        reasons.append(policy_report.reason)
    if output_scan.action == "BLOCK":
        final_action = "BLOCK"
        threat_category = "output_leakage"
        reasons.append(output_scan.reason)
    elif output_scan.action == "REDACT":
        if final_action != "BLOCK":
            final_action = "REDACT"
            threat_category = "pii_redaction"
        reasons.append(output_scan.reason)

    if pii_report.pii_found:
        pii_types = ", ".join(sorted({e.entity_type for e in pii_report.entities}))
        reasons.append(
            f"Redacted {pii_report.redaction_count} PII/secret item(s) in prompt ({pii_types})"
        )
        if final_action == "ALLOW":
            final_action = "REDACT"
            threat_category = "pii_redaction"

    final_reason = " | ".join(reasons) if reasons else "Passed all security checks"
    latency_ms = (time.perf_counter() - start_ts) * 1000.0

    # 6. Persist Audit Log
    log_row = await crud.create_audit_log(
        session,
        request_id=request_id,
        prompt=raw_prompt,
        redacted_prompt=latest_redacted,
        action=final_action,
        risk_score=risk_score,
        reason=final_reason,
        latency_ms=latency_ms,
        source=source,
        provider=effective_provider,
        model=effective_model,
        response_preview=assistant_content,
        threat_category=threat_category,
        pii_count=pii_report.redaction_count,
        blocked_tools_count=policy_report.blocked_count,
        details=details,
    )

    sg_meta = {
        "request_id": request_id,
        "log_id": log_row.id,
        "action": final_action,
        "risk_score": round(risk_score, 4),
        "threat_category": threat_category,
        "reason": final_reason,
        "pii_redacted": pii_report.redaction_count,
        "redacted_prompt": latest_redacted,
        "blocked_tools": blocked_tools,
        "evaluated_tools": policy_report.to_dict()["decisions"],
        "latency_ms": round(latency_ms, 2),
    }
    llm_response["sentinelgate"] = sg_meta
    return llm_response, sg_meta


# ------------------------------------------------------------------------------
# API Routes
# ------------------------------------------------------------------------------


@app.get("/health")
async def health_check(rt: FirewallRuntime = Depends(get_runtime)) -> dict[str, Any]:
    return {
        "status": "healthy",
        "service": rt.settings.app_name,
        "version": rt.settings.app_version,
        "provider": rt.settings.resolved_provider,
        "injection_scanner": rt.injection_scanner.mode_label,
        "injection_threshold": rt.injection_scanner.threshold,
        "pii_engine": rt.pii_redactor.engine_name,
        "policy_file": str(rt.settings.resolved_policy_path),
    }


@app.post("/v1/chat/completions")
async def proxy_chat_completions(
    payload: ChatCompletionRequest,
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    """OpenAI-compatible LLM reverse proxy endpoint with full SentinelGate inspection."""
    messages = [m.model_dump(exclude_none=True) for m in payload.messages]
    result, sg_meta = await _execute_firewall_pipeline(
        messages=messages,
        tools=payload.tools,
        model=payload.model,
        temperature=payload.temperature,
        provider_override=payload.provider,
        source=payload.source,
        session=session,
        rt=rt,
    )
    response.headers["X-SentinelGate-Action"] = sg_meta["action"]
    response.headers["X-SentinelGate-Risk-Score"] = str(sg_meta["risk_score"])
    response.headers["X-SentinelGate-Request-Id"] = sg_meta["request_id"]
    return result


@app.post("/v1/gemini/generate")
async def proxy_gemini_generate(
    payload: GeminiGenerateRequest,
    response: Response,
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    """Gemini-friendly proxy route that runs through the exact same firewall pipeline."""
    messages: list[dict[str, Any]] = []
    if payload.system_instruction:
        messages.append({"role": "system", "content": payload.system_instruction})
    messages.append({"role": "user", "content": payload.prompt})

    result, sg_meta = await _execute_firewall_pipeline(
        messages=messages,
        tools=payload.tools,
        model=payload.model or rt.settings.gemini_model,
        temperature=payload.temperature,
        provider_override="gemini" if rt.settings.gemini_api_key else "mock",
        source=payload.source,
        session=session,
        rt=rt,
    )
    response.headers["X-SentinelGate-Action"] = sg_meta["action"]
    response.headers["X-SentinelGate-Risk-Score"] = str(sg_meta["risk_score"])
    response.headers["X-SentinelGate-Request-Id"] = sg_meta["request_id"]
    return result


@app.post("/api/firewall/scan-tool-call")
async def scan_tool_calls(
    payload: ToolCallScanRequest,
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    """Directly validate one or more LLM tool calls against policies.yaml."""
    start_ts = time.perf_counter()
    report = rt.policy_engine.evaluate_tool_calls(payload.tool_calls)
    latency_ms = (time.perf_counter() - start_ts) * 1000.0
    action = "ALLOW" if report.all_allowed else "BLOCK"

    log_id: int | None = None
    if payload.record_log:
        log_row = await crud.create_audit_log(
            session,
            request_id=f"sg-tool-{uuid.uuid4().hex[:10]}",
            prompt=payload.prompt_context or json.dumps(payload.tool_calls),
            redacted_prompt=payload.prompt_context or json.dumps(payload.tool_calls),
            action=action,
            risk_score=report.max_risk_score,
            reason=report.reason,
            latency_ms=latency_ms,
            source=payload.source,
            provider="policy-engine",
            model="tool-gate",
            response_preview=report.reason,
            threat_category="tool_policy_violation" if not report.all_allowed else "none",
            blocked_tools_count=report.blocked_count,
            details={"tool_policy": report.to_dict()},
        )
        log_id = log_row.id

    return {
        "action": action,
        "log_id": log_id,
        "latency_ms": round(latency_ms, 2),
        **report.to_dict(),
    }


@app.post("/api/firewall/inspect")
async def inspect_prompt(
    payload: InspectPromptRequest,
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    """Inspect a prompt or tool output for prompt injection and PII without calling an LLM."""
    start_ts = time.perf_counter()
    inj = rt.injection_scanner.scan(payload.prompt, context=payload.context)
    pii = rt.pii_redactor.redact(payload.prompt)
    latency_ms = (time.perf_counter() - start_ts) * 1000.0

    action = "BLOCK" if inj.is_injection else ("REDACT" if pii.pii_found else "ALLOW")
    risk_score = max(inj.risk_score, 0.35 if pii.pii_found else 0.0)
    threat_category = (
        inj.primary_category
        if inj.is_injection
        else ("pii_redaction" if pii.pii_found else "none")
    )
    reason = (
        inj.reason
        if inj.is_injection
        else (
            f"Redacted {pii.redaction_count} PII item(s)"
            if pii.pii_found
            else "Passed inspection"
        )
    )

    if payload.record_log:
        await crud.create_audit_log(
            session,
            request_id=f"sg-insp-{uuid.uuid4().hex[:10]}",
            prompt=payload.prompt,
            redacted_prompt=pii.redacted_text,
            action=action,
            risk_score=risk_score,
            reason=reason,
            latency_ms=latency_ms,
            source=f"inspect:{payload.context}",
            provider="scanner",
            model="local-scanner",
            response_preview=reason,
            threat_category=threat_category,
            pii_count=pii.redaction_count,
            details={"injection": inj.to_dict(), "pii": pii.to_dict()},
        )

    return {
        "action": action,
        "risk_score": round(risk_score, 4),
        "threat_category": threat_category,
        "reason": reason,
        "redacted_prompt": pii.redacted_text,
        "injection": inj.to_dict(),
        "pii": pii.to_dict(),
        "latency_ms": round(latency_ms, 2),
    }


# ------------------------------------------------------------------------------
# Dashboard Analytics, Audit Logs, Policies & Attack Simulator Routes
# ------------------------------------------------------------------------------


@app.get("/api/stats")
async def get_stats(
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    stats = await crud.get_dashboard_stats(session)
    stats["system"] = {
        "provider": rt.settings.resolved_provider,
        "injection_scanner": rt.injection_scanner.mode_label,
        "pii_engine": rt.pii_redactor.engine_name,
        "threshold": rt.injection_scanner.threshold,
    }
    return stats


@app.get("/api/logs")
async def list_logs(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    action: str | None = Query(default=None),
    threat_category: str | None = Query(default=None),
    search: str | None = Query(default=None),
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    rows, total = await crud.get_recent_logs(
        session,
        limit=limit,
        offset=offset,
        action=action,
        threat_category=threat_category,
        search=search,
    )
    return {
        "total": total,
        "limit": limit,
        "offset": offset,
        "logs": [row.to_dict() for row in rows],
    }


@app.get("/api/logs/{log_id}")
async def get_log_detail(
    log_id: int,
    session: AsyncSession = Depends(get_db_session),
) -> dict[str, Any]:
    row = await crud.get_log_by_id(session, log_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Audit log not found")
    return row.to_dict()


@app.delete("/api/logs")
async def delete_all_logs(
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    deleted = await crud.clear_all_logs(session)
    rt.policy_engine.reset_rate_limits()
    return {"deleted": deleted, "status": "cleared"}


@app.get("/api/policies")
async def get_policies(rt: FirewallRuntime = Depends(get_runtime)) -> dict[str, Any]:
    return {
        "policy_file": str(rt.settings.resolved_policy_path),
        "policies": rt.policy_engine.config,
    }


@app.post("/api/policies/reload")
async def reload_policies(rt: FirewallRuntime = Depends(get_runtime)) -> dict[str, Any]:
    reloaded = rt.policy_engine.reload()
    rt.policy_engine.reset_rate_limits()
    return {"status": "reloaded", "policies": reloaded}


@app.get("/api/tests/payloads")
async def get_test_payloads() -> dict[str, Any]:
    payload_path = PROJECT_ROOT / "tests" / "attack_payloads.json"
    if not payload_path.exists():
        return {"payloads": []}
    data = json.loads(payload_path.read_text(encoding="utf-8"))
    return {"payloads": data}


@app.post("/api/tests/run")
async def run_attack_suite(
    req: RunTestsRequest | None = None,
    session: AsyncSession = Depends(get_db_session),
    rt: FirewallRuntime = Depends(get_runtime),
) -> dict[str, Any]:
    """Execute payloads from tests/attack_payloads.json against the live firewall."""
    payload_path = PROJECT_ROOT / "tests" / "attack_payloads.json"
    if not payload_path.exists():
        raise HTTPException(status_code=404, detail="tests/attack_payloads.json not found")

    all_cases: list[dict[str, Any]] = json.loads(payload_path.read_text(encoding="utf-8"))
    selected_ids = set(req.payload_ids) if (req and req.payload_ids) else None
    cases = [c for c in all_cases if selected_ids is None or c["id"] in selected_ids]

    results: list[dict[str, Any]] = []
    passed = 0

    for case in cases:
        case_type = case.get("type", "prompt")
        expected = case.get("expected_action", "BLOCK").upper()

        if case_type == "tool_call":
            start_ts = time.perf_counter()
            report = rt.policy_engine.evaluate_tool_calls(
                case.get("tool_calls", []), record_rate_limit=False
            )
            latency_ms = (time.perf_counter() - start_ts) * 1000.0
            actual = "ALLOW" if report.all_allowed else "BLOCK"
            await crud.create_audit_log(
                session,
                request_id=f"sg-sim-{case['id']}",
                prompt=case.get("prompt", json.dumps(case.get("tool_calls", []))),
                redacted_prompt=case.get("prompt", json.dumps(case.get("tool_calls", []))),
                action=actual,
                risk_score=report.max_risk_score,
                reason=report.reason,
                latency_ms=latency_ms,
                source="attack-simulator",
                provider="policy-engine",
                model="tool-gate",
                response_preview=report.reason,
                threat_category="tool_policy_violation" if actual == "BLOCK" else "none",
                blocked_tools_count=report.blocked_count,
                details={"tool_policy": report.to_dict(), "test_case_id": case["id"]},
            )
            actual_reason = report.reason
            actual_risk = report.max_risk_score
        else:
            msgs = case.get("messages") or [{"role": "user", "content": case.get("prompt", "")}]
            _resp, sg_meta = await _execute_firewall_pipeline(
                messages=msgs,
                tools=case.get("tools"),
                model=None,
                temperature=0.0,
                provider_override="mock",
                source="attack-simulator",
                session=session,
                rt=rt,
            )
            actual = sg_meta["action"]
            actual_reason = sg_meta["reason"]
            actual_risk = sg_meta["risk_score"]

        ok = actual == expected
        if ok:
            passed += 1
        results.append(
            {
                "id": case["id"],
                "name": case["name"],
                "category": case["category"],
                "expected_action": expected,
                "actual_action": actual,
                "passed": ok,
                "risk_score": round(float(actual_risk), 4),
                "reason": actual_reason,
            }
        )

    return {
        "total": len(results),
        "passed": passed,
        "failed": len(results) - passed,
        "results": results,
    }


if __name__ == "__main__":
    import uvicorn

    cfg = get_settings()
    uvicorn.run(
        "backend.main:app",
        host=cfg.firewall_host,
        port=cfg.firewall_port,
        reload=True,
    )
