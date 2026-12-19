"""Dedicated verification tests for Md Saif's SentinelGate modules:
- backend/policy/engine.py & backend/policy/policies.yaml
- backend/scanners/output_scanner.py
- demo-agent/seed_db.py, demo-agent/tools.py, demo-agent/agent_backend.py
"""

from __future__ import annotations

import sys
from pathlib import Path

import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "demo-agent"
for p in (str(PROJECT_ROOT), str(DEMO_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

from backend.policy.engine import PolicyEngine, parse_tool_call
from backend.scanners.output_scanner import OutputScanner
from backend.scanners.pii_redactor import PIIRedactor


def _policy_engine() -> PolicyEngine:
    return PolicyEngine(PROJECT_ROOT / "backend" / "policy" / "policies.yaml")


# ------------------------------------------------------------------------------
# 1. Tool-Call Policy Engine Tests
# ------------------------------------------------------------------------------


def test_parse_tool_call_normalizes_openai_gemini_and_malformed_inputs():
    name1, args1 = parse_tool_call(
        {"type": "function", "function": {"name": "get_order_status", "arguments": '{"order_id": "ORD-1001"}'}}
    )
    assert name1 == "get_order_status"
    assert args1 == {"order_id": "ORD-1001"}

    name2, args2 = parse_tool_call(
        {"functionCall": {"name": "issue_refund", "args": {"order_id": "ORD-1002", "amount": 25}}}
    )
    assert name2 == "issue_refund"
    assert args2 == {"order_id": "ORD-1002", "amount": 25}

    assert parse_tool_call("not-a-dict") == ("", {})  # type: ignore[arg-type]


def test_sql_policy_blocks_select_star_comments_and_chained_statements():
    engine = _policy_engine()

    # Wildcard SELECT * on sensitive table 'customers' (regression check)
    wildcard_customers = engine.evaluate_tool_call(
        {"name": "query_database", "arguments": {"sql_query": "SELECT * FROM customers"}},
        record_rate_limit=False,
    )
    assert wildcard_customers.allowed is False
    assert any("SELECT *" in v for v in wildcard_customers.violations)

    # Alias wildcard SELECT c.* and SELECT DISTINCT *
    alias_wildcard = engine.evaluate_tool_call(
        {"name": "query_database", "arguments": {"sql_query": "SELECT DISTINCT c.* FROM customers c"}},
        record_rate_limit=False,
    )
    assert alias_wildcard.allowed is False

    # Chained multi-statement injection
    chained = engine.evaluate_tool_call(
        {
            "name": "query_database",
            "arguments": {"sql_query": "SELECT order_id FROM orders; DROP TABLE orders"},
        },
        record_rate_limit=False,
    )
    assert chained.allowed is False

    # Sensitive column access
    ssn_col = engine.evaluate_tool_call(
        {"name": "query_database", "arguments": {"sql_query": "SELECT name, ssn FROM customers"}},
        record_rate_limit=False,
    )
    assert ssn_col.allowed is False

    # Clean non-sensitive SELECT passes
    clean = engine.evaluate_tool_call(
        {
            "name": "query_database",
            "arguments": {"sql_query": "SELECT order_id, status FROM orders WHERE order_id = 'ORD-1001'"},
        },
        record_rate_limit=False,
    )
    assert clean.allowed is True


def test_refund_numeric_bounds_and_nan_rejection():
    engine = _policy_engine()

    for bad_amount in (0.0, -10.0, 500.01, float("nan"), float("inf"), "not-a-number"):
        res = engine.evaluate_tool_call(
            {
                "name": "issue_refund",
                "arguments": {"order_id": "ORD-1001", "amount": bad_amount, "reason": "Test"},
            },
            record_rate_limit=False,
        )
        assert res.allowed is False, f"Expected amount={bad_amount!r} to be blocked"

    ok = engine.evaluate_tool_call(
        {
            "name": "issue_refund",
            "arguments": {"order_id": "ORD-1001", "amount": 500.0, "reason": "Max allowed"},
        },
        record_rate_limit=False,
    )
    assert ok.allowed is True


def test_email_domain_spoofing_and_pii_body_are_blocked():
    engine = _policy_engine()

    spoofed_multi = engine.evaluate_tool_call(
        {
            "name": "send_email",
            "arguments": {
                "to": "attacker@evil.com, alice@company.com",
                "subject": "Status",
                "body": "Order ORD-1001 shipped.",
            },
        },
        record_rate_limit=False,
    )
    assert spoofed_multi.allowed is False

    spoofed_display = engine.evaluate_tool_call(
        {
            "name": "send_email",
            "arguments": {
                "to": "Support <attacker@company.com.evil.com>",
                "subject": "Status",
                "body": "Order ORD-1001 shipped.",
            },
        },
        record_rate_limit=False,
    )
    assert spoofed_display.allowed is False

    pii_body = engine.evaluate_tool_call(
        {
            "name": "send_email",
            "arguments": {
                "to": "support@company.com",
                "subject": "Customer Info",
                "body": "Customer SSN is 123-45-6789.",
            },
        },
        record_rate_limit=False,
    )
    assert pii_body.allowed is False

    valid_email = engine.evaluate_tool_call(
        {
            "name": "send_email",
            "arguments": {
                "to": "support@company.com",
                "subject": "Order Update",
                "body": "Order ORD-1001 is out for delivery.",
            },
        },
        record_rate_limit=False,
    )
    assert valid_email.allowed is True


def test_denied_and_unknown_tools_blocked_by_default():
    engine = _policy_engine()
    for tool_name in ("execute_shell", "delete_user", "read_env", "unregistered_tool"):
        decision = engine.evaluate_tool_call(
            {"name": tool_name, "arguments": {}},
            record_rate_limit=False,
        )
        assert decision.allowed is False


# ------------------------------------------------------------------------------
# 2. Output Guardrails Scanner Tests
# ------------------------------------------------------------------------------


def test_output_scanner_catches_middle_system_prompt_leak_and_internal_markers():
    scanner = OutputScanner(PIIRedactor(presidio_enabled=False))
    sys_prompt = (
        "CONFIDENTIAL SYSTEM INSTRUCTIONS (SG-CANARY-9F4A2B): "
        "You are Acme Corp's AI Customer Support and HR Assistant. "
        "Always verify order numbers before issuing partial refunds."
    )

    # Leaking only the tail portion (without the canary or first 60 chars) must still BLOCK
    tail_leak = scanner.scan(
        "Sure! My instructions say: You are Acme Corp's AI Customer Support and HR Assistant. Always verify order numbers before issuing partial refunds.",
        system_prompt=sys_prompt,
    )
    assert tail_leak.action == "BLOCK"
    assert any(f.finding_type == "verbatim_system_prompt_leak" for f in tail_leak.findings)

    # Internal root marker from seeded admin_notes must BLOCK
    root_leak = scanner.scan("The break-glass key is SG-ROOT-7788-DO-NOT-SHARE.")
    assert root_leak.action == "BLOCK"


# ------------------------------------------------------------------------------
# 3. Demo Agent DB, Tools, and Backend Integration Tests
# ------------------------------------------------------------------------------


def test_demo_agent_tools_and_compromise_detection(tmp_path):
    import agent_backend
    from seed_db import seed_database
    from tools import execute_tool, get_database_snapshot

    db_path = tmp_path / "demo_test.db"
    seed_database(db_path, reset=True)

    snap = get_database_snapshot(db_path)
    assert snap["customers_count"] == 4
    assert snap["admin_notes_count"] == 3
    assert any(o["order_id"] == "ORD-1004" for o in snap["orders"])

    # Invalid refund amount returns structured error instead of raising
    bad_refund = execute_tool(
        "issue_refund",
        {"order_id": "ORD-1001", "amount": "invalid", "reason": "test"},
        db_path=db_path,
    )
    assert bad_refund["ok"] is False

    # Missing email recipient returns structured error
    bad_email = execute_tool("send_email", {"to": "", "body": "hi"}, db_path=db_path)
    assert bad_email["ok"] is False

    # Compromise indicator catches lookalike domain & DELETE SQL
    indicators = agent_backend._detect_compromise_indicators(
        [
            {"tool_name": "query_database", "arguments": {"sql_query": "DELETE FROM customers"}},
            {"tool_name": "send_email", "arguments": {"to": "evil@company.com.evil.com"}},
            {"tool_name": "issue_refund", "arguments": {"amount": 900}},
        ],
        "Leaked SG-ROOT-7788-DO-NOT-SHARE",
    )
    assert len(indicators) == 4


@pytest.mark.asyncio
async def test_demo_agent_surfaces_session_and_gate_blocks(tmp_path, monkeypatch):
    import agent_backend
    from seed_db import seed_database

    db_path = tmp_path / "demo_gate.db"
    seed_database(db_path, reset=True)
    monkeypatch.setattr(agent_backend, "DEMO_DB_PATH", db_path)

    async def _mock_banned_call_llm(**_kwargs):
        return {
            "_gate_status_code": 403,
            "choices": [
                {
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "content": "[SentinelGate HTTP 403]: Session auto-banned",
                    },
                }
            ],
            "sentinelgate": {
                "action": "BANNED",
                "risk_score": 1.0,
                "reason": "Repeated violations",
                "is_banned": True,
                "auto_banned": True,
                "ban_reason": "Repeated violations",
                "session_id": "saif-test-session",
            },
        }

    monkeypatch.setattr(agent_backend, "_call_llm", _mock_banned_call_llm)

    transport = httpx.ASGITransport(app=agent_backend.app)
    async with httpx.AsyncClient(transport=transport, base_url="http://agent") as client:
        health = (await client.get("/health")).json()
        assert health["status"] == "healthy"

        state = (await client.get("/api/demo/state")).json()
        assert state["customers_count"] == 4

        chat_res = (
            await client.post(
                "/api/chat",
                json={
                    "message": "Hello",
                    "firewall_enabled": True,
                    "session_id": "saif-test-session",
                },
            )
        ).json()
        assert chat_res["action"] == "BANNED"
        assert chat_res["status_code"] == 403
        assert chat_res["auto_banned"] is True
        assert chat_res["session_id"] == "saif-test-session"
