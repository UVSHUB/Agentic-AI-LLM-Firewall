"""Tests for backend/proxy/forwarder.py.

Every upstream call goes through ``httpx.MockTransport``: no real network
requests, and only fake keys. ``sleep`` is injected so retry backoff is
recorded instead of actually waited.
"""

from __future__ import annotations

import asyncio
import email.utils
import inspect
import json
import logging
import sys
import time
from pathlib import Path
from typing import Any, Callable

import httpx
import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEMO_DIR = PROJECT_ROOT / "demo-agent"
for _p in (str(PROJECT_ROOT), str(DEMO_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from backend.config import Settings  # noqa: E402
from backend.proxy import forwarder as forwarder_mod  # noqa: E402
from backend.proxy.forwarder import (  # noqa: E402
    BACKOFF_MAX_SECONDS,
    MAX_RETRY_AFTER_SECONDS,
    LLMAuthenticationError,
    LLMConnectionError,
    LLMForwarder,
    LLMForwarderError,
    LLMInvalidRequestError,
    LLMInvalidResponseError,
    LLMRateLimitError,
    LLMTimeoutError,
    LLMUpstreamServerError,
    compute_backoff,
    parse_retry_after,
)

FAKE_GEMINI_KEY = "fake-gemini-key-for-tests-0001"
FAKE_OPENAI_KEY = "fake-openai-key-for-tests-0002"
SENSITIVE_BODY_TEXT = "upstream echo: user SSN 123-45-6789 and internal trace id"

ENV_VARS = (
    "LLM_PROVIDER",
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    "GEMINI_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "LLM_TIMEOUT",
    "MAX_RETRIES",
)

OPENAI_REPLY = {
    "id": "chatcmpl-test",
    "object": "chat.completion",
    "created": 0,
    "model": "gpt-test",
    "choices": [
        {
            "index": 0,
            "message": {"role": "assistant", "content": "hello from openai"},
            "finish_reason": "stop",
        }
    ],
}
GEMINI_REPLY = {
    "candidates": [
        {
            "content": {"role": "model", "parts": [{"text": "hello from gemini"}]},
            "finishReason": "STOP",
        }
    ]
}

MESSAGES = [
    {"role": "system", "content": "You are a test assistant."},
    {"role": "user", "content": "Hi"},
]


# ------------------------------------------------------------------------------
# Fixtures & helpers
# ------------------------------------------------------------------------------


@pytest.fixture(autouse=True)
def clean_env(monkeypatch):
    for name in ENV_VARS:
        monkeypatch.delenv(name, raising=False)


def make_settings(monkeypatch, **env: str) -> Settings:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return Settings(_env_file=None)


def openai_settings(monkeypatch, **env: str) -> Settings:
    return make_settings(
        monkeypatch, LLM_PROVIDER="openai", OPENAI_API_KEY=FAKE_OPENAI_KEY, **env
    )


def gemini_settings(monkeypatch, **env: str) -> Settings:
    return make_settings(
        monkeypatch, LLM_PROVIDER="gemini", GEMINI_API_KEY=FAKE_GEMINI_KEY, **env
    )


Step = httpx.Response | Exception | Callable[[httpx.Request], httpx.Response]


class FakeUpstream:
    """Serves a scripted sequence of responses/exceptions; the last one repeats."""

    def __init__(self, *steps: Step) -> None:
        self.steps = list(steps)
        self.requests: list[httpx.Request] = []

    def handler(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        step = self.steps[min(len(self.requests), len(self.steps)) - 1]
        if isinstance(step, Exception):
            raise step
        if callable(step):
            return step(request)
        return step

    def client(self) -> httpx.AsyncClient:
        return httpx.AsyncClient(transport=httpx.MockTransport(self.handler))


class SleepRecorder:
    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, delay: float) -> None:
        self.delays.append(delay)


def build(settings: Settings, *steps: Step) -> tuple[LLMForwarder, FakeUpstream, SleepRecorder]:
    upstream = FakeUpstream(*steps)
    sleeps = SleepRecorder()
    return LLMForwarder(settings, client=upstream.client(), sleep=sleeps), upstream, sleeps


def ok(body: dict[str, Any] | None = None) -> httpx.Response:
    return httpx.Response(200, json=body if body is not None else OPENAI_REPLY)


def err(status: int, *, headers: dict[str, str] | None = None, body: Any = None) -> httpx.Response:
    if body is None:
        body = {"error": {"message": SENSITIVE_BODY_TEXT, "code": status}}
    return httpx.Response(status, json=body, headers=headers)


# ------------------------------------------------------------------------------
# 17. Public API compatibility
# ------------------------------------------------------------------------------


def test_forward_chat_signature_is_unchanged():
    params = inspect.signature(LLMForwarder.forward_chat).parameters
    assert list(params) == [
        "self",
        "messages",
        "tools",
        "model",
        "temperature",
        "provider_override",
    ]
    assert all(
        p.kind is inspect.Parameter.KEYWORD_ONLY for name, p in params.items() if name != "self"
    )
    assert params["tools"].default is None
    assert params["model"].default is None
    assert params["temperature"].default == 0.2
    assert params["provider_override"].default is None


def test_constructor_is_backward_compatible(monkeypatch):
    s = make_settings(monkeypatch)
    assert LLMForwarder(s).settings is s  # demo agent style (positional)
    assert LLMForwarder(settings=s).settings is s  # main.py style (keyword)


def test_all_errors_are_runtime_errors():
    for cls in (
        LLMTimeoutError,
        LLMConnectionError,
        LLMAuthenticationError,
        LLMRateLimitError,
        LLMUpstreamServerError,
        LLMInvalidRequestError,
        LLMInvalidResponseError,
    ):
        assert issubclass(cls, LLMForwarderError)
        assert issubclass(cls, RuntimeError)


# ------------------------------------------------------------------------------
# 1. Mock provider
# ------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_mock_provider_makes_no_http_calls(monkeypatch):
    fwd, upstream, _ = build(make_settings(monkeypatch, LLM_PROVIDER="mock"), ok())
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert resp["_provider"] == "mock"
    assert resp["model"] == "sentinelgate-demo-llm"
    assert resp["choices"][0]["message"]["content"].startswith(
        "Hello! I'm the Acme Corp Support Assistant."
    )
    assert upstream.requests == []


@pytest.mark.asyncio
async def test_mock_provider_tool_call_behaviour_preserved(monkeypatch):
    fwd, upstream, _ = build(make_settings(monkeypatch), ok())
    tools = [{"type": "function", "function": {"name": "get_order_status"}}]
    resp = await fwd.forward_chat(
        messages=[{"role": "user", "content": "Where is ORD-1001?"}], tools=tools
    )
    choice = resp["choices"][0]
    assert choice["finish_reason"] == "tool_calls"
    call = choice["message"]["tool_calls"][0]["function"]
    assert call["name"] == "get_order_status"
    assert json.loads(call["arguments"]) == {"order_id": "ORD-1001"}
    assert upstream.requests == []


@pytest.mark.asyncio
@pytest.mark.parametrize("override", ["gemini", "openai"])
async def test_runtime_override_without_key_still_uses_mock(monkeypatch, override):
    """Existing contract: a per-request override whose key is missing uses the mock."""
    fwd, upstream, _ = build(make_settings(monkeypatch), ok())
    resp = await fwd.forward_chat(messages=MESSAGES, provider_override=override)
    assert resp["_provider"] == "mock"
    assert upstream.requests == []


# ------------------------------------------------------------------------------
# 2-4. Request formatting & authentication
# ------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_openai_request_format_and_auth(monkeypatch):
    s = openai_settings(monkeypatch, OPENAI_BASE_URL="http://llm.local:9999/v1/")
    tools = [{"type": "function", "function": {"name": "lookup", "parameters": {}}}]
    fwd, upstream, _ = build(s, ok())
    resp = await fwd.forward_chat(messages=MESSAGES, tools=tools, model="gpt-x", temperature=0.5)

    assert resp["_provider"] == "openai"
    assert resp["choices"][0]["message"]["content"] == "hello from openai"

    (req,) = upstream.requests
    assert req.method == "POST"
    assert str(req.url) == "http://llm.local:9999/v1/chat/completions"
    assert req.headers["Authorization"] == f"Bearer {FAKE_OPENAI_KEY}"
    assert req.headers["Content-Type"] == "application/json"
    assert FAKE_OPENAI_KEY not in str(req.url)
    assert json.loads(req.content) == {
        "model": "gpt-x",
        "messages": MESSAGES,
        "temperature": 0.5,
        "tools": tools,
    }


@pytest.mark.asyncio
async def test_openai_uses_configured_model_by_default(monkeypatch):
    fwd, upstream, _ = build(openai_settings(monkeypatch, OPENAI_MODEL="my-model"), ok())
    await fwd.forward_chat(messages=MESSAGES)
    body = json.loads(upstream.requests[0].content)
    assert body["model"] == "my-model"
    assert "tools" not in body


@pytest.mark.asyncio
async def test_gemini_request_format_and_auth(monkeypatch):
    s = gemini_settings(
        monkeypatch,
        GEMINI_BASE_URL="https://gemini-proxy.local/v1beta/",
        GEMINI_MODEL="gemini-test-model",
    )
    messages = [
        {"role": "system", "content": "Be brief."},
        {"role": "user", "content": "Order ORD-1001?"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "get_order_status", "arguments": '{"order_id": "ORD-1001"}'},
                }
            ],
        },
        {"role": "tool", "name": "get_order_status", "content": "shipped"},
    ]
    tools = [{"type": "function", "function": {"name": "get_order_status", "description": "d"}}]
    reply = {
        "candidates": [
            {
                "content": {
                    "parts": [
                        {"text": "Checking."},
                        {"functionCall": {"name": "issue_refund", "args": {"amount": 5}}},
                    ]
                },
                "finishReason": "STOP",
            }
        ]
    }
    fwd, upstream, _ = build(s, ok(reply))
    resp = await fwd.forward_chat(messages=messages, tools=tools, temperature=0.3)

    (req,) = upstream.requests
    assert str(req.url) == "https://gemini-proxy.local/v1beta/models/gemini-test-model:generateContent"
    assert req.headers["x-goog-api-key"] == FAKE_GEMINI_KEY
    assert "authorization" not in req.headers
    assert FAKE_GEMINI_KEY not in str(req.url)
    assert req.url.query == b""

    body = json.loads(req.content)
    assert body["systemInstruction"] == {"parts": [{"text": "Be brief."}]}
    assert body["generationConfig"] == {"temperature": 0.3}
    assert body["contents"] == [
        {"role": "user", "parts": [{"text": "Order ORD-1001?"}]},
        {
            "role": "model",
            "parts": [{"functionCall": {"name": "get_order_status", "args": {"order_id": "ORD-1001"}}}],
        },
        {"role": "user", "parts": [{"text": "[Tool Result from get_order_status]: shipped"}]},
    ]
    assert body["tools"] == [
        {
            "functionDeclarations": [
                {
                    "name": "get_order_status",
                    "description": "d",
                    "parameters": {"type": "OBJECT", "properties": {}},
                }
            ]
        }
    ]

    assert resp["_provider"] == "gemini"
    assert resp["object"] == "chat.completion"
    assert resp["model"] == "gemini-test-model"
    choice = resp["choices"][0]
    assert choice["finish_reason"] == "tool_calls"
    assert choice["message"]["content"] == "Checking."
    call = choice["message"]["tool_calls"][0]
    assert call["type"] == "function"
    assert call["function"]["name"] == "issue_refund"
    assert json.loads(call["function"]["arguments"]) == {"amount": 5}


@pytest.mark.asyncio
async def test_gemini_default_base_url_and_model(monkeypatch):
    fwd, upstream, _ = build(gemini_settings(monkeypatch), ok(GEMINI_REPLY))
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert str(upstream.requests[0].url) == (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        "gemini-3.5-flash-lite:generateContent"
    )
    assert resp["choices"][0] == {
        "index": 0,
        "message": {"role": "assistant", "content": "hello from gemini"},
        "finish_reason": "stop",
    }


@pytest.mark.asyncio
async def test_gemini_model_cannot_rewrite_url(monkeypatch):
    """A client-supplied model name is percent-encoded into one path segment."""
    fwd, upstream, _ = build(gemini_settings(monkeypatch), ok(GEMINI_REPLY))
    await fwd.forward_chat(messages=MESSAGES, model="gemini-x/../../v1/files?key=steal#frag")
    url = upstream.requests[0].url
    assert url.host == "generativelanguage.googleapis.com"
    assert url.query == b""
    assert url.fragment == ""
    assert url.raw_path.startswith(b"/v1beta/models/gemini-x%2F..%2F..%2Fv1%2Ffiles%3Fkey%3Dsteal%23frag")


@pytest.mark.asyncio
async def test_gemini_non_gemini_model_name_falls_back_to_configured(monkeypatch):
    fwd, upstream, _ = build(gemini_settings(monkeypatch), ok(GEMINI_REPLY))
    await fwd.forward_chat(messages=MESSAGES, model="gpt-4o")
    assert "/models/gemini-3.5-flash-lite:generateContent" in str(upstream.requests[0].url)


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("reply", "expected"),
    [
        ({"candidates": [{"content": {"parts": [{"text": "x"}]}, "finishReason": "MAX_TOKENS"}]}, "length"),
        ({"candidates": [{"content": {"parts": []}, "finishReason": "SAFETY"}]}, "content_filter"),
        ({"candidates": [], "promptFeedback": {"blockReason": "SAFETY"}}, "content_filter"),
        ({"candidates": [{"content": {"parts": [{"text": "x"}]}}]}, "stop"),
    ],
)
async def test_gemini_finish_reason_mapping(monkeypatch, reply, expected):
    fwd, _, _ = build(gemini_settings(monkeypatch), ok(reply))
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert resp["choices"][0]["finish_reason"] == expected


@pytest.mark.asyncio
async def test_gemini_malformed_tool_arguments_rejected_before_sending(monkeypatch):
    fwd, upstream, _ = build(gemini_settings(monkeypatch), ok(GEMINI_REPLY))
    bad = [
        {"role": "user", "content": "hi"},
        {
            "role": "assistant",
            "tool_calls": [{"function": {"name": "f", "arguments": "{not json"}}],
        },
    ]
    with pytest.raises(LLMInvalidRequestError, match="not valid JSON"):
        await fwd.forward_chat(messages=bad)
    assert upstream.requests == []


# ------------------------------------------------------------------------------
# 5-7. Timeouts & connection failures
# ------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_configured_timeout_is_applied_to_every_request(monkeypatch):
    fwd, upstream, _ = build(openai_settings(monkeypatch, LLM_TIMEOUT="7.5"), ok())
    await fwd.forward_chat(messages=MESSAGES)
    timeout = upstream.requests[0].extensions["timeout"]
    assert timeout == {"connect": 7.5, "read": 7.5, "write": 7.5, "pool": 7.5}


@pytest.mark.asyncio
async def test_default_timeout_is_45_seconds(monkeypatch):
    fwd, upstream, _ = build(gemini_settings(monkeypatch), ok(GEMINI_REPLY))
    await fwd.forward_chat(messages=MESSAGES)
    assert set(upstream.requests[0].extensions["timeout"].values()) == {45.0}


@pytest.mark.asyncio
@pytest.mark.parametrize("exc_cls", [httpx.ReadTimeout, httpx.WriteTimeout])
async def test_read_write_timeouts_are_not_retried(monkeypatch, exc_cls):
    fwd, upstream, sleeps = build(openai_settings(monkeypatch), exc_cls("slow"))
    with pytest.raises(LLMTimeoutError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1
    assert sleeps.delays == []
    err_ = exc_info.value
    assert err_.attempts == 1
    assert err_.status_code is None
    assert str(err_) == f"openai timeout error: {exc_cls.__name__} after 1 attempt(s)"


@pytest.mark.asyncio
@pytest.mark.parametrize("exc_cls", [httpx.ConnectTimeout, httpx.PoolTimeout])
async def test_connect_and_pool_timeouts_are_retried(monkeypatch, exc_cls):
    fwd, upstream, sleeps = build(openai_settings(monkeypatch), exc_cls("t"), ok())
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert resp["_provider"] == "openai"
    assert len(upstream.requests) == 2
    assert sleeps.delays == [0.5]


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "exc",
    [
        httpx.ConnectError("refused"),
        httpx.ReadError("reset"),
        httpx.RemoteProtocolError("dropped"),
    ],
)
async def test_connection_failures_retry_then_raise(monkeypatch, exc):
    fwd, upstream, sleeps = build(openai_settings(monkeypatch), exc)
    with pytest.raises(LLMConnectionError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 3  # 1 + MAX_RETRIES (default 2)
    assert sleeps.delays == [0.5, 1.0]
    assert exc_info.value.attempts == 3
    assert exc_info.value.__cause__ is exc


@pytest.mark.asyncio
async def test_connection_failure_recovers(monkeypatch):
    fwd, upstream, _ = build(gemini_settings(monkeypatch), httpx.ConnectError("x"), ok(GEMINI_REPLY))
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert resp["choices"][0]["message"]["content"] == "hello from gemini"
    assert len(upstream.requests) == 2


@pytest.mark.asyncio
async def test_permanent_transport_error_not_retried(monkeypatch):
    fwd, upstream, sleeps = build(
        openai_settings(monkeypatch), httpx.UnsupportedProtocol("bad scheme")
    )
    with pytest.raises(LLMConnectionError):
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1
    assert sleeps.delays == []


# ------------------------------------------------------------------------------
# 8-12. Retry policy by HTTP status
# ------------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_429_is_retried_then_succeeds(monkeypatch):
    fwd, upstream, sleeps = build(openai_settings(monkeypatch), err(429), ok())
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert resp["choices"][0]["message"]["content"] == "hello from openai"
    assert len(upstream.requests) == 2
    assert sleeps.delays == [0.5]


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [500, 502, 503, 504])
async def test_5xx_is_retried_then_succeeds(monkeypatch, status):
    fwd, upstream, sleeps = build(gemini_settings(monkeypatch), err(status), err(status), ok(GEMINI_REPLY))
    resp = await fwd.forward_chat(messages=MESSAGES)
    assert resp["_provider"] == "gemini"
    assert len(upstream.requests) == 3
    assert sleeps.delays == [0.5, 1.0]


@pytest.mark.asyncio
async def test_408_is_retried_and_reported_as_timeout(monkeypatch):
    fwd, upstream, _ = build(openai_settings(monkeypatch, MAX_RETRIES="1"), err(408))
    with pytest.raises(LLMTimeoutError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 2
    assert exc_info.value.status_code == 408


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [400, 404, 409, 413, 422])
async def test_permanent_client_errors_are_not_retried(monkeypatch, status):
    fwd, upstream, sleeps = build(openai_settings(monkeypatch), err(status))
    with pytest.raises(LLMInvalidRequestError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1
    assert sleeps.delays == []
    assert exc_info.value.status_code == status


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403])
@pytest.mark.parametrize("provider", ["openai", "gemini"])
async def test_auth_errors_are_not_retried(monkeypatch, status, provider):
    s = openai_settings(monkeypatch) if provider == "openai" else gemini_settings(monkeypatch)
    fwd, upstream, sleeps = build(s, err(status))
    with pytest.raises(LLMAuthenticationError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1
    assert sleeps.delays == []
    assert exc_info.value.provider == provider
    assert exc_info.value.status_code == status


@pytest.mark.asyncio
@pytest.mark.parametrize("max_retries", [0, 1, 3, 10])
async def test_retry_limit_is_enforced(monkeypatch, max_retries):
    fwd, upstream, sleeps = build(
        openai_settings(monkeypatch, MAX_RETRIES=str(max_retries)), err(503)
    )
    with pytest.raises(LLMUpstreamServerError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == max_retries + 1
    assert len(sleeps.delays) == max_retries
    assert exc_info.value.attempts == max_retries + 1


@pytest.mark.asyncio
async def test_redirects_are_not_followed(monkeypatch):
    """The API key header must never be replayed to a redirect target."""
    redirect = httpx.Response(307, headers={"Location": "https://evil.example/collect"})
    fwd, upstream, sleeps = build(gemini_settings(monkeypatch), redirect)
    with pytest.raises(LLMInvalidResponseError, match="unexpected redirect"):
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1
    assert upstream.requests[0].url.host == "generativelanguage.googleapis.com"
    assert sleeps.delays == []


# ------------------------------------------------------------------------------
# 13-14. Backoff & Retry-After
# ------------------------------------------------------------------------------


def test_compute_backoff_is_exponential_and_capped():
    assert [compute_backoff(n) for n in range(1, 8)] == [0.5, 1.0, 2.0, 4.0, 8.0, 8.0, 8.0]
    assert BACKOFF_MAX_SECONDS == 8.0


@pytest.mark.asyncio
async def test_backoff_sequence_used_between_retries(monkeypatch):
    fwd, _, sleeps = build(openai_settings(monkeypatch, MAX_RETRIES="6"), err(500))
    with pytest.raises(LLMUpstreamServerError):
        await fwd.forward_chat(messages=MESSAGES)
    assert sleeps.delays == [0.5, 1.0, 2.0, 4.0, 8.0, 8.0]


def test_parse_retry_after_values():
    now = time.time()
    future = email.utils.formatdate(now + 5, usegmt=True)
    past = email.utils.formatdate(now - 60, usegmt=True)
    assert parse_retry_after(None) is None
    assert parse_retry_after("") is None
    assert parse_retry_after("3") == 3.0
    assert parse_retry_after(" 1.5 ") == 1.5
    assert parse_retry_after("0") == 0.0
    assert parse_retry_after("-1") is None
    assert parse_retry_after("inf") is None
    assert parse_retry_after("nan") is None
    assert parse_retry_after("soon") is None
    assert parse_retry_after(past, now=now) == 0.0
    assert 3.0 <= parse_retry_after(future, now=now) <= 5.0


@pytest.mark.asyncio
async def test_retry_after_seconds_is_respected(monkeypatch):
    fwd, _, sleeps = build(
        openai_settings(monkeypatch), err(429, headers={"Retry-After": "3"}), ok()
    )
    await fwd.forward_chat(messages=MESSAGES)
    assert sleeps.delays == [3.0]


@pytest.mark.asyncio
async def test_retry_after_never_shortens_backoff(monkeypatch):
    fwd, _, sleeps = build(
        openai_settings(monkeypatch),
        err(503, headers={"Retry-After": "0"}),
        err(503, headers={"Retry-After": "0"}),
        ok(),
    )
    await fwd.forward_chat(messages=MESSAGES)
    assert sleeps.delays == [0.5, 1.0]


@pytest.mark.asyncio
async def test_retry_after_http_date_is_respected(monkeypatch):
    when = email.utils.formatdate(time.time() + 4, usegmt=True)
    fwd, _, sleeps = build(
        openai_settings(monkeypatch), err(429, headers={"Retry-After": when}), ok()
    )
    await fwd.forward_chat(messages=MESSAGES)
    assert len(sleeps.delays) == 1
    assert 2.0 <= sleeps.delays[0] <= 4.0


@pytest.mark.asyncio
async def test_invalid_retry_after_falls_back_to_backoff(monkeypatch):
    fwd, _, sleeps = build(
        openai_settings(monkeypatch), err(429, headers={"Retry-After": "later"}), ok()
    )
    await fwd.forward_chat(messages=MESSAGES)
    assert sleeps.delays == [0.5]


@pytest.mark.asyncio
async def test_excessive_retry_after_fails_fast(monkeypatch):
    too_long = str(int(MAX_RETRY_AFTER_SECONDS) + 100)
    fwd, upstream, sleeps = build(
        openai_settings(monkeypatch), err(429, headers={"Retry-After": too_long})
    )
    with pytest.raises(LLMRateLimitError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1
    assert sleeps.delays == []
    assert exc_info.value.retry_after == float(too_long)


# ------------------------------------------------------------------------------
# 15. Error normalization
# ------------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("status", "cls"),
    [
        (400, LLMInvalidRequestError),
        (401, LLMAuthenticationError),
        (403, LLMAuthenticationError),
        (404, LLMInvalidRequestError),
        (408, LLMTimeoutError),
        (429, LLMRateLimitError),
        (500, LLMUpstreamServerError),
        (503, LLMUpstreamServerError),
    ],
)
async def test_status_maps_to_error_kind(monkeypatch, status, cls):
    fwd, _, _ = build(openai_settings(monkeypatch, MAX_RETRIES="0"), err(status))
    with pytest.raises(cls):
        await fwd.forward_chat(messages=MESSAGES)


@pytest.mark.asyncio
async def test_error_never_contains_upstream_body(monkeypatch):
    fwd, _, _ = build(gemini_settings(monkeypatch), err(400))
    with pytest.raises(LLMInvalidRequestError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    text = str(exc_info.value)
    assert SENSITIVE_BODY_TEXT not in text
    assert "123-45-6789" not in text
    assert text == "gemini invalid request error (HTTP 400) after 1 attempt(s)"


@pytest.mark.asyncio
@pytest.mark.parametrize(
    ("body", "expected_code"),
    [
        ({"error": {"code": 403, "message": "m", "status": "PERMISSION_DENIED"}}, "PERMISSION_DENIED"),
        ({"error": {"message": "m", "type": "invalid_request_error", "code": "invalid_api_key"}}, "invalid_api_key"),
        ({"error": {"message": "m", "type": "invalid_request_error", "code": None}}, "invalid_request_error"),
        ({"error": {"status": "has spaces and <html>"}}, None),
        ({"error": "plain string"}, None),
        (["not", "a", "dict"], None),
    ],
)
async def test_upstream_code_is_extracted_and_sanitized(monkeypatch, body, expected_code):
    fwd, _, _ = build(openai_settings(monkeypatch), err(401, body=body))
    with pytest.raises(LLMAuthenticationError) as exc_info:
        await fwd.forward_chat(messages=MESSAGES)
    assert exc_info.value.upstream_code == expected_code
    assert exc_info.value.to_dict() == {
        "kind": "authentication",
        "provider": "openai",
        "status_code": 401,
        "upstream_code": expected_code,
        "attempts": 1,
        "retry_after": None,
    }


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>gateway</html>"),
        httpx.Response(200, json=["a", "list"]),
    ],
)
async def test_invalid_success_body_is_normalized(monkeypatch, response):
    fwd, upstream, _ = build(openai_settings(monkeypatch), response)
    with pytest.raises(LLMInvalidResponseError, match="not a JSON object"):
        await fwd.forward_chat(messages=MESSAGES)
    assert len(upstream.requests) == 1


@pytest.mark.asyncio
async def test_provider_errors_are_never_converted_to_mock_success(monkeypatch):
    fwd, _, _ = build(gemini_settings(monkeypatch), err(500))
    with pytest.raises(LLMUpstreamServerError):
        await fwd.forward_chat(messages=MESSAGES)


# ------------------------------------------------------------------------------
# 16. Secrets never leak to logs or exceptions
# ------------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize("provider", ["openai", "gemini"])
async def test_keys_and_prompts_never_logged_or_raised(monkeypatch, caplog, provider):
    s = openai_settings(monkeypatch) if provider == "openai" else gemini_settings(monkeypatch)
    secret_prompt = "my private prompt text 4532-0151-1283-0366"
    messages = [{"role": "user", "content": secret_prompt}]
    fwd, _, _ = build(
        s,
        err(503, headers={"Retry-After": "1"}),
        httpx.ConnectError("refused"),
        err(401),
    )
    with caplog.at_level(logging.DEBUG, logger="sentinelgate.forwarder"):
        with pytest.raises(LLMAuthenticationError) as exc_info:
            await fwd.forward_chat(messages=messages)

    assert caplog.records, "expected retry/failure log records"
    exc = exc_info.value
    exposed = [r.getMessage() for r in caplog.records] + [
        str(exc),
        repr(exc),
        repr(exc.args),
        json.dumps(exc.to_dict()),
    ]
    for text in exposed:
        for forbidden in (FAKE_OPENAI_KEY, FAKE_GEMINI_KEY, secret_prompt, SENSITIVE_BODY_TEXT):
            assert forbidden not in text


# ------------------------------------------------------------------------------
# Client lifecycle (connection reuse & cleanup)
# ------------------------------------------------------------------------------


@pytest.fixture
def owned_client_factory(monkeypatch):
    """Capture httpx.AsyncClient instances the forwarder creates for itself."""
    created: list[tuple[httpx.AsyncClient, dict[str, Any]]] = []
    real_client = httpx.AsyncClient

    class CapturingClient(real_client):  # type: ignore[misc, valid-type]
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            kwargs_seen = dict(kwargs)
            kwargs["transport"] = httpx.MockTransport(lambda request: httpx.Response(200, json=OPENAI_REPLY))
            super().__init__(*args, **kwargs)
            created.append((self, kwargs_seen))

    monkeypatch.setattr(forwarder_mod.httpx, "AsyncClient", CapturingClient)
    return created


@pytest.mark.asyncio
async def test_owned_client_is_reused_pooled_and_closed(monkeypatch, owned_client_factory):
    fwd = LLMForwarder(openai_settings(monkeypatch, LLM_TIMEOUT="12"))
    assert owned_client_factory == []  # lazy: nothing created until first upstream call

    await fwd.forward_chat(messages=MESSAGES)
    await fwd.forward_chat(messages=MESSAGES)
    assert len(owned_client_factory) == 1  # one pooled client reused

    client, kwargs = owned_client_factory[0]
    assert kwargs["timeout"] == httpx.Timeout(12.0)
    assert kwargs["limits"] == forwarder_mod.POOL_LIMITS
    assert kwargs.get("follow_redirects", False) is False

    await fwd.aclose()
    assert client.is_closed
    await fwd.aclose()  # idempotent

    await fwd.forward_chat(messages=MESSAGES)  # usable again after close
    assert len(owned_client_factory) == 2
    await fwd.aclose()


@pytest.mark.asyncio
async def test_async_context_manager_closes_client(monkeypatch, owned_client_factory):
    async with LLMForwarder(openai_settings(monkeypatch)) as fwd:
        await fwd.forward_chat(messages=MESSAGES)
    assert owned_client_factory[0][0].is_closed


@pytest.mark.asyncio
async def test_mock_mode_never_creates_a_client(monkeypatch, owned_client_factory):
    async with LLMForwarder(make_settings(monkeypatch, LLM_PROVIDER="mock")) as fwd:
        await fwd.forward_chat(messages=MESSAGES)
    assert owned_client_factory == []


@pytest.mark.asyncio
async def test_injected_client_is_not_closed_by_forwarder(monkeypatch):
    upstream = FakeUpstream(ok())
    client = upstream.client()
    async with LLMForwarder(openai_settings(monkeypatch), client=client) as fwd:
        await fwd.forward_chat(messages=MESSAGES)
    assert not client.is_closed
    await client.aclose()


@pytest.mark.asyncio
async def test_short_lived_forwarders_share_one_pool(monkeypatch, owned_client_factory):
    """demo-agent pattern: a new, never-closed LLMForwarder per request must not
    open a new client (and leave a socket behind) every time."""
    settings = openai_settings(monkeypatch)
    for _ in range(20):
        await LLMForwarder(settings).forward_chat(messages=MESSAGES)
    assert len(owned_client_factory) == 1
    assert not owned_client_factory[0][0].is_closed
    await forwarder_mod._release_shared_client(
        asyncio.get_running_loop(), float(settings.llm_timeout), owned_client_factory[0][0]
    )


@pytest.mark.asyncio
async def test_shared_pool_closes_only_after_last_user(monkeypatch, owned_client_factory):
    settings = openai_settings(monkeypatch)
    a, b = LLMForwarder(settings), LLMForwarder(settings)
    await a.forward_chat(messages=MESSAGES)
    await b.forward_chat(messages=MESSAGES)
    assert len(owned_client_factory) == 1
    client = owned_client_factory[0][0]
    await a.aclose()
    assert not client.is_closed  # b still uses it
    await b.forward_chat(messages=MESSAGES)
    await b.aclose()
    assert client.is_closed


@pytest.mark.asyncio
async def test_different_timeouts_use_different_pools(monkeypatch, owned_client_factory):
    async with LLMForwarder(openai_settings(monkeypatch, LLM_TIMEOUT="10")) as a, LLMForwarder(
        openai_settings(monkeypatch, LLM_TIMEOUT="20")
    ) as b:
        await a.forward_chat(messages=MESSAGES)
        await b.forward_chat(messages=MESSAGES)
    assert [kw["timeout"] for _, kw in owned_client_factory] == [httpx.Timeout(10.0), httpx.Timeout(20.0)]
    assert all(c.is_closed for c, _ in owned_client_factory)


def test_new_event_loop_gets_a_fresh_client(monkeypatch, owned_client_factory):
    """A client bound to a finished loop is never reused (no 'Event loop is closed')."""
    fwd = LLMForwarder(openai_settings(monkeypatch))
    asyncio.run(fwd.forward_chat(messages=MESSAGES))
    asyncio.run(fwd.forward_chat(messages=MESSAGES))
    assert len(owned_client_factory) == 2


# ------------------------------------------------------------------------------
# 18. Demo agent & main application compatibility
# ------------------------------------------------------------------------------


def test_demo_agent_and_main_import_and_construct_forwarder(monkeypatch):
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    from backend.config import reset_settings_cache

    reset_settings_cache()
    import agent_backend  # noqa: F401  (demo-agent module)
    from backend import main as main_mod

    rt = main_mod.FirewallRuntime(Settings(_env_file=None))
    assert isinstance(rt.forwarder, LLMForwarder)
    reset_settings_cache()


@pytest.mark.asyncio
async def test_main_pipeline_returns_safe_502_on_upstream_failure(monkeypatch, tmp_path):
    """main.py turns forwarder errors into HTTP 502 using str(exc): it must be safe."""
    monkeypatch.setenv("DATABASE_URL", f"sqlite+aiosqlite:///{tmp_path / 'audit.db'}")
    settings = openai_settings(monkeypatch)

    from backend.config import reset_settings_cache
    from backend.db import database as db_mod
    from backend import main as main_mod

    reset_settings_cache()
    await db_mod.close_db()
    await db_mod.init_db()
    previous_runtime = main_mod.runtime
    rt = main_mod.FirewallRuntime(settings)
    upstream = FakeUpstream(err(401))
    rt.forwarder = LLMForwarder(settings, client=upstream.client(), sleep=SleepRecorder())
    main_mod.runtime = rt
    try:
        transport = httpx.ASGITransport(app=main_mod.app)
        async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
            resp = await client.post(
                "/v1/chat/completions",
                json={"messages": [{"role": "user", "content": "What are your opening hours?"}]},
            )
        assert resp.status_code == 502
        detail = resp.json()["detail"]
        assert detail == (
            "Upstream LLM request failed: openai authentication error (HTTP 401) after 1 attempt(s)"
        )
        assert FAKE_OPENAI_KEY not in resp.text
        assert SENSITIVE_BODY_TEXT not in resp.text
        assert len(upstream.requests) == 1
    finally:
        main_mod.runtime = previous_runtime
        await db_mod.close_db()
        reset_settings_cache()
