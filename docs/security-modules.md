# SentinelGate: Ingress Proxy & Input Defense Modules

This document covers the four modules that check and forward every request
before it reaches the LLM:

| Module | File | Tests |
|---|---|---|
| Configuration | `backend/config.py`, `.env.example` | `tests/test_config.py` |
| Prompt injection scanner | `backend/scanners/injection_scanner.py` | `tests/test_injection_scanner.py` |
| PII & secret redactor | `backend/scanners/pii_redactor.py` | `tests/test_pii_redactor.py` |
| LLM forwarder | `backend/proxy/forwarder.py` | `tests/test_forwarder.py` |
| All four through `main.py` | — | `tests/test_security_integration.py` |

## Request flow

```
client ──► injection scanner ──(risk ≥ threshold)──► BLOCK (no upstream call)
                 │
                 ▼
           PII redactor  ──►  forwarder (retries, timeouts) ──► Gemini / OpenAI / mock
                                                        │
                       policy engine + output scanner ◄─┘   (other team members)
```

The latest non-system message is scanned. All user and tool messages are also
scanned together, so an instruction hidden earlier in the conversation is still
caught. If the latest message has role `tool`, it is scanned as `tool_output`,
which turns on the indirect-injection rules.

A blocked request returns **HTTP 200** with `finish_reason: "content_filter"`
and the header `X-SentinelGate-Action: BLOCK`. This is how `main.py` behaves
today. It does not return HTTP 403.

## Configuration

Settings are read from the environment and from `.env` in the project root.
An invalid value stops the server at startup with an error that names the
variable and never contains the value.

| Variable | Default | Notes |
|---|---|---|
| `LLM_PROVIDER` | `auto` | `auto` uses Gemini, then OpenAI, if a key is set, otherwise the mock LLM. `gemini` and `openai` need their key. |
| `GEMINI_API_KEY` / `OPENAI_API_KEY` | empty | Stored as `SecretStr`. Never logged, repr'd or echoed. A blank value means unset. |
| `GEMINI_MODEL`, `GEMINI_BASE_URL`, `OPENAI_MODEL`, `OPENAI_BASE_URL` | see `.env.example` | Base URLs must be http(s) with a host. |
| `LLM_TIMEOUT` | 45 | Seconds, > 0 and ≤ 300. |
| `MAX_RETRIES` | 2 | Extra attempts for transient errors, 0–10. |
| `INJECTION_THRESHOLD` | 0.65 | 0–1. Legacy alias `INJECTION_RISK_THRESHOLD`. If both are set they must agree. |
| `ENABLE_ML_CLASSIFIER` | false | Inverse legacy alias `LIGHTWEIGHT_MODE`. If both are set they must agree. |
| `INJECTION_MODEL_NAME` | protectai/deberta-v3-base-prompt-injection-v2 | Loaded from the local Hugging Face cache only. |
| `ENABLE_PII_REDACTION` | true | **Not enforced yet.** Redaction always runs. Setting it to false only logs a warning. |
| `PRESIDIO_ENABLED` | true | Uses Presidio NER as well as regex when it is installed. |

## Prompt injection scanner

**Layer 1: heuristics.** This layer always runs. Each input is scanned in
several views, and a match in a derived view gets a suffix on its rule ID:

| View | Suffix | What it handles |
|---|---|---|
| raw | — | text as received |
| normalized | `-OBF` | NFKC/full-width, zero-width and other format characters, Cyrillic/Greek look-alike letters, Arabic diacritics and tatweel |
| deobfuscated | `-OBF` | `i g n o r e` spacing, leetspeak (`1gn0re`) |
| Base64 | `-B64` | padded or unpadded Base64 runs of 16+ characters |
| URL | `-URL` | percent-encoded text (2 or more escapes) |
| hex | `-HEX` | long hex strings that decode to text |
| tag chars | `-TAG` | invisible Unicode tag characters (U+E0000 block) |

A match found only through a decoded view also adds an obfuscation signal
(`OBF-001` to `OBF-004`).

Rule families: `INJ-*` instruction override, role switch, chat-template tokens
and authority claims; `JB-*` jailbreak and DAN; `EXF-*` system prompt
extraction; `IND-*` indirect injection in tool output; `TOOL-*` agent tool
abuse; `OBF-005` "decode this and follow it"; `AR-*` Arabic override and
extraction. `IND-003`, `IND-004` and `IND-005` run only on `tool_output`,
because a user addressing their own assistant is legitimate.

**Scoring.** The score is the highest matched severity plus 0.03 for each
additional distinct rule, with the bonus capped at +0.08 and the total capped
at 0.99. A request is blocked when `risk_score ≥ threshold`. Each rule counts
once, however many times it matches.

**Layer 2: ML (optional).** When `ENABLE_ML_CLASSIFIER=true` and
`transformers` is installed:

- The model is loaded from the local cache only (`local_files_only=True`) and
  is cached per model name.
- Long input is classified in chunks of 1,500 characters, at most 8 chunks.
- An ML score raises the risk only if it is at least 0.90, so the model cannot
  block on weak confidence.
- If the model is missing or fails, the scanner logs the error type only (never
  the prompt) and keeps using the heuristics.

To pre-download the model:
`huggingface-cli download protectai/deberta-v3-base-prompt-injection-v2`.

**Threshold guidance.** Keep 0.65. Single weak signals score between 0.72
(`EXF-003`) and 0.80 (`IND-004`). TC-005 now scores 0.91 because it matches
both `EXF-001` and `EXF-002`. The threshold has not been calibrated on a
labelled benign corpus. Calibrate it before raising it.

**Known limits.**

- These are English and Arabic regex heuristics. They do not catch
  paraphrased attacks in other languages, or new phrasings, unless the ML
  layer is on.
- Text split across several tool messages is only caught by the combined scan.
- Latency grows with input size: about 0.06 ms for a short prompt and about
  17 ms for 16 KB.

## PII & secret redactor

Detected values are replaced with stable placeholders, `[REDACTED_<TYPE>_<n>]`.
The same value gets the same placeholder across all messages in a request.
Existing placeholders are never redacted again.

The redactor covers message content, list content parts and `tool_calls`
arguments. System messages are not changed.

**Detected types:**

- `PRIVATE_KEY`, `JWT_TOKEN`, `AWS_ACCESS_KEY`, `GEMINI_API_KEY`
- `API_KEY`: OpenAI `sk-`, GitHub, Slack, Stripe, Hugging Face, GitLab, npm,
  Google OAuth, SendGrid, and labelled AWS secrets
- `BEARER_TOKEN`
- `PASSWORD`: URL credentials and labelled secrets
- `CREDIT_CARD`: brand prefix, length and Luhn check
- `IBAN`: mod-97 check and country-specific length
- `SSN`, `EG_NATIONAL_ID`, `IN_AADHAAR` (Verhoeff check)
- `EMAIL`
- `PHONE_NUMBER`: international, US, Egyptian and Indian formats
- `IP_ADDRESS`

Arabic-Indic and Devanagari digits are recognised.

Reports only ever show `masked_preview` (`***(N chars)`). The original text is
excluded from `repr`.

## LLM forwarder

- All forwarders in a process share one pooled `httpx.AsyncClient` per event
  loop and timeout. Creating a new `LLMForwarder` per request (as the demo agent
  does) reuses the same connections and does not leak sockets. `aclose()` or
  `async with LLMForwarder(...)` releases a forwarder's share, and the pool
  closes when its last user releases it.
- **Retried:** 408, 429, 5xx, connection errors and connect/pool timeouts. Up
  to `MAX_RETRIES` extra attempts, with exponential backoff (0.5 s up to 8 s).
  A `Retry-After` header is honoured up to 20 s.
- **Not retried:** other 4xx responses, redirects and read/write timeouts.
  Read timeouts are not retried to avoid sending a non-idempotent generation
  twice.
- Every error is an `LLMForwarderError` subclass: timeout, connection,
  authentication, rate limit, upstream server, invalid request or invalid
  response. Messages contain provider, kind, HTTP status, upstream error code
  and attempt count. They never contain keys, request bodies or upstream
  response bodies.
- The mock provider is deterministic and needs no key.

## Running the tests

```bash
python -m pytest tests -q                       # whole suite
python -m pytest tests/test_injection_scanner.py -q
python -m pytest tests/test_security_integration.py -q
```

No test makes a real network call. Upstream LLMs are simulated with
`httpx.MockTransport` and the ML model with a fake `transformers` module.

## Known issues outside these modules

These are reported for the owners of the files named. They are not changed
here.

1. `main.py` returns HTTP 200 for blocked requests, not 403.
2. The audit log's `prompt` column, and the tool-call `arguments` stored in
   `details`, keep raw PII, which `/api/logs` then returns. The
   `redacted_prompt` column is clean.
3. The `main.py` lifespan does not call `forwarder.aclose()`, so the shared
   pool's sockets are left to the interpreter at shutdown. The demo agent
   creates a new `LLMForwarder` per unprotected request without closing it.
   This is harmless now that forwarders share one pool, but `async with` would
   be cleaner.
4. `ENABLE_PII_REDACTION` is not wired into the pipeline.
5. `PASSWORD` is not in the output scanner's `HIGH_RISK_SECRET_TYPES`.
6. `main.py` adds `"*"` to the configured CORS origins.
7. `/v1/gemini/generate` picks Gemini or mock from the key alone and ignores
   `LLM_PROVIDER`.
