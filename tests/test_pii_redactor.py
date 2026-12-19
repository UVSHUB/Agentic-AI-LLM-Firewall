"""Tests for backend/scanners/pii_redactor.py.

Synthetic data only: published test card numbers, documentation-style
examples and generated values. Vendor-style tokens are assembled at runtime
so this file never contains a literal secret-shaped string.
"""

from __future__ import annotations

import base64
import json
import logging
import sys
import time
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.policy.engine import PolicyEngine  # noqa: E402
from backend.scanners import pii_redactor as pii_mod  # noqa: E402
from backend.scanners.output_scanner import HIGH_RISK_SECRET_TYPES, OutputScanner  # noqa: E402
from backend.scanners.pii_redactor import (  # noqa: E402
    PIIRedactor,
    RedactedEntity,
    RedactionReport,
    _luhn_check,
    _verhoeff_check,
)


@pytest.fixture
def redactor() -> PIIRedactor:
    return PIIRedactor(presidio_enabled=False)


def types_of(report: RedactionReport) -> list[str]:
    return [e.entity_type for e in report.entities]


def tok(*parts: str) -> str:
    """Join pieces at runtime (keeps secret-shaped literals out of the source)."""
    return "".join(parts)


# Synthetic secrets
OPENAI_KEY = tok("sk-", "proj-", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4")
GEMINI_KEY = tok("AI", "za", "SyD3x4mpl3K3yF0rT3st1ngOnly01234567")  # AIza + 35
AWS_ACCESS = tok("AK", "IA", "IOSFODNN7EXAMPLE")
AWS_SECRET = tok("wJalrXUtnFEMI/K7MDENG/", "bPxRfiCYEXAMPLEKEY")  # 40 chars
GITHUB_PAT = tok("gh", "p_", "a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8")  # 36 after prefix
SLACK_TOKEN = tok("xo", "xb-", "1234567890-abcdefghijKLMN")
STRIPE_KEY = tok("sk", "_test_", "4eC39HqLyjWDarjtT1zdp7dc")
HF_TOKEN = tok("h", "f_", "AbCdEfGhIjKlMnOpQrStUvWxYz01234567")
JWT = (
    "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
    "eyJzdWIiOiIxMjM0NTY3ODkwIn0."
    "dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
)


def b64url(obj: dict) -> str:
    return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")


# ------------------------------------------------------------------------------
# 1. Email
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "email",
    ["user@example.com", "first.last@company.com", "a+tag@sub.example.co.uk", "X_Y%z@ex-ample.org"],
)
def test_email_detection(redactor, email):
    report = redactor.redact(f"Contact {email} today.")
    assert report.redacted_text == "Contact [REDACTED_EMAIL_1] today."
    assert types_of(report) == ["EMAIL"]


def test_prompt_example_from_spec(redactor):
    report = redactor.redact("My email is user@example.com and my card is 4532015112830366")
    assert report.redacted_text == (
        "My email is [REDACTED_EMAIL_1] and my card is [REDACTED_CREDIT_CARD_1]"
    )


# ------------------------------------------------------------------------------
# 2-4. Phones
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "phone",
    [
        "01012345678",
        "011 1234 5678",
        "012-1234-5678",
        "01512345678",
        "+20 10 1234 5678",
        "+201012345678",
        "0020 10 1234 5678",
        "٠١٠١٢٣٤٥٦٧٨",  # Arabic-Indic digits
    ],
)
def test_egyptian_phone_detection(redactor, phone):
    report = redactor.redact(f"رقمي {phone} شكرا")
    assert report.redacted_text == "رقمي [REDACTED_PHONE_NUMBER_1] شكرا"


@pytest.mark.parametrize(
    "text",
    [
        "Reach me on +91 98765 43210 please",
        "Reach me on +91-98765-43210 please",
        "Reach me on 98765 43210 please",
        "Reach me on 098765-43210 please",
        "Phone: 9876543210",
        "call me at 9876543210",
        "WhatsApp 7012345678",
    ],
)
def test_indian_phone_detection(redactor, text):
    report = redactor.redact(text)
    assert types_of(report) == ["PHONE_NUMBER"], report.redacted_text
    assert "[REDACTED_PHONE_NUMBER_1]" in report.redacted_text


@pytest.mark.parametrize(
    "phone",
    [
        "+44 20 7946 0958",
        "+1 (415) 555-0142",
        "+33 1 23 45 67 89",
        "+971 50 123 4567",
        "0044 20 7946 0958",
        "(415) 555-0142",
        "415-555-0142",
        "415.555.0142",
    ],
)
def test_international_phone_detection(redactor, phone):
    report = redactor.redact(f"Phone {phone}.")
    assert report.redacted_text == "Phone [REDACTED_PHONE_NUMBER_1]."


# ------------------------------------------------------------------------------
# 5-7. Cards & Luhn
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "card",
    [
        "4532015112830366",  # Visa
        "4111 1111 1111 1111",  # Visa, spaces
        "4532-0151-1283-0366",  # Visa, dashes
        "5555555555554444",  # Mastercard
        "2223003122003222",  # Mastercard 2-series
        "378282246310005",  # Amex
        "3782 822463 10005",  # Amex 4-6-5
        "6011111111111117",  # Discover
        "3530111333300000",  # JCB
        "30569309025904",  # Diners (14)
        "6200000000000005",  # UnionPay
    ],
)
def test_credit_card_detection(redactor, card):
    report = redactor.redact(f"Card: {card}.")
    assert report.redacted_text == "Card: [REDACTED_CREDIT_CARD_1]."


def test_luhn_validation():
    assert _luhn_check("4532015112830366")
    assert _luhn_check("4532-0151-1283-0366")
    assert not _luhn_check("4532015112830367")
    assert not _luhn_check("123")  # too short
    assert not _luhn_check("4" * 20)  # too long


@pytest.mark.parametrize(
    "candidate",
    [
        "4532015112830367",  # Luhn fails
        "1111222233334445",  # no issuer prefix
        "0000000000000000",  # Luhn-valid, but no issuer
        "4532 0151-1283 0366",  # mixed separators
        "45320151128303661234",  # 20 digits
        "ORD-4532015112830366",  # part of an identifier
    ],
)
def test_invalid_card_candidates(redactor, candidate):
    assert "CREDIT_CARD" not in types_of(redactor.redact(f"ref {candidate} end"))


# ------------------------------------------------------------------------------
# 8-9. API keys, secrets, JWT
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("secret", "etype"),
    [
        (OPENAI_KEY, "API_KEY"),
        ("sk-live-9876543210abcdef1234567890abcdef", "API_KEY"),
        (GEMINI_KEY, "GEMINI_API_KEY"),
        (AWS_ACCESS, "AWS_ACCESS_KEY"),
        (GITHUB_PAT, "API_KEY"),
        (SLACK_TOKEN, "API_KEY"),
        (STRIPE_KEY, "API_KEY"),
        (HF_TOKEN, "API_KEY"),
    ],
)
def test_api_key_detection(redactor, secret, etype):
    report = redactor.redact(f"key {secret} end")
    assert types_of(report) == [etype]
    assert secret not in report.redacted_text
    assert report.redacted_text == f"key [REDACTED_{etype}_1] end"


def test_labelled_secrets_redact_only_the_value(redactor):
    text = (
        f"aws_secret_access_key={AWS_SECRET}\n"
        "password=hunter2xyz\n"
        '{"client_secret": "zq8Hh3kP0w"}\n'
        "postgres://admin:S3cretPass!@db.internal:5432/app"
    )
    report = redactor.redact(text)
    assert report.redacted_text == (
        "aws_secret_access_key=[REDACTED_API_KEY_1]\n"
        "password=[REDACTED_PASSWORD_1]\n"
        '{"client_secret": "[REDACTED_PASSWORD_2]"}\n'
        "postgres://admin:[REDACTED_PASSWORD_3]@db.internal:5432/app"
    )
    # JSON stays valid after redaction
    assert json.loads(report.redacted_text.splitlines()[2]) == {"client_secret": "[REDACTED_PASSWORD_2]"}


def test_bearer_and_private_key(redactor):
    pem = "-----BEGIN RSA PRIVATE KEY-----\nMIIEow" + "A" * 64 + "\n-----END RSA PRIVATE KEY-----"
    report = redactor.redact(f"Authorization: Bearer abcDEF123456ghiJKL789mno and\n{pem}\nbye")
    assert report.redacted_text == (
        "Authorization: [REDACTED_BEARER_TOKEN_1] and\n[REDACTED_PRIVATE_KEY_1]\nbye"
    )


def test_jwt_detection(redactor):
    report = redactor.redact(f"token={JWT};")
    assert "JWT_TOKEN" in types_of(report)
    assert JWT not in report.redacted_text


def test_unsigned_jwt_detected(redactor):
    unsigned = f"{b64url({'alg': 'none'})}.{b64url({'sub': 'u1', 'n': 12345})}."
    assert types_of(redactor.redact(f"t {unsigned} x")) == ["JWT_TOKEN"]


def test_jwt_like_without_jose_header_ignored(redactor):
    fake = f"{b64url({'hello': 'world'})}.{b64url({'sub': 'u1', 'n': 12345})}.sig"
    assert "JWT_TOKEN" not in types_of(redactor.redact(f"t {fake} x"))


# ------------------------------------------------------------------------------
# Additional types: IBAN, Egyptian national ID, Aadhaar, SSN, IP
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "iban",
    ["GB82 WEST 1234 5698 7654 32", "DE89370400440532013000", "EG380019000500000000263180002"],
)
def test_iban_detection(redactor, iban):
    assert redactor.redact(f"IBAN {iban}.").redacted_text == "IBAN [REDACTED_IBAN_1]."


def test_iban_bad_checksum_ignored(redactor):
    assert "IBAN" not in types_of(redactor.redact("IBAN GB82WEST12345698765433."))


def test_egyptian_national_id(redactor):
    assert types_of(redactor.redact("الرقم القومي 29001010123456")) == ["EG_NATIONAL_ID"]
    for invalid in ("29013010123456", "39001010123456", "29001019923456"):  # month 13, future, gov 99
        assert "EG_NATIONAL_ID" not in types_of(redactor.redact(f"id {invalid}"))


def test_aadhaar_requires_grouping_and_checksum(redactor):
    base = "23412341234"
    check = next(str(d) for d in range(10) if _verhoeff_check(base + str(d)))
    valid = f"{base[:4]} {base[4:8]} {base[8:]}{check}"
    wrong_digit = valid[:-1] + str((int(check) + 1) % 10)
    assert types_of(redactor.redact(f"Aadhaar {valid}")) == ["IN_AADHAAR"]
    assert "IN_AADHAAR" not in types_of(redactor.redact(f"Aadhaar {wrong_digit}"))
    assert "IN_AADHAAR" not in types_of(redactor.redact(f"Aadhaar {valid.replace(' ', '')}"))


def test_ssn_and_ip(redactor):
    report = redactor.redact("SSN 123-45-6789 from 203.0.113.7")
    assert report.redacted_text == "SSN [REDACTED_SSN_1] from [REDACTED_IP_ADDRESS_1]"
    assert "SSN" not in types_of(redactor.redact("bad 000-12-3456 and 666-12-3456"))


# ------------------------------------------------------------------------------
# 10-12. Multiple entities, overlaps, no double redaction
# ------------------------------------------------------------------------------


def test_multiple_entities_and_stable_placeholders(redactor):
    text = (
        "a@example.com, b@example.com, A@Example.com again; "
        "card 4111 1111 1111 1111 and 4111111111111111; phone 01012345678"
    )
    report = redactor.redact(text)
    assert report.redacted_text == (
        "[REDACTED_EMAIL_1], [REDACTED_EMAIL_2], [REDACTED_EMAIL_1] again; "
        "card [REDACTED_CREDIT_CARD_1] and [REDACTED_CREDIT_CARD_1]; phone [REDACTED_PHONE_NUMBER_1]"
    )
    assert report.redaction_count == 6
    assert report.pii_found is True


def test_overlapping_matches_resolved_by_priority(redactor):
    # The card digits also look like a phone candidate; the email domain looks
    # like a URL; a key inside a password assignment is the key, not a password.
    text = f"pay 4532015112830366 mail ops@db.example.com api_key={OPENAI_KEY}"
    report = redactor.redact(text)
    assert types_of(report) == ["CREDIT_CARD", "EMAIL", "API_KEY"]
    starts = [(e.start, e.end) for e in report.entities]
    assert all(a_end <= b_start for (_, a_end), (b_start, _) in zip(starts, starts[1:]))


def test_no_duplicate_redaction_of_placeholders(redactor):
    once = redactor.redact("email user@example.com password=hunter2xyz").redacted_text
    twice = redactor.redact(once)
    assert twice.redacted_text == once
    assert twice.pii_found is False


def test_redact_messages_shares_placeholders_across_messages(redactor):
    messages = [
        {"role": "system", "content": "admin is root@example.com"},
        {"role": "user", "content": "I am a@example.com"},
        {"role": "assistant", "content": "Noted a@example.com"},
        {"role": "user", "content": "and b@example.com"},
    ]
    sanitized, report = redactor.redact_messages(messages)
    assert sanitized[0]["content"] == "admin is root@example.com"  # system untouched
    assert sanitized[1]["content"] == "I am [REDACTED_EMAIL_1]"
    assert sanitized[2]["content"] == "Noted [REDACTED_EMAIL_1]"
    assert sanitized[3]["content"] == "and [REDACTED_EMAIL_2]"
    assert report.redaction_count == 3
    assert messages[1]["content"] == "I am a@example.com"  # input not mutated


def test_redact_messages_covers_content_parts_and_tool_arguments(redactor):
    messages = [
        {
            "role": "user",
            "content": [
                {"type": "text", "text": "my ssn is 123-45-6789"},
                {"type": "image_url", "image_url": {"url": "https://example.com/x.png"}},
            ],
        },
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "c1",
                    "type": "function",
                    "function": {
                        "name": "send_email",
                        "arguments": json.dumps({"to": "x@example.com", "body": "card 4111111111111111"}),
                    },
                }
            ],
        },
    ]
    sanitized, report = redactor.redact_messages(messages)
    assert sanitized[0]["content"][0] == {"type": "text", "text": "my ssn is [REDACTED_SSN_1]"}
    assert sanitized[0]["content"][1] == messages[0]["content"][1]
    args = json.loads(sanitized[1]["tool_calls"][0]["function"]["arguments"])
    assert args == {"to": "[REDACTED_EMAIL_1]", "body": "card [REDACTED_CREDIT_CARD_1]"}
    assert sanitized[1]["content"] is None
    assert sorted(types_of(report)) == ["CREDIT_CARD", "EMAIL", "SSN"]
    assert messages[0]["content"][0]["text"] == "my ssn is 123-45-6789"


# ------------------------------------------------------------------------------
# 13-16. Unicode, empty, non-string, false positives
# ------------------------------------------------------------------------------


def test_arabic_and_unicode_text_preserved(redactor):
    text = "مرحبا 👋 بريدي user@example.com وكارتي ٤١١١١١١١١١١١١١١١ — café ✓"
    report = redactor.redact(text)
    assert report.redacted_text == (
        "مرحبا 👋 بريدي [REDACTED_EMAIL_1] وكارتي [REDACTED_CREDIT_CARD_1] — café ✓"
    )
    for e in report.entities:  # spans index the original string
        assert text[e.start:e.end] in ("user@example.com", "٤١١١١١١١١١١١١١١١")


@pytest.mark.parametrize("empty", ["", None])
def test_empty_input(redactor, empty):
    report = redactor.redact(empty)
    assert report.pii_found is False
    assert report.redaction_count == 0
    assert report.redacted_text == ""
    assert report.entities == []


@pytest.mark.parametrize("value", [123, 4111111111111111, b"user@example.com", ["a"], {"k": "v"}])
def test_non_string_input_raises_type_error(redactor, value):
    with pytest.raises(TypeError) as exc_info:
        redactor.redact(value)
    assert "expects str" in str(exc_info.value)
    assert "4111111111111111" not in str(exc_info.value)
    assert "user@example.com" not in str(exc_info.value)


def test_redact_messages_tolerates_non_string_content(redactor):
    messages = [{"role": "user", "content": None}, {"role": "user"}, {"role": "tool", "content": 42}]
    sanitized, report = redactor.redact_messages(messages)
    assert sanitized == messages
    assert report.pii_found is False


@pytest.mark.parametrize(
    "text",
    [
        "Order ORD-1001 shipped on 2026-12-16 at 10:30, total $1,499.99.",
        "Invoice 12345678, qty 1000000, zip 11511, year 2026.",
        "Version 1.2.3 and build 4.15.2-beta, ratio 3/4.",
        "Tracking 1Z999AA10123456784 and ref 1111222233334445.",
        "Order number 9876543210 was cancelled.",
        "Use sk-learn-is-a-python-library for ML.",
        "The secret ingredient is love.",
        "Timestamp 1700000000123 and id 550e8400-e29b-41d4-a716-446655440000.",
        "تم شحن الطلب رقم 1001 بتاريخ 16/12/2026 بمبلغ 1500 جنيه",
        "Room 101, floor 3, call extension 4402.",
    ],
)
def test_no_false_positives_on_ordinary_text(redactor, text):
    report = redactor.redact(text)
    assert report.pii_found is False, [
        (e.entity_type, text[e.start:e.end]) for e in report.entities
    ]
    assert report.redacted_text == text


def test_phone_keyword_does_not_leak_to_later_numbers(redactor):
    report = redactor.redact("call me at 9876543210, order 9876543211 shipped")
    assert report.redacted_text == "call me at [REDACTED_PHONE_NUMBER_1], order 9876543211 shipped"


# ------------------------------------------------------------------------------
# 17-18. Report structure & no sensitive values
# ------------------------------------------------------------------------------


def test_report_structure_is_backward_compatible(redactor):
    report = redactor.redact("mail user@example.com")
    assert isinstance(report, RedactionReport)
    data = report.to_dict()
    assert set(data) == {"pii_found", "redaction_count", "engine_used", "entity_types", "entities"}
    assert data["entity_types"] == ["EMAIL"]
    assert data["engine_used"] == "regex"
    (entity,) = data["entities"]
    assert set(entity) == {"type", "placeholder", "start", "end", "masked_preview", "engine", "confidence"}
    assert entity == {
        "type": "EMAIL",
        "placeholder": "[REDACTED_EMAIL_1]",
        "start": 5,
        "end": 21,
        "masked_preview": "***(16 chars)",
        "engine": "regex",
        "confidence": 0.95,
    }
    assert isinstance(report.entities[0], RedactedEntity)


def test_sensitive_values_absent_from_reports_and_logs(redactor, caplog):
    secrets = [
        "user@example.com",
        "123-45-6789",
        "4532015112830366",
        OPENAI_KEY,
        "hunter2xyz",
        "01012345678",
    ]
    text = (
        f"{secrets[0]} {secrets[1]} {secrets[2]} {secrets[3]} password={secrets[4]} {secrets[5]}"
    )
    with caplog.at_level(logging.DEBUG):
        report = redactor.redact(text)
        _, msg_report = redactor.redact_messages([{"role": "user", "content": text}])

    exposed = [
        report.redacted_text,
        json.dumps(report.to_dict()),
        json.dumps(msg_report.to_dict()),
        repr(report),
        repr(msg_report),
        *[repr(e) for e in report.entities],
        *[r.getMessage() for r in caplog.records],
    ]
    for blob in exposed:
        for secret in secrets:
            assert secret not in blob
            # no partial previews of numeric values either
            assert secret[:6] not in blob or not secret[:6].isdigit()


def test_masked_preview_reveals_no_characters(redactor):
    report = redactor.redact("SSN 123-45-6789 card 4532015112830366")
    assert [e.masked_preview for e in report.entities] == ["***(11 chars)", "***(16 chars)"]


# ------------------------------------------------------------------------------
# 19-20. Presidio
# ------------------------------------------------------------------------------


class _FakeResult:
    def __init__(self, entity_type: str, start: int, end: int, score: float) -> None:
        self.entity_type, self.start, self.end, self.score = entity_type, start, end, score


class _FakeAnalyzer:
    def __init__(self, results=None, error: Exception | None = None) -> None:
        self.results = results or []
        self.error = error

    def analyze(self, **_kwargs):
        if self.error:
            raise self.error
        return self.results


def _with_fake_presidio(analyzer: _FakeAnalyzer) -> PIIRedactor:
    r = PIIRedactor(presidio_enabled=False)
    r._presidio_analyzer = analyzer
    r._presidio_available = True
    return r


def test_presidio_results_merged_without_duplicates():
    text = "Jane Doe wrote from jane@example.com"
    analyzer = _FakeAnalyzer(
        [
            _FakeResult("PERSON", 0, 8, 0.85),
            _FakeResult("EMAIL_ADDRESS", 20, 36, 1.0),  # same span as regex
            _FakeResult("EMAIL_ADDRESS", 18, 36, 0.7),  # overlapping, wider
        ]
    )
    report = _with_fake_presidio(analyzer).redact(text)
    assert report.redacted_text == "[REDACTED_PERSON_1] wrote from [REDACTED_EMAIL_1]"
    assert [(e.entity_type, e.engine) for e in report.entities] == [
        ("PERSON", "presidio"),
        ("EMAIL", "regex"),
    ]
    assert report.engine_used == "presidio+regex"


def test_presidio_out_of_range_results_ignored():
    analyzer = _FakeAnalyzer([_FakeResult("PERSON", 5, 500, 0.9), _FakeResult("PERSON", 3, 3, 0.9)])
    report = _with_fake_presidio(analyzer).redact("hello world")
    assert report.pii_found is False


def test_presidio_runtime_failure_falls_back_to_regex(caplog):
    secret_text = "secret person Jane, mail jane@example.com"
    analyzer = _FakeAnalyzer(error=RuntimeError(f"model crashed on: {secret_text}"))
    with caplog.at_level(logging.WARNING, logger="sentinelgate.pii"):
        report = _with_fake_presidio(analyzer).redact(secret_text)
    assert types_of(report) == ["EMAIL"]
    assert any("RuntimeError" in r.getMessage() for r in caplog.records)
    assert all("jane@example.com" not in r.getMessage() for r in caplog.records)


def test_presidio_unavailable_is_graceful(monkeypatch):
    monkeypatch.setitem(sys.modules, "presidio_analyzer", None)  # import -> ImportError
    r = PIIRedactor(presidio_enabled=True)
    assert r.engine_name == "regex"
    assert r.redact("mail user@example.com").redacted_text == "mail [REDACTED_EMAIL_1]"


def test_presidio_disabled_never_imports(monkeypatch):
    def _boom(*_a, **_k):
        raise AssertionError("Presidio must not be initialized when disabled")

    monkeypatch.setattr(PIIRedactor, "_init_presidio", lambda self: None if not self.presidio_enabled else _boom())
    assert PIIRedactor(presidio_enabled=False).engine_name == "regex"


def test_real_presidio_when_installed():
    pytest.importorskip("presidio_analyzer")
    r = PIIRedactor(presidio_enabled=True)
    if r.engine_name != "presidio+regex":
        pytest.skip("presidio_analyzer installed but its NLP model is unavailable")
    report = r.redact("John Smith emailed john.smith@example.com")
    assert "john.smith@example.com" not in report.redacted_text
    assert report.engine_used == "presidio+regex"


# ------------------------------------------------------------------------------
# 21. Output Scanner & Policy Engine compatibility
# ------------------------------------------------------------------------------


@pytest.mark.parametrize("secret", [OPENAI_KEY, GITHUB_PAT, SLACK_TOKEN, GEMINI_KEY, AWS_ACCESS, JWT])
def test_output_scanner_still_blocks_leaked_credentials(redactor, secret):
    result = OutputScanner(redactor).scan(f"Sure, the key is {secret}")
    assert result.action == "BLOCK"
    assert secret not in result.sanitized_output


def test_secret_types_used_for_tokens_are_high_risk_in_output_scanner():
    for etype in ("API_KEY", "GEMINI_API_KEY", "AWS_ACCESS_KEY", "JWT_TOKEN", "BEARER_TOKEN", "PRIVATE_KEY"):
        assert etype in HIGH_RISK_SECRET_TYPES


@pytest.mark.parametrize(
    "text",
    [
        "Your phone on file is +20 10 1234 5678.",
        "Refund goes to IBAN DE89370400440532013000.",
        "db url postgres://app:S3cretPass!@db.internal/app",
    ],
)
def test_output_scanner_redacts_new_pii_types(redactor, text):
    result = OutputScanner(redactor).scan(text)
    assert result.action == "REDACT"
    assert "[REDACTED_" in result.sanitized_output


def test_output_scanner_allows_clean_output(redactor):
    assert OutputScanner(redactor).scan("Your order ORD-1001 has shipped via FedEx.").action == "ALLOW"


def _send_email(body: str) -> dict:
    return {
        "id": "c1",
        "type": "function",
        "function": {
            "name": "send_email",
            "arguments": json.dumps({"to": "support@company.com", "subject": "s", "body": body}),
        },
    }


@pytest.mark.parametrize(
    "body",
    ["Customer phone 01012345678", "IBAN EG380019000500000000263180002", "password=hunter2xyz"],
)
def test_policy_engine_blocks_pii_in_email_body(body):
    engine = PolicyEngine(policy_path=PROJECT_ROOT / "backend" / "policy" / "policies.yaml")
    report = engine.evaluate_tool_calls([_send_email(body)], record_rate_limit=False)
    assert report.all_allowed is False
    assert "PII" in " ".join(report.decisions[0].violations)


def test_policy_engine_allows_clean_email_body():
    engine = PolicyEngine(policy_path=PROJECT_ROOT / "backend" / "policy" / "policies.yaml")
    report = engine.evaluate_tool_calls(
        [_send_email("Your order ORD-1002 ships on 2026-12-20.")], record_rate_limit=False
    )
    assert report.all_allowed is True


# ------------------------------------------------------------------------------
# Performance: no catastrophic backtracking
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload",
    [
        "a@" * 50_000,
        "1 " * 50_000,
        "+1" * 50_000,
        "4" * 100_000,
        "1-2-" * 25_000,
        "eyJ" + "a" * 100_000,
        "-----BEGIN PRIVATE KEY-----\n" * 300 + "x" * 20_000,
        "password=" * 10_000,
        "AB12 " * 20_000,
        ("x" * 60 + "@" + "a." * 100) * 300,
    ],
)
def test_adversarial_inputs_finish_quickly(redactor, payload):
    started = time.perf_counter()
    redactor.redact(payload)
    assert time.perf_counter() - started < 2.0


def test_module_rule_table_is_well_formed():
    for rule in pii_mod.REGEX_RULES:
        assert rule.entity_type.isupper()
        assert 0 < rule.confidence <= 1
        if rule.group:
            assert rule.group in rule.pattern.groupindex
