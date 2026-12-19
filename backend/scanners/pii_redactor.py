"""PII & Secrets Detection and Redaction Engine.

Combines high-precision regex detectors with optional Microsoft Presidio NER.
If Presidio is not installed or is disabled in settings, it runs in regex-only
mode.

Design notes:
- Precision over recall. Every numeric detector needs structural evidence
  (separators, a known prefix, a checksum or a nearby keyword) so ordinary
  numbers such as order IDs, amounts and dates are left alone.
- Detection runs on a copy of the text in which Arabic-Indic, Extended
  Arabic-Indic and Devanagari digits are mapped one-to-one to ASCII digits.
  Spans therefore line up with the original text, and the original
  (including any Arabic or other Unicode text) is preserved outside the
  redacted spans.
- Overlapping candidates are resolved by priority, then length, so each
  character is redacted at most once. Existing ``[REDACTED_<TYPE>_<n>]``
  placeholders are never redacted again.
- The same value gets the same placeholder within one call, and across all
  messages of one ``redact_messages`` call.
- Reports never contain raw values: ``masked_preview`` reveals only the length.
  ``RedactionReport.original_text`` is kept for interface compatibility but is
  excluded from ``repr`` and ``to_dict``.
- Patterns are bounded and linear to avoid catastrophic backtracking.
"""

from __future__ import annotations

import base64
import binascii
import json
import logging
import re
from dataclasses import dataclass, field
from datetime import date
from typing import Any, Callable

logger = logging.getLogger("sentinelgate.pii")

# (start, end, entity_type, priority, confidence, engine, normalized_value)
Span = tuple[int, int, str, int, float, str, str]


@dataclass
class RedactedEntity:
    entity_type: str
    placeholder: str
    start: int
    end: int
    masked_preview: str
    engine: str = "regex"
    confidence: float = 0.95

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.entity_type,
            "placeholder": self.placeholder,
            "start": self.start,
            "end": self.end,
            "masked_preview": self.masked_preview,
            "engine": self.engine,
            "confidence": round(self.confidence, 3),
        }


@dataclass
class RedactionReport:
    # Raw input, kept only because existing callers may read it. Never logged
    # (repr=False) and never serialized by to_dict().
    original_text: str = field(repr=False)
    redacted_text: str
    pii_found: bool
    redaction_count: int
    entities: list[RedactedEntity] = field(default_factory=list)
    engine_used: str = "regex"

    def to_dict(self) -> dict[str, Any]:
        return {
            "pii_found": self.pii_found,
            "redaction_count": self.redaction_count,
            "engine_used": self.engine_used,
            "entity_types": sorted({e.entity_type for e in self.entities}),
            "entities": [e.to_dict() for e in self.entities],
        }


# ------------------------------------------------------------------------------
# Helpers & validators
# ------------------------------------------------------------------------------

# One-to-one digit folding (keeps string length, so spans stay aligned).
_DIGIT_FOLD = {
    **{0x0660 + i: ord("0") + i for i in range(10)},  # Arabic-Indic ٠-٩
    **{0x06F0 + i: ord("0") + i for i in range(10)},  # Extended Arabic-Indic ۰-۹
    **{0x0966 + i: ord("0") + i for i in range(10)},  # Devanagari ०-९
}

_PLACEHOLDER_RE = re.compile(r"\[REDACTED_[A-Z0-9_]+?_\d+\]")

# Lookarounds for numeric detectors: not glued to letters, digits or "_".
# Arabic letters are allowed next to numbers (e.g. "رقمي:01012345678").
_NB = r"(?<![A-Za-z0-9_])"
_NA = r"(?![A-Za-z0-9_])"


def _digits(value: str) -> str:
    return "".join(ch for ch in value if "0" <= ch <= "9")


def _luhn_check(card_number: str) -> bool:
    """Validate credit card digits using the Luhn checksum algorithm."""
    digits = [int(ch) for ch in _digits(card_number)]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    for idx, digit in enumerate(reversed(digits)):
        if idx % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


def _card_brand_length_ok(d: str) -> bool:
    """Known issuer prefix (IIN) with a length valid for that brand."""
    n = len(d)
    p2, p3, p4 = int(d[:2]), int(d[:3]), int(d[:4])
    if d[0] == "4":  # Visa
        return n in (13, 16, 19)
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:  # Mastercard
        return n == 16
    if p2 in (34, 37):  # American Express
        return n == 15
    if p4 == 6011 or 644 <= p3 <= 649 or p2 == 65:  # Discover
        return 16 <= n <= 19
    if 3528 <= p4 <= 3589:  # JCB
        return 16 <= n <= 19
    if 300 <= p3 <= 305 or p2 in (36, 38, 39):  # Diners Club
        return 14 <= n <= 19
    if p2 == 62:  # UnionPay
        return 16 <= n <= 19
    if 2200 <= p4 <= 2204:  # Mir
        return n == 16
    if p4 == 5078:  # Meeza (Egypt)
        return n == 16
    if p2 in (60, 81, 82) or p3 == 508:  # RuPay (India)
        return n == 16
    if p2 in (50, 56, 57, 58, 63, 67, 68, 69):  # Maestro
        return 13 <= n <= 19
    return False


def _valid_card(value: str, _text: str, _start: int) -> bool:
    separators = {ch for ch in value if ch in " -"}
    if len(separators) > 1:  # mixed "1234 5678-..." is not a card format
        return False
    d = _digits(value)
    return _card_brand_length_ok(d) and _luhn_check(d)


def _valid_jwt(value: str, _text: str, _start: int) -> bool:
    """Header must decode to a JSON object carrying JOSE fields."""
    header_b64 = value.split(".", 1)[0]
    try:
        raw = base64.urlsafe_b64decode(header_b64 + "=" * (-len(header_b64) % 4))
        header = json.loads(raw.decode("utf-8"))
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return False
    return isinstance(header, dict) and ("alg" in header or "typ" in header)


def _valid_api_token(value: str, _text: str, _start: int) -> bool:
    """Generic ``sk-`` keys must look random: letters and digits, length >= 20.

    Avoids prose such as ``sk-learn-is-a-python-library``.
    """
    body = value[3:]
    return (
        len(body) >= 20
        and any(c.isdigit() for c in body)
        and any(c.isalpha() for c in body)
    )


_IBAN_LENGTHS = {
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16, "BG": 22,
    "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28, "CZ": 24, "DE": 22,
    "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24, "FI": 18, "FO": 18, "FR": 27,
    "GB": 22, "GE": 22, "GI": 23, "GL": 18, "GR": 27, "GT": 28, "HR": 21, "HU": 28,
    "IE": 22, "IL": 23, "IQ": 23, "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20,
    "LB": 28, "LC": 32, "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27,
    "MD": 24, "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
    "OM": 23, "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22,
    "SA": 24, "SC": 31, "SD": 18, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25,
    "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24, "XK": 20,
}


def _valid_iban(value: str, _text: str, _start: int) -> bool:
    iban = value.replace(" ", "").upper()
    if _IBAN_LENGTHS.get(iban[:2]) != len(iban):
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(numeric) % 97 == 1


# Egyptian governorate codes used in national ID digits 8-9.
_EG_GOVERNORATES = {1, 2, 3, 4, 88, *range(11, 20), *range(21, 36)}


def _valid_eg_national_id(value: str, _text: str, _start: int) -> bool:
    """14 digits: century(2|3) YYMMDD governorate(2) serial(4) check(1)."""
    century = {"2": 1900, "3": 2000}.get(value[0])
    if century is None:
        return False
    try:
        born = date(century + int(value[1:3]), int(value[3:5]), int(value[5:7]))
    except ValueError:
        return False
    return born <= date.today() and int(value[7:9]) in _EG_GOVERNORATES


_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_check(number: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(number)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def _valid_aadhaar(value: str, _text: str, _start: int) -> bool:
    separators = {ch for ch in value if ch in " -"}
    return len(separators) == 1 and _verhoeff_check(_digits(value))


def _valid_intl_phone(value: str, _text: str, _start: int) -> bool:
    d = _digits(value)
    if value.startswith("00"):
        d = d[2:]
    return 8 <= len(d) <= 15  # E.164 allows at most 15 digits


# A phone keyword directly before the number: at most 16 chars between them,
# and no digits, commas, semicolons or line breaks in that gap. So in
# "call me at X, order 9876543210" the order number is not a phone.
_PHONE_CONTEXT_RE = re.compile(
    r"(?:phone|mobile|mob\b|cell|tel\b|telephone|call|whats\s?app|sms|contact"
    r"|موبايل|تليفون|هاتف|جوال|واتس|رقمي|اتصل)[^0-9\n,;]{0,16}$",
    re.IGNORECASE,
)


def _phone_keyword_nearby(_value: str, text: str, start: int) -> bool:
    """Bare 10-digit numbers only count as phones right after a phone keyword."""
    return bool(_PHONE_CONTEXT_RE.search(text[max(0, start - 40):start]))


def _not_placeholder(value: str, _text: str, _start: int) -> bool:
    return not value.startswith("[REDACTED_")


def _mask_preview(value: str) -> str:
    """Audit-safe preview: reveals only the length, never any characters."""
    return f"***({len(value.strip())} chars)"


# ------------------------------------------------------------------------------
# Rules
# ------------------------------------------------------------------------------

Validator = Callable[[str, str, int], bool]


@dataclass(frozen=True)
class PIIRule:
    entity_type: str
    pattern: re.Pattern[str]
    priority: int
    confidence: float
    validator: Validator | None = None
    # Named group holding the sensitive part; the rest of the match is context.
    group: str | None = None


def _rule(
    entity_type: str,
    pattern: str,
    priority: int,
    confidence: float,
    validator: Validator | None = None,
    *,
    flags: int = 0,
    group: str | None = None,
) -> PIIRule:
    return PIIRule(entity_type, re.compile(pattern, flags), priority, confidence, validator, group)


# Ordered from highest-priority / most specific secrets to general PII.
# Type names used by OutputScanner.HIGH_RISK_SECRET_TYPES must not change.
REGEX_RULES: list[PIIRule] = [
    _rule(
        "PRIVATE_KEY",
        r"-----BEGIN (?P<k>(?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY(?: BLOCK)?)-----"
        r"[\s\S]{1,10000}?-----END (?P=k)-----",
        100, 0.99,
    ),
    # header.payload.signature; both JSON parts start with eyJ ('{"').
    # The signature may be empty (alg=none).
    _rule(
        "JWT_TOKEN",
        r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*",
        95, 0.98, _valid_jwt,
    ),
    _rule(
        "AWS_ACCESS_KEY",
        r"(?<![A-Z0-9])(?:AKIA|ASIA|AIDA|AROA|AGPA|ANPA|ANVA|AIPA)[0-9A-Z]{16}(?![A-Z0-9])",
        92, 0.98,
    ),
    _rule(
        "GEMINI_API_KEY",
        r"(?<![A-Za-z0-9_-])(?:AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-]{30,})(?![A-Za-z0-9_-])",
        92, 0.98,
    ),
    # Vendor tokens with distinctive prefixes. All use API_KEY so the output
    # scanner keeps treating them as high-risk leaks.
    _rule(
        "API_KEY",
        r"(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}",  # OpenAI / Anthropic style
        90, 0.97, _valid_api_token,
    ),
    _rule(
        "API_KEY",
        r"(?<![A-Za-z0-9_-])(?:"
        r"gh[pousr]_[A-Za-z0-9]{36,255}"  # GitHub classic tokens
        r"|github_pat_[A-Za-z0-9_]{22,255}"  # GitHub fine-grained
        r"|xox[abprse]-[A-Za-z0-9-]{10,}"  # Slack
        r"|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}"  # Stripe
        r"|hf_[A-Za-z0-9]{30,}"  # Hugging Face
        r"|glpat-[A-Za-z0-9_-]{20,}"  # GitLab
        r"|npm_[A-Za-z0-9]{36}"  # npm
        r"|ya29\.[A-Za-z0-9_-]{20,}"  # Google OAuth access token
        r"|SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}"  # SendGrid
        r")(?![A-Za-z0-9_-])",
        90, 0.97,
    ),
    # AWS secret keys are 40 random chars with no prefix: require the label.
    _rule(
        "API_KEY",
        r"(?i)aws_?secret_?(?:access_?)?key[\"']?\s*[:=]\s*[\"']?"
        r"(?P<value>[A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=])",
        90, 0.95, group="value",
    ),
    _rule(
        "BEARER_TOKEN",
        r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}",
        88, 0.95, flags=re.IGNORECASE,
    ),
    # Password inside a URL: scheme://user:PASSWORD@host
    _rule(
        "PASSWORD",
        r"(?i)\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@]{1,256}:(?P<value>[^\s@/]{1,256})@",
        87, 0.95, _not_placeholder, group="value",
    ),
    # Labelled secrets: password=..., "client_secret": "...", api_key: ...
    _rule(
        "PASSWORD",
        r"(?i)(?<![A-Za-z0-9_])(?:password|passwd|pwd|passphrase|secret|client_secret|secret_key"
        r"|api_?key|access_token|auth_token|refresh_token|private_key)"
        r"[\"']?\s*[:=]\s*[\"']?(?P<value>[^\s\"'`,;&]{6,256})",
        86, 0.9, _not_placeholder, group="value",
    ),
    # 13-19 digits with optional single separators, then brand + Luhn checks.
    _rule(
        "CREDIT_CARD",
        _NB + r"(?<!-)[0-9](?:[ -]?[0-9]){12,18}(?![0-9A-Za-z_]|-[0-9])",
        85, 0.96, _valid_card,
    ),
    _rule(
        "IBAN",
        r"(?<![A-Za-z0-9])[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?(?![A-Za-z0-9])",
        84, 0.97, _valid_iban,
    ),
    _rule(
        "SSN",
        _NB + r"(?!000|666|9[0-9][0-9])[0-9]{3}-(?!00)[0-9]{2}-(?!0000)[0-9]{4}" + _NA,
        82, 0.95,
    ),
    _rule(
        "EG_NATIONAL_ID",
        _NB + r"[23][0-9]{13}" + _NA,
        81, 0.9, _valid_eg_national_id,
    ),
    # Aadhaar: 12 digits grouped 4-4-4, first digit 2-9, Verhoeff checksum.
    _rule(
        "IN_AADHAAR",
        _NB + r"[2-9][0-9]{3}[ -][0-9]{4}[ -][0-9]{4}" + _NA,
        80, 0.9, _valid_aadhaar,
    ),
    _rule(
        "EMAIL",
        r"(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24}(?![A-Za-z0-9-])",
        75, 0.95,
    ),
    # International: + or 00, country code, then digits with optional single
    # separators (one digit per step, so matching stays linear).
    _rule(
        "PHONE_NUMBER",
        r"(?<![A-Za-z0-9_+])(?:\+|00)[1-9](?:[ .-]?[0-9]|[ .-]?\([0-9]{1,4}\)){6,16}(?![0-9])",
        72, 0.9, _valid_intl_phone,
    ),
    # North American: (415) 555-0142, 415-555-0142, +1 415 555 0142
    _rule(
        "PHONE_NUMBER",
        r"(?<![A-Za-z0-9_])(?:\+?1[-.\s]?)?(?:\([0-9]{3}\)|[0-9]{3})[-.\s][0-9]{3}[-.\s][0-9]{4}" + _NA,
        70, 0.88,
    ),
    # Egyptian mobile: 010 / 011 / 012 / 015 + 8 digits
    _rule(
        "PHONE_NUMBER",
        r"(?<![A-Za-z0-9_+])01[0125](?:[ -]?[0-9]){8}" + _NA,
        70, 0.9,
    ),
    # Indian mobile, grouped 5-5 (98765 43210), optional trunk 0
    _rule(
        "PHONE_NUMBER",
        r"(?<![A-Za-z0-9_+])0?[6-9][0-9]{4}[ -][0-9]{5}" + _NA,
        70, 0.85,
    ),
    # Indian mobile, bare 10 digits: only after a phone keyword
    _rule(
        "PHONE_NUMBER",
        r"(?<![A-Za-z0-9_+])0?[6-9][0-9]{9}" + _NA,
        68, 0.8, _phone_keyword_nearby,
    ),
    _rule(
        "IP_ADDRESS",
        r"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])(?![0-9.]*[0-9])",
        60, 0.82,
    ),
]

# Numeric types are normalized to digits for stable placeholders.
_DIGIT_NORMALIZED_TYPES = {
    "CREDIT_CARD", "SSN", "PHONE_NUMBER", "EG_NATIONAL_ID", "IN_AADHAAR",
}

_PRESIDIO_TYPE_MAP = {
    "EMAIL_ADDRESS": "EMAIL",
    "US_SSN": "SSN",
    "IBAN_CODE": "IBAN",
}
_PRESIDIO_PRIORITY = 72


def _normalize(entity_type: str, value: str) -> str:
    if entity_type in _DIGIT_NORMALIZED_TYPES:
        return _digits(value)
    if entity_type in ("EMAIL", "IBAN"):
        return value.replace(" ", "").lower()
    return value


@dataclass
class _PlaceholderState:
    """Assigns stable placeholders: same (type, value) -> same placeholder."""

    counters: dict[str, int] = field(default_factory=dict)
    assigned: dict[tuple[str, str], str] = field(default_factory=dict)

    def placeholder(self, entity_type: str, normalized: str) -> str:
        key = (entity_type, normalized)
        if key not in self.assigned:
            self.counters[entity_type] = self.counters.get(entity_type, 0) + 1
            self.assigned[key] = f"[REDACTED_{entity_type}_{self.counters[entity_type]}]"
        return self.assigned[key]


# ------------------------------------------------------------------------------
# Redactor
# ------------------------------------------------------------------------------


class PIIRedactor:
    """Detects and masks PII & secrets using Regex + optional Microsoft Presidio."""

    def __init__(self, presidio_enabled: bool = True) -> None:
        self.presidio_enabled = presidio_enabled
        self._presidio_analyzer: Any = None
        self._presidio_available: bool = False
        self._init_presidio()

    def _init_presidio(self) -> None:
        if not self.presidio_enabled:
            return
        try:
            from presidio_analyzer import AnalyzerEngine  # type: ignore

            self._presidio_analyzer = AnalyzerEngine()
            self._presidio_available = True
            logger.info("Microsoft Presidio initialized for NER PII detection.")
        except Exception as exc:
            self._presidio_analyzer = None
            self._presidio_available = False
            logger.info(
                "Microsoft Presidio not available (%s); using built-in Regex PII engine.",
                type(exc).__name__,
            )

    @property
    def engine_name(self) -> str:
        return "presidio+regex" if self._presidio_available else "regex"

    # -- detection --------------------------------------------------------------

    def _find_regex_spans(self, text: str) -> list[Span]:
        """Candidate spans from all regex rules (``text`` is digit-folded)."""
        spans: list[Span] = []
        for rule in REGEX_RULES:
            for match in rule.pattern.finditer(text):
                start, end = match.span(rule.group) if rule.group else match.span()
                if start >= end:
                    continue
                value = text[start:end]
                if rule.validator and not rule.validator(value, text, start):
                    continue
                spans.append(
                    (
                        start,
                        end,
                        rule.entity_type,
                        rule.priority,
                        rule.confidence,
                        "regex",
                        _normalize(rule.entity_type, value),
                    )
                )
        return spans

    def _find_presidio_spans(self, text: str) -> list[Span]:
        if not self._presidio_available or self._presidio_analyzer is None:
            return []
        try:
            results = self._presidio_analyzer.analyze(
                text=text,
                language="en",
                entities=[
                    "PERSON",
                    "EMAIL_ADDRESS",
                    "PHONE_NUMBER",
                    "CREDIT_CARD",
                    "US_SSN",
                    "IBAN_CODE",
                    "US_BANK_NUMBER",
                ],
                score_threshold=0.65,
            )
            spans: list[Span] = []
            for res in results:
                start, end = int(res.start), int(res.end)
                if not (0 <= start < end <= len(text)):
                    continue
                etype = _PRESIDIO_TYPE_MAP.get(res.entity_type, res.entity_type)
                spans.append(
                    (
                        start,
                        end,
                        etype,
                        _PRESIDIO_PRIORITY,
                        float(res.score),
                        "presidio",
                        _normalize(etype, text[start:end]),
                    )
                )
            return spans
        except Exception as exc:
            # Type name only: exception text could echo the analyzed input.
            logger.warning(
                "Presidio analysis failed (%s); continuing with regex.", type(exc).__name__
            )
            return []

    @staticmethod
    def _resolve_overlaps(spans: list[Span], protected: list[tuple[int, int]]) -> list[Span]:
        """Select non-overlapping spans preferring higher priority, then longer match.

        Spans touching an existing placeholder are dropped, so already-redacted
        text is never redacted again.
        """
        ordered = sorted(spans, key=lambda s: (-s[3], -(s[1] - s[0]), s[0]))
        taken: list[tuple[int, int]] = list(protected)
        selected: list[Span] = []
        for candidate in ordered:
            c_start, c_end = candidate[0], candidate[1]
            if any(c_start < t_end and c_end > t_start for t_start, t_end in taken):
                continue
            taken.append((c_start, c_end))
            selected.append(candidate)
        return sorted(selected, key=lambda s: s[0])

    # -- public API -------------------------------------------------------------

    def redact(self, text: str) -> RedactionReport:
        """Detect and replace PII/secrets in text, returning a full RedactionReport.

        ``None`` and ``""`` return an empty report; any other non-string
        raises ``TypeError``.
        """
        return self._redact(text, _PlaceholderState())

    def _redact(self, text: str, state: _PlaceholderState) -> RedactionReport:
        if text is None or text == "":
            return RedactionReport(
                original_text="",
                redacted_text="",
                pii_found=False,
                redaction_count=0,
                entities=[],
                engine_used=self.engine_name,
            )
        if not isinstance(text, str):
            raise TypeError(
                f"PIIRedactor.redact() expects str, got {type(text).__name__}"
            )

        folded = text.translate(_DIGIT_FOLD)
        candidates = self._find_regex_spans(folded)
        candidates.extend(self._find_presidio_spans(text))
        protected = [m.span() for m in _PLACEHOLDER_RE.finditer(text)]
        resolved = self._resolve_overlaps(candidates, protected)

        if not resolved:
            return RedactionReport(
                original_text=text,
                redacted_text=text,
                pii_found=False,
                redaction_count=0,
                entities=[],
                engine_used=self.engine_name,
            )

        pieces: list[str] = []
        entities: list[RedactedEntity] = []
        cursor = 0
        for start, end, entity_type, _priority, confidence, engine, normalized in resolved:
            placeholder = state.placeholder(entity_type, normalized)
            pieces.append(text[cursor:start])
            pieces.append(placeholder)
            entities.append(
                RedactedEntity(
                    entity_type=entity_type,
                    placeholder=placeholder,
                    start=start,
                    end=end,
                    masked_preview=_mask_preview(text[start:end]),
                    engine=engine,
                    confidence=confidence,
                )
            )
            cursor = end
        pieces.append(text[cursor:])

        return RedactionReport(
            original_text=text,
            redacted_text="".join(pieces),
            pii_found=True,
            redaction_count=len(entities),
            entities=entities,
            engine_used=self.engine_name,
        )

    def redact_messages(
        self, messages: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], RedactionReport]:
        """Redact PII across all non-system messages.

        Covers string content, OpenAI-style content parts
        (``[{"type": "text", "text": ...}]``) and assistant ``tool_calls``
        arguments. System messages are preserved as-is. Placeholders are
        consistent across the whole conversation.
        """
        state = _PlaceholderState()
        sanitized_messages: list[dict[str, Any]] = []
        all_entities: list[RedactedEntity] = []
        raw_parts: list[str] = []
        redacted_parts: list[str] = []

        def _scrub(value: str) -> str:
            report = self._redact(value, state)
            raw_parts.append(value)
            redacted_parts.append(report.redacted_text)
            all_entities.extend(report.entities)
            return report.redacted_text

        for msg in messages:
            msg_copy = dict(msg)
            if msg_copy.get("role", "") != "system":
                content = msg_copy.get("content")
                if isinstance(content, str):
                    msg_copy["content"] = _scrub(content)
                elif isinstance(content, list):
                    new_parts: list[Any] = []
                    for part in content:
                        if isinstance(part, str):
                            new_parts.append(_scrub(part))
                        elif isinstance(part, dict) and isinstance(part.get("text"), str):
                            new_parts.append({**part, "text": _scrub(part["text"])})
                        else:
                            new_parts.append(part)
                    msg_copy["content"] = new_parts

                tool_calls = msg_copy.get("tool_calls")
                if isinstance(tool_calls, list):
                    new_calls: list[Any] = []
                    for call in tool_calls:
                        fn = call.get("function") if isinstance(call, dict) else None
                        if isinstance(fn, dict) and isinstance(fn.get("arguments"), str):
                            call = {**call, "function": {**fn, "arguments": _scrub(fn["arguments"])}}
                        new_calls.append(call)
                    msg_copy["tool_calls"] = new_calls
            sanitized_messages.append(msg_copy)

        combined_report = RedactionReport(
            original_text="\n".join(raw_parts),
            redacted_text="\n".join(redacted_parts),
            pii_found=len(all_entities) > 0,
            redaction_count=len(all_entities),
            entities=all_entities,
            engine_used=self.engine_name,
        )
        return sanitized_messages, combined_report
