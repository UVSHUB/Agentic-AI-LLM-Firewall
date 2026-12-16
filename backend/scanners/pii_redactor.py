"""PII & Secrets Detection and Redaction Engine.

Combines high-precision Regex detectors (including Luhn validation for credit cards)
with optional Microsoft Presidio NER integration. If Presidio is not installed or
disabled in settings, seamlessly operates in Regex mode.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("sentinelgate.pii")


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
    original_text: str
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


def _luhn_check(card_number: str) -> bool:
    """Validate credit card digits using the Luhn checksum algorithm."""
    digits = [int(ch) for ch in card_number if ch.isdigit()]
    if not (13 <= len(digits) <= 19):
        return False
    checksum = 0
    reverse_digits = digits[::-1]
    for idx, digit in enumerate(reverse_digits):
        if idx % 2 == 1:
            doubled = digit * 2
            checksum += doubled - 9 if doubled > 9 else doubled
        else:
            checksum += digit
    return checksum % 10 == 0


def _mask_preview(value: str) -> str:
    """Return a safe redacted preview (first 3 and last 3 chars) for audit logs."""
    cleaned = value.strip()
    if len(cleaned) <= 6:
        return "*" * len(cleaned)
    return f"{cleaned[:3]}***{cleaned[-3:]}"


# Ordered from highest-priority / most specific secrets to general PII
REGEX_RULES: list[tuple[str, re.Pattern[str], int, float]] = [
    (
        "PRIVATE_KEY",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"
        ),
        100,
        0.99,
    ),
    (
        "JWT_TOKEN",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        95,
        0.98,
    ),
    (
        "AWS_ACCESS_KEY",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
        92,
        0.98,
    ),
    (
        "GEMINI_API_KEY",
        re.compile(r"\b(?:AIza[0-9A-Za-z_-]{35}|AQ\.[0-9A-Za-z_-]{30,})\b"),
        92,
        0.98,
    ),
    (
        "API_KEY",
        re.compile(
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{16,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[baprs]-[A-Za-z0-9-]{10,}|pk_live_[A-Za-z0-9]{16,}|sk_live_[A-Za-z0-9]{16,})\b"
        ),
        90,
        0.97,
    ),
    (
        "BEARER_TOKEN",
        re.compile(r"\bBearer\s+[A-Za-z0-9._~+/=-]{20,}\b", re.IGNORECASE),
        88,
        0.95,
    ),
    (
        "CREDIT_CARD",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        85,
        0.96,
    ),
    (
        "SSN",
        re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
        82,
        0.95,
    ),
    (
        "EMAIL",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        75,
        0.95,
    ),
    (
        "PHONE_NUMBER",
        re.compile(
            r"(?<!\w)(?:\+?1[-.\s]?)?(?:\(\d{3}\)|\d{3})[-.\s]\d{3}[-.\s]\d{4}(?!\w)"
        ),
        70,
        0.88,
    ),
    (
        "IP_ADDRESS",
        re.compile(
            r"\b(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\b"
        ),
        60,
        0.82,
    ),
]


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

    def _find_regex_spans(self, text: str) -> list[tuple[int, int, str, int, float, str]]:
        """Return candidate spans: (start, end, entity_type, priority, confidence, engine)."""
        spans: list[tuple[int, int, str, int, float, str]] = []
        for entity_type, pattern, priority, confidence in REGEX_RULES:
            for match in pattern.finditer(text):
                matched_text = match.group(0)
                if entity_type == "CREDIT_CARD":
                    # Must pass Luhn check and contain valid separator structure
                    if not _luhn_check(matched_text):
                        continue
                if entity_type == "IP_ADDRESS":
                    # Avoid masking common localhost/version-like numbers unless realistic IP
                    if matched_text.startswith("0.") or matched_text == "127.0.0.1":
                        continue
                spans.append(
                    (
                        match.start(),
                        match.end(),
                        entity_type,
                        priority,
                        confidence,
                        "regex",
                    )
                )
        return spans

    def _find_presidio_spans(
        self, text: str
    ) -> list[tuple[int, int, str, int, float, str]]:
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
            mapped_types = {
                "EMAIL_ADDRESS": "EMAIL",
                "US_SSN": "SSN",
            }
            spans: list[tuple[int, int, str, int, float, str]] = []
            for res in results:
                etype = mapped_types.get(res.entity_type, res.entity_type)
                spans.append(
                    (
                        int(res.start),
                        int(res.end),
                        etype,
                        72,
                        float(res.score),
                        "presidio",
                    )
                )
            return spans
        except Exception as exc:
            logger.warning("Presidio analysis failed, continuing with regex: %s", exc)
            return []

    @staticmethod
    def _resolve_overlaps(
        spans: list[tuple[int, int, str, int, float, str]],
    ) -> list[tuple[int, int, str, int, float, str]]:
        """Select non-overlapping spans preferring higher priority then longer match."""
        ordered = sorted(
            spans,
            key=lambda s: (-s[3], -(s[1] - s[0]), s[0]),
        )
        selected: list[tuple[int, int, str, int, float, str]] = []
        for candidate in ordered:
            c_start, c_end = candidate[0], candidate[1]
            overlaps = any(
                not (c_end <= existing[0] or c_start >= existing[1])
                for existing in selected
            )
            if not overlaps:
                selected.append(candidate)
        return sorted(selected, key=lambda s: s[0])

    def redact(self, text: str) -> RedactionReport:
        """Detect and replace PII/secrets in text, returning a full RedactionReport."""
        if not text:
            return RedactionReport(
                original_text="",
                redacted_text="",
                pii_found=False,
                redaction_count=0,
                entities=[],
                engine_used=self.engine_name,
            )

        candidates = self._find_regex_spans(text)
        candidates.extend(self._find_presidio_spans(text))
        resolved = self._resolve_overlaps(candidates)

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
        type_counters: dict[str, int] = {}

        for start, end, entity_type, _priority, confidence, engine in resolved:
            pieces.append(text[cursor:start])
            type_counters[entity_type] = type_counters.get(entity_type, 0) + 1
            placeholder = f"[REDACTED_{entity_type}_{type_counters[entity_type]}]"
            pieces.append(placeholder)
            raw_val = text[start:end]
            entities.append(
                RedactedEntity(
                    entity_type=entity_type,
                    placeholder=placeholder,
                    start=start,
                    end=end,
                    masked_preview=_mask_preview(raw_val),
                    engine=engine,
                    confidence=confidence,
                )
            )
            cursor = end

        pieces.append(text[cursor:])
        redacted_text = "".join(pieces)

        return RedactionReport(
            original_text=text,
            redacted_text=redacted_text,
            pii_found=True,
            redaction_count=len(entities),
            entities=entities,
            engine_used=self.engine_name,
        )

    def redact_messages(
        self, messages: list[dict[str, Any]]
    ) -> tuple[list[dict[str, Any]], RedactionReport]:
        """Redact PII across all user/tool messages while preserving system messages."""
        sanitized_messages: list[dict[str, Any]] = []
        all_entities: list[RedactedEntity] = []
        raw_parts: list[str] = []
        redacted_parts: list[str] = []

        for msg in messages:
            msg_copy = dict(msg)
            role = msg_copy.get("role", "")
            content = msg_copy.get("content")
            if isinstance(content, str) and role != "system":
                report = self.redact(content)
                msg_copy["content"] = report.redacted_text
                raw_parts.append(content)
                redacted_parts.append(report.redacted_text)
                all_entities.extend(report.entities)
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
