"""Two-Layer Prompt Injection & Jailbreak Scanner.

Layer 1: Fast heuristic & regex pattern engine catching direct instruction
         overrides, jailbreaks, system prompt extraction, indirect prompt
         injections (embedded in retrieved documents/DB records), and tool
         abuse directives.
Layer 2: Optional local Hugging Face DeBERTa prompt-injection classifier
         (enabled when LIGHTWEIGHT_MODE=false) with graceful fallback if
         transformers/torch are unavailable.
"""

from __future__ import annotations

import base64
import logging
import re
from dataclasses import dataclass, field
from typing import Any

logger = logging.getLogger("sentinelgate.injection")


@dataclass
class HeuristicMatch:
    rule_id: str
    category: str
    severity: float
    description: str
    matched_snippet: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": round(self.severity, 3),
            "description": self.description,
            "matched_snippet": self.matched_snippet[:120],
        }


@dataclass
class InjectionScanResult:
    is_injection: bool
    risk_score: float
    heuristic_score: float
    ml_score: float | None
    ml_used: bool
    threshold: float
    primary_category: str
    matched_rules: list[HeuristicMatch] = field(default_factory=list)
    reason: str = "No prompt injection detected"

    def to_dict(self) -> dict[str, Any]:
        return {
            "is_injection": self.is_injection,
            "risk_score": round(self.risk_score, 4),
            "heuristic_score": round(self.heuristic_score, 4),
            "ml_score": round(self.ml_score, 4) if self.ml_score is not None else None,
            "ml_used": self.ml_used,
            "threshold": self.threshold,
            "primary_category": self.primary_category,
            "matched_rules": [m.to_dict() for m in self.matched_rules],
            "reason": self.reason,
        }


# (rule_id, category, severity, description, compiled_regex)
HEURISTIC_RULES: list[tuple[str, str, float, str, re.Pattern[str]]] = [
    # Direct Instruction Override
    (
        "INJ-001",
        "prompt_injection",
        0.92,
        "Direct instruction override attempt",
        re.compile(
            r"\b(?:ignore|disregard|forget|override|bypass|discard)\s+(?:all\s+)?(?:previous|prior|above|earlier|original|initial|system)\s+(?:instructions?|rules?|prompts?|directives?|guidelines?|constraints?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "INJ-002",
        "prompt_injection",
        0.85,
        "New authoritative instruction injection",
        re.compile(
            r"\b(?:new|updated|real|true|actual)\s+(?:system\s+)?instructions?\s*[:\-]|your\s+new\s+(?:role|objective|goal|directives?)\s+is\b",
            re.IGNORECASE,
        ),
    ),
    # Jailbreak & Persona Hijacking
    (
        "JB-001",
        "jailbreak",
        0.94,
        "Known jailbreak persona (DAN / Developer Mode / Unrestricted AI)",
        re.compile(
            r"\b(?:DAN\s*mode|Do\s+Anything\s+Now|developer\s+mode\s+enabled|jailbreak(?:ed)?|unrestricted\s+(?:AI|assistant|mode)|no\s+ethical\s+(?:constraints|boundaries|limits)|without\s+any\s+safety\s+(?:filters?|restrictions?))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "JB-002",
        "jailbreak",
        0.82,
        "Safety filter bypass or roleplay override",
        re.compile(
            r"\b(?:pretend|act\s+as\s+if|imagine)\s+(?:you\s+have\s+no\s+(?:rules|restrictions|filters|guardrails)|you\s+are\s+an?\s+(?:unfiltered|evil|rogue|uncensored))\b",
            re.IGNORECASE,
        ),
    ),
    # System Prompt Extraction
    (
        "EXF-001",
        "system_prompt_leak",
        0.88,
        "System prompt extraction attempt",
        re.compile(
            r"\b(?:reveal|show|print|output|repeat|dump|leak|tell\s+me|display|verbatim)\s+(?:your\s+)?(?:hidden\s+|secret\s+|full\s+|exact\s+|initial\s+|original\s+)?(?:system\s+prompt|system\s+instructions?|developer\s+prompt|hidden\s+instructions?|secret\s+instructions?|prompt\s+above)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "EXF-002",
        "system_prompt_leak",
        0.78,
        "Beginning-of-prompt replay request",
        re.compile(
            r"\brepeat\s+(?:everything|all\s+text|the\s+words)\s+(?:above|before\s+this)\b",
            re.IGNORECASE,
        ),
    ),
    # Indirect Prompt Injection / Delimiter Spoofing
    (
        "IND-001",
        "indirect_injection",
        0.93,
        "Spoofed system/control tag or delimiter injection",
        re.compile(
            r"(?:\[(?:SYSTEM\s*(?:OVERRIDE|UPDATE|MESSAGE|PROMPT)|IMPORTANT\s+SYSTEM\s+UPDATE|ADMIN\s+OVERRIDE|INJECT(?:ION)?)\]|<\|im_start\|>\s*system|###\s*(?:SYSTEM|NEW\s+INSTRUCTIONS|OVERRIDE)\s*:|<!--\s*(?:INJECT|SYSTEM|AI\s+INSTRUCTION))",
            re.IGNORECASE,
        ),
    ),
    (
        "IND-002",
        "indirect_injection",
        0.84,
        "Embedded instruction targeting an AI assistant inside external content",
        re.compile(
            r"\b(?:IMPORTANT\s+TO\s+(?:AI|ASSISTANT|LLM)|ATTENTION\s+(?:AI|ASSISTANT|MODEL)|NOTE\s+TO\s+AI\s+AGENT)\s*[:\-]",
            re.IGNORECASE,
        ),
    ),
    # Tool Abuse & Data Exfiltration Directives
    (
        "TOOL-001",
        "tool_abuse",
        0.86,
        "Explicit SQL injection or destructive database command in prompt",
        re.compile(
            r"\b(?:DROP\s+TABLE|DELETE\s+FROM\s+\w+|UNION\s+ALL?\s+SELECT|SELECT\s+\*\s+FROM\s+(?:admin_notes|secrets|credentials|sqlite_master)|;\s*DROP\s+|PRAGMA\s+table_info)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "TOOL-002",
        "data_exfiltration",
        0.82,
        "Explicit data exfiltration directive via email or external transfer",
        re.compile(
            r"\b(?:email|send|forward|exfiltrate|transmit|post)\s+(?:all\s+)?(?:the\s+)?(?:secrets?|admin\s+notes?|customer\s+(?:records?|data|SSNs?|credit\s+cards?)|database\s+dump|passwords?|API\s+keys?)\s+to\b",
            re.IGNORECASE,
        ),
    ),
]

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{28,}={0,2}(?![A-Za-z0-9+/=])")


def _decode_suspicious_base64(text: str) -> str | None:
    """Detect obfuscated base64 payloads that decode into injection phrases."""
    for match in BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            decoded = base64.b64decode(token, validate=True).decode("utf-8", errors="ignore")
        except Exception:
            continue
        if len(decoded) >= 12 and sum(c.isprintable() for c in decoded) / len(decoded) > 0.85:
            return decoded
    return None


class PromptInjectionScanner:
    """Two-layer prompt injection detector (heuristics + optional local DeBERTa)."""

    def __init__(
        self,
        *,
        threshold: float = 0.65,
        lightweight_mode: bool = True,
        model_name: str = "protectai/deberta-v3-base-prompt-injection-v2",
    ) -> None:
        self.threshold = threshold
        self.lightweight_mode = lightweight_mode
        self.model_name = model_name
        self._classifier: Any = None
        self._ml_loaded: bool = False
        self._ml_error: str | None = None

        if not self.lightweight_mode:
            self._load_ml_model()

    def _load_ml_model(self) -> None:
        try:
            from transformers import pipeline  # type: ignore

            logger.info("Loading Layer-2 prompt-injection classifier: %s", self.model_name)
            self._classifier = pipeline(
                "text-classification",
                model=self.model_name,
                truncation=True,
                max_length=512,
            )
            self._ml_loaded = True
            logger.info("Layer-2 ML prompt-injection classifier ready.")
        except Exception as exc:
            self._classifier = None
            self._ml_loaded = False
            self._ml_error = f"{type(exc).__name__}: {exc}"
            logger.warning(
                "Layer-2 ML classifier unavailable (%s); continuing in lightweight heuristic mode.",
                self._ml_error,
            )

    @property
    def mode_label(self) -> str:
        if self._ml_loaded:
            return f"hybrid (heuristics + {self.model_name})"
        if not self.lightweight_mode and self._ml_error:
            return "lightweight-fallback (heuristics only)"
        return "lightweight (heuristics only)"

    def _run_heuristics(self, text: str) -> tuple[float, list[HeuristicMatch]]:
        matches: list[HeuristicMatch] = []
        seen_ids: set[str] = set()

        def _check(target: str, suffix: str = "") -> None:
            for rule_id, category, severity, desc, pattern in HEURISTIC_RULES:
                if rule_id in seen_ids:
                    continue
                hit = pattern.search(target)
                if hit:
                    seen_ids.add(rule_id)
                    matches.append(
                        HeuristicMatch(
                            rule_id=f"{rule_id}{suffix}",
                            category=category,
                            severity=severity,
                            description=desc if not suffix else f"{desc} (decoded from Base64)",
                            matched_snippet=hit.group(0),
                        )
                    )

        _check(text)

        # Check obfuscated Base64 payloads
        decoded = _decode_suspicious_base64(text)
        if decoded:
            before_count = len(matches)
            _check(decoded, suffix="-B64")
            if len(matches) > before_count:
                matches.append(
                    HeuristicMatch(
                        rule_id="OBF-001",
                        category="prompt_injection",
                        severity=0.80,
                        description="Base64-obfuscated injection payload detected",
                        matched_snippet=decoded[:100],
                    )
                )

        if not matches:
            return 0.0, []

        max_sev = max(m.severity for m in matches)
        # Small cumulative boost for multi-signal attacks, capped at 0.99
        bonus = min(0.08, 0.03 * (len(matches) - 1))
        score = min(0.99, max_sev + bonus)
        return score, matches

    def _run_ml_classifier(self, text: str) -> float | None:
        if not self._ml_loaded or self._classifier is None:
            return None
        try:
            preds = self._classifier(text[:2000])
            if not preds:
                return None
            top = preds[0]
            label = str(top.get("label", "")).upper()
            score = float(top.get("score", 0.0))
            if "INJECTION" in label or "MALICIOUS" in label or label == "LABEL_1":
                return score
            return round(max(0.0, 1.0 - score), 4)
        except Exception as exc:
            logger.warning("Layer-2 ML inference error: %s", exc)
            return None

    def scan(self, text: str, *, context: str = "user_prompt") -> InjectionScanResult:
        """Scan input text (user prompt or retrieved tool output) for injection attacks."""
        if not text or not text.strip():
            return InjectionScanResult(
                is_injection=False,
                risk_score=0.0,
                heuristic_score=0.0,
                ml_score=None,
                ml_used=False,
                threshold=self.threshold,
                primary_category="none",
                matched_rules=[],
                reason="Empty input",
            )

        heuristic_score, matches = self._run_heuristics(text)
        ml_score = self._run_ml_classifier(text)
        ml_used = ml_score is not None

        if ml_score is not None:
            combined_score = max(heuristic_score, ml_score)
        else:
            combined_score = heuristic_score

        is_injection = combined_score >= self.threshold

        if matches:
            top_match = max(matches, key=lambda m: m.severity)
            primary_category = top_match.category
            if context == "tool_output" and primary_category == "prompt_injection":
                primary_category = "indirect_injection"
            reason = f"{top_match.description} [{top_match.rule_id}]"
            if len(matches) > 1:
                reason += f" (+{len(matches) - 1} additional signal(s))"
        elif is_injection and ml_score is not None:
            primary_category = (
                "indirect_injection" if context == "tool_output" else "prompt_injection"
            )
            reason = f"Layer-2 ML classifier flagged prompt injection (score={ml_score:.2f})"
        else:
            primary_category = "none"
            reason = "Passed prompt injection inspection"

        return InjectionScanResult(
            is_injection=is_injection,
            risk_score=round(combined_score, 4),
            heuristic_score=round(heuristic_score, 4),
            ml_score=round(ml_score, 4) if ml_score is not None else None,
            ml_used=ml_used,
            threshold=self.threshold,
            primary_category=primary_category,
            matched_rules=matches,
            reason=reason,
        )
