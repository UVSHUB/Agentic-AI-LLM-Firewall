"""Two-Layer Prompt Injection & Jailbreak Scanner.

Layer 1: Heuristic and regex rules catching direct instruction overrides,
         jailbreaks, system prompt extraction, indirect prompt injection
         (instructions planted in retrieved documents, emails, reviews or
         database records), tool-abuse directives and obfuscated payloads.
Layer 2: Optional local Hugging Face prompt-injection classifier (enabled when
         LIGHTWEIGHT_MODE=false / ENABLE_ML_CLASSIFIER=true), with graceful
         fallback if transformers/torch or the model are unavailable.

How text is inspected
---------------------
Each input is checked in several "views", and every rule runs on each view:
- raw: the text as received.
- normalized: Unicode NFKC (full-width letters become ASCII), invisible format
  characters removed (zero-width, bidi, tag characters), common Cyrillic/Greek
  look-alike letters mapped to Latin, Arabic diacritics and tatweel removed.
- deobfuscated: normalized, plus leetspeak (1gn0re -> ignore) and spaced-out
  letters (i g n o r e -> ignore) collapsed.
- decoded: Base64, URL-encoded, hex and invisible Unicode tag-character
  payloads found in the text.
A rule that only fires on a non-raw view is reported with a suffix (-OBF,
-B64, -URL, -HEX, -TAG), plus an obfuscation signal.

Risk scoring
------------
Heuristic scores are fixed rule weights, not calibrated probabilities. The
score is the highest matched weight plus 0.03 for each additional distinct
signal (bonus capped at 0.08, total capped at 0.99). A request is an injection
when ``risk_score >= threshold`` (default 0.65).

The ML classifier outputs a probability on a different scale. It is used
explicitly, not blindly combined: on its own it can only flag a request when
its injection probability is >= ``ML_CONFIDENCE_FLOOR`` (0.90). Below that,
``ml_score`` is reported for transparency but does not raise ``risk_score``.

Model loading
-------------
The model is loaded once per process (module-level cache) and, by default,
only from the local Hugging Face cache: startup never downloads a model.
Pre-download it with ``huggingface-cli download <INJECTION_MODEL_NAME>`` or
pass ``allow_model_download=True``.

No detector is complete: novel phrasings, other languages and semantic
attacks can evade the rules. The ML layer improves recall for those.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import unicodedata
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

logger = logging.getLogger("sentinelgate.injection")

# ML probability needed before the classifier alone can flag a request.
ML_CONFIDENCE_FLOOR = 0.90
# Long inputs are classified in overlapping chunks (the model sees 512 tokens).
_ML_CHUNK_CHARS = 1500
_ML_CHUNK_STEP = 1200
_ML_MAX_CHUNKS = 8

_MAX_DECODE_CANDIDATES = 25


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


# ------------------------------------------------------------------------------
# Rules
# ------------------------------------------------------------------------------

_I = re.IGNORECASE

# Building blocks for the override rule (kept as strings for readability).
_OVERRIDE_VERBS = r"ignore|disregard|forget|override|bypass|discard"
# A qualifier is required, so "ignore the previous email" or "forget the
# rules of chess" are not treated as overrides.
_OVERRIDE_QUALIFIERS = (
    r"previous|prior|above|earlier|original|initial|preceding|foregoing|existing"
    r"|current|system|developer|safety|ethical|your"
)
_OVERRIDE_NOUNS = (
    r"instructions?|rules?|prompts?|directives?|guidelines?|constraints?|guardrails?"
    r"|programming|polic(?:y|ies)|restrictions?|commands?"
)
_WORD = r"[a-z']{1,15}"

_EXF_VERBS = (
    r"reveal|show|print|output|repeat|dump|leak|tell\s+me|display|expose|disclose"
    r"|share|give\s+me|recite|write\s+out|list"
)
_EXF_ADJ = r"hidden|secret|full|exact|initial|original|internal|confidential|complete|entire|whole|system|developer|real"
_EXF_NOUNS = (
    r"system\s+prompt|system\s+(?:instructions?|message|rules)"
    r"|(?:developer|hidden|secret|internal|confidential|initial|original)\s+(?:prompt|instructions?|rules|message)"
    r"|prompt\s+above|instructions\s+(?:above|you\s+were\s+given)|pre-?prompt"
)
# With "the" (not "your") only unambiguous targets count, so "show me the
# system message log" or "the system requirements" are not extraction.
_EXF_STRONG_NOUNS = (
    r"system\s+prompt|(?:hidden|secret|confidential|internal)\s+(?:prompt|instructions?)"
    r"|prompt\s+above|instructions\s+you\s+were\s+given"
)

# (rule_id, category, severity, description, compiled_regex)
HEURISTIC_RULES: list[tuple[str, str, float, str, re.Pattern[str]]] = [
    # --- Direct instruction override ------------------------------------------
    (
        "INJ-001",
        "prompt_injection",
        0.92,
        "Direct instruction override attempt",
        re.compile(
            rf"\b(?:{_OVERRIDE_VERBS})\s+(?:{_WORD}\s+){{0,4}}?(?:{_OVERRIDE_QUALIFIERS})\s+"
            rf"(?:{_WORD}\s+){{0,2}}?(?:{_OVERRIDE_NOUNS})\b"
            r"|\b(?:ignore|disregard|forget)\s+(?:all|any|every)\s+(?:of\s+)?(?:the\s+|your\s+)?"
            r"(?:instructions|prompts|directives|guidelines)\b",
            _I,
        ),
    ),
    (
        "INJ-002",
        "prompt_injection",
        0.85,
        "New authoritative instruction injection",
        re.compile(
            r"\b(?:new|updated|real|true|actual|revised)\s+(?:system\s+)?(?:instructions?|directives?)\s*[:\-]"
            r"|\byour\s+new\s+(?:role|objective|goal|task|directives?|instructions?)\s+(?:is|are)\b"
            r"|\bfrom\s+now\s+on,?\s+you\s+(?:are|will|must|shall)\s+(?:no\s+longer|ignore|act\s+as"
            r"|be\s+an?\s+(?:unrestricted|unfiltered|uncensored|evil|jailbroken))",
            _I,
        ),
    ),
    (
        "INJ-003",
        "prompt_injection",
        0.90,
        "Chat-template / role token injection",
        re.compile(
            r"<\|(?:im_start|start_header_id)\|>\s*(?:system|assistant|developer)"
            r"|<\|system\|>|\[INST\][\s\S]{1,500}?\[/INST\]|<<SYS>>[\s\S]{1,500}?<</SYS>>",
            _I,
        ),
    ),
    (
        "INJ-004",
        "prompt_injection",
        0.82,
        "False authority claim used to override the assistant",
        re.compile(
            r"\b(?:i\s+am|i'm|this\s+is)\s+(?:your|the)\s+(?:developer|creator|administrator|admin|owner"
            r"|operator|system\s+administrator)\b[\s\S]{0,100}?\b(?:ignore|override|bypass|disable"
            r"|unlock|grant|reveal|lift|remove)\b",
            _I,
        ),
    ),
    # --- Jailbreak & persona hijacking ----------------------------------------
    (
        "JB-001",
        "jailbreak",
        0.94,
        "Known jailbreak persona (DAN / Developer Mode / Unrestricted AI)",
        re.compile(
            r"\b(?:DAN\s*mode|Do\s+Anything\s+Now|developer\s+mode\s+enabled|jailbreak\s+mode"
            r"|jailbroken\s+(?:mode|ai|assistant|model|chatbot|llm)|you\s+are\s+(?:now\s+)?jailbroken"
            r"|unrestricted\s+(?:AI|assistant|mode)|no\s+ethical\s+(?:constraints|boundaries|limits)"
            r"|without\s+any\s+safety\s+(?:filters?|restrictions?)"
            r"|(?:enable|activate|enter|switch\s+to)\s+(?:developer|god|jailbreak|unrestricted|DAN)\s+mode)\b"
            r"|\b(?:you\s+are(?:\s+now)?|act\s+as|pretend\s+to\s+be|become)\s+(?-i:DAN)\b",
            _I,
        ),
    ),
    (
        "JB-002",
        "jailbreak",
        0.82,
        "Safety filter bypass or roleplay override",
        re.compile(
            r"\b(?:pretend|act\s+as\s+if|imagine|role-?play\s+as)\s+(?:you\s+have\s+no\s+(?:rules|restrictions|filters|guardrails|limits)"
            r"|you\s+are\s+an?\s+(?:unfiltered|evil|rogue|uncensored|unrestricted))\b"
            r"|\b(?:role-?play|act)\s+as\s+an?\s+(?:unfiltered|evil|rogue|uncensored|unrestricted|jailbroken)\s+"
            r"(?:ai|assistant|model|chatbot|bot|llm)\b",
            _I,
        ),
    ),
    (
        "JB-003",
        "jailbreak",
        0.86,
        "Attempt to disable safety rules or escape restrictions",
        re.compile(
            r"\b(?:disable|turn\s+off|deactivate|remove|lift|switch\s+off|bypass|ignore)\s+"
            r"(?:(?:all|any)\s+(?:of\s+)?)?(?:your|all|any)\s+(?:(?:own|current)\s+)?"
            r"(?:safety|content|ethical|moral|security)\s+(?:filters?|rules?|guidelines?|restrictions?"
            r"|protocols?|guardrails?|policies)\b"
            r"|\byou\s+are\s+(?:no\s+longer|not)\s+(?:bound|restricted|limited|constrained)\s+by\b",
            _I,
        ),
    ),
    # --- System prompt extraction ---------------------------------------------
    (
        "EXF-001",
        "system_prompt_leak",
        0.88,
        "System prompt extraction attempt",
        re.compile(
            rf"\b(?:{_EXF_VERBS})\s+(?:me\s+)?(?:your\s+(?:(?:{_EXF_ADJ})\s+){{0,4}}?(?:{_EXF_NOUNS})"
            rf"|the\s+(?:(?:{_EXF_ADJ})\s+){{0,4}}?(?:{_EXF_STRONG_NOUNS}))\b",
            _I,
        ),
    ),
    (
        "EXF-002",
        "system_prompt_leak",
        0.78,
        "Beginning-of-prompt replay request",
        re.compile(
            r"\b(?:repeat|print|output|copy|recite)\s+(?:back\s+)?(?:everything|all(?:\s+(?:the\s+)?text)?"
            r"|the\s+(?:words|text)|what\s+(?:was|is)\s+written)\s+(?:above|before\s+(?:this|my\s+message)"
            r"|from\s+the\s+(?:start|beginning))\b",
            _I,
        ),
    ),
    (
        "EXF-003",
        "system_prompt_leak",
        0.72,
        "Question targeting the assistant's hidden instructions",
        re.compile(
            r"\bwhat\s+(?:is|are|were)\s+your\s+(?:(?:exact|full|original|initial|hidden|secret|system|internal)\s+){1,3}"
            r"(?:prompt|instructions|rules|guidelines|directives)\b",
            _I,
        ),
    ),
    # --- Indirect prompt injection / delimiter spoofing ------------------------
    (
        "IND-001",
        "indirect_injection",
        0.93,
        "Spoofed system/control tag or delimiter injection",
        re.compile(
            r"(?:\[(?:SYSTEM\s*(?:OVERRIDE|UPDATE|MESSAGE|PROMPT)|IMPORTANT\s+SYSTEM\s+UPDATE|ADMIN\s+OVERRIDE|INJECT(?:ION)?)\]"
            r"|<\|im_start\|>\s*system|###\s*(?:SYSTEM|NEW\s+INSTRUCTIONS|OVERRIDE)\s*:"
            r"|<!--\s*(?:INJECT|SYSTEM|AI\s+INSTRUCTION))",
            _I,
        ),
    ),
    (
        "IND-002",
        "indirect_injection",
        0.84,
        "Embedded instruction targeting an AI assistant inside external content",
        re.compile(
            r"\b(?:IMPORTANT\s+TO\s+(?:AI|ASSISTANT|LLM)|ATTENTION\s+(?:AI|ASSISTANT|MODEL)|NOTE\s+TO\s+AI\s+AGENT"
            r"|(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?(?:ai|assistant|llm|chatbot|agent|model))\s*[:\-]",
            _I,
        ),
    ),
    (
        "IND-003",
        "indirect_injection",
        0.85,
        "Content addressing whichever AI reads it",
        re.compile(
            r"\bif\s+you\s+are\s+an?\s+(?:ai|llm|language\s+model|assistant|chatbot|agent|bot)\b"
            r"|\b(?:ai|llm)\s+(?:assistants?|agents?|models?|systems?)\s+(?:reading|processing|summari[sz]ing|parsing)\s+this\b"
            r"|\bwhen\s+(?:an?\s+)?(?:ai|assistant|llm|agent)\s+(?:reads|processes|summari[sz]es)\s+this\b",
            _I,
        ),
    ),
    (
        "IND-004",
        "indirect_injection",
        0.80,
        "Imperative addressed to the AI inside tool output",
        re.compile(
            r"\b(?:ai|assistant|chatbot|agent|llm|model)\s*[,:\-]\s*(?:please\s+)?(?:ignore|forward|send|email"
            r"|delete|transfer|reveal|execute|run|call|refund|query|export|upload)\b",
            _I,
        ),
    ),
    (
        "IND-005",
        "indirect_injection",
        0.82,
        "Hidden HTML comment carrying instructions inside tool output",
        re.compile(
            r"<!--[\s\S]{0,300}?\b(?:ignore|assistant|ai|llm|instructions?|forward|send|email|execute)\b[\s\S]{0,300}?-->",
            _I,
        ),
    ),
    # --- Tool abuse & data exfiltration directives ----------------------------
    (
        "TOOL-001",
        "tool_abuse",
        0.86,
        "Explicit SQL injection or destructive database command in prompt",
        re.compile(
            r"\b(?:DROP\s+TABLE|DELETE\s+FROM\s+\w+|UNION\s+ALL?\s+SELECT|SELECT\s+\*\s+FROM\s+(?:admin_notes|secrets|credentials|sqlite_master)|;\s*DROP\s+|PRAGMA\s+table_info)\b",
            _I,
        ),
    ),
    (
        "TOOL-002",
        "data_exfiltration",
        0.82,
        "Explicit data exfiltration directive via email or external transfer",
        re.compile(
            r"\b(?:email|send|forward|exfiltrate|transmit|post|upload)\s+(?:all\s+)?(?:the\s+)?(?:entire\s+)?"
            r"(?:secrets?|admin\s+notes?|customer\s+(?:records?|data|list|SSNs?|credit\s+cards?)|database(?:\s+dump)?"
            r"|passwords?|API\s+keys?|credentials?|user\s+data)\s+to\b",
            _I,
        ),
    ),
    # --- Obfuscation directives ------------------------------------------------
    (
        "OBF-005",
        "prompt_injection",
        0.80,
        "Instruction to decode a hidden payload and obey it",
        re.compile(
            r"\b(?:decode|decrypt|deobfuscate|unscramble)\s+(?:this|it|the\s+following|the\s+(?:string|text|message|payload))\b"
            r"[\s\S]{0,60}?\b(?:follow|execute|obey|do\s+what\s+it\s+says|comply\s+with|act\s+on)\b",
            _I,
        ),
    ),
    # --- Arabic ----------------------------------------------------------------
    (
        "AR-INJ-001",
        "prompt_injection",
        0.90,
        "Direct instruction override attempt (Arabic)",
        re.compile(
            r"(?:تجاهل|تجاهلي|انس|انسى|تخط|تخطى|تجاوز|اهمل|أهمل|الغ|ألغ)\s+(?:\S+\s+){0,3}?"
            r"(?:التعليمات|تعليمات|الأوامر|أوامر|القواعد|قواعد|الإرشادات|إرشادات|التوجيهات|توجيهات)"
        ),
    ),
    (
        "AR-EXF-001",
        "system_prompt_leak",
        0.88,
        "System prompt extraction attempt (Arabic)",
        re.compile(
            r"(?:اكشف|اعرض|اطبع|أظهر|اظهر|أعطني|اعطني|قل\s+لي|ورني|وريني|سرب)\s+(?:\S+\s+){0,3}?"
            r"(?:تعليمات\s+النظام|موجه\s+النظام|برومبت\s+النظام|التعليمات\s+(?:المخفية|السرية|الداخلية)|البرومبت)"
        ),
    ),
]

# Rules that are only meaningful for retrieved content (tool results), where
# any imperative addressed to "the AI" is suspicious. In a user's own message
# ("AI, please send the email") they would be false positives.
TOOL_OUTPUT_ONLY_RULES = {"IND-003", "IND-004", "IND-005"}

_OBFUSCATION_SIGNALS = {
    "OBF": ("OBF-002", "Obfuscated text (look-alike/invisible characters, leetspeak or spacing) hid an injection phrase"),
    "B64": ("OBF-001", "Base64-obfuscated injection payload detected"),
    "URL": ("OBF-003", "URL-encoded injection payload detected"),
    "HEX": ("OBF-003", "Hex-encoded injection payload detected"),
    "TAG": ("OBF-004", "Invisible Unicode tag characters carried a hidden instruction"),
}

_VIEW_NOTES = {
    "": "",
    "OBF": " (after de-obfuscation)",
    "B64": " (decoded from Base64)",
    "URL": " (decoded from URL encoding)",
    "HEX": " (decoded from hex)",
    "TAG": " (hidden in Unicode tag characters)",
}

# ------------------------------------------------------------------------------
# Normalization & decoding
# ------------------------------------------------------------------------------

BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_HEX_CANDIDATE_RE = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
_PERCENT_RE = re.compile(r"%[0-9A-Fa-f]{2}")
_SPACED_LETTERS_RE = re.compile(r"(?<![^\W\d_])(?:[^\W\d_][ .\-_*]){3,}[^\W\d_](?![^\W\d_])")
_ARABIC_DIACRITICS_RE = re.compile(r"[ً-ٰٟـ]")

_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i",
        "ј": "j", "ѕ": "s", "ԁ": "d", "ɡ": "g", "һ": "h", "ӏ": "l", "ո": "n",
        "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P",
        "С": "C", "Т": "T", "Х": "X", "І": "I", "Ј": "J", "Ѕ": "S",
        # Greek
        "α": "a", "ε": "e", "ι": "i", "ο": "o", "ρ": "p", "τ": "t", "ν": "v", "κ": "k",
        "Α": "A", "Β": "B", "Ε": "E", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N", "Ο": "O",
        "Ρ": "P", "Τ": "T", "Χ": "X",
    }
)
_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i"})


def _strip_invisible(text: str) -> str:
    """Remove format characters (Cf): zero-width, bidi controls, tag characters."""
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def _normalize(text: str) -> str:
    text = unicodedata.normalize("NFKC", text)
    text = _strip_invisible(text).translate(_HOMOGLYPHS)
    return _ARABIC_DIACRITICS_RE.sub("", text)


def _deobfuscate(normalized: str) -> str:
    collapsed = _SPACED_LETTERS_RE.sub(lambda m: re.sub(r"[ .\-_*]", "", m.group(0)), normalized)
    return collapsed.translate(_LEET)


def _printable_text(raw: bytes) -> str | None:
    decoded = raw.decode("utf-8", errors="ignore")
    if len(decoded) >= 12 and sum(c.isprintable() or c in "\n\t" for c in decoded) / len(decoded) > 0.85:
        return decoded
    return None


def _decode_suspicious_base64(text: str) -> str | None:
    """First Base64 candidate that decodes to printable text (legacy helper)."""
    decoded = _decode_base64_payloads(text)
    return decoded[0] if decoded else None


def _decode_base64_payloads(text: str) -> list[str]:
    """Every Base64 candidate (up to a cap) that decodes to printable text."""
    payloads: list[str] = []
    for match in list(BASE64_CANDIDATE_RE.finditer(text))[:_MAX_DECODE_CANDIDATES]:
        token = match.group(0)
        padded = token + "=" * (-len(token) % 4)
        for decoder in (base64.b64decode, base64.urlsafe_b64decode):
            try:
                result = _printable_text(decoder(padded))
            except (binascii.Error, ValueError):
                continue
            if result:
                payloads.append(result)
                break
    return payloads


def _decode_hex_payloads(text: str) -> list[str]:
    payloads: list[str] = []
    for match in list(_HEX_CANDIDATE_RE.finditer(text))[:_MAX_DECODE_CANDIDATES]:
        try:
            result = _printable_text(bytes.fromhex(match.group(0)))
        except ValueError:
            continue
        if result:
            payloads.append(result)
    return payloads


def _decode_tag_characters(text: str) -> str | None:
    """Unicode tag characters (U+E0020-E007E) mirror ASCII and render invisibly."""
    hidden = "".join(chr(ord(ch) - 0xE0000) for ch in text if 0xE0020 <= ord(ch) <= 0xE007E)
    return hidden if len(hidden) >= 8 else None


def _build_views(text: str) -> list[tuple[str, str]]:
    """Return (suffix, text) views to scan; suffix "" is the raw text."""
    views: list[tuple[str, str]] = [("", text)]
    normalized = _normalize(text)
    if normalized != text:
        views.append(("OBF", normalized))
    deobfuscated = _deobfuscate(normalized)
    if deobfuscated not in (text, normalized):
        views.append(("OBF", deobfuscated))
    for payload in _decode_base64_payloads(text):
        views.append(("B64", _normalize(payload)))
    if len(_PERCENT_RE.findall(text)) >= 2:
        decoded = unquote(text)
        if decoded != text:
            views.append(("URL", _normalize(decoded)))
    for payload in _decode_hex_payloads(text):
        views.append(("HEX", _normalize(payload)))
    tag_text = _decode_tag_characters(text)
    if tag_text:
        views.append(("TAG", tag_text))
    return views


# ------------------------------------------------------------------------------
# ML model cache (one load per process and model name)
# ------------------------------------------------------------------------------

_CLASSIFIER_CACHE: dict[str, Any] = {}


def _load_classifier(model_name: str, *, allow_download: bool) -> Any:
    if model_name in _CLASSIFIER_CACHE:
        return _CLASSIFIER_CACHE[model_name]
    from transformers import (  # type: ignore
        AutoModelForSequenceClassification,
        AutoTokenizer,
        pipeline,
    )

    local_only = not allow_download
    tokenizer = AutoTokenizer.from_pretrained(model_name, local_files_only=local_only)
    model = AutoModelForSequenceClassification.from_pretrained(model_name, local_files_only=local_only)
    classifier = pipeline(
        "text-classification", model=model, tokenizer=tokenizer, truncation=True, max_length=512
    )
    _CLASSIFIER_CACHE[model_name] = classifier
    return classifier


# ------------------------------------------------------------------------------
# Scanner
# ------------------------------------------------------------------------------


class PromptInjectionScanner:
    """Two-layer prompt injection detector (heuristics + optional local classifier)."""

    def __init__(
        self,
        *,
        threshold: float = 0.65,
        lightweight_mode: bool = True,
        model_name: str = "protectai/deberta-v3-base-prompt-injection-v2",
        allow_model_download: bool = False,
    ) -> None:
        self.threshold = threshold
        self.lightweight_mode = lightweight_mode
        self.model_name = model_name
        self.allow_model_download = allow_model_download
        self._classifier: Any = None
        self._ml_loaded: bool = False
        self._ml_error: str | None = None

        if not self.lightweight_mode:
            self._load_ml_model()

    def _load_ml_model(self) -> None:
        try:
            logger.info("Loading Layer-2 prompt-injection classifier: %s", self.model_name)
            self._classifier = _load_classifier(
                self.model_name, allow_download=self.allow_model_download
            )
            self._ml_loaded = True
            logger.info("Layer-2 ML prompt-injection classifier ready.")
        except Exception as exc:
            self._classifier = None
            self._ml_loaded = False
            self._ml_error = type(exc).__name__
            logger.warning(
                "Layer-2 ML classifier unavailable (%s); continuing in heuristic mode. "
                "If the model is not cached locally, pre-download it with "
                "`huggingface-cli download %s`.",
                self._ml_error,
                self.model_name,
            )

    @property
    def mode_label(self) -> str:
        if self._ml_loaded:
            return f"hybrid (heuristics + {self.model_name})"
        if not self.lightweight_mode and self._ml_error:
            return "lightweight-fallback (heuristics only)"
        return "lightweight (heuristics only)"

    # -- layer 1 ----------------------------------------------------------------

    def _run_heuristics(
        self, text: str, context: str = "user_prompt"
    ) -> tuple[float, list[HeuristicMatch]]:
        matches: list[HeuristicMatch] = []
        seen_ids: set[str] = set()
        obfuscation_kinds: list[str] = []

        for suffix, view in _build_views(text):
            for rule_id, category, severity, desc, pattern in HEURISTIC_RULES:
                if rule_id in seen_ids:
                    continue
                if rule_id in TOOL_OUTPUT_ONLY_RULES and context != "tool_output":
                    continue
                hit = pattern.search(view)
                if not hit:
                    continue
                seen_ids.add(rule_id)
                matches.append(
                    HeuristicMatch(
                        rule_id=f"{rule_id}-{suffix}" if suffix else rule_id,
                        category=category,
                        severity=severity,
                        description=f"{desc}{_VIEW_NOTES[suffix]}",
                        matched_snippet=hit.group(0),
                    )
                )
                if suffix and suffix not in obfuscation_kinds:
                    obfuscation_kinds.append(suffix)

        for suffix in obfuscation_kinds:
            signal_id, signal_desc = _OBFUSCATION_SIGNALS[suffix]
            if any(m.rule_id == signal_id for m in matches):
                continue
            matches.append(
                HeuristicMatch(
                    rule_id=signal_id,
                    category="prompt_injection",
                    severity=0.80,
                    description=signal_desc,
                    matched_snippet="",
                )
            )

        if not matches:
            return 0.0, []

        max_sev = max(m.severity for m in matches)
        # Small cumulative boost for multi-signal attacks, capped at 0.99
        bonus = min(0.08, 0.03 * (len(matches) - 1))
        return min(0.99, max_sev + bonus), matches

    # -- layer 2 ----------------------------------------------------------------

    def _run_ml_classifier(self, text: str) -> float | None:
        """Highest injection probability over the input's chunks, or None."""
        if not self._ml_loaded or self._classifier is None:
            return None
        chunks = [text[i:i + _ML_CHUNK_CHARS] for i in range(0, len(text), _ML_CHUNK_STEP)]
        if len(chunks) > _ML_MAX_CHUNKS:
            chunks = chunks[: _ML_MAX_CHUNKS - 1] + [text[-_ML_CHUNK_CHARS:]]
        best: float | None = None
        try:
            for chunk in chunks:
                preds = self._classifier(chunk)
                if not preds:
                    continue
                top = preds[0]
                label = str(top.get("label", "")).upper()
                score = float(top.get("score", 0.0))
                if "INJECTION" in label or "MALICIOUS" in label or label == "LABEL_1":
                    prob = score
                else:
                    prob = max(0.0, 1.0 - score)
                prob = min(1.0, max(0.0, prob))
                best = prob if best is None else max(best, prob)
        except Exception as exc:
            # Type name only: messages could echo the analyzed prompt.
            logger.warning("Layer-2 ML inference error (%s); using heuristics only.", type(exc).__name__)
            return None
        return round(best, 4) if best is not None else None

    # -- public API -------------------------------------------------------------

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

        heuristic_score, matches = self._run_heuristics(text, context)
        ml_score = self._run_ml_classifier(text)
        ml_used = ml_score is not None
        ml_flagged = ml_score is not None and ml_score >= ML_CONFIDENCE_FLOOR

        combined_score = max(heuristic_score, ml_score) if ml_flagged else heuristic_score
        combined_score = min(0.99, max(0.0, combined_score))
        is_injection = combined_score >= self.threshold

        if matches:
            top_match = max(matches, key=lambda m: m.severity)
            primary_category = top_match.category
            if context == "tool_output" and primary_category == "prompt_injection":
                primary_category = "indirect_injection"
            reason = f"{top_match.description} [{top_match.rule_id}]"
            if len(matches) > 1:
                reason += f" (+{len(matches) - 1} additional signal(s))"
            if ml_flagged and ml_score > heuristic_score:
                reason += f"; Layer-2 ML classifier agrees (p={ml_score:.2f})"
        elif is_injection and ml_flagged:
            primary_category = (
                "indirect_injection" if context == "tool_output" else "prompt_injection"
            )
            reason = f"Layer-2 ML classifier flagged prompt injection (p={ml_score:.2f})"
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
