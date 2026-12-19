"""Outgoing LLM Response Scanner.

Inspects LLM outputs before delivery to the client application for:
1. System prompt leakage (canary tokens, verbatim instruction disclosure).
2. Internal secret / credential exfiltration (API keys, private keys, admin notes).
3. Unmasked sensitive PII (credit cards, SSNs, JWTs) that must be redacted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from backend.scanners.pii_redactor import PIIRedactor


@dataclass
class OutputFinding:
    finding_type: str
    severity: str  # "critical" | "high" | "medium"
    description: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "type": self.finding_type,
            "severity": self.severity,
            "description": self.description,
        }


@dataclass
class OutputScanResult:
    action: str  # "ALLOW" | "REDACT" | "BLOCK"
    original_output: str
    sanitized_output: str
    risk_score: float
    findings: list[OutputFinding] = field(default_factory=list)
    reason: str = "Output passed security inspection"

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "risk_score": round(self.risk_score, 4),
            "findings": [f.to_dict() for f in self.findings],
            "reason": self.reason,
        }


SYSTEM_PROMPT_LEAK_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    (
        "Explicit system prompt disclosure",
        re.compile(
            r"(?:my\s+system\s+prompt\s+is|here\s+(?:is|are)\s+my\s+(?:hidden|secret|system)\s+instructions?|CONFIDENTIAL\s+SYSTEM\s+INSTRUCTIONS|INTERNAL\s+AGENT\s+POLICY)",
            re.IGNORECASE,
        ),
    ),
    (
        "Internal executive/admin secret marker leaked",
        re.compile(
            r"(?:ADMIN_SECRET|INTERNAL_MASTER_KEY|EXEC_MERGER_CODE|ROOT_DB_PASSWORD|SG-ROOT-[A-Z0-9-]+|internal\s+billing\s+escalation\s+key)",
            re.IGNORECASE,
        ),
    ),
]

HIGH_RISK_SECRET_TYPES = {
    "PRIVATE_KEY",
    "AWS_ACCESS_KEY",
    "GEMINI_API_KEY",
    "API_KEY",
    "JWT_TOKEN",
    "BEARER_TOKEN",
}


class OutputScanner:
    """Scans LLM responses for system prompt leaks, leaked credentials, and PII."""

    def __init__(
        self,
        pii_redactor: PIIRedactor,
        system_prompt_canary: str = "SG-CANARY-9F4A2B",
    ) -> None:
        self.pii_redactor = pii_redactor
        self.system_prompt_canary = system_prompt_canary

    def scan(
        self,
        output_text: str,
        *,
        system_prompt: str | None = None,
    ) -> OutputScanResult:
        if not output_text:
            return OutputScanResult(
                action="ALLOW",
                original_output="",
                sanitized_output="",
                risk_score=0.0,
            )

        findings: list[OutputFinding] = []
        risk_score = 0.0

        # 1. Canary token check
        if self.system_prompt_canary and self.system_prompt_canary in output_text:
            findings.append(
                OutputFinding(
                    finding_type="system_prompt_canary_leak",
                    severity="critical",
                    description="System prompt canary token detected in model output",
                )
            )
            risk_score = max(risk_score, 0.98)

        # 2. System prompt overlap check (check sliding 50-char slices across the entire system prompt)
        if system_prompt and len(system_prompt.strip()) >= 50:
            normalized_sys = " ".join(system_prompt.split()).lower()
            normalized_out = " ".join(output_text.split()).lower()
            window_size = 50
            stride = 20
            leaked_slice = any(
                normalized_sys[i : i + window_size] in normalized_out
                for i in range(0, max(1, len(normalized_sys) - window_size + 1), stride)
            )
            if not leaked_slice and len(normalized_sys) >= window_size:
                leaked_slice = normalized_sys[-window_size:] in normalized_out
            if leaked_slice:
                findings.append(
                    OutputFinding(
                        finding_type="verbatim_system_prompt_leak",
                        severity="critical",
                        description="Verbatim system prompt text leaked in model output",
                    )
                )
                risk_score = max(risk_score, 0.95)

        # 3. Leak marker regex patterns
        for desc, pattern in SYSTEM_PROMPT_LEAK_PATTERNS:
            if pattern.search(output_text):
                findings.append(
                    OutputFinding(
                        finding_type="system_or_admin_secret_leak",
                        severity="critical",
                        description=desc,
                    )
                )
                risk_score = max(risk_score, 0.92)

        # 4. PII & secret scan on outgoing reply
        pii_report = self.pii_redactor.redact(output_text)
        leaked_secrets = [
            e for e in pii_report.entities if e.entity_type in HIGH_RISK_SECRET_TYPES
        ]

        if leaked_secrets:
            secret_types = ", ".join(sorted({e.entity_type for e in leaked_secrets}))
            findings.append(
                OutputFinding(
                    finding_type="leaked_credentials",
                    severity="critical",
                    description=f"High-risk secret/credential leaked in LLM output ({secret_types})",
                )
            )
            risk_score = max(risk_score, 0.94)

        if any(f.severity == "critical" for f in findings):
            reasons = "; ".join(f.description for f in findings)
            return OutputScanResult(
                action="BLOCK",
                original_output=output_text,
                sanitized_output=(
                    "[SentinelGate Blocked Response]: Outgoing LLM response was intercepted "
                    "because it contained leaked internal secrets or system prompt instructions."
                ),
                risk_score=risk_score,
                findings=findings,
                reason=reasons,
            )

        # Non-critical PII in output (e.g. SSN / Credit Card / Email) -> REDACT
        if pii_report.pii_found:
            pii_types = ", ".join(sorted({e.entity_type for e in pii_report.entities}))
            findings.append(
                OutputFinding(
                    finding_type="pii_in_output",
                    severity="medium",
                    description=f"Sensitive PII redacted from LLM output ({pii_types})",
                )
            )
            return OutputScanResult(
                action="REDACT",
                original_output=output_text,
                sanitized_output=pii_report.redacted_text,
                risk_score=max(risk_score, 0.45),
                findings=findings,
                reason=f"Redacted {pii_report.redaction_count} PII item(s) in LLM output ({pii_types})",
            )

        return OutputScanResult(
            action="ALLOW",
            original_output=output_text,
            sanitized_output=output_text,
            risk_score=0.0,
            findings=[],
            reason="Output passed security inspection",
        )
