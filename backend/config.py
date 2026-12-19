"""Configuration management for SentinelGate: Agentic AI & LLM Firewall.

Sources, highest priority first: process environment, project ``.env`` file,
built-in defaults. Invalid values are rejected at startup with a
``ValidationError`` instead of silently falling back to defaults. Errors never
echo input values, and API keys are ``SecretStr`` (masked in repr/str/dumps).

Provider selection and missing credentials:
- ``LLM_PROVIDER=auto`` (default): Gemini if ``GEMINI_API_KEY`` is set, else
  OpenAI if ``OPENAI_API_KEY`` is set, else the built-in mock LLM.
- ``LLM_PROVIDER=gemini|openai`` without that provider's key: startup error
  (previously a silent fallback to the mock LLM).
- ``LLM_PROVIDER=mock``: never calls an upstream API.
- A per-request ``provider`` override whose key is missing still falls back to
  the mock LLM at request time (forwarder behaviour, unchanged).
A key containing only whitespace counts as missing.

Legacy variable names remain supported:
- ``INJECTION_RISK_THRESHOLD``: alternative ``INJECTION_THRESHOLD``. If both
  are set they must be equal.
- ``LIGHTWEIGHT_MODE``: inverse alternative ``ENABLE_ML_CLASSIFIER``
  (``ENABLE_ML_CLASSIFIER=true`` == ``LIGHTWEIGHT_MODE=false``). If both are
  set they must agree.

``ENABLE_PII_REDACTION`` is scoped to incoming-request redaction only and is
not enforced yet. Output-scanner, tool-policy and email-body PII checks never
read it. ``PRESIDIO_ENABLED`` only selects the optional Presidio engine; regex
redaction always runs.
"""

from __future__ import annotations

import logging
import re
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

logger = logging.getLogger("sentinelgate.config")

PROJECT_ROOT = Path(__file__).resolve().parent.parent

LLMProvider = Literal["auto", "gemini", "openai", "mock"]
VALID_PROVIDERS: tuple[str, ...] = ("auto", "gemini", "openai", "mock")
UnitInterval = Annotated[float, Field(ge=0.0, le=1.0)]

_HTTP_URL_RE = re.compile(r"^https?://[^/\s]+", re.IGNORECASE)


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
        # Never echo raw input values (which may include API keys) in errors.
        hide_input_in_errors=True,
    )

    # App metadata
    app_name: str = "SentinelGate: Agentic AI & LLM Firewall"
    app_version: str = "1.0.0"

    # --------------------------------------------------------------------------
    # LLM provider
    # --------------------------------------------------------------------------
    # "auto" picks Gemini, then OpenAI, then the built-in mock, based on which
    # keys are set. An explicit "gemini"/"openai" requires that provider's key.
    llm_provider: LLMProvider = Field(default="auto", alias="LLM_PROVIDER")

    gemini_api_key: SecretStr = Field(default=SecretStr(""), alias="GEMINI_API_KEY")
    gemini_model: str = Field(default="gemini-3.5-flash-lite", alias="GEMINI_MODEL")
    gemini_base_url: str = Field(
        default="https://generativelanguage.googleapis.com/v1beta",
        alias="GEMINI_BASE_URL",
    )

    openai_api_key: SecretStr = Field(default=SecretStr(""), alias="OPENAI_API_KEY")
    openai_base_url: str = Field(
        default="https://api.openai.com/v1", alias="OPENAI_BASE_URL"
    )
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")

    # Upstream HTTP behaviour
    llm_timeout: float = Field(default=45.0, gt=0.0, le=300.0, alias="LLM_TIMEOUT")
    # Extra attempts the forwarder makes for transient upstream failures.
    max_retries: int = Field(default=2, ge=0, le=10, alias="MAX_RETRIES")

    # --------------------------------------------------------------------------
    # Prompt injection scanner
    # --------------------------------------------------------------------------
    # Legacy name; kept as the attribute read by main.py.
    injection_risk_threshold: UnitInterval = Field(
        default=0.65, alias="INJECTION_RISK_THRESHOLD"
    )
    # New name; when set it overrides the legacy value (they must not conflict).
    injection_threshold: UnitInterval | None = Field(
        default=None, alias="INJECTION_THRESHOLD"
    )

    # Legacy flag (True = heuristics only); kept as the attribute read by main.py.
    lightweight_mode: bool = Field(default=True, alias="LIGHTWEIGHT_MODE")
    # New flag; always resolved to a bool equal to ``not lightweight_mode``.
    enable_ml_classifier: bool | None = Field(default=None, alias="ENABLE_ML_CLASSIFIER")
    injection_model_name: str = Field(
        default="protectai/deberta-v3-base-prompt-injection-v2",
        alias="INJECTION_MODEL_NAME",
    )

    # --------------------------------------------------------------------------
    # PII redaction
    # --------------------------------------------------------------------------
    # Master switch for ingress (prompt) redaction. Defined only: the request
    # pipeline in main.py does not read it yet.
    enable_pii_redaction: bool = Field(default=True, alias="ENABLE_PII_REDACTION")
    # Selects the Presidio NER engine in addition to regex.
    presidio_enabled: bool = Field(default=True, alias="PRESIDIO_ENABLED")

    # --------------------------------------------------------------------------
    # Storage, policy, network
    # --------------------------------------------------------------------------
    # SQLite by default; PostgreSQL drop-in via postgresql+asyncpg://
    database_url: str = Field(
        default=f"sqlite+aiosqlite:///{PROJECT_ROOT / 'sentinelgate_audit.db'}",
        alias="DATABASE_URL",
    )
    policy_file: str = Field(
        default=str(PROJECT_ROOT / "backend" / "policy" / "policies.yaml"),
        alias="POLICY_FILE",
    )
    firewall_host: str = Field(default="127.0.0.1", alias="FIREWALL_HOST")
    firewall_port: int = Field(default=8000, ge=1, le=65535, alias="FIREWALL_PORT")
    cors_origins: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173,http://localhost:3000,http://127.0.0.1:8001",
        alias="CORS_ORIGINS",
    )

    # Output Scanner canary token to catch system prompt exfiltration
    system_prompt_canary: str = Field(
        default="SG-CANARY-9F4A2B", alias="SYSTEM_PROMPT_CANARY"
    )

    # Sliding-Window Rate Limiting & Auto-Ban Engine
    rate_limit_requests_per_minute: int = Field(
        default=30, alias="RATE_LIMIT_REQUESTS_PER_MINUTE"
    )
    rate_limit_window_seconds: int = Field(
        default=60, alias="RATE_LIMIT_WINDOW_SECONDS"
    )
    risk_window_seconds: int = Field(default=300, alias="RISK_WINDOW_SECONDS")
    auto_ban_cumulative_risk: float = Field(
        default=2.4, alias="AUTO_BAN_CUMULATIVE_RISK"
    )
    auto_ban_max_violations: int = Field(
        default=3, alias="AUTO_BAN_MAX_VIOLATIONS"
    )
    auto_ban_duration_seconds: int = Field(
        default=900, alias="AUTO_BAN_DURATION_SECONDS"
    )

    # Real-Time Threat Alerting (WebSockets + Optional Slack / Discord Webhooks)
    alert_min_risk_score: float = Field(
        default=0.75, alias="ALERT_MIN_RISK_SCORE"
    )
    slack_webhook_url: str = Field(default="", alias="SLACK_WEBHOOK_URL")
    discord_webhook_url: str = Field(default="", alias="DISCORD_WEBHOOK_URL")

    # --------------------------------------------------------------------------
    # Field validators
    # --------------------------------------------------------------------------

    @field_validator("llm_provider", mode="before")
    @classmethod
    def _normalize_provider(cls, value: Any) -> Any:
        if isinstance(value, str):
            normalized = value.strip().lower()
            if normalized not in VALID_PROVIDERS:
                raise ValueError(
                    f"LLM_PROVIDER must be one of {', '.join(VALID_PROVIDERS)} "
                    f"(got {value!r})"
                )
            return normalized
        return value

    @field_validator("gemini_api_key", "openai_api_key", mode="before")
    @classmethod
    def _strip_api_key(cls, value: Any) -> Any:
        # Whitespace-only keys become "" so they count as unset.
        if isinstance(value, SecretStr):
            value = value.get_secret_value()
        if isinstance(value, str):
            return value.strip()
        return value

    @field_validator("gemini_base_url", "openai_base_url", mode="before")
    @classmethod
    def _validate_base_url(cls, value: Any, info: Any) -> Any:
        env_name = cls.model_fields[info.field_name].alias or info.field_name
        if not isinstance(value, str):
            raise ValueError(f"{env_name} must be a string URL")
        cleaned = value.strip().rstrip("/")
        if not _HTTP_URL_RE.match(cleaned):
            raise ValueError(
                f"{env_name} must be an http:// or https:// URL with a host"
            )
        return cleaned

    # --------------------------------------------------------------------------
    # Cross-field validation
    # --------------------------------------------------------------------------

    @model_validator(mode="after")
    def _resolve_and_check(self) -> "Settings":
        fields_set = self.model_fields_set

        # Threshold: new name wins; contradicting legacy value is an error.
        if self.injection_threshold is not None:
            if (
                "injection_risk_threshold" in fields_set
                and self.injection_risk_threshold != self.injection_threshold
            ):
                raise ValueError(
                    "INJECTION_THRESHOLD and INJECTION_RISK_THRESHOLD are both set "
                    "with different values; set only one"
                )
            self.injection_risk_threshold = self.injection_threshold
        self.injection_threshold = self.injection_risk_threshold

        # ML classifier: ENABLE_ML_CLASSIFIER is the inverse of LIGHTWEIGHT_MODE.
        if self.enable_ml_classifier is not None:
            if (
                "lightweight_mode" in fields_set
                and self.lightweight_mode == self.enable_ml_classifier
            ):
                raise ValueError(
                    "ENABLE_ML_CLASSIFIER contradicts LIGHTWEIGHT_MODE "
                    "(LIGHTWEIGHT_MODE=true means the ML classifier is off); set only one"
                )
            self.lightweight_mode = not self.enable_ml_classifier
        self.enable_ml_classifier = not self.lightweight_mode

        # An explicitly requested provider must have its key.
        if self.llm_provider == "gemini" and not self.gemini_api_key:
            raise ValueError("LLM_PROVIDER=gemini requires GEMINI_API_KEY to be set")
        if self.llm_provider == "openai" and not self.openai_api_key:
            raise ValueError("LLM_PROVIDER=openai requires OPENAI_API_KEY to be set")

        if not self.enable_pii_redaction:
            logger.warning(
                "ENABLE_PII_REDACTION=false is set but is not enforced yet; "
                "prompt PII redaction is still active."
            )
        return self

    # --------------------------------------------------------------------------
    # Derived values
    # --------------------------------------------------------------------------

    @property
    def resolved_provider(self) -> str:
        """Effective LLM provider: the explicit choice, or auto-detected from keys."""
        if self.llm_provider != "auto":
            return self.llm_provider
        if self.gemini_api_key:
            return "gemini"
        if self.openai_api_key:
            return "openai"
        return "mock"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def resolved_policy_path(self) -> Path:
        path = Path(self.policy_file)
        if not path.is_absolute():
            path = PROJECT_ROOT / path
        return path


@lru_cache
def get_settings() -> Settings:
    return Settings()


def reset_settings_cache() -> None:
    get_settings.cache_clear()
