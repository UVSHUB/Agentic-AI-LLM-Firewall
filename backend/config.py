"""Configuration management for SentinelGate: Agentic AI & LLM Firewall."""

from __future__ import annotations

import os
from pathlib import Path
from functools import lru_cache
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

PROJECT_ROOT = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables and optional .env file."""

    model_config = SettingsConfigDict(
        env_file=str(PROJECT_ROOT / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    # App metadata
    app_name: str = "SentinelGate: Agentic AI & LLM Firewall"
    app_version: str = "1.0.0"

    # LLM Provider configuration: "auto", "gemini", "openai", or "mock"
    llm_provider: str = Field(default="auto", alias="LLM_PROVIDER")

    # Gemini API configuration
    gemini_api_key: str = Field(default="", alias="GEMINI_API_KEY")
    gemini_model: str = Field(default="gemini-3.5-flash-lite", alias="GEMINI_MODEL")

    # OpenAI-compatible API configuration
    openai_api_key: str = Field(default="", alias="OPENAI_API_KEY")
    openai_base_url: str = Field(
        default="https://api.openai.com/v1", alias="OPENAI_BASE_URL"
    )
    openai_model: str = Field(default="gpt-4o-mini", alias="OPENAI_MODEL")

    # Prompt Injection Scanner settings
    lightweight_mode: bool = Field(default=True, alias="LIGHTWEIGHT_MODE")
    injection_model_name: str = Field(
        default="protectai/deberta-v3-base-prompt-injection-v2",
        alias="INJECTION_MODEL_NAME",
    )
    injection_risk_threshold: float = Field(
        default=0.65, alias="INJECTION_RISK_THRESHOLD"
    )

    # PII Redaction settings
    presidio_enabled: bool = Field(default=True, alias="PRESIDIO_ENABLED")

    # Database settings (SQLite by default; PostgreSQL drop-in via postgresql+asyncpg://)
    database_url: str = Field(
        default=f"sqlite+aiosqlite:///{PROJECT_ROOT / 'sentinelgate_audit.db'}",
        alias="DATABASE_URL",
    )

    # Policy YAML file path
    policy_file: str = Field(
        default=str(PROJECT_ROOT / "backend" / "policy" / "policies.yaml"),
        alias="POLICY_FILE",
    )

    # Network & Ports
    firewall_host: str = Field(default="127.0.0.1", alias="FIREWALL_HOST")
    firewall_port: int = Field(default=8000, alias="FIREWALL_PORT")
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

    @property
    def resolved_provider(self) -> str:
        """Determine effective LLM provider based on configured mode and keys."""
        provider = self.llm_provider.strip().lower()
        if provider in ("gemini", "openai", "mock"):
            if provider == "gemini" and not self.gemini_api_key:
                return "mock"
            if provider == "openai" and not self.openai_api_key:
                return "mock"
            return provider
        # auto mode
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
