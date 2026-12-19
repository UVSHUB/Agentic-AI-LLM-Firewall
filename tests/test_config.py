"""Tests for backend/config.py — SentinelGate runtime configuration.

Every test builds ``Settings(_env_file=None)`` with all related environment
variables cleared first, so a developer's local ``.env`` or shell exports can
never leak into (or break) the results. Fake keys only — never real secrets.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from pydantic import SecretStr, ValidationError

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.config import Settings, get_settings, reset_settings_cache  # noqa: E402

FAKE_GEMINI_KEY = "fake-gemini-key-for-tests-0001"
FAKE_OPENAI_KEY = "fake-openai-key-for-tests-0002"

CONFIG_ENV_VARS = (
    "LLM_PROVIDER",
    "GEMINI_API_KEY",
    "GEMINI_MODEL",
    "GEMINI_BASE_URL",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "OPENAI_MODEL",
    "LLM_TIMEOUT",
    "MAX_RETRIES",
    "INJECTION_THRESHOLD",
    "INJECTION_RISK_THRESHOLD",
    "LIGHTWEIGHT_MODE",
    "ENABLE_ML_CLASSIFIER",
    "INJECTION_MODEL_NAME",
    "ENABLE_PII_REDACTION",
    "PRESIDIO_ENABLED",
    "FIREWALL_HOST",
    "FIREWALL_PORT",
)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> pytest.MonkeyPatch:
    for name in CONFIG_ENV_VARS:
        monkeypatch.delenv(name, raising=False)
    yield monkeypatch
    reset_settings_cache()


def make_settings(monkeypatch: pytest.MonkeyPatch, **env: str) -> Settings:
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    return Settings(_env_file=None)


# ------------------------------------------------------------------------------
# Defaults
# ------------------------------------------------------------------------------


def test_defaults(monkeypatch):
    s = make_settings(monkeypatch)
    assert s.llm_provider == "auto"
    assert s.resolved_provider == "mock"
    assert s.injection_risk_threshold == 0.65
    assert s.lightweight_mode is True
    assert s.enable_ml_classifier is False
    assert s.enable_pii_redaction is True
    assert s.presidio_enabled is True
    assert s.llm_timeout == 45.0
    assert s.max_retries == 2
    assert s.gemini_base_url == "https://generativelanguage.googleapis.com/v1beta"
    assert s.openai_base_url == "https://api.openai.com/v1"
    assert s.gemini_model == "gemini-3.5-flash-lite"
    assert s.openai_model == "gpt-4o-mini"
    assert s.firewall_port == 8000
    assert not s.gemini_api_key
    assert not s.openai_api_key


def test_attributes_used_by_main_py_still_exist(monkeypatch):
    """main.py, db, forwarder and demo agent read these attribute names directly."""
    s = make_settings(monkeypatch)
    for attr in (
        "app_name",
        "app_version",
        "presidio_enabled",
        "injection_risk_threshold",
        "lightweight_mode",
        "injection_model_name",
        "system_prompt_canary",
        "resolved_policy_path",
        "resolved_provider",
        "gemini_model",
        "openai_model",
        "gemini_api_key",
        "cors_origin_list",
        "database_url",
        "firewall_host",
        "firewall_port",
    ):
        assert hasattr(s, attr), attr


# ------------------------------------------------------------------------------
# Provider validation
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "env", "expected"),
    [
        ("auto", {}, "mock"),
        ("mock", {}, "mock"),
        (" MOCK ", {}, "mock"),
        ("gemini", {"GEMINI_API_KEY": FAKE_GEMINI_KEY}, "gemini"),
        ("Gemini", {"GEMINI_API_KEY": FAKE_GEMINI_KEY}, "gemini"),
        ("openai", {"OPENAI_API_KEY": FAKE_OPENAI_KEY}, "openai"),
    ],
)
def test_valid_providers_are_normalized(monkeypatch, raw, env, expected):
    s = make_settings(monkeypatch, LLM_PROVIDER=raw, **env)
    assert s.llm_provider == raw.strip().lower()
    assert s.resolved_provider == expected


@pytest.mark.parametrize("raw", ["anthropic", "gemni", "open-ai", "", "   "])
def test_unknown_provider_is_rejected(monkeypatch, raw):
    with pytest.raises(ValidationError, match="LLM_PROVIDER"):
        make_settings(monkeypatch, LLM_PROVIDER=raw)


@pytest.mark.parametrize(
    ("provider", "key_var"),
    [("gemini", "GEMINI_API_KEY"), ("openai", "OPENAI_API_KEY")],
)
def test_explicit_provider_without_key_is_rejected(monkeypatch, provider, key_var):
    """No more silent fallback to the mock LLM when a real provider was requested."""
    with pytest.raises(ValidationError, match=key_var):
        make_settings(monkeypatch, LLM_PROVIDER=provider)


def test_auto_provider_prefers_gemini_then_openai(monkeypatch):
    both = make_settings(
        monkeypatch, GEMINI_API_KEY=FAKE_GEMINI_KEY, OPENAI_API_KEY=FAKE_OPENAI_KEY
    )
    assert both.resolved_provider == "gemini"

    monkeypatch.delenv("GEMINI_API_KEY")
    assert Settings(_env_file=None).resolved_provider == "openai"


# ------------------------------------------------------------------------------
# Injection threshold (legacy INJECTION_RISK_THRESHOLD + new INJECTION_THRESHOLD)
# ------------------------------------------------------------------------------


@pytest.mark.parametrize("var", ["INJECTION_RISK_THRESHOLD", "INJECTION_THRESHOLD"])
@pytest.mark.parametrize("value", ["0", "0.0", "0.5", "0.8", "1", "1.0"])
def test_threshold_accepts_unit_interval(monkeypatch, var, value):
    s = make_settings(monkeypatch, **{var: value})
    assert s.injection_risk_threshold == float(value)


@pytest.mark.parametrize("var", ["INJECTION_RISK_THRESHOLD", "INJECTION_THRESHOLD"])
@pytest.mark.parametrize("value", ["-0.01", "1.01", "5", "abc", "nan"])
def test_threshold_rejects_out_of_range(monkeypatch, var, value):
    with pytest.raises(ValidationError):
        make_settings(monkeypatch, **{var: value})


def test_threshold_both_names_equal_is_accepted(monkeypatch):
    s = make_settings(
        monkeypatch, INJECTION_THRESHOLD="0.8", INJECTION_RISK_THRESHOLD="0.80"
    )
    assert s.injection_risk_threshold == 0.8


def test_threshold_conflicting_names_are_rejected(monkeypatch):
    with pytest.raises(ValidationError, match="INJECTION_THRESHOLD"):
        make_settings(
            monkeypatch, INJECTION_THRESHOLD="0.8", INJECTION_RISK_THRESHOLD="0.65"
        )


# ------------------------------------------------------------------------------
# API keys: SecretStr protection and blank handling
# ------------------------------------------------------------------------------


def test_api_keys_are_secretstr_and_never_rendered(monkeypatch):
    s = make_settings(
        monkeypatch, GEMINI_API_KEY=FAKE_GEMINI_KEY, OPENAI_API_KEY=FAKE_OPENAI_KEY
    )
    assert isinstance(s.gemini_api_key, SecretStr)
    assert isinstance(s.openai_api_key, SecretStr)
    assert s.gemini_api_key.get_secret_value() == FAKE_GEMINI_KEY
    assert s.openai_api_key.get_secret_value() == FAKE_OPENAI_KEY

    rendered = [
        repr(s),
        str(s),
        str(s.model_dump()),
        s.model_dump_json(),
        f"{s.gemini_api_key}",
        f"{s.openai_api_key!r}",
    ]
    for text in rendered:
        assert FAKE_GEMINI_KEY not in text
        assert FAKE_OPENAI_KEY not in text


def test_api_key_surrounding_whitespace_is_stripped(monkeypatch):
    s = make_settings(monkeypatch, GEMINI_API_KEY=f"  {FAKE_GEMINI_KEY}\n")
    assert s.gemini_api_key.get_secret_value() == FAKE_GEMINI_KEY


@pytest.mark.parametrize("blank", ["", "   ", "\t\n"])
def test_blank_api_keys_count_as_unset(monkeypatch, blank):
    s = make_settings(monkeypatch, GEMINI_API_KEY=blank, OPENAI_API_KEY=blank)
    assert not s.gemini_api_key
    assert not s.openai_api_key
    assert s.gemini_api_key.get_secret_value() == ""
    assert s.resolved_provider == "mock"


def test_missing_api_keys_are_unset_and_auto_uses_mock(monkeypatch):
    s = make_settings(monkeypatch)
    for key in (s.gemini_api_key, s.openai_api_key):
        assert isinstance(key, SecretStr)
        assert not key
        assert key.get_secret_value() == ""
    assert s.llm_provider == "auto"
    assert s.resolved_provider == "mock"


def test_secrets_never_reach_log_records(monkeypatch, caplog):
    """Settings construction may log (e.g. PII flag warning) but never a key."""
    with caplog.at_level("DEBUG"):
        make_settings(
            monkeypatch,
            GEMINI_API_KEY=FAKE_GEMINI_KEY,
            OPENAI_API_KEY=FAKE_OPENAI_KEY,
            ENABLE_PII_REDACTION="false",
        )
    assert caplog.records, "expected the ENABLE_PII_REDACTION=false warning"
    for record in caplog.records:
        assert FAKE_GEMINI_KEY not in record.getMessage()
        assert FAKE_OPENAI_KEY not in record.getMessage()


def test_blank_key_with_explicit_provider_is_rejected(monkeypatch):
    with pytest.raises(ValidationError, match="GEMINI_API_KEY"):
        make_settings(monkeypatch, LLM_PROVIDER="gemini", GEMINI_API_KEY="   ")


def test_validation_error_does_not_echo_secret(monkeypatch):
    """A config error elsewhere must not print the key back in the error text."""
    with pytest.raises(ValidationError) as exc_info:
        make_settings(
            monkeypatch, GEMINI_API_KEY=FAKE_GEMINI_KEY, LLM_TIMEOUT="-1"
        )
    assert FAKE_GEMINI_KEY not in str(exc_info.value)


@pytest.mark.parametrize(
    "env",
    [
        {"INJECTION_THRESHOLD": "0.8", "INJECTION_RISK_THRESHOLD": "0.6"},
        {"ENABLE_ML_CLASSIFIER": "true", "LIGHTWEIGHT_MODE": "true"},
        {"LLM_PROVIDER": "nope"},
    ],
)
def test_cross_field_errors_do_not_echo_secret(monkeypatch, env):
    with pytest.raises(ValidationError) as exc_info:
        make_settings(
            monkeypatch,
            GEMINI_API_KEY=FAKE_GEMINI_KEY,
            OPENAI_API_KEY=FAKE_OPENAI_KEY,
            **env,
        )
    text = str(exc_info.value)
    assert FAKE_GEMINI_KEY not in text
    assert FAKE_OPENAI_KEY not in text


# ------------------------------------------------------------------------------
# ML classifier flag (new ENABLE_ML_CLASSIFIER vs legacy LIGHTWEIGHT_MODE)
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("env", "ml_enabled"),
    [
        ({}, False),
        ({"ENABLE_ML_CLASSIFIER": "true"}, True),
        ({"ENABLE_ML_CLASSIFIER": "false"}, False),
        ({"LIGHTWEIGHT_MODE": "false"}, True),
        ({"LIGHTWEIGHT_MODE": "true"}, False),
        ({"ENABLE_ML_CLASSIFIER": "1", "LIGHTWEIGHT_MODE": "0"}, True),
        ({"ENABLE_ML_CLASSIFIER": "no", "LIGHTWEIGHT_MODE": "yes"}, False),
    ],
)
def test_ml_classifier_flag_and_legacy_lightweight_mode(monkeypatch, env, ml_enabled):
    s = make_settings(monkeypatch, **env)
    assert s.enable_ml_classifier is ml_enabled
    assert s.lightweight_mode is (not ml_enabled)


@pytest.mark.parametrize(
    "env",
    [
        {"ENABLE_ML_CLASSIFIER": "true", "LIGHTWEIGHT_MODE": "true"},
        {"ENABLE_ML_CLASSIFIER": "false", "LIGHTWEIGHT_MODE": "false"},
    ],
)
def test_ml_classifier_conflict_is_rejected(monkeypatch, env):
    with pytest.raises(ValidationError, match="ENABLE_ML_CLASSIFIER"):
        make_settings(monkeypatch, **env)


@pytest.mark.parametrize("var", ["ENABLE_ML_CLASSIFIER", "LIGHTWEIGHT_MODE", "ENABLE_PII_REDACTION"])
def test_boolean_flags_reject_garbage(monkeypatch, var):
    with pytest.raises(ValidationError):
        make_settings(monkeypatch, **{var: "maybe"})


# ------------------------------------------------------------------------------
# PII redaction flag (defined, not yet wired into main.py)
# ------------------------------------------------------------------------------


@pytest.mark.parametrize(("value", "expected"), [("true", True), ("false", False), ("0", False)])
def test_enable_pii_redaction_flag(monkeypatch, value, expected):
    s = make_settings(monkeypatch, ENABLE_PII_REDACTION=value)
    assert s.enable_pii_redaction is expected


def test_pii_redaction_flag_is_independent_of_presidio(monkeypatch):
    s = make_settings(monkeypatch, PRESIDIO_ENABLED="false")
    assert s.presidio_enabled is False
    assert s.enable_pii_redaction is True


@pytest.mark.parametrize(
    ("value", "expected"),
    [("true", True), ("True", True), ("1", True), ("false", False), ("0", False), ("no", False)],
)
def test_presidio_enabled_legacy_variable(monkeypatch, value, expected):
    s = make_settings(monkeypatch, PRESIDIO_ENABLED=value)
    assert s.presidio_enabled is expected
    # Turning Presidio off must not turn redaction off (regex keeps working).
    assert s.enable_pii_redaction is True


# ------------------------------------------------------------------------------
# Override precedence: process environment > .env file > defaults
# ------------------------------------------------------------------------------


def test_env_file_values_are_loaded(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text(
        "LLM_TIMEOUT=12\nMAX_RETRIES=4\nINJECTION_THRESHOLD=0.7\n"
        "ENABLE_ML_CLASSIFIER=true\nGEMINI_API_KEY=  \n",
        encoding="utf-8",
    )
    s = Settings(_env_file=str(env_file))
    assert s.llm_timeout == 12.0
    assert s.max_retries == 4
    assert s.injection_risk_threshold == 0.7
    assert s.lightweight_mode is False
    assert not s.gemini_api_key  # whitespace-only key in .env counts as unset


def test_environment_variables_override_env_file(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("LLM_TIMEOUT=12\nLLM_PROVIDER=auto\n", encoding="utf-8")
    monkeypatch.setenv("LLM_TIMEOUT", "30")
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    s = Settings(_env_file=str(env_file))
    assert s.llm_timeout == 30.0
    assert s.llm_provider == "mock"


def test_invalid_value_in_env_file_is_rejected(monkeypatch, tmp_path):
    env_file = tmp_path / ".env"
    env_file.write_text("INJECTION_RISK_THRESHOLD=1.5\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        Settings(_env_file=str(env_file))


# ------------------------------------------------------------------------------
# Timeout & retries
# ------------------------------------------------------------------------------


@pytest.mark.parametrize("value", ["0.5", "10", "45", "300"])
def test_llm_timeout_valid(monkeypatch, value):
    assert make_settings(monkeypatch, LLM_TIMEOUT=value).llm_timeout == float(value)


@pytest.mark.parametrize("value", ["0", "-1", "300.1", "abc", "inf", "nan"])
def test_llm_timeout_invalid(monkeypatch, value):
    with pytest.raises(ValidationError):
        make_settings(monkeypatch, LLM_TIMEOUT=value)


@pytest.mark.parametrize("value", ["0", "3", "10"])
def test_max_retries_valid(monkeypatch, value):
    assert make_settings(monkeypatch, MAX_RETRIES=value).max_retries == int(value)


@pytest.mark.parametrize("value", ["-1", "11", "2.5", "abc"])
def test_max_retries_invalid(monkeypatch, value):
    with pytest.raises(ValidationError):
        make_settings(monkeypatch, MAX_RETRIES=value)


# ------------------------------------------------------------------------------
# Base URLs & network
# ------------------------------------------------------------------------------


def test_base_urls_trailing_slash_is_stripped(monkeypatch):
    s = make_settings(
        monkeypatch,
        GEMINI_BASE_URL="https://example.test/v1beta/",
        OPENAI_BASE_URL=" http://localhost:11434/v1/ ",
    )
    assert s.gemini_base_url == "https://example.test/v1beta"
    assert s.openai_base_url == "http://localhost:11434/v1"


@pytest.mark.parametrize("var", ["GEMINI_BASE_URL", "OPENAI_BASE_URL"])
@pytest.mark.parametrize("value", ["ftp://example.test", "example.test/v1", "", "https://"])
def test_base_urls_must_be_http(monkeypatch, var, value):
    with pytest.raises(ValidationError, match=var):
        make_settings(monkeypatch, **{var: value})


@pytest.mark.parametrize("value", ["0", "65536", "-1", "http"])
def test_firewall_port_invalid(monkeypatch, value):
    with pytest.raises(ValidationError):
        make_settings(monkeypatch, FIREWALL_PORT=value)


# ------------------------------------------------------------------------------
# Caching
# ------------------------------------------------------------------------------


def test_get_settings_is_cached_until_reset(monkeypatch):
    # get_settings() also reads the project .env; pin the provider so a local
    # .env can't make this test fail for unrelated reasons.
    monkeypatch.setenv("LLM_PROVIDER", "mock")
    monkeypatch.setenv("LLM_TIMEOUT", "10")
    reset_settings_cache()
    first = get_settings()
    assert get_settings() is first

    monkeypatch.setenv("LLM_TIMEOUT", "20")
    assert get_settings().llm_timeout == first.llm_timeout
    reset_settings_cache()
    assert get_settings().llm_timeout == 20.0
