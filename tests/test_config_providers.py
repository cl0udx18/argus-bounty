"""Tests for multi-provider configuration, inference, paid guard flag and redaction."""

from __future__ import annotations

import json

import pytest

from argus.config import (
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    ConfigError,
    LLMSettings,
    load_settings,
)


def test_provider_defaults_and_anthropic_model_update():
    assert DEFAULT_MODELS["anthropic"] == "claude-sonnet-5"
    assert DEFAULT_MODELS["google"] == "gemini-2.5-flash"
    assert DEFAULT_MODELS["groq"] == "llama-3.3-70b-versatile"
    assert DEFAULT_MODELS["deepseek"] == "deepseek-chat"
    assert DEFAULT_BASE_URLS["google"] == "https://generativelanguage.googleapis.com"
    assert DEFAULT_BASE_URLS["groq"] == "https://api.groq.com/openai/v1"
    assert DEFAULT_BASE_URLS["deepseek"] == "https://api.deepseek.com/v1"
    assert LLMSettings().allow_paid_providers is False


def test_default_settings_and_provider_inference_order(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    settings = load_settings()
    assert settings.llm.provider == "none"
    assert settings.llm.allow_paid_providers is False

    # Google (GOOGLE_API_KEY or GEMINI_API_KEY) wins over OpenAI/Anthropic.
    monkeypatch.setenv("GOOGLE_API_KEY", "google-key")
    monkeypatch.setenv("OPENAI_API_KEY", "openai-key")
    settings = load_settings()
    assert settings.llm.provider == "google"
    assert settings.llm.model == "gemini-2.5-flash"
    assert settings.llm.base_url == "https://generativelanguage.googleapis.com"
    assert settings.llm.api_key == "google-key"
    assert settings.llm.google_api_key == "google-key"

    monkeypatch.delenv("GOOGLE_API_KEY")
    monkeypatch.setenv("GEMINI_API_KEY", "gemini-key")
    settings = load_settings()
    assert settings.llm.provider == "google"
    assert settings.llm.api_key == "gemini-key"

    monkeypatch.delenv("GEMINI_API_KEY")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "anthropic-key")
    settings = load_settings()
    assert settings.llm.provider == "openai"  # OpenAI is still set and higher priority
    assert settings.llm.model == "gpt-4o-mini"

    monkeypatch.delenv("OPENAI_API_KEY")
    settings = load_settings()
    assert settings.llm.provider == "anthropic"
    assert settings.llm.model == "claude-sonnet-5"
    assert settings.llm.api_key == "anthropic-key"

    monkeypatch.delenv("ANTHROPIC_API_KEY")
    monkeypatch.setenv("GROQ_API_KEY", "gsk-key")
    settings = load_settings()
    assert settings.llm.provider == "groq"
    assert settings.llm.model == "llama-3.3-70b-versatile"
    assert settings.llm.base_url == "https://api.groq.com/openai/v1"
    assert settings.llm.api_key == "gsk-key"

    monkeypatch.delenv("GROQ_API_KEY")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-key")
    settings = load_settings()
    assert settings.llm.provider == "deepseek"
    assert settings.llm.model == "deepseek-chat"
    assert settings.llm.base_url == "https://api.deepseek.com/v1"
    assert settings.llm.api_key == "ds-key"

    monkeypatch.delenv("DEEPSEEK_API_KEY")
    settings = load_settings()
    assert settings.llm.provider == "none"


def test_provider_specific_config_and_env_overrides(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "argus.yaml"
    config.write_text(
        """
llm:
  provider: google
  gemini_api_key: file-google-secret
  google_model: gemini-2.5-pro
  allow_paid_providers: false
""",
        encoding="utf-8",
    )
    settings = load_settings(config)
    assert settings.llm.provider == "google"
    assert settings.llm.api_key == "file-google-secret"
    assert settings.llm.google_api_key == "file-google-secret"
    assert settings.llm.model == "gemini-2.5-pro"
    assert settings.llm.base_url == "https://generativelanguage.googleapis.com"
    assert settings.llm.allow_paid_providers is False
    snapshot = settings.to_dict()
    assert snapshot["llm"]["api_key"] == "***"
    assert snapshot["llm"]["google_api_key"] == "***"
    assert "file-google-secret" not in json.dumps(snapshot)

    config.write_text(
        """
llm:
  provider: groq
  groq_api_key: groq-file-secret
  groq_model: llama-file
  groq_base_url: https://groq.local/v1
  deepseek_api_key: deepseek-file-secret
  deepseek_model: ds-file
  deepseek_base_url: https://ds.local/v1
""",
        encoding="utf-8",
    )
    settings = load_settings(config)
    assert settings.llm.provider == "groq"
    assert settings.llm.api_key == "groq-file-secret"
    assert settings.llm.model == "llama-file"
    assert settings.llm.base_url == "https://groq.local/v1"
    assert settings.llm.deepseek_api_key == "deepseek-file-secret"
    snapshot = settings.to_dict()
    assert snapshot["llm"]["groq_api_key"] == "***"
    assert snapshot["llm"]["deepseek_api_key"] == "***"
    assert snapshot["llm"]["api_key"] == "***"
    assert snapshot["llm"]["groq_base_url"] == "https://groq.local/v1"
    assert "groq-file-secret" not in json.dumps(snapshot)
    assert "deepseek-file-secret" not in json.dumps(snapshot)

    # Environment per-provider overrides fill fields when the file leaves them empty.
    config.write_text("llm:\n  provider: deepseek\n", encoding="utf-8")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "env-ds-secret")
    monkeypatch.setenv("DEEPSEEK_MODEL", "deepseek-env-model")
    monkeypatch.setenv("DEEPSEEK_BASE_URL", "https://ds-env.local/v1")
    settings = load_settings(config)
    assert settings.llm.provider == "deepseek"
    assert settings.llm.api_key == "env-ds-secret"
    assert settings.llm.deepseek_api_key == "env-ds-secret"
    assert settings.llm.model == "deepseek-env-model"
    assert settings.llm.base_url == "https://ds-env.local/v1"


def test_allow_paid_providers_parsing_and_validation(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "argus.yaml"

    for raw, expected in [("true", True), ("yes", True), ("false", False), ("off", False)]:
        config.write_text(
            f"llm:\n  provider: none\n  allow_paid_providers: {raw}\n", encoding="utf-8"
        )
        assert load_settings(config).llm.allow_paid_providers is expected

    config.write_text(
        "llm:\n  provider: none\n  allow_paid_providers: maybe\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError, match="allow_paid_providers"):
        load_settings(config)

    config.write_text("llm:\n  provider: none\n", encoding="utf-8")
    monkeypatch.setenv("ARGUS_LLM_ALLOW_PAID_PROVIDERS", "true")
    assert load_settings(config).llm.allow_paid_providers is True
    monkeypatch.setenv("ARGUS_LLM_ALLOW_PAID_PROVIDERS", "false")
    assert load_settings(config).llm.allow_paid_providers is False
    monkeypatch.setenv("ARGUS_LLM_ALLOW_PAID_PROVIDERS", "definitely")
    with pytest.raises(ConfigError, match="ARGUS_LLM_ALLOW_PAID_PROVIDERS"):
        load_settings(config)


def test_missing_provider_key_errors_are_clear(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigError) as exc_info:
        load_settings(provider="google")
    assert "GOOGLE_API_KEY" in str(exc_info.value)
    assert "GEMINI_API_KEY" in str(exc_info.value)

    with pytest.raises(ConfigError) as exc_info:
        load_settings(provider="groq")
    assert "GROQ_API_KEY" in str(exc_info.value)

    with pytest.raises(ConfigError) as exc_info:
        load_settings(provider="deepseek")
    assert "DEEPSEEK_API_KEY" in str(exc_info.value)
