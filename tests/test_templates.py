"""Tests for `argus init` templates (scope auth profiles, config routing, env sample)."""

from __future__ import annotations

import yaml

from argus.config import load_settings
from argus.scope import load_scope_dict
from argus.templates import (
    CONFIG_TEMPLATE,
    ENV_EXAMPLE,
    SCOPE_LAB_TEMPLATE,
    SCOPE_TEMPLATE,
)


def test_scope_templates_include_auth_profiles_and_parse_cleanly():
    for template in (SCOPE_TEMPLATE, SCOPE_LAB_TEMPLATE):
        data = yaml.safe_load(template)
        policy = load_scope_dict(data)
        assert policy.program
        assert policy.auth_profiles == {}  # auth example is commented out by default
        assert "auth:" in template
        assert "profiles:" in template
        assert "headers:" in template
        assert "cookies:" in template
        assert "Authorization:" in template

    # Enabling the documented auth section parses into named profiles.
    data = yaml.safe_load(SCOPE_TEMPLATE)
    data["auth"] = {
        "profiles": {
            "user": {
                "description": "Standard user",
                "headers": {"Authorization": "Bearer REPLACE_ME"},
                "cookies": {"session": "REPLACE_ME"},
            },
            "admin": {"cookies": {"session": "REPLACE_ME_ADMIN"}},
        }
    }
    policy = load_scope_dict(data)
    assert policy.auth_profile_names() == ["user", "admin"]
    assert policy.get_auth_profile("user").headers == {"Authorization": "Bearer REPLACE_ME"}
    assert policy.get_auth_profile("admin").cookies == {"session": "REPLACE_ME_ADMIN"}


def test_config_template_documents_google_routing_and_paid_guard(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    config_path = tmp_path / "argus.yaml"
    config_path.write_text(CONFIG_TEMPLATE, encoding="utf-8")
    data = yaml.safe_load(CONFIG_TEMPLATE)
    llm = data["llm"]
    assert llm["allow_paid_providers"] is False
    for key in (
        "google_api_key",
        "google_model",
        "google_base_url",
        "groq_api_key",
        "deepseek_api_key",
    ):
        assert key in CONFIG_TEMPLATE
    assert "google" in CONFIG_TEMPLATE
    assert "orchestrate -> google" in CONFIG_TEMPLATE
    assert "bulk" in CONFIG_TEMPLATE and "local_only" in CONFIG_TEMPLATE
    assert "allow_paid_providers" in CONFIG_TEMPLATE

    settings = load_settings(config_path)
    assert settings.llm.provider == "none"
    assert settings.llm.allow_paid_providers is False


def test_env_example_mentions_new_providers_and_updated_anthropic_model():
    assert "claude-sonnet-5" in ENV_EXAMPLE
    assert "claude-sonnet-4-5" not in ENV_EXAMPLE
    for needle in (
        "GOOGLE_API_KEY",
        "GEMINI_API_KEY",
        "GROQ_API_KEY",
        "DEEPSEEK_API_KEY",
        "GEMINI_BASE_URL",
        "GROQ_BASE_URL",
        "DEEPSEEK_BASE_URL",
        "ARGUS_LLM_ALLOW_PAID_PROVIDERS=false",
    ):
        assert needle in ENV_EXAMPLE
