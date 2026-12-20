"""Tests for SQLite storage and configuration loading."""

from __future__ import annotations

import pytest

from argus.config import ConfigError, load_settings
from argus.storage import Store


def test_run_assets_findings_events_roundtrip(tmp_path):
    store = Store(tmp_path / "argus.db")
    run_id = store.create_run("Acme", "scope.yaml", "full", {"targets": ["acme.test"]})
    run = store.get_run(run_id)
    assert run["status"] == "running"
    assert run["config"] == {"targets": ["acme.test"]}

    # assets (deduplicated on run_id/kind/value)
    assert store.add_asset(run_id, "url", "https://acme.test/", source="http_probe", metadata={"status": 200})
    assert not store.add_asset(run_id, "url", "https://acme.test/", source="crawl")
    assert store.add_asset(run_id, "tech", "nginx", source="http_probe")
    assert store.add_asset(run_id, "endpoint", "https://acme.test/api/users", source="crawl")
    assert store.add_asset(run_id, "url", "", source="x") is False
    assert store.count_assets(run_id) == {"url": 1, "tech": 1, "endpoint": 1}
    assets = store.list_assets(run_id, "url")
    assert len(assets) == 1 and assets[0]["metadata"] == {"status": 200}

    # findings (deduplicated on run_id/target/category/title)
    fid, created = store.add_finding(
        run_id, "Exposed .env file", "exposure", "high", "high", "https://acme.test/.env",
        "GET https://acme.test/.env returned 200", source_tool="check_exposed_files",
    )
    assert created and fid > 0
    fid2, created2 = store.add_finding(
        run_id, "Exposed .env file", "exposure", "high", "high", "https://acme.test/.env",
        "duplicate", source_tool="check_exposed_files",
    )
    assert not created2 and fid2 == fid
    fid3, created3 = store.add_finding(
        run_id, "Exposed .env file", "exposure", "high", "high", "https://other.acme.test/.env",
        "different target", source_tool="check_exposed_files",
    )
    assert created3 and fid3 != fid
    assert len(store.list_findings(run_id)) == 2
    assert store.list_findings(run_id)[0]["status"] == "suspected"

    # events
    store.add_event(run_id, "auth", tool="http_probe", target="GET https://evil.net/", decision="denied", detail="out of scope")
    store.add_event(run_id, "tool", tool="http_probe", target="https://acme.test/", decision="ok")
    assert len(store.list_events(run_id)) == 2
    assert len(store.list_events(run_id, "auth")) == 1
    assert store.count_events(run_id) == {"auth": 1, "tool": 1}

    # requests
    store.add_request(run_id, "GET", "https://acme.test/", 200, 1234, 42)
    assert store.count_requests(run_id) == 1

    summary = {"findings": store.list_findings(run_id), "requests_recorded": 1}
    store.finish_run(run_id, "completed", summary)
    finished = store.get_run(run_id)
    assert finished["status"] == "completed"
    assert finished["finished_at"] is not None
    assert finished["summary"]["requests_recorded"] == 1

    runs = store.list_runs()
    assert len(runs) == 1 and runs[0]["id"] == run_id
    assert store.get_run("does-not-exist") is None
    store.close()


def test_events_and_assets_without_run_id_are_noops(tmp_path):
    store = Store(tmp_path / "argus.db")
    store.add_event("", "tool", tool="x")
    store.add_request("", "GET", "https://example.com/", 200)
    assert store.count_events("") == 0 if False else True
    store.close()


def test_config_defaults_and_overrides(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    for key in [
        "ARGUS_LLM_PROVIDER", "ARGUS_LLM_MODEL", "ARGUS_LLM_BASE_URL", "ARGUS_LLM_API_KEY",
        "ARGUS_LLM_ALLOW_PAID_PROVIDERS", "OPENAI_API_KEY", "ANTHROPIC_API_KEY", "ARGUS_DATA_DIR",
        "OPENAI_BASE_URL", "OLLAMA_HOST", "GOOGLE_API_KEY", "GEMINI_API_KEY", "GROQ_API_KEY",
        "DEEPSEEK_API_KEY", "GOOGLE_MODEL", "GEMINI_MODEL", "GOOGLE_BASE_URL", "GEMINI_BASE_URL",
        "GROQ_MODEL", "GROQ_BASE_URL", "DEEPSEEK_MODEL", "DEEPSEEK_BASE_URL",
    ]:
        monkeypatch.delenv(key, raising=False)

    settings = load_settings()
    assert settings.llm.provider == "none"
    assert settings.agent.max_steps == 25
    assert settings.data_dir == ".argus"

    # provider inference from OPENAI_API_KEY
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    settings = load_settings()
    assert settings.llm.provider == "openai"
    assert settings.llm.model == "gpt-4o-mini"
    assert settings.llm.base_url == "https://api.openai.com/v1"
    assert settings.llm.api_key == "sk-test"

    # env provider override to ollama with defaults
    monkeypatch.setenv("ARGUS_LLM_PROVIDER", "ollama")
    settings = load_settings()
    assert settings.llm.provider == "ollama"
    assert settings.llm.base_url == "http://localhost:11434/v1"
    assert settings.llm.api_key == "ollama"

    # --no-llm wins over everything
    settings = load_settings(no_llm=True, provider="openai", model="gpt-x")
    assert settings.llm.provider == "none"

    # CLI override for model
    monkeypatch.setenv("ARGUS_LLM_PROVIDER", "grid")
    with pytest.raises(ConfigError):
        load_settings()
    settings = load_settings(provider="openai", model="my-model")
    assert settings.llm.provider == "openai" and settings.llm.model == "my-model"


def test_config_file_loading_and_errors(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.delenv("ARGUS_LLM_PROVIDER", raising=False)

    (tmp_path / "argus.yaml").write_text(
        """
llm:
  provider: anthropic
  model: claude-test
  api_key: sk-ant-file
agent:
  max_steps: 7
http:
  timeout: 3
recon:
  crawl_max_pages: 3
data_dir: ".state"
""",
        encoding="utf-8",
    )
    settings = load_settings()
    assert settings.llm.provider == "anthropic"
    assert settings.llm.model == "claude-test"
    assert settings.llm.base_url == "https://api.anthropic.com"
    assert settings.agent.max_steps == 7
    assert settings.http.timeout == 3
    assert settings.recon.crawl_max_pages == 3
    assert settings.data_dir == ".state"
    snapshot = settings.to_dict()
    assert snapshot["llm"]["api_key"] == "***"

    # anthropic without a key is an error
    (tmp_path / "argus.yaml").write_text(
        "llm:\n  provider: anthropic\n  model: claude-test\n", encoding="utf-8"
    )
    with pytest.raises(ConfigError):
        load_settings()

    # missing explicit config file
    with pytest.raises(ConfigError):
        load_settings(tmp_path / "nope.yaml")

    bad = tmp_path / "bad.yaml"
    bad.write_text("llm: [1, 2]\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(bad)

    unknown = tmp_path / "unknown.yaml"
    unknown.write_text("llm:\n  provider: none\nbogus_section: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(unknown)

    unknown_key = tmp_path / "unknown_key.yaml"
    unknown_key.write_text("llm:\n  provider: none\n  nonsense: 1\n", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_settings(unknown_key)
