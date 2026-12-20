"""Offline tests for the Gemini provider and multi-model router."""

from __future__ import annotations

import json

import httpx
import pytest

from argus import agent as agent_module
from argus.agent import build_orchestrator_llm, run_agent
from argus.config import ConfigError, LLMSettings
from argus.llm import (
    LLMError,
    LLMResponse,
    AnthropicClient,
    GeminiClient,
    OpenAICompatibleClient,
    create_client,
    route,
    to_gemini_messages,
    to_gemini_tools,
)
from argus.tools import build_default_registry
from conftest import make_ctx, make_policy, make_settings


def test_to_gemini_messages_translation_and_tool_schema():
    messages = [
        {"role": "system", "content": "System one."},
        {"role": "system", "content": "System two."},
        {"role": "user", "content": "hello"},
        {
            "role": "assistant",
            "content": "Checking",
            "tool_calls": [
                {"id": "c1", "name": "get_scope", "arguments": {"a": 1}},
                {"id": "c2", "name": "list_assets", "arguments": {}},
            ],
        },
        {"role": "tool", "tool_call_id": "c1", "name": "get_scope", "content": '{"ok": true}'},
        {"role": "tool", "tool_call_id": "c2", "content": "plain text result"},
        {"role": "assistant", "content": "done"},
    ]
    system, contents = to_gemini_messages(messages)
    assert system == "System one.\n\nSystem two."
    assert [c["role"] for c in contents] == ["user", "model", "user", "model"]
    assert contents[0]["parts"] == [{"text": "hello"}]
    model_parts = contents[1]["parts"]
    assert model_parts[0] == {"text": "Checking"}
    assert model_parts[1] == {"functionCall": {"name": "get_scope", "args": {"a": 1}}}
    assert model_parts[2] == {"functionCall": {"name": "list_assets", "args": {}}}
    # Consecutive tool results are merged into one user turn; the missing tool
    # name is recovered from the prior function call id.
    tool_parts = contents[2]["parts"]
    assert tool_parts == [
        {"functionResponse": {"name": "get_scope", "response": {"ok": True}}},
        {"functionResponse": {"name": "list_assets", "response": {"result": "plain text result"}}},
    ]
    assert contents[3]["parts"] == [{"text": "done"}]

    _, empty_contents = to_gemini_messages([{"role": "assistant", "content": ""}])
    assert empty_contents == [{"role": "model", "parts": [{"text": " "}]}]

    tools = [
        {
            "name": "get_scope",
            "description": "Return scope",
            "parameters": {
                "type": "object",
                "properties": {"a": {"type": "integer"}},
            },
        },
        {"name": "bare", "description": "No params"},
    ]
    assert to_gemini_tools(tools) == [
        {
            "functionDeclarations": [
                {
                    "name": "get_scope",
                    "description": "Return scope",
                    "parameters": {
                        "type": "object",
                        "properties": {"a": {"type": "integer"}},
                    },
                },
                {
                    "name": "bare",
                    "description": "No params",
                    "parameters": {"type": "object", "properties": {}},
                },
            ]
        }
    ]


def _gemini(handler, **overrides):
    options = dict(
        provider="google",
        model="gemini-test",
        base_url="https://generativelanguage.googleapis.com",
        api_key="google-secret",
        timeout=5.0,
    )
    options.update(overrides)
    settings = LLMSettings(**options)
    sleeps: list[float] = []
    client = GeminiClient(settings, transport=httpx.MockTransport(handler), sleep=sleeps.append)
    return client, sleeps


def test_gemini_request_shape_and_response_parsing():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "Thinking. "},
                                {"text": "hidden thought", "thought": True},
                                {"functionCall": {"name": "get_scope", "args": {"a": 1}}},
                                {"functionCall": {"name": "bad_args", "args": "not-an-object"}},
                                {"functionCall": {"name": "no_args"}},
                            ]
                        },
                        "finishReason": "STOP",
                    }
                ],
                "usageMetadata": {"totalTokenCount": 42},
            },
        )

    client, sleeps = _gemini(handler)
    messages = [
        {"role": "system", "content": "You are a tester."},
        {"role": "user", "content": "hello"},
        {
            "role": "assistant",
            "content": "",
            "tool_calls": [{"id": "c1", "name": "get_scope", "arguments": {"a": 1}}],
        },
        {"role": "tool", "tool_call_id": "c1", "name": "get_scope", "content": '{"ok": true}'},
    ]
    tools = [
        {
            "name": "get_scope",
            "description": "Return scope",
            "parameters": {"type": "object", "properties": {}},
        }
    ]
    resp = client.chat(messages, tools)

    assert captured["url"] == (
        "https://generativelanguage.googleapis.com/v1beta/models/"
        "gemini-test:generateContent"
    )
    assert "key=" not in captured["url"]
    assert captured["headers"]["x-goog-api-key"] == "google-secret"
    body = captured["body"]
    assert body["systemInstruction"] == {"parts": [{"text": "You are a tester."}]}
    assert [c["role"] for c in body["contents"]] == ["user", "model", "user"]
    assert body["contents"][1]["parts"][0] == {
        "functionCall": {"name": "get_scope", "args": {"a": 1}}
    }
    assert body["contents"][2]["parts"][0] == {
        "functionResponse": {"name": "get_scope", "response": {"ok": True}}
    }
    assert body["generationConfig"]["temperature"] == 0.2
    assert body["generationConfig"]["maxOutputTokens"] == 2048
    assert body["tools"] == [
        {
            "functionDeclarations": [
                {
                    "name": "get_scope",
                    "description": "Return scope",
                    "parameters": {"type": "object", "properties": {}},
                }
            ]
        }
    ]
    assert body["toolConfig"] == {"functionCallingConfig": {"mode": "AUTO"}}

    assert resp.content == "Thinking. "
    assert resp.stop_reason == "STOP"
    assert resp.usage == {"totalTokenCount": 42}
    assert [call.name for call in resp.tool_calls] == ["get_scope", "bad_args", "no_args"]
    assert resp.tool_calls[0].arguments == {"a": 1}
    assert resp.tool_calls[0].argument_error is None
    assert resp.tool_calls[1].arguments == {}
    assert resp.tool_calls[1].argument_error is not None
    assert resp.tool_calls[2].arguments == {}
    assert resp.tool_calls[2].argument_error is None
    assert sleeps == []


def test_gemini_endpoint_base_url_model_prefix_retry_and_errors():
    captured = {}

    def ok_handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "ok"}]}, "finishReason": "STOP"}]},
        )

    client, sleeps = _gemini(
        ok_handler, base_url="https://gemini.local/v1beta", model="models/gemini-x"
    )
    assert client.chat([{"role": "user", "content": "hi"}]).content == "ok"
    assert captured["url"] == "https://gemini.local/v1beta/models/gemini-x:generateContent"

    attempts = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
        )

    client, sleeps = _gemini(flaky)
    assert client.chat([{"role": "user", "content": "hi"}]).content == "ok"
    assert attempts["n"] == 2 and sleeps == [1.0]

    def bad_request(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": {"message": "bad model"}})

    client, sleeps = _gemini(bad_request)
    with pytest.raises(LLMError) as exc_info:
        client.chat([{"role": "user", "content": "hi"}])
    assert "400" in str(exc_info.value) and "bad model" in str(exc_info.value)
    assert sleeps == []

    def no_candidates(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"error": {"message": "missing"}})

    client, _ = _gemini(no_candidates)
    with pytest.raises(LLMError):
        client.chat([{"role": "user", "content": "hi"}])


def test_create_client_supports_new_providers_with_defaults():
    google = create_client(LLMSettings(provider="google", api_key="g-key"))
    assert isinstance(google, GeminiClient)
    assert google.settings.provider == "google"

    groq = create_client(LLMSettings(provider="groq", api_key="gsk-key"))
    assert isinstance(groq, OpenAICompatibleClient)
    assert groq.settings.base_url == "https://api.groq.com/openai/v1"
    assert groq.settings.model == "llama-3.3-70b-versatile"

    deepseek = create_client(LLMSettings(provider="deepseek", api_key="ds-key"))
    assert isinstance(deepseek, OpenAICompatibleClient)
    assert deepseek.settings.base_url == "https://api.deepseek.com/v1"
    assert deepseek.settings.model == "deepseek-chat"

    ollama = create_client(LLMSettings(provider="ollama"))
    assert isinstance(ollama, OpenAICompatibleClient)
    assert ollama.settings.base_url == "http://localhost:11434/v1"
    assert ollama.settings.model == "qwen2.5:7b"


def test_route_orchestrate_bulk_and_local_only(monkeypatch):
    monkeypatch.setenv("GOOGLE_API_KEY", "g-key")
    orchestrator = route("orchestrate")
    assert isinstance(orchestrator, GeminiClient)
    assert orchestrator.settings.provider == "google"
    assert orchestrator.settings.model == "gemini-2.5-flash"
    assert orchestrator.settings.base_url == "https://generativelanguage.googleapis.com"
    assert orchestrator.settings.api_key == "g-key"

    monkeypatch.setenv("GROQ_API_KEY", "gsk-key")
    monkeypatch.setenv("DEEPSEEK_API_KEY", "ds-key")
    bulk = route("bulk")
    assert isinstance(bulk, OpenAICompatibleClient)
    assert bulk.settings.provider == "groq"
    assert bulk.settings.model == "llama-3.3-70b-versatile"
    assert bulk.settings.base_url == "https://api.groq.com/openai/v1"
    assert bulk.settings.api_key == "gsk-key"

    monkeypatch.delenv("GROQ_API_KEY")
    bulk = route("bulk")
    assert bulk.settings.provider == "deepseek"
    assert bulk.settings.model == "deepseek-chat"
    assert bulk.settings.base_url == "https://api.deepseek.com/v1"
    assert bulk.settings.api_key == "ds-key"

    monkeypatch.delenv("DEEPSEEK_API_KEY")
    bulk = route("bulk")
    assert isinstance(bulk, OpenAICompatibleClient)
    assert bulk.settings.provider == "ollama"
    assert bulk.settings.base_url == "http://localhost:11434/v1"
    assert bulk.settings.model == "qwen2.5:7b"
    assert bulk.settings.api_key == "ollama"

    local = route("local_only")
    assert isinstance(local, OpenAICompatibleClient)
    assert local.settings.provider == "ollama"
    assert local.settings.api_key == "ollama"


def test_route_uses_settings_fields_and_passes_transport():
    transport = httpx.MockTransport(
        lambda request: httpx.Response(
            200,
            json={"candidates": [{"content": {"parts": [{"text": "ok"}]}}]},
        )
    )
    settings = make_settings(
        llm=LLMSettings(
            provider="",
            google_api_key="cfg-google",
            google_model="gemini-custom",
            google_base_url="https://gemini.test",
            groq_api_key="cfg-groq",
            deepseek_api_key="cfg-deepseek",
        )
    )
    orchestrator = route("orchestrate", settings, transport=transport)
    assert isinstance(orchestrator, GeminiClient)
    assert orchestrator.settings.provider == "google"
    assert orchestrator.settings.api_key == "cfg-google"
    assert orchestrator.settings.model == "gemini-custom"
    assert orchestrator.settings.base_url == "https://gemini.test"
    assert orchestrator.chat([{"role": "user", "content": "hi"}]).content == "ok"

    bulk = route("bulk", settings)
    assert isinstance(bulk, OpenAICompatibleClient)
    assert bulk.settings.provider == "groq"
    assert bulk.settings.api_key == "cfg-groq"

    local = route("local_only", settings)
    assert local.settings.provider == "ollama"


def test_route_paid_provider_guardrail_and_opt_in():
    settings = make_settings(
        llm=LLMSettings(provider="openai", api_key="sk-paid", allow_paid_providers=False)
    )
    with pytest.raises(ConfigError) as exc_info:
        route("orchestrate", settings)
    message = str(exc_info.value)
    assert "paid provider" in message
    assert "allow_paid_providers" in message

    for provider in ("openai", "anthropic"):
        with pytest.raises(ConfigError, match="allow_paid_providers"):
            route("orchestrate", settings, provider=provider)
    with pytest.raises(ConfigError, match="allow_paid_providers"):
        route("openai", settings)
    with pytest.raises(ConfigError, match="allow_paid_providers"):
        route("anthropic", settings)
    with pytest.raises(ConfigError, match="allow_paid_providers"):
        route("bulk", settings)

    allowed_openai = make_settings(
        llm=LLMSettings(provider="openai", api_key="sk-paid", allow_paid_providers=True)
    )
    client = route("orchestrate", allowed_openai, provider="openai")
    assert isinstance(client, OpenAICompatibleClient)
    assert client.settings.provider == "openai"
    assert client.settings.api_key == "sk-paid"
    assert client.settings.model == "gpt-4o-mini"

    allowed_anthropic = make_settings(
        llm=LLMSettings(
            provider="anthropic", api_key="sk-ant-paid", allow_paid_providers=True
        )
    )
    client = route("orchestrate", allowed_anthropic, provider="anthropic")
    assert isinstance(client, AnthropicClient)
    assert client.settings.provider == "anthropic"
    assert client.settings.api_key == "sk-ant-paid"
    assert client.settings.model == "claude-sonnet-5"


def test_route_paid_opt_in_via_environment_and_errors(monkeypatch):
    monkeypatch.setenv("OPENAI_API_KEY", "sk-env-paid")
    with pytest.raises(ConfigError, match="allow_paid_providers"):
        route("openai")

    monkeypatch.setenv("ARGUS_LLM_ALLOW_PAID_PROVIDERS", "true")
    client = route("openai")
    assert isinstance(client, OpenAICompatibleClient)
    assert client.settings.provider == "openai"
    assert client.settings.api_key == "sk-env-paid"

    with pytest.raises(ConfigError, match="unknown route task"):
        route("bogus")
    with pytest.raises(ConfigError, match="unsupported llm provider"):
        route("orchestrate", provider="bogus")


def test_route_missing_orchestrator_key_is_a_clear_config_error():
    with pytest.raises(ConfigError) as exc_info:
        route("orchestrate")
    message = str(exc_info.value)
    assert "google" in message
    assert "GOOGLE_API_KEY" in message and "GEMINI_API_KEY" in message


def test_build_orchestrator_llm_routes_main_reasoning_to_google(monkeypatch):
    none_settings = make_settings(llm=LLMSettings(provider="none"))
    assert build_orchestrator_llm(none_settings) is None

    google_settings = make_settings(
        llm=LLMSettings(provider="google", google_api_key="g-key")
    )
    client = build_orchestrator_llm(google_settings)
    assert isinstance(client, GeminiClient)
    assert client.settings.provider == "google"
    assert client.settings.model == "gemini-2.5-flash"
    assert client.settings.api_key == "g-key"

    called = {}
    sentinel = object()

    def fake_route(task_type, settings=None, **kwargs):
        called["task"] = task_type
        called["settings"] = settings
        return sentinel

    monkeypatch.setattr(agent_module, "route", fake_route)
    assert build_orchestrator_llm(google_settings) is sentinel
    assert called["task"] == "orchestrate"
    assert called["settings"] is google_settings


def test_run_agent_builds_orchestrator_when_llm_is_omitted(tmp_path, monkeypatch):
    class StubLLM:
        def __init__(self):
            self.calls = 0

        def chat(self, messages, tools=None):
            self.calls += 1
            return LLMResponse(content="orchestrated done")

    policy = make_policy(["*.example.com"], block_private_ips=False)
    ctx, store, rid = make_ctx(tmp_path, policy)
    stub = StubLLM()
    seen = {}

    def fake_build(settings, **kwargs):
        seen["settings"] = settings
        return stub

    monkeypatch.setattr(agent_module, "build_orchestrator_llm", fake_build)
    inventory = {
        "targets": ["example.com"],
        "live_urls": [],
        "subdomains_total": 0,
        "subdomains_sample": [],
        "endpoints_total": 0,
        "endpoints_sample": [],
        "forms_sample": [],
        "scripts_sample": [],
        "header_checks": [],
        "crawl": [],
        "notes": [],
        "errors": [],
        "budget_exhausted": False,
    }
    try:
        outcome = run_agent(ctx, build_default_registry(), None, inventory)
        assert outcome.final_message == "orchestrated done"
        assert outcome.stopped_reason == "completed"
        assert seen["settings"] is ctx.settings
        assert stub.calls == 1
    finally:
        ctx.http.close()
        store.close()
