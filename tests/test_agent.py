"""Tests for the agent loop, prompts and LLM provider translation."""

from __future__ import annotations

import json

import httpx
import pytest

from argus.agent import _truncate_result, run_agent
from argus.config import LLMSettings
from argus.llm import (
    AnthropicClient,
    LLMError,
    LLMResponse,
    OpenAICompatibleClient,
    ToolCall,
    create_client,
    to_anthropic_messages,
    to_openai_messages,
)
from argus.safety import KillSwitch
from argus.tools import build_default_registry
from conftest import make_ctx, make_policy

PUBLIC_RESOLVER = lambda host: ["93.184.216.34"]  # noqa: E731


class ScriptedLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.calls: list[list[dict]] = []
        self.tools_seen: list = []

    def chat(self, messages, tools=None):
        self.calls.append(json.loads(json.dumps(messages)))
        self.tools_seen.append(tools)
        if not self.responses:
            raise AssertionError("scripted LLM ran out of responses")
        response = self.responses.pop(0)
        if isinstance(response, Exception):
            raise response
        return response


def call(name: str, args: dict, cid: str | None = None, error: str | None = None) -> ToolCall:
    return ToolCall(id=cid or f"call_{name}", name=name, arguments=args, argument_error=error)


def _setup(tmp_path, *, active=False, rps=100.0, forbidden=None):
    policy = make_policy(
        ["*.example.com"],
        active_testing=active,
        forbidden=forbidden or [],
        rps=rps,
        block_private_ips=False,
    )
    ctx, store, rid = make_ctx(tmp_path, policy, resolver=PUBLIC_RESOLVER, active=active)
    registry = build_default_registry()
    inventory = {
        "targets": ["example.com"],
        "live_urls": [
            {
                "url": "https://api.example.com/",
                "final_url": "https://api.example.com/",
                "status": 200,
                "title": "API",
                "tech": ["nginx"],
            }
        ],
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
    return ctx, store, rid, registry, inventory


def test_agent_tool_loop_records_findings_and_blocks_out_of_scope(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    finding_args = {
        "title": "Missing security header",
        "category": "misconfig",
        "severity": "low",
        "confidence": "high",
        "target": "https://api.example.com/",
        "evidence": "GET https://api.example.com/ returned no CSP header",
    }
    llm = ScriptedLLM(
        [
            LLMResponse(content="Checking scope and recording", tool_calls=[call("get_scope", {}), call("record_finding", finding_args)]),
            LLMResponse(content="Trying an out-of-scope request", tool_calls=[call("http_request", {"url": "https://evil.net/"})]),
            LLMResponse(content="All done: recorded 1 finding, 1 request denied."),
        ]
    )
    outcome = run_agent(ctx, registry, llm, inventory)

    assert outcome.stopped_reason == "completed"
    assert outcome.steps == 3
    assert outcome.tool_calls == 3
    assert outcome.denied_calls == 1
    assert outcome.failed_calls == 0
    assert "All done" in outcome.final_message

    findings = store.list_findings(rid)
    assert len(findings) == 1 and findings[0]["title"] == "Missing security header"

    # System + user prompt content
    first_call = llm.calls[0]
    assert [m["role"] for m in first_call] == ["system", "user"]
    assert "Hard rules" in first_call[0]["content"]
    assert "Test Program" in first_call[0]["content"]
    assert "*.example.com" in first_call[0]["content"]
    assert "https://api.example.com/" in first_call[1]["content"]
    # Tool schemas passed to the LLM
    assert any(t["name"] == "record_finding" for t in llm.tools_seen[0])

    # Second LLM call sees assistant tool_calls + tool results
    second_call = llm.calls[1]
    assert [m["role"] for m in second_call] == ["system", "user", "assistant", "tool", "tool"]
    assistant = second_call[2]
    assert [c["name"] for c in assistant["tool_calls"]] == ["get_scope", "record_finding"]
    scope_result = json.loads(second_call[3]["content"])
    assert scope_result["ok"] is True
    finding_result = json.loads(second_call[4]["content"])
    assert finding_result["ok"] is True and finding_result["result"]["recorded"] is True

    # Third LLM call sees the denial
    third_call = llm.calls[2]
    denied_message = [m for m in third_call if m["role"] == "tool" and m["name"] == "http_request"][-1]
    denied_result = json.loads(denied_message["content"])
    assert denied_result["denied"] is True
    assert denied_result["error_type"] == "OutOfScopeError"

    # Audit trail contains auth denials and tool events
    tool_events = store.list_events(rid, "tool")
    assert any(e["tool"] == "http_request" and e["decision"] == "denied" for e in tool_events)
    ctx.http.close()
    store.close()


def test_agent_max_tool_calls_budget(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    llm = ScriptedLLM(
        [
            LLMResponse(
                content="",
                tool_calls=[call("get_scope", {}, "c1"), call("get_scope", {}, "c2"), call("get_scope", {}, "c3")],
            )
        ]
    )
    outcome = run_agent(ctx, registry, llm, inventory, max_steps=5, max_tool_calls=2)
    assert outcome.stopped_reason == "max_tool_calls"
    assert outcome.tool_calls == 2
    assert "budget" in outcome.final_message.lower()
    ctx.http.close()
    store.close()


def test_agent_max_steps(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    llm = ScriptedLLM([LLMResponse(content="", tool_calls=[call("get_scope", {}, f"c{i}")]) for i in range(5)])
    outcome = run_agent(ctx, registry, llm, inventory, max_steps=2, max_tool_calls=10)
    assert outcome.stopped_reason == "max_steps"
    assert outcome.steps == 2
    assert outcome.tool_calls == 2
    assert len(llm.calls) == 2
    assert "step limit" in outcome.final_message
    ctx.http.close()
    store.close()


def test_agent_kill_switch_stops_before_calling_llm(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    stop = tmp_path / "STOP"
    stop.write_text("halt")
    ctx.guard.kill_switch = KillSwitch(stop)
    llm = ScriptedLLM([LLMResponse(content="should not be reached")])
    outcome = run_agent(ctx, registry, llm, inventory)
    assert outcome.stopped_reason == "kill_switch"
    assert llm.calls == []
    assert outcome.tool_calls == 0
    ctx.http.close()
    store.close()


def test_agent_invalid_tool_arguments_are_reported_back(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    llm = ScriptedLLM(
        [
            LLMResponse(content="", tool_calls=[call("get_scope", {}, "c1", error="invalid JSON in arguments")]),
            LLMResponse(content="", tool_calls=[call("no_such_tool", {}, "c2")]),
            LLMResponse(content="done"),
        ]
    )
    outcome = run_agent(ctx, registry, llm, inventory)
    assert outcome.stopped_reason == "completed"
    assert outcome.failed_calls == 2
    assert outcome.denied_calls == 0
    second_call = llm.calls[1]
    first_tool_msg = [m for m in second_call if m["role"] == "tool"][0]
    result = json.loads(first_tool_msg["content"])
    assert result["ok"] is False and result["error_type"] == "invalid_arguments"
    third_call = llm.calls[2]
    unknown_msg = [m for m in third_call if m["role"] == "tool"][-1]
    assert json.loads(unknown_msg["content"])["error_type"] == "unknown_tool"
    ctx.http.close()
    store.close()


def test_agent_kill_switch_engaged_mid_run(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    stop = tmp_path / "STOP"

    class KillAfterFirstLLM(ScriptedLLM):
        def chat(self, messages, tools=None):
            # Engage the kill switch right before the agent would execute tools
            stop.write_text("halt")
            return super().chat(messages, tools)

    ctx.guard.kill_switch = KillSwitch(stop)
    llm = KillAfterFirstLLM(
        [LLMResponse(content="", tool_calls=[call("get_scope", {}, "c1")])]
    )
    outcome = run_agent(ctx, registry, llm, inventory)
    assert outcome.stopped_reason == "kill_switch"
    ctx.http.close()
    store.close()


def test_truncate_result_is_valid_json():
    payload = {"ok": True, "result": {"data": "x" * 5000}}
    text = _truncate_result(payload, 300)
    parsed = json.loads(text)
    assert parsed["truncated"] is True
    assert len(text) < 400


def test_agent_llm_error_propagates(tmp_path):
    ctx, store, rid, registry, inventory = _setup(tmp_path)
    llm = ScriptedLLM([LLMError("boom")])
    with pytest.raises(LLMError):
        run_agent(ctx, registry, llm, inventory)
    ctx.http.close()
    store.close()


# ---------------------------------------------------------------------------
# LLM provider translation
# ---------------------------------------------------------------------------
def test_to_openai_messages_conversion():
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hi"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "c1", "name": "get_scope", "arguments": {"a": 1}}]},
        {"role": "tool", "tool_call_id": "c1", "name": "get_scope", "content": "{\"ok\": true}"},
    ]
    converted = to_openai_messages(messages)
    assert converted[0] == {"role": "system", "content": "sys"}
    assert converted[2]["role"] == "assistant"
    assert converted[2]["content"] is None
    assert converted[2]["tool_calls"][0]["function"]["name"] == "get_scope"
    assert json.loads(converted[2]["tool_calls"][0]["function"]["arguments"]) == {"a": 1}
    assert converted[3] == {
        "role": "tool",
        "tool_call_id": "c1",
        "content": "{\"ok\": true}",
        "name": "get_scope",
    }


def _openai(handler, **overrides):
    settings = LLMSettings(
        provider="openai",
        model="test-model",
        base_url="https://llm.test/v1",
        api_key="sk-test",
        timeout=5.0,
        **overrides,
    )
    sleeps: list[float] = []
    client = OpenAICompatibleClient(
        settings, transport=httpx.MockTransport(handler), sleep=sleeps.append
    )
    return client, sleeps


def test_openai_compatible_request_and_response_parsing():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "choices": [
                    {
                        "message": {
                            "content": "thinking",
                            "tool_calls": [
                                {"id": "call_1", "type": "function", "function": {"name": "get_scope", "arguments": "{\"a\": 1}"}},
                                {"id": "call_2", "type": "function", "function": {"name": "bad_json", "arguments": "not json"}},
                                {"id": "call_3", "type": "function", "function": {"name": "no_args", "arguments": ""}},
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ],
                "usage": {"total_tokens": 42},
            },
        )

    client, sleeps = _openai(handler)
    messages = [
        {"role": "system", "content": "sys"},
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "prev", "name": "get_scope", "arguments": {"a": 1}}]},
        {"role": "tool", "tool_call_id": "prev", "name": "get_scope", "content": "{\"ok\": true}"},
    ]
    tools = [{"name": "get_scope", "description": "d", "parameters": {"type": "object", "properties": {}}}]
    resp = client.chat(messages, tools)

    assert captured["url"] == "https://llm.test/v1/chat/completions"
    assert captured["headers"]["authorization"] == "Bearer sk-test"
    body = captured["body"]
    assert body["model"] == "test-model"
    assert body["tools"][0]["type"] == "function"
    assert body["tools"][0]["function"]["name"] == "get_scope"
    assert body["tool_choice"] == "auto"
    assistant_msg = body["messages"][2]
    assert json.loads(assistant_msg["tool_calls"][0]["function"]["arguments"]) == {"a": 1}
    assert body["messages"][3]["tool_call_id"] == "prev"

    assert resp.content == "thinking"
    assert resp.stop_reason == "tool_calls"
    assert resp.usage == {"total_tokens": 42}
    assert len(resp.tool_calls) == 3
    assert resp.tool_calls[0].arguments == {"a": 1} and resp.tool_calls[0].argument_error is None
    assert resp.tool_calls[1].argument_error is not None
    assert resp.tool_calls[2].arguments == {} and resp.tool_calls[2].argument_error is None
    assert sleeps == []


def test_openai_retry_on_429_and_error_handling():
    attempts = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    client, sleeps = _openai(flaky)
    resp = client.chat([{"role": "user", "content": "hi"}])
    assert resp.content == "ok"
    assert attempts["n"] == 2
    assert sleeps == [1.0]

    def bad_request(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": {"message": "bad model"}})

    client, sleeps = _openai(bad_request)
    with pytest.raises(LLMError) as exc_info:
        client.chat([{"role": "user", "content": "hi"}])
    assert "400" in str(exc_info.value) and "bad model" in str(exc_info.value)
    assert sleeps == []

    def not_json(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, text="<html>oops</html>")

    client, sleeps = _openai(not_json)
    with pytest.raises(LLMError):
        client.chat([{"role": "user", "content": "hi"}])

    def no_choices(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"unexpected": True})

    client, sleeps = _openai(no_choices)
    with pytest.raises(LLMError):
        client.chat([{"role": "user", "content": "hi"}])


def _anthropic(handler, **overrides):
    settings = LLMSettings(
        provider="anthropic",
        model="claude-test",
        base_url="https://api.anthropic.test",
        api_key="sk-ant-test",
        timeout=5.0,
        **overrides,
    )
    sleeps: list[float] = []
    client = AnthropicClient(settings, transport=httpx.MockTransport(handler), sleep=sleeps.append)
    return client, sleeps


def test_to_anthropic_messages_merges_tool_results_and_converts_blocks():
    messages = [
        {"role": "system", "content": "You are a tester."},
        {"role": "user", "content": "hello"},
        {
            "role": "assistant",
            "content": "Checking",
            "tool_calls": [{"id": "t1", "name": "get_scope", "arguments": {"a": 1}}, {"id": "t2", "name": "list_assets", "arguments": {}}],
        },
        {"role": "tool", "tool_call_id": "t1", "name": "get_scope", "content": "r1"},
        {"role": "tool", "tool_call_id": "t2", "name": "list_assets", "content": "r2"},
        {"role": "assistant", "content": "done"},
    ]
    system, converted = to_anthropic_messages(messages)
    assert system == "You are a tester."
    assert [m["role"] for m in converted] == ["user", "assistant", "user", "assistant"]
    assert converted[0]["content"] == [{"type": "text", "text": "hello"}]
    assistant_blocks = converted[1]["content"]
    assert assistant_blocks[0] == {"type": "text", "text": "Checking"}
    assert assistant_blocks[1] == {"type": "tool_use", "id": "t1", "name": "get_scope", "input": {"a": 1}}
    assert assistant_blocks[2]["id"] == "t2"
    # Both tool results merged into a single user message
    tool_blocks = converted[2]["content"]
    assert [b["type"] for b in tool_blocks] == ["tool_result", "tool_result"]
    assert tool_blocks[0]["tool_use_id"] == "t1" and tool_blocks[0]["content"] == "r1"
    assert converted[3]["content"] == [{"type": "text", "text": "done"}]


def test_anthropic_request_and_response_parsing():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["headers"] = dict(request.headers)
        captured["body"] = json.loads(request.content)
        return httpx.Response(
            200,
            json={
                "content": [
                    {"type": "text", "text": "Looking around. "},
                    {"type": "text", "text": "Calling tool."},
                    {"type": "tool_use", "id": "toolu_1", "name": "get_scope", "input": {"a": 1}},
                ],
                "stop_reason": "tool_use",
                "usage": {"input_tokens": 10, "output_tokens": 5},
            },
        )

    client, sleeps = _anthropic(handler)
    messages = [
        {"role": "system", "content": "You are a tester."},
        {"role": "user", "content": "hello"},
        {"role": "assistant", "content": "", "tool_calls": [{"id": "t1", "name": "get_scope", "arguments": {"a": 1}}]},
        {"role": "tool", "tool_call_id": "t1", "name": "get_scope", "content": "{\"ok\": true}"},
    ]
    tools = [{"name": "get_scope", "description": "d", "parameters": {"type": "object", "properties": {"a": {"type": "integer"}}}}]
    resp = client.chat(messages, tools)

    assert captured["url"] == "https://api.anthropic.test/v1/messages"
    assert captured["headers"]["x-api-key"] == "sk-ant-test"
    assert "anthropic-version" in captured["headers"]
    body = captured["body"]
    assert body["model"] == "claude-test"
    assert body["system"] == "You are a tester."
    assert body["tools"][0]["name"] == "get_scope"
    assert body["tools"][0]["input_schema"] == tools[0]["parameters"]
    assert [m["role"] for m in body["messages"]] == ["user", "assistant", "user"]
    assert body["messages"][1]["content"] == [{"type": "tool_use", "id": "t1", "name": "get_scope", "input": {"a": 1}}]
    assert body["messages"][2]["content"][0]["type"] == "tool_result"

    assert resp.content == "Looking around. Calling tool."
    assert resp.stop_reason == "tool_use"
    assert resp.usage == {"input_tokens": 10, "output_tokens": 5}
    assert len(resp.tool_calls) == 1
    assert resp.tool_calls[0].id == "toolu_1"
    assert resp.tool_calls[0].name == "get_scope"
    assert resp.tool_calls[0].arguments == {"a": 1}
    assert sleeps == []


def test_anthropic_retry_and_error():
    attempts = {"n": 0}

    def flaky(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        if attempts["n"] == 1:
            return httpx.Response(529, text="overloaded")
        return httpx.Response(200, json={"content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn"})

    client, sleeps = _anthropic(flaky)
    resp = client.chat([{"role": "user", "content": "hi"}])
    assert resp.content == "ok"
    assert attempts["n"] == 2 and sleeps == [1.0]

    def invalid(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401, json={"error": "invalid api key"})

    client, sleeps = _anthropic(invalid)
    with pytest.raises(LLMError) as exc_info:
        client.chat([{"role": "user", "content": "hi"}])
    assert "401" in str(exc_info.value)


def test_create_client_providers():
    assert create_client(LLMSettings(provider="none")) is None
    assert isinstance(create_client(LLMSettings(provider="openai", api_key="k")), OpenAICompatibleClient)
    assert isinstance(
        create_client(LLMSettings(provider="ollama", base_url="http://localhost:11434/v1")),
        OpenAICompatibleClient,
    )
    assert isinstance(create_client(LLMSettings(provider="anthropic", api_key="k")), AnthropicClient)
    with pytest.raises(LLMError):
        create_client(LLMSettings(provider="bogus"))
