"""Provider-agnostic LLM clients with tool calling.

Provider-neutral message format used by the agent::

    {"role": "system",  "content": str}
    {"role": "user",    "content": str}
    {"role": "assistant", "content": str,
     "tool_calls": [{"id": str, "name": str, "arguments": dict}]}
    {"role": "tool", "tool_call_id": str, "name": str, "content": str}
"""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from .config import LLMSettings


class LLMError(RuntimeError):
    """Raised for any LLM transport / API / parsing failure."""


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any] = field(default_factory=dict)
    argument_error: str | None = None


@dataclass
class LLMResponse:
    content: str = ""
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = ""
    usage: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Shared HTTP helper with retry on transient errors
# ---------------------------------------------------------------------------
class LLMClient:
    def __init__(
        self,
        settings: LLMSettings,
        *,
        transport: httpx.BaseTransport | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.settings = settings
        self._transport = transport
        self._sleep = sleep

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        raise NotImplementedError

    def _post_json(self, url: str, payload: dict[str, Any], headers: dict[str, str]) -> dict[str, Any]:
        request_headers = {
            "Content-Type": "application/json",
            "User-Agent": "Argus/0.1",
            **headers,
        }
        last_error = "unknown error"
        timeout = httpx.Timeout(self.settings.timeout, connect=15.0)
        with httpx.Client(timeout=timeout, transport=self._transport) as client:
            for attempt in range(3):
                try:
                    response = client.post(url, json=payload, headers=request_headers)
                except httpx.HTTPError as exc:
                    last_error = f"{type(exc).__name__}: {exc}"
                    if attempt < 2:
                        self._sleep(min(2**attempt, 8))
                        continue
                    break
                if response.status_code in (408, 409, 429, 500, 502, 503, 504, 529):
                    last_error = f"HTTP {response.status_code}: {response.text[:500]}"
                    if attempt < 2:
                        delay = float(min(2**attempt, 8))
                        retry_after = response.headers.get("retry-after", "")
                        if retry_after.isdigit():
                            delay = float(min(int(retry_after), 10))
                        self._sleep(delay)
                        continue
                if response.status_code >= 400:
                    raise LLMError(f"LLM API error HTTP {response.status_code}: {response.text[:800]}")
                try:
                    data = response.json()
                except ValueError as exc:
                    raise LLMError(f"LLM returned a non-JSON response: {response.text[:300]}") from exc
                if not isinstance(data, dict):
                    raise LLMError("LLM returned an unexpected response structure")
                return data
        raise LLMError(f"LLM request failed after retries: {last_error}")


# ---------------------------------------------------------------------------
# OpenAI-compatible (OpenAI, Ollama, OpenRouter, LM Studio, vLLM, ...)
# ---------------------------------------------------------------------------
def to_openai_messages(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for message in messages:
        role = message.get("role")
        if role == "tool":
            entry: dict[str, Any] = {
                "role": "tool",
                "tool_call_id": message.get("tool_call_id", ""),
                "content": message.get("content") or " ",
            }
            if message.get("name"):
                entry["name"] = message["name"]
            out.append(entry)
        elif role == "assistant":
            entry = {"role": "assistant", "content": message.get("content") or None}
            calls = message.get("tool_calls") or []
            if calls:
                entry["tool_calls"] = [
                    {
                        "id": call.get("id") or f"call_{index}",
                        "type": "function",
                        "function": {
                            "name": call.get("name", ""),
                            "arguments": json.dumps(call.get("arguments") or {}),
                        },
                    }
                    for index, call in enumerate(calls)
                ]
            out.append(entry)
        else:
            out.append({"role": role, "content": message.get("content") or ""})
    return out


def to_openai_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": tool["name"],
                "description": tool.get("description", ""),
                "parameters": tool.get("parameters", {"type": "object", "properties": {}}),
            },
        }
        for tool in tools
    ]


class OpenAICompatibleClient(LLMClient):
    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        s = self.settings
        payload: dict[str, Any] = {
            "model": s.model,
            "messages": to_openai_messages(messages),
            "temperature": s.temperature,
            "max_tokens": s.max_tokens,
        }
        if tools:
            payload["tools"] = to_openai_tools(tools)
            payload["tool_choice"] = "auto"
        headers = {"Authorization": f"Bearer {s.api_key}"} if s.api_key else {}
        url = s.base_url.rstrip("/") + "/chat/completions"
        data = self._post_json(url, payload, headers)

        choices = data.get("choices")
        if not isinstance(choices, list) or not choices:
            raise LLMError(f"LLM response missing 'choices': {str(data)[:300]}")
        choice = choices[0] or {}
        message = choice.get("message") or {}
        content = message.get("content") or ""
        if isinstance(content, list):
            content = "".join(
                str(part.get("text", "")) if isinstance(part, dict) else str(part) for part in content
            )
        tool_calls: list[ToolCall] = []
        for index, raw in enumerate(message.get("tool_calls") or []):
            raw = raw or {}
            function = raw.get("function") or {}
            name = str(function.get("name") or "")
            arguments: dict[str, Any] = {}
            argument_error: str | None = None
            raw_args = function.get("arguments")
            if isinstance(raw_args, dict):
                arguments = raw_args
            elif isinstance(raw_args, str):
                if raw_args.strip():
                    try:
                        parsed = json.loads(raw_args)
                    except json.JSONDecodeError as exc:
                        argument_error = f"invalid JSON in arguments: {exc}"
                    else:
                        if isinstance(parsed, dict):
                            arguments = parsed
                        else:
                            argument_error = "tool arguments must be a JSON object"
            elif raw_args is not None:
                argument_error = "unsupported tool arguments type"
            tool_calls.append(
                ToolCall(
                    id=str(raw.get("id") or f"call_{index}"),
                    name=name,
                    arguments=arguments,
                    argument_error=argument_error,
                )
            )
        return LLMResponse(
            content=str(content),
            tool_calls=tool_calls,
            stop_reason=str(choice.get("finish_reason") or ""),
            usage=data.get("usage") if isinstance(data.get("usage"), dict) else None,
        )


# ---------------------------------------------------------------------------
# Anthropic Messages API
# ---------------------------------------------------------------------------
def to_anthropic_messages(messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    system_parts: list[str] = []
    out: list[dict[str, Any]] = []

    def add(role: str, blocks: list[dict[str, Any]]) -> None:
        if out and out[-1]["role"] == role:
            out[-1]["content"].extend(blocks)
        else:
            out.append({"role": role, "content": list(blocks)})

    for message in messages:
        role = message.get("role")
        if role == "system":
            system_parts.append(str(message.get("content") or ""))
        elif role == "user":
            add("user", [{"type": "text", "text": str(message.get("content") or " ")}])
        elif role == "assistant":
            blocks: list[dict[str, Any]] = []
            if message.get("content"):
                blocks.append({"type": "text", "text": str(message["content"])})
            for call in message.get("tool_calls") or []:
                args = call.get("arguments")
                blocks.append(
                    {
                        "type": "tool_use",
                        "id": str(call.get("id") or ""),
                        "name": str(call.get("name") or ""),
                        "input": args if isinstance(args, dict) else {},
                    }
                )
            if not blocks:
                blocks.append({"type": "text", "text": " "})
            add("assistant", blocks)
        elif role == "tool":
            add(
                "user",
                [
                    {
                        "type": "tool_result",
                        "tool_use_id": str(message.get("tool_call_id") or ""),
                        "content": str(message.get("content") or " "),
                    }
                ],
            )
    return "\n\n".join(part for part in system_parts if part), out


class AnthropicClient(LLMClient):
    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        s = self.settings
        system, converted = to_anthropic_messages(messages)
        payload: dict[str, Any] = {
            "model": s.model,
            "max_tokens": s.max_tokens,
            "messages": converted,
            "temperature": s.temperature,
        }
        if system:
            payload["system"] = system
        if tools:
            payload["tools"] = [
                {
                    "name": tool["name"],
                    "description": tool.get("description", ""),
                    "input_schema": tool.get("parameters", {"type": "object", "properties": {}}),
                }
                for tool in tools
            ]
        headers = {
            "x-api-key": s.api_key,
            "anthropic-version": "2023-06-01",
        }
        url = s.base_url.rstrip("/") + "/v1/messages"
        data = self._post_json(url, payload, headers)

        blocks = data.get("content")
        if not isinstance(blocks, list):
            raise LLMError(f"Anthropic response missing 'content': {str(data)[:300]}")
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for block in blocks:
            if not isinstance(block, dict):
                continue
            btype = block.get("type")
            if btype == "text":
                text_parts.append(str(block.get("text") or ""))
            elif btype == "tool_use":
                raw_input = block.get("input")
                if isinstance(raw_input, dict):
                    arguments = raw_input
                    error = None
                else:
                    arguments = {}
                    error = "tool input must be a JSON object"
                tool_calls.append(
                    ToolCall(
                        id=str(block.get("id") or f"toolu_{len(tool_calls)}"),
                        name=str(block.get("name") or ""),
                        arguments=arguments,
                        argument_error=error,
                    )
                )
        usage = data.get("usage")
        return LLMResponse(
            content="".join(text_parts),
            tool_calls=tool_calls,
            stop_reason=str(data.get("stop_reason") or ""),
            usage=usage if isinstance(usage, dict) else None,
        )


def create_client(
    settings: LLMSettings,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> LLMClient | None:
    provider = (settings.provider or "none").strip().lower()
    if provider in ("", "none"):
        return None
    if provider in ("openai", "ollama"):
        return OpenAICompatibleClient(settings, transport=transport, sleep=sleep)
    if provider == "anthropic":
        return AnthropicClient(settings, transport=transport, sleep=sleep)
    raise LLMError(f"unsupported LLM provider: {provider!r}")
