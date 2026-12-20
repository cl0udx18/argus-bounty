"""Provider-agnostic LLM clients with tool calling.

Provider-neutral message format used by the agent::

    {"role": "system",  "content": str}
    {"role": "user",    "content": str}
    {"role": "assistant", "content": str,
     "tool_calls": [{"id": str, "name": str, "arguments": dict}]}
    {"role": "tool", "tool_call_id": str, "name": str, "content": str}
"""

from __future__ import annotations

import copy
import json
import os
import time
from dataclasses import dataclass, field
from typing import Any, Callable

import httpx

from .config import (
    DEFAULT_BASE_URLS,
    DEFAULT_MODELS,
    PAID_PROVIDERS,
    ConfigError,
    LLMSettings,
    Settings,
)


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


# ---------------------------------------------------------------------------
# Google Gemini API (AI Studio / generativelanguage.googleapis.com)
# ---------------------------------------------------------------------------
def to_gemini_messages(messages: list[dict[str, Any]]) -> tuple[str, list[dict[str, Any]]]:
    """Translate neutral messages into Gemini ``systemInstruction`` + contents.

    Returns ``(system_text, contents)`` where each content entry is
    ``{"role": "user"|"model", "parts": [...]}``. Consecutive same-role
    messages are merged, which Gemini requires for tool responses.
    """
    system_parts: list[str] = []
    contents: list[dict[str, Any]] = []
    tool_names_by_id: dict[str, str] = {}

    def add(role: str, parts: list[dict[str, Any]]) -> None:
        if contents and contents[-1]["role"] == role:
            contents[-1]["parts"].extend(parts)
        else:
            contents.append({"role": role, "parts": list(parts)})

    for message in messages:
        role = message.get("role")
        if role == "system":
            text = str(message.get("content") or "")
            if text:
                system_parts.append(text)
        elif role == "user":
            add("user", [{"text": str(message.get("content") or " ")}])
        elif role == "assistant":
            parts: list[dict[str, Any]] = []
            if message.get("content"):
                parts.append({"text": str(message["content"])})
            for call in message.get("tool_calls") or []:
                call_id = str(call.get("id") or "")
                name = str(call.get("name") or "")
                if call_id:
                    tool_names_by_id[call_id] = name
                args = call.get("arguments")
                parts.append(
                    {
                        "functionCall": {
                            "name": name,
                            "args": args if isinstance(args, dict) else {},
                        }
                    }
                )
            if not parts:
                parts.append({"text": " "})
            add("model", parts)
        elif role == "tool":
            call_id = str(message.get("tool_call_id") or "")
            name = str(message.get("name") or tool_names_by_id.get(call_id) or "")
            raw_content = message.get("content")
            response: Any
            if isinstance(raw_content, dict):
                response = raw_content
            elif isinstance(raw_content, list):
                response = {"result": raw_content}
            else:
                text = str(raw_content or " ")
                try:
                    parsed = json.loads(text)
                except (json.JSONDecodeError, TypeError):
                    response = {"result": text}
                else:
                    response = parsed if isinstance(parsed, dict) else {"result": parsed}
            add(
                "user",
                [
                    {
                        "functionResponse": {
                            "name": name,
                            "response": response,
                        }
                    }
                ],
            )
    return "\n\n".join(system_parts), contents


def to_gemini_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    declarations = []
    for tool in tools:
        declaration: dict[str, Any] = {
            "name": tool["name"],
            "description": tool.get("description", ""),
            "parameters": tool.get("parameters", {"type": "object", "properties": {}}),
        }
        declarations.append(declaration)
    return [{"functionDeclarations": declarations}]


class GeminiClient(LLMClient):
    """Google AI Studio Gemini ``generateContent`` client."""

    def _endpoint_url(self, base_url: str, model: str) -> str:
        base = (base_url or DEFAULT_BASE_URLS["google"]).rstrip("/")
        model_name = (model or DEFAULT_MODELS["google"]).strip()
        if model_name.startswith("models/"):
            model_name = model_name[len("models/") :]
        if base.endswith("/v1beta") or base.endswith("/v1"):
            return f"{base}/models/{model_name}:generateContent"
        return f"{base}/v1beta/models/{model_name}:generateContent"

    def chat(self, messages: list[dict[str, Any]], tools: list[dict[str, Any]] | None = None) -> LLMResponse:
        s = self.settings
        system, contents = to_gemini_messages(messages)
        payload: dict[str, Any] = {
            "contents": contents,
            "generationConfig": {
                "temperature": s.temperature,
                "maxOutputTokens": s.max_tokens,
            },
        }
        if system:
            payload["systemInstruction"] = {"parts": [{"text": system}]}
        if tools:
            payload["tools"] = to_gemini_tools(tools)
            payload["toolConfig"] = {"functionCallingConfig": {"mode": "AUTO"}}
        headers = {"x-goog-api-key": s.api_key}
        url = self._endpoint_url(s.base_url, s.model)
        data = self._post_json(url, payload, headers)

        candidates = data.get("candidates")
        if not isinstance(candidates, list) or not candidates:
            error = data.get("error")
            raise LLMError(f"Gemini response missing 'candidates': {str(error or data)[:300]}")
        candidate = candidates[0] or {}
        content = candidate.get("content") or {}
        parts = content.get("parts") or []
        text_parts: list[str] = []
        tool_calls: list[ToolCall] = []
        for part in parts:
            if not isinstance(part, dict):
                continue
            if "text" in part and not part.get("thought"):
                text_parts.append(str(part.get("text") or ""))
            function_call = part.get("functionCall")
            if isinstance(function_call, dict):
                raw_args = function_call.get("args")
                if raw_args is None:
                    arguments: dict[str, Any] = {}
                    argument_error = None
                elif isinstance(raw_args, dict):
                    arguments = raw_args
                    argument_error = None
                else:
                    arguments = {}
                    argument_error = "tool arguments must be a JSON object"
                tool_calls.append(
                    ToolCall(
                        id=str(
                            part.get("id")
                            or function_call.get("id")
                            or f"call_{len(tool_calls)}"
                        ),
                        name=str(function_call.get("name") or ""),
                        arguments=arguments,
                        argument_error=argument_error,
                    )
                )
        usage = data.get("usageMetadata")
        return LLMResponse(
            content="".join(text_parts),
            tool_calls=tool_calls,
            stop_reason=str(candidate.get("finishReason") or ""),
            usage=usage if isinstance(usage, dict) else None,
        )


# Alias some callers may expect.
GoogleClient = GeminiClient


def _copy_settings_for_provider(
    base: LLMSettings,
    provider: str,
    *,
    api_key: str,
    model: str,
    base_url: str,
) -> LLMSettings:
    new_settings = copy.copy(base)
    new_settings.provider = provider
    new_settings.api_key = api_key
    new_settings.model = model
    new_settings.base_url = base_url
    return new_settings


def _env_settings() -> LLMSettings:
    """Build router settings directly from environment variables (no inference)."""
    settings = LLMSettings()
    settings.provider = os.environ.get("ARGUS_LLM_PROVIDER", "").strip().lower()
    settings.model = os.environ.get("ARGUS_LLM_MODEL", "")
    settings.base_url = os.environ.get("ARGUS_LLM_BASE_URL", "")
    settings.api_key = os.environ.get("ARGUS_LLM_API_KEY", "")
    paid_flag = os.environ.get("ARGUS_LLM_ALLOW_PAID_PROVIDERS", "").strip().lower()
    if paid_flag:
        if paid_flag in ("true", "yes", "1", "on"):
            settings.allow_paid_providers = True
        elif paid_flag in ("false", "no", "0", "off"):
            settings.allow_paid_providers = False
        else:
            raise ConfigError("ARGUS_LLM_ALLOW_PAID_PROVIDERS must be true or false")
    settings.google_api_key = (
        os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY") or ""
    )
    settings.google_model = os.environ.get("GEMINI_MODEL") or os.environ.get("GOOGLE_MODEL") or ""
    settings.google_base_url = (
        os.environ.get("GEMINI_BASE_URL") or os.environ.get("GOOGLE_BASE_URL") or ""
    )
    settings.groq_api_key = os.environ.get("GROQ_API_KEY", "")
    settings.groq_model = os.environ.get("GROQ_MODEL", "")
    settings.groq_base_url = os.environ.get("GROQ_BASE_URL", "")
    settings.deepseek_api_key = os.environ.get("DEEPSEEK_API_KEY", "")
    settings.deepseek_model = os.environ.get("DEEPSEEK_MODEL", "")
    settings.deepseek_base_url = os.environ.get("DEEPSEEK_BASE_URL", "")
    return settings


def _coerce_llm_settings(
    settings: Settings | LLMSettings | None,
) -> tuple[LLMSettings, bool]:
    """Return (llm_settings, came_from_env_only)."""
    if settings is None:
        return _env_settings(), True
    if isinstance(settings, Settings):
        return copy.copy(settings.llm), False
    if isinstance(settings, LLMSettings):
        return copy.copy(settings), False
    raise ConfigError(f"unsupported settings object for route(): {type(settings).__name__}")


def _provider_details(
    base: LLMSettings,
    provider: str,
    *,
    from_env_only: bool,
) -> tuple[str, str, str]:
    """Resolve (api_key, model, base_url) for a routing target."""
    if provider == "google":
        key = base.google_api_key or os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY") or ""
        model = base.google_model or os.environ.get("GEMINI_MODEL") or os.environ.get("GOOGLE_MODEL") or DEFAULT_MODELS["google"]
        url = base.google_base_url or os.environ.get("GEMINI_BASE_URL") or os.environ.get("GOOGLE_BASE_URL") or DEFAULT_BASE_URLS["google"]
    elif provider == "groq":
        key = base.groq_api_key or os.environ.get("GROQ_API_KEY") or ""
        model = base.groq_model or os.environ.get("GROQ_MODEL") or DEFAULT_MODELS["groq"]
        url = base.groq_base_url or os.environ.get("GROQ_BASE_URL") or DEFAULT_BASE_URLS["groq"]
    elif provider == "deepseek":
        key = base.deepseek_api_key or os.environ.get("DEEPSEEK_API_KEY") or ""
        model = base.deepseek_model or os.environ.get("DEEPSEEK_MODEL") or DEFAULT_MODELS["deepseek"]
        url = base.deepseek_base_url or os.environ.get("DEEPSEEK_BASE_URL") or DEFAULT_BASE_URLS["deepseek"]
    elif provider == "ollama":
        host = os.environ.get("OLLAMA_HOST", "")
        if host and not host.startswith("http"):
            host = f"http://{host}"
        if host and not host.rstrip("/").endswith("/v1"):
            host = host.rstrip("/") + "/v1"
        key = "ollama"
        model = base.model if (base.provider == "ollama" and base.model) else DEFAULT_MODELS["ollama"]
        url = (base.base_url if (base.provider == "ollama" and base.base_url) else "") or host or DEFAULT_BASE_URLS["ollama"]
    elif provider == "openai":
        key = os.environ.get("OPENAI_API_KEY") or ""
        model = DEFAULT_MODELS["openai"]
        url = os.environ.get("OPENAI_BASE_URL") or DEFAULT_BASE_URLS["openai"]
    elif provider == "anthropic":
        key = os.environ.get("ANTHROPIC_API_KEY") or ""
        model = DEFAULT_MODELS["anthropic"]
        url = DEFAULT_BASE_URLS["anthropic"]
    else:
        raise ConfigError(f"unsupported llm provider {provider!r}")

    # If the base settings explicitly target this provider, honor its values.
    if base.provider == provider:
        if base.model:
            model = base.model
        if base.base_url:
            url = base.base_url
        if base.api_key:
            key = base.api_key
    elif provider in PAID_PROVIDERS and base.api_key and base.provider in ("", "auto"):
        key = key or base.api_key
    return key, model, url


def _paid_guard(provider: str, settings: LLMSettings) -> None:
    if provider in PAID_PROVIDERS and not settings.allow_paid_providers:
        raise ConfigError(
            f"provider {provider!r} is a paid provider and llm.allow_paid_providers is false; "
            "set llm.allow_paid_providers: true (or pass --allow-paid-providers) to enable it, "
            "or use the free/routed providers (google/groq/deepseek/ollama)"
        )


def route(
    task_type: str,
    settings: Settings | LLMSettings | None = None,
    *,
    provider: str | None = None,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> LLMClient:
    """Pick an LLM client for a task type.

    Routing rules:
      * ``orchestrate`` -> Google Gemini (AI Studio key)
      * ``bulk``        -> Groq (if ``GROQ_API_KEY``) else DeepSeek (if
                           ``DEEPSEEK_API_KEY``) else local Ollama
      * ``local_only``  -> always local Ollama

    Paid providers (OpenAI / Anthropic) are refused unless
    ``llm.allow_paid_providers`` is true.
    """
    task = (task_type or "").strip().lower()
    valid_tasks = {"orchestrate", "bulk", "local_only"}
    known_providers = {"google", "groq", "deepseek", "ollama", "openai", "anthropic"}
    explicit_provider = (provider or "").strip().lower() or None
    if explicit_provider is None and task in known_providers:
        # Convenience: allow route("openai") etc. as an explicit provider request
        # (still subject to the paid-provider guard).
        explicit_provider = task
        task = "orchestrate"
    if task not in valid_tasks:
        raise ConfigError(
            f"unknown route task {task_type!r}; expected one of orchestrate, bulk, local_only"
        )

    base, from_env_only = _coerce_llm_settings(settings)

    def _route_bulk() -> str:
        if _provider_details(base, "groq", from_env_only=from_env_only)[0]:
            return "groq"
        if _provider_details(base, "deepseek", from_env_only=from_env_only)[0]:
            return "deepseek"
        return "ollama"

    # Refuse paid providers before doing anything that could call out.
    if explicit_provider is not None:
        if explicit_provider not in known_providers:
            raise ConfigError(
                f"unsupported llm provider {explicit_provider!r} "
                "(expected google, groq, deepseek, ollama, openai or anthropic)"
            )
        _paid_guard(explicit_provider, base)
        chosen = explicit_provider
    elif base.provider in PAID_PROVIDERS and task != "local_only":
        # A paid provider configured in argus.yaml / inferred from its API key
        # is never used automatically while allow_paid_providers is false.
        _paid_guard(base.provider, base)
        chosen = base.provider if task == "orchestrate" else _route_bulk()
    elif task == "orchestrate":
        chosen = "google"
    elif task == "local_only":
        chosen = "ollama"
    else:  # bulk
        chosen = _route_bulk()

    key, model, url = _provider_details(base, chosen, from_env_only=from_env_only)
    if chosen in ("google", "groq", "deepseek", "openai", "anthropic") and not key:
        hints = {
            "google": "GOOGLE_API_KEY or GEMINI_API_KEY",
            "groq": "GROQ_API_KEY",
            "deepseek": "DEEPSEEK_API_KEY",
            "openai": "OPENAI_API_KEY",
            "anthropic": "ANTHROPIC_API_KEY",
        }
        raise ConfigError(
            f"route({task_type!r}) selected provider {chosen!r} but no API key was found; "
            f"set {hints[chosen]} (or configure llm.api_key)"
        )
    final_settings = _copy_settings_for_provider(
        base, chosen, api_key=key, model=model, base_url=url
    )
    return create_client(final_settings, transport=transport, sleep=sleep)  # type: ignore[return-value]


def create_client(
    settings: LLMSettings,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> LLMClient | None:
    provider = (settings.provider or "none").strip().lower()
    if provider in ("", "none"):
        return None
    if provider == "google":
        return GeminiClient(settings, transport=transport, sleep=sleep)
    if provider in ("openai", "ollama", "groq", "deepseek"):
        active = settings
        if not active.base_url:
            active = copy.copy(settings)
            active.base_url = DEFAULT_BASE_URLS[provider]
        if not active.model:
            active = active if active is not settings else copy.copy(settings)
            active.model = DEFAULT_MODELS[provider]
        return OpenAICompatibleClient(active, transport=transport, sleep=sleep)
    if provider == "anthropic":
        return AnthropicClient(settings, transport=transport, sleep=sleep)
    raise LLMError(f"unsupported LLM provider: {provider!r}")
