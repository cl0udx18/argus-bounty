"""Tool-calling agent loop."""

from __future__ import annotations

import json
import logging
import time
from dataclasses import dataclass
from typing import Any, Callable

import httpx

from .config import Settings
from .llm import LLMClient, LLMError, route
from .prompts import system_prompt, user_prompt
from .tools.base import ToolContext, ToolRegistry

log = logging.getLogger("argus.agent")


@dataclass
class AgentOutcome:
    final_message: str
    steps: int = 0
    tool_calls: int = 0
    stopped_reason: str = "completed"
    denied_calls: int = 0
    failed_calls: int = 0


def _truncate_result(result: dict[str, Any], max_chars: int) -> str:
    text = json.dumps(result, default=str)
    if len(text) <= max_chars:
        return text
    head = text[: max_chars - 200]
    return json.dumps(
        {
            "truncated": True,
            "note": f"result exceeded {max_chars} chars and was truncated",
            "partial_result": head,
        }
    )


def build_orchestrator_llm(
    settings: Settings,
    *,
    transport: httpx.BaseTransport | None = None,
    sleep: Callable[[float], None] = time.sleep,
) -> LLMClient | None:
    """Create the main reasoning client via the multi-model router.

    Orchestration routes to Google Gemini by default; paid providers are
    guarded by ``llm.allow_paid_providers``.
    """
    if (settings.llm.provider or "none").strip().lower() == "none":
        return None
    return route("orchestrate", settings, transport=transport, sleep=sleep)


def run_agent(
    ctx: ToolContext,
    registry: ToolRegistry,
    llm: LLMClient | None,
    inventory: dict[str, Any],
    *,
    max_steps: int | None = None,
    max_tool_calls: int | None = None,
    on_tool_event: Callable[[str, dict[str, Any], dict[str, Any]], None] | None = None,
) -> AgentOutcome:
    """Run the LLM tool-calling loop until it finishes or a budget is hit."""
    settings = ctx.settings
    if llm is None:
        llm = build_orchestrator_llm(settings)
        if llm is None:
            raise LLMError("no LLM provider configured")
    step_limit = max_steps or settings.agent.max_steps
    call_limit = max_tool_calls or settings.agent.max_tool_calls
    max_chars = settings.agent.result_max_chars

    messages: list[dict[str, Any]] = [
        {"role": "system", "content": system_prompt(ctx)},
        {"role": "user", "content": user_prompt(ctx, inventory)},
    ]
    tools = registry.llm_schemas()
    tool_calls_made = 0
    denied = 0
    failed = 0
    stopped_reason = "max_steps"
    final_message = ""

    for step in range(1, step_limit + 1):
        if ctx.guard.kill_switch.engaged():
            stopped_reason = "kill_switch"
            final_message = "Stopped: kill switch is engaged."
            break

        response = llm.chat(messages, tools)

        assistant_message: dict[str, Any] = {
            "role": "assistant",
            "content": response.content or "",
            "tool_calls": [
                {"id": call.id, "name": call.name, "arguments": call.arguments}
                for call in response.tool_calls
            ],
        }
        messages.append(assistant_message)

        if not response.tool_calls:
            final_message = response.content or ""
            stopped_reason = "completed"
            break

        budget_hit = False
        for call in response.tool_calls:
            if tool_calls_made >= call_limit:
                budget_hit = True
                break
            tool_calls_made += 1

            if call.argument_error:
                result: dict[str, Any] = {
                    "ok": False,
                    "denied": False,
                    "error_type": "invalid_arguments",
                    "error": call.argument_error,
                }
            elif ctx.guard.kill_switch.engaged():
                result = {
                    "ok": False,
                    "denied": True,
                    "error_type": "KillSwitchError",
                    "error": ctx.guard.kill_switch.message(),
                }
            else:
                result = registry.execute(ctx, call.name, call.arguments)

            if result.get("denied"):
                denied += 1
            elif not result.get("ok"):
                failed += 1

            messages.append(
                {
                    "role": "tool",
                    "tool_call_id": call.id,
                    "name": call.name,
                    "content": _truncate_result(result, max_chars),
                }
            )
            if on_tool_event is not None:
                on_tool_event(call.name, call.arguments, result)

        if budget_hit:
            stopped_reason = "max_tool_calls"
            final_message = (
                f"Stopped: tool call budget exhausted ({call_limit} calls). "
                f"Last assistant note: {response.content}".strip()
            )
            break
        if ctx.guard.kill_switch.engaged():
            stopped_reason = "kill_switch"
            final_message = "Stopped: kill switch is engaged."
            break
    else:
        stopped_reason = "max_steps"
        final_message = (
            f"Stopped: reached the step limit ({step_limit} steps) without a final summary. "
            "See the recorded assets and findings for details."
        )

    return AgentOutcome(
        final_message=final_message.strip(),
        steps=step_limit if stopped_reason == "max_steps" else step,
        tool_calls=tool_calls_made,
        stopped_reason=stopped_reason,
        denied_calls=denied,
        failed_calls=failed,
    )
