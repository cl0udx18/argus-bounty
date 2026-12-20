"""Tool base classes and registry."""

from __future__ import annotations

import json
import logging
import traceback
from dataclasses import dataclass, field
from typing import Any, Callable

from ..config import Settings
from ..http import ScopedHttpClient, resolve_auth_profile
from ..models import AuthProfile, ScopePolicy
from ..redaction import redact_data, redact_text
from ..safety import AuthorizationError, GuardContext, KillSwitch
from ..storage import Store

log = logging.getLogger("argus.tools")

_JSON_TYPES: dict[str, tuple[type, ...]] = {
    "string": (str,),
    "integer": (int,),
    "number": (int, float),
    "boolean": (bool,),
    "array": (list,),
    "object": (dict,),
    "null": (type(None),),
}


@dataclass
class ToolContext:
    policy: ScopePolicy
    guard: GuardContext
    http: ScopedHttpClient
    store: Store | None
    run_id: str
    settings: Settings
    auth_profile: str = ""

    @property
    def active(self) -> bool:
        return self.guard.active

    @property
    def auth_profile_obj(self) -> AuthProfile | None:
        return self.policy.get_auth_profile(self.auth_profile) if self.auth_profile else None

    def auth_context(self) -> dict[str, Any]:
        """Safe, secret-free description of available/active auth profiles."""
        profiles = {
            name: profile.public_info() for name, profile in self.policy.auth_profiles.items()
        }
        active_name = self.auth_profile or None
        active_obj = self.auth_profile_obj
        return {
            "active": active_name,
            "active_profile": active_obj.public_info() if active_obj else None,
            "available": list(self.policy.auth_profiles),
            "profiles": profiles,
        }


def params_schema(
    properties: dict[str, dict[str, Any]],
    required: list[str] | None = None,
    description: str = "",
) -> dict[str, Any]:
    schema: dict[str, Any] = {
        "type": "object",
        "properties": properties,
        "additionalProperties": False,
    }
    if required:
        schema["required"] = required
    if description:
        schema["description"] = description
    return schema


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict[str, Any]
    category: str
    handler: Callable[[ToolContext, dict[str, Any]], Any]
    active: bool = False

    def llm_schema(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "parameters": self.parameters,
        }


class ValidationError(ValueError):
    pass


def validate_arguments(schema: dict[str, Any], args: Any) -> dict[str, Any]:
    if args is None:
        args = {}
    if not isinstance(args, dict):
        raise ValidationError("arguments must be a JSON object")
    properties: dict[str, dict[str, Any]] = schema.get("properties", {})
    required = schema.get("required", [])
    missing = [name for name in required if name not in args]
    if missing:
        raise ValidationError(f"missing required argument(s): {', '.join(missing)}")
    if schema.get("additionalProperties") is False:
        unknown = [name for name in args if name not in properties]
        if unknown:
            raise ValidationError(f"unknown argument(s): {', '.join(sorted(unknown))}")
    for name, value in args.items():
        spec = properties.get(name)
        if not spec:
            continue
        expected = spec.get("type")
        if expected is None:
            continue
        allowed_types = expected if isinstance(expected, list) else [expected]
        ok = False
        for t in allowed_types:
            py_types = _JSON_TYPES.get(t)
            if py_types is None:
                ok = True
                break
            if t in ("integer", "number") and isinstance(value, bool):
                continue
            if isinstance(value, py_types):
                ok = True
                break
        if not ok:
            raise ValidationError(
                f"argument {name!r} must be of type {expected}, got {type(value).__name__}"
            )
        if "enum" in spec and value not in spec["enum"]:
            raise ValidationError(
                f"argument {name!r} must be one of {spec['enum']}, got {value!r}"
            )
    return args


def _target_of(args: dict[str, Any]) -> str:
    for key in ("url", "target", "host", "domain"):
        value = args.get(key)
        if isinstance(value, str) and value:
            return value
    return ""


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, Tool] = {}

    def register(self, tool: Tool) -> Tool:
        if tool.name in self._tools:
            raise ValueError(f"tool already registered: {tool.name}")
        self._tools[tool.name] = tool
        return tool

    def add(
        self,
        name: str,
        *,
        description: str,
        parameters: dict[str, Any],
        category: str,
        handler: Callable[[ToolContext, dict[str, Any]], Any],
        active: bool = False,
    ) -> Tool:
        return self.register(
            Tool(
                name=name,
                description=description,
                parameters=parameters,
                category=category,
                handler=handler,
                active=active,
            )
        )

    def get(self, name: str) -> Tool | None:
        return self._tools.get(name)

    def names(self) -> list[str]:
        return list(self._tools)

    def all(self) -> list[Tool]:
        return list(self._tools.values())

    def llm_schemas(self) -> list[dict[str, Any]]:
        return [tool.llm_schema() for tool in self._tools.values()]

    def execute(self, ctx: ToolContext, name: str, args: Any) -> dict[str, Any]:
        """Execute a tool, converting all failures into structured results."""
        tool = self._tools.get(name)
        if tool is None:
            return {
                "ok": False,
                "denied": False,
                "error_type": "unknown_tool",
                "error": f"unknown tool {name!r}; available tools: {', '.join(self._tools)}",
            }
        try:
            validated = validate_arguments(tool.parameters, args)
        except ValidationError as exc:
            if ctx.guard.store is not None:
                ctx.guard.record_event("tool", name, "", "invalid_arguments", redact_text(str(exc)))
            return {
                "ok": False,
                "denied": False,
                "error_type": "invalid_arguments",
                "error": str(exc),
            }
        target = _target_of(validated)
        try:
            result = tool.handler(ctx, validated)
        except AuthorizationError as exc:
            if ctx.guard.store is not None:
                ctx.guard.record_event("tool", name, target, "denied", redact_text(str(exc)))
            return {
                "ok": False,
                "denied": True,
                "error_type": type(exc).__name__,
                "error": str(exc),
            }
        except Exception as exc:  # noqa: BLE001 - tool failures must not kill the agent
            log.debug("tool %s failed:\n%s", name, traceback.format_exc())
            if ctx.guard.store is not None:
                ctx.guard.record_event(
                    "tool", name, target, "error", redact_text(f"{type(exc).__name__}: {exc}")
                )
            return {
                "ok": False,
                "denied": False,
                "error_type": type(exc).__name__,
                "error": f"{type(exc).__name__}: {exc}",
            }
        if isinstance(result, dict) and result.get("ok") is False:
            # Handlers such as http_probe / nuclei_scan report recoverable
            # failures as {"ok": False, "error": ...}; lift that to the
            # registry envelope so callers consistently see ok=false.
            error_text = str(result.get("error") or "tool reported failure")
            if ctx.guard.store is not None:
                ctx.guard.record_event("tool", name, target, "error", redact_text(error_text))
            return {
                "ok": False,
                "denied": False,
                "error_type": str(result.get("error_type") or "tool_error"),
                "error": error_text,
                "result": result,
            }
        if ctx.guard.store is not None:
            try:
                detail = json.dumps(redact_data(result), default=str)[:300]
            except Exception:  # pragma: no cover
                detail = ""
            ctx.guard.record_event("tool", name, target, "ok", detail)
        return {"ok": True, "result": result}


def build_context(
    policy: ScopePolicy,
    settings: Settings,
    store: Store | None,
    run_id: str,
    *,
    active: bool | None = None,
    kill_switch: KillSwitch | None = None,
    transport: Any = None,
    auth_profile: AuthProfile | str | None = None,
) -> ToolContext:
    guard = GuardContext(policy, store, run_id, active=active, kill_switch=kill_switch)
    profile = resolve_auth_profile(policy, auth_profile)
    http = ScopedHttpClient(
        guard,
        settings.http,
        store,
        run_id,
        transport=transport,
        auth_profile=profile,
    )
    if profile is not None:
        guard.record_event(
            "auth",
            "build_context",
            f"profile:{profile.name}",
            "selected",
            "using named auth profile",
        )
    return ToolContext(
        policy=policy,
        guard=guard,
        http=http,
        store=store,
        run_id=run_id,
        settings=settings,
        auth_profile=profile.name if profile else "",
    )
