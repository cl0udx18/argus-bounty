"""Configuration loading: YAML file + environment variable overrides."""

from __future__ import annotations

import os
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any

import yaml

from .redaction import redact_data

DEFAULT_USER_AGENT = "Argus/0.1 (authorized security testing)"

DEFAULT_MODELS = {
    "openai": "gpt-4o-mini",
    "anthropic": "claude-sonnet-5",
    "ollama": "qwen2.5:7b",
    "google": "gemini-2.5-flash",
    "groq": "llama-3.3-70b-versatile",
    "deepseek": "deepseek-chat",
}
DEFAULT_BASE_URLS = {
    "openai": "https://api.openai.com/v1",
    "anthropic": "https://api.anthropic.com",
    "ollama": "http://localhost:11434/v1",
    "google": "https://generativelanguage.googleapis.com",
    "groq": "https://api.groq.com/openai/v1",
    "deepseek": "https://api.deepseek.com/v1",
}

SUPPORTED_PROVIDERS = ("none", "openai", "anthropic", "ollama", "google", "groq", "deepseek")
PAID_PROVIDERS = ("openai", "anthropic")


class ConfigError(ValueError):
    pass


@dataclass
class LLMSettings:
    provider: str = ""  # "" / auto = infer; none | openai | anthropic | ollama | google | groq | deepseek
    model: str = ""
    base_url: str = ""
    api_key: str = ""
    temperature: float = 0.2
    max_tokens: int = 2048
    timeout: float = 120.0
    # Guardrail: paid providers (OpenAI / Anthropic) are never selected by the
    # router unless explicitly enabled here.
    allow_paid_providers: bool = False
    # Per-provider settings used by the multi-model router. They can be set in
    # argus.yaml or via the corresponding environment variables.
    google_api_key: str = ""
    google_model: str = ""
    google_base_url: str = ""
    groq_api_key: str = ""
    groq_model: str = ""
    groq_base_url: str = ""
    deepseek_api_key: str = ""
    deepseek_model: str = ""
    deepseek_base_url: str = ""


@dataclass
class AgentSettings:
    max_steps: int = 25
    max_tool_calls: int = 60
    result_max_chars: int = 6000


@dataclass
class HttpSettings:
    timeout: float = 10.0
    user_agent: str = DEFAULT_USER_AGENT
    verify_tls: bool = True
    max_body_bytes: int = 1_000_000
    max_body_chars: int = 60_000
    max_redirects: int = 5


@dataclass
class ReconSettings:
    use_ct: bool = True
    subdomain_bruteforce: bool = False
    crawl_max_pages: int = 10
    crawl_max_depth: int = 2
    max_hosts: int = 40
    max_probe_urls: int = 20
    active_max_urls: int = 10


@dataclass
class Settings:
    llm: LLMSettings = field(default_factory=LLMSettings)
    agent: AgentSettings = field(default_factory=AgentSettings)
    http: HttpSettings = field(default_factory=HttpSettings)
    recon: ReconSettings = field(default_factory=ReconSettings)
    data_dir: str = ".argus"
    config_path: str = ""

    def to_dict(self) -> dict[str, Any]:
        data = redact_data(asdict(self))
        # never persist secrets (keeps the exact historical shape for api_key)
        data["llm"]["api_key"] = "***" if self.llm.api_key else ""
        for field_name in (
            "google_api_key",
            "groq_api_key",
            "deepseek_api_key",
        ):
            if getattr(self.llm, field_name):
                data["llm"][field_name] = "***"
        return data


def _build_section(cls: type, data: Any, name: str):
    if data is None:
        return cls()
    if not isinstance(data, dict):
        raise ConfigError(f"config section '{name}' must be a mapping")
    known = {f.name for f in fields(cls)}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"unknown keys in config section '{name}': {', '.join(sorted(unknown))}")
    try:
        return cls(**data)
    except TypeError as exc:
        raise ConfigError(f"invalid config section '{name}': {exc}") from exc


def load_settings(
    path: str | Path | None = None,
    *,
    provider: str | None = None,
    model: str | None = None,
    base_url: str | None = None,
    api_key: str | None = None,
    no_llm: bool = False,
    data_dir: str | None = None,
) -> Settings:
    """Load settings from YAML (``argus.yaml`` by default if present) + env vars."""
    config_path: Path | None = None
    if path is not None:
        config_path = Path(path)
        if not config_path.exists():
            raise ConfigError(f"config file not found: {config_path}")
    elif Path("argus.yaml").exists():
        config_path = Path("argus.yaml")

    data: dict[str, Any] = {}
    if config_path is not None:
        try:
            loaded = yaml.safe_load(config_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise ConfigError(f"could not parse config file {config_path}: {exc}") from exc
        if loaded is None:
            loaded = {}
        if not isinstance(loaded, dict):
            raise ConfigError("config file must contain a YAML mapping")
        data = loaded

    known_sections = {f.name for f in fields(Settings)} - {"config_path"}
    unknown = set(data) - known_sections
    if unknown:
        raise ConfigError(f"unknown config sections: {', '.join(sorted(unknown))}")

    llm_data = data.get("llm")
    if isinstance(llm_data, dict):
        llm_data = dict(llm_data)
        # Accept the common Gemini-style alias for google_api_key.
        if "gemini_api_key" in llm_data and "google_api_key" not in llm_data:
            llm_data["google_api_key"] = llm_data["gemini_api_key"]
        llm_data.pop("gemini_api_key", None)
    llm = _build_section(LLMSettings, llm_data, "llm")
    if not isinstance(llm.allow_paid_providers, bool):
        text = str(llm.allow_paid_providers).strip().lower()
        if text in ("true", "yes", "1", "on"):
            llm.allow_paid_providers = True
        elif text in ("false", "no", "0", "off", ""):
            llm.allow_paid_providers = False
        else:
            raise ConfigError("llm.allow_paid_providers must be true or false")
    agent = _build_section(AgentSettings, data.get("agent"), "agent")
    http = _build_section(HttpSettings, data.get("http"), "http")
    recon = _build_section(ReconSettings, data.get("recon"), "recon")
    data_dir_value = str(data.get("data_dir") or ".argus")

    settings = Settings(
        llm=llm,
        agent=agent,
        http=http,
        recon=recon,
        data_dir=data_dir_value,
        config_path=str(config_path) if config_path else "",
    )

    # --- environment overrides ------------------------------------------------
    env_provider = os.environ.get("ARGUS_LLM_PROVIDER", "").strip().lower()
    if env_provider:
        settings.llm.provider = env_provider
    if os.environ.get("ARGUS_LLM_MODEL"):
        settings.llm.model = os.environ["ARGUS_LLM_MODEL"]
    if os.environ.get("ARGUS_LLM_BASE_URL"):
        settings.llm.base_url = os.environ["ARGUS_LLM_BASE_URL"]
    if os.environ.get("ARGUS_LLM_API_KEY"):
        settings.llm.api_key = os.environ["ARGUS_LLM_API_KEY"]
    if os.environ.get("ARGUS_LLM_ALLOW_PAID_PROVIDERS"):
        flag = os.environ["ARGUS_LLM_ALLOW_PAID_PROVIDERS"].strip().lower()
        if flag in ("true", "yes", "1", "on"):
            settings.llm.allow_paid_providers = True
        elif flag in ("false", "no", "0", "off"):
            settings.llm.allow_paid_providers = False
        else:
            raise ConfigError("ARGUS_LLM_ALLOW_PAID_PROVIDERS must be true or false")
    if os.environ.get("ARGUS_DATA_DIR"):
        settings.data_dir = os.environ["ARGUS_DATA_DIR"]

    # Per-provider secrets/models/base URLs for the multi-model router.
    env_values = {
        "google_api_key": os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY") or "",
        "google_model": os.environ.get("GEMINI_MODEL") or os.environ.get("GOOGLE_MODEL") or "",
        "google_base_url": os.environ.get("GEMINI_BASE_URL") or os.environ.get("GOOGLE_BASE_URL") or "",
        "groq_api_key": os.environ.get("GROQ_API_KEY") or "",
        "groq_model": os.environ.get("GROQ_MODEL") or "",
        "groq_base_url": os.environ.get("GROQ_BASE_URL") or "",
        "deepseek_api_key": os.environ.get("DEEPSEEK_API_KEY") or "",
        "deepseek_model": os.environ.get("DEEPSEEK_MODEL") or "",
        "deepseek_base_url": os.environ.get("DEEPSEEK_BASE_URL") or "",
    }
    for field_name, value in env_values.items():
        if value and not getattr(settings.llm, field_name):
            setattr(settings.llm, field_name, value)

    if provider:
        settings.llm.provider = provider.strip().lower()
    if model:
        settings.llm.model = model
    if base_url:
        settings.llm.base_url = base_url
    if api_key:
        settings.llm.api_key = api_key
    if data_dir:
        settings.data_dir = data_dir
    if no_llm:
        settings.llm.provider = "none"

    # Provider inference when nothing was explicitly configured (default is "").
    prov = settings.llm.provider.strip().lower()
    if prov in ("", "auto"):
        if os.environ.get("GOOGLE_API_KEY") or os.environ.get("GEMINI_API_KEY"):
            prov = "google"
        elif os.environ.get("OPENAI_API_KEY"):
            prov = "openai"
        elif os.environ.get("ANTHROPIC_API_KEY"):
            prov = "anthropic"
        elif os.environ.get("GROQ_API_KEY"):
            prov = "groq"
        elif os.environ.get("DEEPSEEK_API_KEY"):
            prov = "deepseek"
        else:
            prov = "none"
    if prov not in SUPPORTED_PROVIDERS:
        raise ConfigError(
            f"unsupported llm.provider {prov!r} (expected {', '.join(SUPPORTED_PROVIDERS)})"
        )
    settings.llm.provider = prov

    if prov != "none":
        provider_model = getattr(settings.llm, f"{prov}_model", "") if prov in ("google", "groq", "deepseek") else ""
        provider_base = getattr(settings.llm, f"{prov}_base_url", "") if prov in ("google", "groq", "deepseek") else ""
        provider_key = getattr(settings.llm, f"{prov}_api_key", "") if prov in ("google", "groq", "deepseek") else ""
        if not settings.llm.model:
            settings.llm.model = provider_model or DEFAULT_MODELS[prov]
        if not settings.llm.base_url:
            env_base = {
                "openai": os.environ.get("OPENAI_BASE_URL", ""),
                "ollama": os.environ.get("OLLAMA_HOST", ""),
            }.get(prov, "") or provider_base
            if env_base and prov == "ollama" and not env_base.startswith("http"):
                env_base = f"http://{env_base}"
            if env_base and prov == "ollama" and not env_base.rstrip("/").endswith("/v1"):
                env_base = env_base.rstrip("/") + "/v1"
            settings.llm.base_url = env_base or DEFAULT_BASE_URLS[prov]
        if not settings.llm.api_key:
            if prov == "openai":
                settings.llm.api_key = os.environ.get("OPENAI_API_KEY", "")
            elif prov == "anthropic":
                settings.llm.api_key = os.environ.get("ANTHROPIC_API_KEY", "")
            elif prov == "google":
                settings.llm.api_key = (
                    provider_key
                    or os.environ.get("GOOGLE_API_KEY", "")
                    or os.environ.get("GEMINI_API_KEY", "")
                )
            elif prov in ("groq", "deepseek"):
                settings.llm.api_key = provider_key or os.environ.get(f"{prov.upper()}_API_KEY", "")
            elif prov == "ollama":
                settings.llm.api_key = "ollama"
        if prov in ("openai", "anthropic", "google", "groq", "deepseek") and not settings.llm.api_key:
            env_hint = {
                "openai": "OPENAI_API_KEY",
                "anthropic": "ANTHROPIC_API_KEY",
                "google": "GOOGLE_API_KEY or GEMINI_API_KEY",
                "groq": "GROQ_API_KEY",
                "deepseek": "DEEPSEEK_API_KEY",
            }[prov]
            raise ConfigError(
                f"llm.provider is {prov!r} but no API key was found; set ARGUS_LLM_API_KEY "
                f"or {env_hint}, or run with --no-llm"
            )

    if settings.agent.max_steps < 1:
        raise ConfigError("agent.max_steps must be >= 1")
    if settings.agent.max_tool_calls < 1:
        raise ConfigError("agent.max_tool_calls must be >= 1")
    if settings.http.timeout <= 0:
        raise ConfigError("http.timeout must be > 0")

    return settings


def llm_configured(settings: Settings) -> bool:
    return settings.llm.provider not in ("", "none")
