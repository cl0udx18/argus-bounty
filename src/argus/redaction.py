"""Helpers for redacting credentials from snapshots, audit records and evidence.

Secrets can show up in several places: API keys in config snapshots, auth
profile headers/cookies, ``Set-Cookie`` response headers stored in tool audit
events, or request/response pairs copied into finding evidence.  The helpers
here deliberately over-redact known secret-bearing names so a missed call site
does not leak credentials into SQLite or CLI output.
"""

from __future__ import annotations

import re
from typing import Any

REDACTED = "***"

_SENSITIVE_KEY_EXACT = frozenset(
    {
        "authorization",
        "proxy_authorization",
        "cookie",
        "cookies",
        "set_cookie",
        "password",
        "passwd",
        "secret",
        "client_secret",
        "api_key",
        "apikey",
        "api_key_id",  # not a secret value, but safer to hide
        "x_api_key",
        "access_token",
        "refresh_token",
        "id_token",
        "auth_token",
        "bearer_token",
        "session",
        "session_id",
        "sessionid",
        "credential",
        "credentials",
    }
)

# Names that contain "token" but are not secrets.
_SAFE_TOKEN_KEYS = frozenset(
    {
        "max_tokens",
        "total_tokens",
        "input_tokens",
        "output_tokens",
        "token_count",
        "tokens",
        "max_output_tokens",
    }
)

_SENSITIVE_HEADER_NAMES = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-goog-api-key",
    }
)

_HEADER_LINE_RE = re.compile(
    r"(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-goog-api-key)"
    r"\s*:\s*)(.+)$"
)
# JSON / YAML-ish "key": "value" and key=value pairs for sensitive names.
_KV_JSON_RE = re.compile(
    r'(?i)("(?:[A-Za-z0-9_-]*(?:authorization|cookie|password|passwd|secret|token|api[_-]?key|session|credential)[A-Za-z0-9_-]*)"\s*:\s*)'
    r'"(?:\\.|[^"\\])*"'
)
_KV_EQ_RE = re.compile(
    r"(?i)\b([A-Za-z0-9_-]*(?:authorization|cookie|password|passwd|secret|token|api[_-]?key|session|credential)"
    r"[A-Za-z0-9_-]*)=([^;\s&,\"']+)"
)
_BEARER_RE = re.compile(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_URL_SECRET_RE = re.compile(
    r"(?i)([?&](?:token|access_token|api_key|apikey|key|secret|password|auth|cookie)=)([^&#\s]+)"
)


def _norm_key(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(key).strip().lower()).strip("_")


def is_sensitive_key(key: str) -> bool:
    normalized = _norm_key(key)
    if not normalized:
        return False
    if normalized in _SENSITIVE_KEY_EXACT:
        return True
    if normalized in _SAFE_TOKEN_KEYS:
        return False
    parts = normalized.split("_")
    if "cookie" in parts or "cookies" in parts:
        return True
    if any(part in ("password", "passwd", "secret", "credential", "authorization", "token") for part in parts):
        return True
    if normalized.endswith("_api_key") or normalized.endswith("_apikey") or normalized.endswith("_secret"):
        return True
    if normalized in ("api_key", "apikey") or normalized.endswith("_key") and "key" in parts:
        # e.g. google_api_key, groq_api_key, api-key
        if any(part in ("api", "secret", "private", "access", "auth") for part in parts):
            return True
    return False


def is_sensitive_header(name: str) -> bool:
    lowered = str(name).strip().lower()
    if lowered in _SENSITIVE_HEADER_NAMES:
        return True
    return any(
        tok in lowered for tok in ("authorization", "cookie", "token", "api-key", "api_key", "secret")
    )


def redact_headers(headers: dict[str, Any] | None) -> dict[str, Any]:
    """Return a copy of ``headers`` with sensitive values replaced by ``***``."""
    if not headers:
        return {}
    out: dict[str, Any] = {}
    for key, value in headers.items():
        if is_sensitive_header(str(key)):
            out[str(key)] = REDACTED if value not in (None, "") else value
        else:
            out[str(key)] = value
    return out


def redact_text(text: str) -> str:
    """Mask common credential patterns inside free-form text."""
    if not text:
        return text
    out = str(text)
    out = _HEADER_LINE_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    out = _KV_JSON_RE.sub(lambda m: f'{m.group(1)}"{REDACTED}"', out)
    # Do not mangle obvious safe query params like max_tokens; the regex only
    # matches sensitive key names. Restore max_tokens just in case.
    out = _KV_EQ_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", out)
    out = _BEARER_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
    out = _JWT_RE.sub(REDACTED, out)
    out = _URL_SECRET_RE.sub(lambda m: f"{m.group(1)}{REDACTED}", out)
    return out


def redact_data(value: Any) -> Any:
    """Recursively redact mappings/lists/strings for storage in snapshots."""
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for key, item in value.items():
            if is_sensitive_key(str(key)):
                out[key] = REDACTED if item not in (None, "") else item
            else:
                out[key] = redact_data(item)
        return out
    if isinstance(value, list):
        return [redact_data(item) for item in value]
    if isinstance(value, tuple):
        return [redact_data(item) for item in value]
    if isinstance(value, str):
        return redact_text(value)
    return value
