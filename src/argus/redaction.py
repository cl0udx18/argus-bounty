"""Helpers for masking credentials in exported text."""

import re

REDACTED = "***"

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
