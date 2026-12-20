"""Scope-enforced HTTP client with manual redirect handling and rate limiting."""

from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urljoin

import httpx

from .config import HttpSettings
from .models import AuthProfile
from .safety import AuthorizationError, GuardContext
from .storage import Store

REDIRECT_STATUSES = frozenset({301, 302, 303, 307, 308})
ALLOWED_REQUEST_METHODS = frozenset({"GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"})
MAX_REQUEST_BODY_BYTES = 1_000_000

_UNSET_PROFILE = object()


def resolve_auth_profile(policy: Any, spec: AuthProfile | str | None) -> AuthProfile | None:
    """Resolve a profile name (or object) against the scope policy."""
    if spec is None:
        return None
    if isinstance(spec, AuthProfile):
        return spec
    name = str(spec).strip()
    if not name:
        return None
    profile = policy.get_auth_profile(name) if hasattr(policy, "get_auth_profile") else None
    if profile is None:
        available = ", ".join(sorted(getattr(policy, "auth_profiles", {}) or {})) or "(none)"
        raise ValueError(f"unknown auth profile {name!r}; available profiles: {available}")
    return profile


def _merge_headers(base: dict[str, str] | None, override: dict[str, str] | None) -> dict[str, str]:
    """Merge headers case-insensitively, letting ``override`` win."""
    merged: dict[str, str] = {}
    for key, value in (base or {}).items():
        merged[str(key)] = str(value)
    for key, value in (override or {}).items():
        lowered = str(key).lower()
        for existing in [name for name in merged if name.lower() == lowered]:
            del merged[existing]
        merged[str(key)] = str(value)
    return merged


@dataclass
class HttpResult:
    url: str
    final_url: str
    method: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    content: bytes = b""
    text: str = ""
    truncated: bool = False
    elapsed_ms: int = 0
    redirects: list[dict[str, Any]] = field(default_factory=list)
    blocked_redirect: str | None = None
    block_reason: str = ""
    block_kind: str = ""
    error: str | None = None

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    def header(self, name: str, default: str = "") -> str:
        return self.headers.get(name.lower(), default)

    def summary(self, *, body_chars: int = 1200, include_headers: bool = True) -> dict[str, Any]:
        data: dict[str, Any] = {
            "url": self.url,
            "final_url": self.final_url,
            "method": self.method,
            "status": self.status,
            "elapsed_ms": self.elapsed_ms,
            "truncated": self.truncated,
        }
        if include_headers:
            data["headers"] = dict(self.headers)
        if self.redirects:
            data["redirects"] = self.redirects
        if self.blocked_redirect:
            data["blocked_redirect"] = self.blocked_redirect
            data["block_reason"] = self.block_reason
            if self.block_kind:
                data["block_kind"] = self.block_kind
        if self.text:
            snippet = self.text[:body_chars]
            data["body_snippet"] = snippet
            data["body_length"] = len(self.text)
        if self.error:
            data["error"] = self.error
        return data


class ScopedHttpClient:
    """Every request is authorized, rate-limited and recorded."""

    def __init__(
        self,
        guard: GuardContext,
        settings: HttpSettings,
        store: Store | None = None,
        run_id: str = "",
        *,
        transport: httpx.BaseTransport | None = None,
        auth_profile: AuthProfile | str | None = None,
    ):
        self.guard = guard
        self.settings = settings
        self.store = store
        self.run_id = run_id
        self.auth_profile = resolve_auth_profile(guard.policy, auth_profile)
        self.auth_profile_name = self.auth_profile.name if self.auth_profile else ""
        self._client = httpx.Client(
            timeout=httpx.Timeout(settings.timeout),
            verify=settings.verify_tls,
            follow_redirects=False,
            headers={"User-Agent": settings.user_agent, "Accept": "*/*"},
            transport=transport,
        )

    def close(self) -> None:
        self._client.close()

    def __enter__(self) -> "ScopedHttpClient":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    # -- internal ------------------------------------------------------------
    def _send_raw(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None,
        params: dict[str, Any] | None,
        json_body: Any,
        data: Any,
        content: bytes | None,
        timeout: float | None,
    ) -> HttpResult:
        start = time.monotonic()
        result = HttpResult(url=url, final_url=url, method=method)
        try:
            with self.guard.limiter.slot():
                request_kwargs: dict[str, Any] = {"headers": headers, "params": params}
                if json_body is not None:
                    request_kwargs["json"] = json_body
                elif data is not None:
                    # Raw string bodies are sent as content to avoid httpx's
                    # form-encoding path (and its deprecation warning).
                    if isinstance(data, str):
                        request_kwargs["content"] = data.encode("utf-8")
                    else:
                        request_kwargs["data"] = data
                elif content is not None:
                    request_kwargs["content"] = content
                if timeout is not None:
                    request_kwargs["timeout"] = httpx.Timeout(timeout)
                with self._client.stream(method, url, **request_kwargs) as resp:
                    chunks: list[bytes] = []
                    total = 0
                    truncated = False
                    if method != "HEAD":
                        for chunk in resp.iter_bytes():
                            if not chunk:
                                continue
                            remaining = self.settings.max_body_bytes - total
                            if len(chunk) > remaining:
                                chunks.append(chunk[: max(0, remaining)])
                                total += max(0, remaining)
                                truncated = True
                                break
                            chunks.append(chunk)
                            total += len(chunk)
                    body = b"".join(chunks)
                    result.status = resp.status_code
                    result.content = body
                    result.truncated = truncated
                    hdrs: dict[str, str] = {}
                    for key, value in resp.headers.multi_items():
                        lk = key.lower()
                        if lk in hdrs:
                            sep = "\n" if lk == "set-cookie" else ", "
                            hdrs[lk] = (hdrs[lk] + sep + value)[:8000]
                        else:
                            hdrs[lk] = value[:8000]
                    result.headers = hdrs
                    result.text = body.decode("utf-8", errors="replace")[: self.settings.max_body_chars]
        except AuthorizationError:
            # Budget exhaustion / kill switch must reach the caller so the
            # agent loop and pipeline can stop instead of retrying.
            raise
        except httpx.HTTPError as exc:
            result.error = f"{type(exc).__name__}: {exc}"
        except Exception as exc:  # defensive: never let a request crash the agent
            result.error = f"{type(exc).__name__}: {exc}"
        result.elapsed_ms = int((time.monotonic() - start) * 1000)
        if self.store is not None and self.run_id:
            self.store.add_request(
                self.run_id,
                method,
                result.final_url,
                result.status,
                len(result.content),
                result.elapsed_ms,
            )
        return result

    # -- public API ------------------------------------------------------------
    def request(
        self,
        method: str,
        url: str,
        *,
        tool: str = "http_request",
        category: str = "http_probe",
        active: bool = False,
        headers: dict[str, str] | None = None,
        params: dict[str, Any] | None = None,
        json_body: Any = None,
        data: Any = None,
        content: bytes | None = None,
        max_redirects: int | None = None,
        timeout: float | None = None,
        authorize_initial: bool = True,
        auth_profile: AuthProfile | str | None | object = _UNSET_PROFILE,
    ) -> HttpResult:
        method = (method or "GET").upper()
        if method not in ALLOWED_REQUEST_METHODS:
            raise ValueError(f"unsupported HTTP method: {method!r}")

        # Resolve which auth profile (if any) applies to this request. Passing
        # auth_profile=None explicitly sends an unauthenticated request.
        if auth_profile is _UNSET_PROFILE:
            profile = self.auth_profile
        else:
            profile = resolve_auth_profile(self.guard.policy, auth_profile)  # type: ignore[arg-type]

        # Raises OutOfScopeError / PolicyError for the first hop.
        if authorize_initial:
            self.guard.authorize_request(
                url, tool=tool, category=category, method=method, active=active
            )

        limit = self.settings.max_redirects if max_redirects is None else max(0, max_redirects)
        current_url = url
        current_method = method
        current_headers = _merge_headers(profile.header_dict() if profile else None, headers)
        current_params = params
        current_json = json_body
        current_data = data
        current_content = content
        redirects: list[dict[str, Any]] = []

        result: HttpResult | None = None
        for hop in range(limit + 1):
            result = self._send_raw(
                current_method,
                current_url,
                headers=current_headers or None,
                params=current_params,
                json_body=current_json,
                data=current_data,
                content=current_content,
                timeout=timeout,
            )
            result.redirects = list(redirects)
            result.url = url
            location = result.headers.get("location", "")
            if result.status in REDIRECT_STATUSES and location and hop < limit:
                next_url = urljoin(current_url, location)
                decision = self.guard.evaluate_request(
                    next_url,
                    tool=tool,
                    category=category,
                    method=current_method,
                    active=active,
                    log_denial=True,
                )
                if not decision.allowed:
                    result.blocked_redirect = next_url
                    result.block_reason = decision.reason
                    result.block_kind = decision.kind
                    result.url = url
                    return result
                redirects.append({"status": result.status, "from": current_url, "to": next_url})
                # Method / body rewriting per browser semantics.
                if result.status == 303 and current_method not in ("GET", "HEAD"):
                    current_method = "GET"
                    current_json = current_data = current_content = None
                elif result.status in (301, 302) and current_method == "POST":
                    current_method = "GET"
                    current_json = current_data = current_content = None
                elif current_method == "HEAD":
                    pass
                current_url = next_url
                current_params = None
                continue
            break

        assert result is not None
        result.final_url = current_url
        result.url = url
        result.redirects = redirects
        if len(redirects) >= limit and result.status in REDIRECT_STATUSES and result.headers.get("location"):
            result.blocked_redirect = "max_redirects"
            result.block_reason = f"stopped after {limit} redirects"
        return result

    def get(
        self,
        url: str,
        *,
        tool: str,
        category: str = "http_probe",
        active: bool = False,
        **kwargs: Any,
    ) -> HttpResult:
        return self.request(
            "GET", url, tool=tool, category=category, active=active, **kwargs
        )
