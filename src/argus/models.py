"""Shared data models for Argus."""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any


def utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


@dataclass(frozen=True)
class ScopeEntry:
    """A single parsed scope rule.

    A rule is either host-based (exact host or ``*.suffix`` wildcard, optionally
    restricted by scheme/port/path) or network-based (IP or CIDR).
    """

    raw: str
    host: str | None = None
    wildcard: bool = False
    network: ipaddress.IPv4Network | ipaddress.IPv6Network | None = None
    scheme: str | None = None
    port: int | None = None
    path: str | None = None
    path_glob: bool = False

    def describe(self) -> str:
        return self.raw


@dataclass
class ScopeDecision:
    allowed: bool
    kind: str  # in_scope | out_of_scope | not_in_scope | private_ip | ...
    reason: str
    entry: ScopeEntry | None = None


@dataclass
class RateLimitConfig:
    requests_per_second: float = 5.0
    concurrency: int = 4
    max_requests: int = 2000


@dataclass(frozen=True)
class AuthProfile:
    """A named set of request headers/cookies for one role or session.

    Profiles are declared in ``scope.yaml`` under ``auth`` and are applied by
    :class:`~argus.http.ScopedHttpClient` to every request unless a tool
    explicitly overrides the profile (used for cross-role/IDOR testing).
    """

    name: str
    headers: dict[str, str] = field(default_factory=dict)
    cookies: dict[str, str] = field(default_factory=dict)
    description: str = ""

    def header_dict(self) -> dict[str, str]:
        """Return the effective request headers, folding cookies into Cookie."""
        out = {str(k): str(v) for k, v in self.headers.items()}
        if self.cookies:
            cookie_line = "; ".join(f"{k}={v}" for k, v in self.cookies.items())
            existing = next((k for k in out if k.lower() == "cookie"), None)
            if existing is not None:
                previous = out[existing].strip().rstrip(";")
                out[existing] = f"{previous}; {cookie_line}" if previous else cookie_line
            else:
                out["Cookie"] = cookie_line
        return out

    def public_info(self) -> dict[str, Any]:
        """Metadata safe to expose to the agent / logs (no secret values)."""
        return {
            "name": self.name,
            "description": self.description,
            "headers": sorted(str(k) for k in self.headers),
            "cookies": sorted(str(k) for k in self.cookies),
            "authenticated": bool(self.headers or self.cookies),
        }


@dataclass
class ScopePolicy:
    program: str
    in_scope: list[ScopeEntry] = field(default_factory=list)
    out_of_scope: list[ScopeEntry] = field(default_factory=list)
    forbidden: list[str] = field(default_factory=list)
    forbidden_methods: list[str] = field(default_factory=lambda: ["DELETE", "CONNECT", "TRACE"])
    rate_limit: RateLimitConfig = field(default_factory=RateLimitConfig)
    block_private_ips: bool = True
    active_testing: bool = False
    authorized_by: str = ""
    engagement: str = ""
    platform: str = ""
    source_path: str = ""
    auth_profiles: dict[str, AuthProfile] = field(default_factory=dict)

    # -- helpers -----------------------------------------------------------
    def in_scope_raw(self) -> list[str]:
        return [e.raw for e in self.in_scope]

    def out_of_scope_raw(self) -> list[str]:
        return [e.raw for e in self.out_of_scope]

    def has_in_scope_network(self, addr_text: str) -> bool:
        try:
            addr = ipaddress.ip_address(addr_text)
        except ValueError:
            return False
        return any(
            e.network is not None and addr.version == e.network.version and addr in e.network
            for e in self.in_scope
        )

    def auth_profile_names(self) -> list[str]:
        return list(self.auth_profiles)

    def get_auth_profile(self, name: str | None) -> AuthProfile | None:
        if not name:
            return None
        return self.auth_profiles.get(str(name).strip())
