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
