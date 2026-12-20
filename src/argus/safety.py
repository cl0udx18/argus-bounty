"""Safety layer: authorization guard, policy gates, rate limiting, kill switch."""

from __future__ import annotations

import ipaddress
import socket
import threading
import time
from collections import Counter
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterator
from urllib.parse import urlsplit

from .models import ScopeDecision, ScopePolicy
from .redaction import redact_text
from .scope import entry_covers_host
from .storage import Store

SAFE_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
ACTIVE_CATEGORIES = frozenset({"content_discovery", "bruteforce", "http_active"})


class AuthorizationError(Exception):
    """Base class for any action refused by the safety layer."""

    def __init__(self, message: str, decision: ScopeDecision | None = None):
        super().__init__(message)
        self.decision = decision


class OutOfScopeError(AuthorizationError):
    """The target is not covered by the scope policy."""


class PolicyError(AuthorizationError):
    """The action is blocked by policy (forbidden category, active gate, methods...)."""


class BudgetExceededError(PolicyError):
    """The configured request budget has been exhausted."""


class KillSwitchError(PolicyError):
    """The kill switch file exists; all activity must stop."""


@dataclass
class RateLimitSnapshot:
    used: int
    max_requests: int
    remaining: int


class RateLimiter:
    """Thread-safe token bucket + concurrency semaphore + total request budget."""

    def __init__(
        self,
        requests_per_second: float,
        concurrency: int,
        max_requests: int,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.rate = float(requests_per_second)
        self.capacity = max(1.0, self.rate)
        self.concurrency = max(1, int(concurrency))
        self.max_requests = int(max_requests)
        self._clock = clock
        self._sleep = sleep
        self._lock = threading.Lock()
        self._tokens = self.capacity
        self._last = clock()
        self._used = 0
        self._sem = threading.BoundedSemaphore(self.concurrency)

    def acquire(self) -> None:
        while True:
            with self._lock:
                if self._used >= self.max_requests:
                    raise BudgetExceededError(
                        f"request budget exhausted ({self.max_requests} requests used)"
                    )
                now = self._clock()
                elapsed = max(0.0, now - self._last)
                self._tokens = min(self.capacity, self._tokens + elapsed * self.rate)
                self._last = now
                if self._tokens >= 1.0:
                    self._tokens -= 1.0
                    self._used += 1
                    return
                wait = (1.0 - self._tokens) / self.rate
            self._sleep(min(wait, 1.0))

    @contextmanager
    def slot(self) -> Iterator[None]:
        self.acquire()
        self._sem.acquire()
        try:
            yield
        finally:
            self._sem.release()

    @property
    def used(self) -> int:
        with self._lock:
            return self._used

    def snapshot(self) -> RateLimitSnapshot:
        used = self.used
        return RateLimitSnapshot(
            used=used, max_requests=self.max_requests, remaining=max(0, self.max_requests - used)
        )


class KillSwitch:
    """File-based emergency stop: create the file to halt all tool activity."""

    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else None

    def engaged(self) -> bool:
        return self.path is not None and self.path.exists()

    def message(self) -> str:
        return f"kill switch engaged ({self.path} exists); remove it to continue"


def _default_resolver(host: str) -> list[str]:
    infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    addrs: list[str] = []
    for info in infos:
        addr = info[4][0]
        if addr not in addrs:
            addrs.append(addr)
    return addrs


def _is_private_address(addr_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(addr_text.split("%", 1)[0])
    except ValueError:
        return False
    return bool(
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_reserved
        or addr.is_multicast
        or addr.is_unspecified
    )


class GuardContext:
    """Single choke point every network-touching tool must pass through."""

    def __init__(
        self,
        policy: ScopePolicy,
        store: Store | None = None,
        run_id: str = "",
        *,
        active: bool | None = None,
        kill_switch: KillSwitch | None = None,
        resolver: Callable[[str], list[str]] | None = None,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.policy = policy
        self.store = store
        self.run_id = run_id
        self.active = policy.active_testing if active is None else bool(active)
        self.kill_switch = kill_switch or KillSwitch()
        self.resolver = resolver or _default_resolver
        self._dns_cache: dict[str, list[str]] = {}
        self._dns_lock = threading.Lock()
        rl = policy.rate_limit
        self.limiter = RateLimiter(
            rl.requests_per_second, rl.concurrency, rl.max_requests, clock=clock, sleep=sleep
        )
        self.calls: Counter[str] = Counter()
        self.denials: Counter[str] = Counter()
        self._counter_lock = threading.Lock()
        # URLs that the guard authorized during this run. Tools that shell out
        # to external scanners (nuclei_scan) may only target these URLs.
        self.authorized_urls: list[str] = []
        self._authorized_seen: set[str] = set()
        self._url_lock = threading.Lock()

    def _remember_url(self, url: str) -> None:
        if not isinstance(url, str) or not url:
            return
        with self._url_lock:
            if url not in self._authorized_seen:
                self._authorized_seen.add(url)
                self.authorized_urls.append(url)

    def has_authorized_url(self, url: str) -> bool:
        with self._url_lock:
            if url in self._authorized_seen:
                return True
            # Also compare with normalized trailing-slash variants so
            # http://host and http://host/ are treated as the same target.
            for existing in self._authorized_seen:
                if existing.rstrip("/") == url.rstrip("/"):
                    return True
            return False

    # -- event helpers ---------------------------------------------------------
    def _event(self, tool: str, target: str, decision: str, detail: str, kind: str = "auth") -> None:
        if self.store is not None and self.run_id:
            self.store.add_event(
                self.run_id,
                kind=kind,
                tool=tool,
                target=redact_text(target),
                decision=decision,
                detail=redact_text(detail),
            )

    def _bump(self, counter: Counter[str], key: str) -> None:
        with self._counter_lock:
            counter[key] += 1

    # -- low-level checks --------------------------------------------------------
    def _check_kill_switch(self, tool: str, target: str) -> None:
        if self.kill_switch.engaged():
            msg = self.kill_switch.message()
            self._event(tool, target, "denied", msg)
            self._bump(self.denials, "kill_switch")
            raise KillSwitchError(msg)

    def _check_category(self, category: str, tool: str, target: str) -> None:
        cat = (category or "").strip().lower()
        if cat in self.policy.forbidden:
            msg = f"category {cat!r} is forbidden by scope policy"
            self._event(tool, target, "denied", msg)
            self._bump(self.denials, "forbidden_category")
            raise PolicyError(msg)

    def _check_active(self, category: str, active_flag: bool, tool: str, target: str) -> None:
        cat = (category or "").strip().lower()
        if (active_flag or cat in ACTIVE_CATEGORIES) and not self.active:
            msg = (
                f"active testing is disabled: tool {tool!r} (category {cat!r}) requires "
                "--active or active_testing: true in the scope file"
            )
            self._event(tool, target, "denied", msg)
            self._bump(self.denials, "active_required")
            raise PolicyError(msg)

    def _check_method(self, method: str, tool: str, target: str) -> None:
        m = (method or "GET").upper()
        if m in self.policy.forbidden_methods:
            msg = f"HTTP method {m} is forbidden by scope policy"
            self._event(tool, target, "denied", msg)
            self._bump(self.denials, "forbidden_method")
            raise PolicyError(msg)
        if m not in SAFE_METHODS and not self.active:
            msg = (
                f"HTTP method {m} requires active testing (--active or active_testing: true)"
            )
            self._event(tool, target, "denied", msg)
            self._bump(self.denials, "active_required")
            raise PolicyError(msg)

    def _check_private_addresses(self, host: str, tool: str, target: str) -> None:
        if not self.policy.block_private_ips:
            return
        # IP-literal host: the scope check already required an explicit IP/CIDR rule.
        try:
            ipaddress.ip_address(host)
            return
        except ValueError:
            pass
        addrs = self._resolve(host)
        if not addrs:
            return
        private = [a for a in addrs if _is_private_address(a)]
        if not private:
            return
        if all(self.policy.has_in_scope_network(a) for a in private):
            return
        msg = (
            f"host {host!r} resolves to private/loopback address(es) {', '.join(private)} "
            "which are not covered by an explicit in-scope IP/CIDR rule; "
            "add the CIDR, set block_private_ips: false for local labs, or remove the target"
        )
        self._event(tool, target, "denied", msg)
        self._bump(self.denials, "private_ip")
        raise PolicyError(
            msg,
            ScopeDecision(allowed=False, kind="private_ip", reason=msg),
        )

    def _resolve(self, host: str) -> list[str]:
        with self._dns_lock:
            if host in self._dns_cache:
                return self._dns_cache[host]
        try:
            addrs = self.resolver(host) or []
        except Exception:
            addrs = []
        with self._dns_lock:
            self._dns_cache[host] = addrs
        return addrs

    def clear_dns_cache(self) -> None:
        with self._dns_lock:
            self._dns_cache.clear()

    # -- public authorization API ------------------------------------------------
    def authorize_host(
        self,
        host: str,
        *,
        tool: str,
        category: str = "dns",
        active: bool = False,
        allow_discovery_root: bool = False,
    ) -> ScopeDecision:
        """Authorize a non-HTTP, host-level action (DNS lookup, TLS, discovery)."""
        host_norm = (host or "").strip().lower().rstrip(".")
        target = f"host:{host_norm}"
        self._check_kill_switch(tool, target)
        self._check_category(category, tool, target)
        self._check_active(category, active, tool, target)
        decision = self.policy.evaluate_host(host_norm)
        if not decision.allowed and allow_discovery_root and decision.kind == "not_in_scope":
            if self.policy.is_discovery_root(host_norm):
                decision = ScopeDecision(
                    allowed=True,
                    kind="in_scope",
                    reason=f"host {host_norm!r} is the discovery root of an in_scope wildcard",
                )
        if not decision.allowed:
            self._event(tool, target, "denied", decision.reason)
            self._bump(self.denials, decision.kind)
            raise OutOfScopeError(f"{decision.reason}: {host_norm}", decision)
        self._check_private_addresses(host_norm, tool, target)
        self._bump(self.calls, tool)
        self._event(tool, target, "allowed", decision.reason)
        return decision

    def evaluate_request(
        self,
        url: str,
        *,
        tool: str,
        category: str = "http_probe",
        method: str = "GET",
        active: bool = False,
        log_denial: bool = True,
    ) -> ScopeDecision:
        """Check an HTTP request without raising. Returns the decision."""
        method_u = (method or "GET").upper()
        target = f"{method_u} {url}"

        def deny(kind: str, reason: str, decision: ScopeDecision | None = None) -> ScopeDecision:
            if log_denial:
                self._event(tool, target, "denied", reason)
                self._bump(self.denials, kind)
            return decision or ScopeDecision(allowed=False, kind=kind, reason=reason)

        # Kill switch
        if self.kill_switch.engaged():
            return deny("kill_switch", self.kill_switch.message())
        # Category
        cat = (category or "").strip().lower()
        if cat in self.policy.forbidden:
            return deny("forbidden_category", f"category {cat!r} is forbidden by scope policy")
        # Method
        if method_u in self.policy.forbidden_methods:
            return deny("forbidden_method", f"HTTP method {method_u} is forbidden by scope policy")
        if method_u not in SAFE_METHODS and not self.active:
            return deny(
                "active_required",
                f"HTTP method {method_u} requires active testing (--active or active_testing: true)",
            )
        # Active gate
        if (active or cat in ACTIVE_CATEGORIES) and not self.active:
            return deny(
                "active_required",
                f"active testing is disabled: tool {tool!r} (category {cat!r}) requires "
                "--active or active_testing: true in the scope file",
            )
        # URL structure
        if not isinstance(url, str) or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url or ""):
            return deny("invalid_url", "URL contains control characters")
        if "\\" in url:
            return deny("invalid_url", "URL contains backslashes, which are not allowed")
        try:
            parsed = urlsplit(url)
            scheme = parsed.scheme.lower()
            host = parsed.hostname
        except ValueError:
            return deny("invalid_url", f"could not parse URL: {url!r}")
        if scheme not in ("http", "https"):
            return deny("invalid_url", f"unsupported URL scheme {scheme!r}; only http/https are allowed")
        if not host:
            return deny("invalid_url", f"URL has no host: {url!r}")

        decision = self.policy.evaluate_url(url)
        if not decision.allowed:
            return deny(decision.kind, decision.reason, decision)

        # Private address protection
        if self.policy.block_private_ips:
            host_norm = host.lower().rstrip(".")
            try:
                ipaddress.ip_address(host_norm)
            except ValueError:
                addrs = self._resolve(host_norm)
                private = [a for a in addrs if _is_private_address(a)]
                if private and not all(self.policy.has_in_scope_network(a) for a in private):
                    msg = (
                        f"host {host_norm!r} resolves to private/loopback address(es) "
                        f"{', '.join(private)} which are not covered by an explicit in-scope "
                        "IP/CIDR rule; add the CIDR, set block_private_ips: false for local "
                        "labs, or remove the target"
                    )
                    return deny(
                        "private_ip", msg, ScopeDecision(allowed=False, kind="private_ip", reason=msg)
                    )
        self._remember_url(url)
        return ScopeDecision(allowed=True, kind="in_scope", reason=decision.reason, entry=decision.entry)

    def authorize_request(
        self,
        url: str,
        *,
        tool: str,
        category: str = "http_probe",
        method: str = "GET",
        active: bool = False,
    ) -> ScopeDecision:
        """Authorize an HTTP request or raise OutOfScopeError / PolicyError."""
        decision = self.evaluate_request(
            url, tool=tool, category=category, method=method, active=active, log_denial=True
        )
        if not decision.allowed:
            target = f"{(method or 'GET').upper()} {url}"
            if decision.kind in ("out_of_scope", "not_in_scope"):
                raise OutOfScopeError(f"{decision.reason}: {url}", decision)
            if decision.kind == "kill_switch":
                raise KillSwitchError(decision.reason, decision)
            raise PolicyError(decision.reason, decision)
        self._remember_url(url)
        self._bump(self.calls, tool)
        self._event(
            tool,
            f"{(method or 'GET').upper()} {url}",
            "allowed",
            decision.reason,
        )
        return decision

    # -- audit / reporting helpers ------------------------------------------------
    def record_event(self, kind: str, tool: str, target: str, decision: str, detail: str = "") -> None:
        self._event(tool, target, decision, detail, kind=kind)

    def stats(self) -> dict[str, object]:
        snap = self.limiter.snapshot()
        return {
            "requests_used": snap.used,
            "requests_remaining": snap.remaining,
            "requests_max": snap.max_requests,
            "active_testing": self.active,
            "denials": dict(self.denials),
            "tool_authorizations": dict(self.calls),
            "authorized_urls": list(self.authorized_urls),
        }
