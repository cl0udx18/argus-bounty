"""Tests for the safety layer: rate limiter, guard gates, private IP protection."""

from __future__ import annotations

import threading

import pytest

from argus.safety import (
    BudgetExceededError,
    GuardContext,
    KillSwitch,
    KillSwitchError,
    OutOfScopeError,
    PolicyError,
    RateLimiter,
)
from argus.storage import Store
from conftest import make_policy


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0
        self.sleeps: list[float] = []

    def clock(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def test_rate_limiter_token_bucket_and_budget():
    fake = FakeClock()
    limiter = RateLimiter(2.0, concurrency=2, max_requests=3, clock=fake.clock, sleep=fake.sleep)

    limiter.acquire()  # token 1
    limiter.acquire()  # token 2
    assert fake.sleeps == []
    assert limiter.used == 2

    limiter.acquire()  # needs to wait 0.5s for a refill
    assert fake.sleeps == [0.5]
    assert limiter.used == 3
    assert limiter.snapshot().remaining == 0

    with pytest.raises(BudgetExceededError):
        limiter.acquire()


def test_rate_limiter_slot_releases_semaphore():
    limiter = RateLimiter(100.0, concurrency=1, max_requests=10)
    with limiter.slot():
        pass
    with limiter.slot():
        pass
    assert limiter.used == 2


def test_rate_limiter_concurrency_is_bounded():
    limiter = RateLimiter(1000.0, concurrency=2, max_requests=100)
    active = 0
    peak = 0
    lock = threading.Lock()

    def worker() -> None:
        nonlocal active, peak
        with limiter.slot():
            with lock:
                active += 1
                peak = max(peak, active)
            threading.Event().wait(0.02)
            with lock:
                active -= 1

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert peak <= 2


PUBLIC_RESOLVER = lambda host: ["93.184.216.34"]  # noqa: E731
PRIVATE_RESOLVER = lambda host: ["10.1.2.3"]  # noqa: E731


def test_guard_allows_in_scope_and_logs_audit_events(tmp_path):
    policy = make_policy(["https://app.example.com/admin/*"], active_testing=True)
    store = Store(tmp_path / "db.sqlite")
    run_id = store.create_run("Test", "scope.yaml")
    guard = GuardContext(policy, store, run_id, resolver=PUBLIC_RESOLVER)

    decision = guard.authorize_request(
        "https://app.example.com/admin/users", tool="http_probe", category="http_probe"
    )
    assert decision.allowed
    events = store.list_events(run_id, kind="auth")
    assert len(events) == 1
    assert events[0]["decision"] == "allowed"
    assert events[0]["tool"] == "http_probe"


def test_guard_denies_out_of_scope_and_records_event(tmp_path):
    policy = make_policy(["https://app.example.com/admin/*"])
    store = Store(tmp_path / "db.sqlite")
    run_id = store.create_run("Test", "scope.yaml")
    guard = GuardContext(policy, store, run_id, resolver=PUBLIC_RESOLVER)

    with pytest.raises(OutOfScopeError):
        guard.authorize_request("https://app.example.com/public", tool="http_probe")
    # evaluate_request never raises
    decision = guard.evaluate_request("https://evil.net/", tool="http_probe")
    assert not decision.allowed and decision.kind == "not_in_scope"
    events = store.list_events(run_id, kind="auth")
    assert all(e["decision"] == "denied" for e in events)
    assert guard.stats()["denials"].get("not_in_scope") == 2


def test_guard_forbidden_category():
    policy = make_policy(["https://app.example.com/"], forbidden=["dos", "bruteforce"])
    guard = GuardContext(policy, active=True, resolver=PUBLIC_RESOLVER)

    with pytest.raises(PolicyError) as exc_info:
        guard.authorize_request(
            "https://app.example.com/", tool="x", category="dos", method="GET"
        )
    assert "forbidden" in str(exc_info.value)
    assert not isinstance(exc_info.value, OutOfScopeError)

    with pytest.raises(PolicyError):
        guard.authorize_host("app.example.com", tool="subdomain_enum", category="bruteforce", active=True)

    # Local tool categories are not affected
    decision = guard.authorize_request(
        "https://app.example.com/", tool="http_probe", category="http_probe"
    )
    assert decision.allowed


def test_guard_active_gate():
    policy = make_policy(["https://app.example.com/"], active_testing=False)
    guard = GuardContext(policy, resolver=PUBLIC_RESOLVER)
    assert guard.active is False

    # Passive probe allowed
    assert guard.authorize_request("https://app.example.com/", tool="http_probe").allowed

    # Active category denied while active testing is off
    with pytest.raises(PolicyError) as exc_info:
        guard.authorize_request(
            "https://app.example.com/", tool="check_exposed_files", category="content_discovery"
        )
    assert "active testing" in str(exc_info.value).lower()

    # Non-safe HTTP method denied while active testing is off
    with pytest.raises(PolicyError):
        guard.authorize_request(
            "https://app.example.com/", tool="http_request", method="POST"
        )

    # Host-level active action denied too
    with pytest.raises(PolicyError):
        guard.authorize_host(
            "app.example.com", tool="subdomain_enum", category="bruteforce", active=True
        )

    # Turning active testing on via the guard override enables them
    guard_active = GuardContext(policy, active=True, resolver=PUBLIC_RESOLVER)
    assert guard_active.active is True
    assert guard_active.authorize_request(
        "https://app.example.com/", tool="check_exposed_files", category="content_discovery"
    ).allowed
    assert guard_active.authorize_request(
        "https://app.example.com/", tool="http_request", method="POST", category="http_active"
    ).allowed


def test_guard_forbidden_methods_always_denied():
    policy = make_policy(["https://app.example.com/"], active_testing=True)
    guard = GuardContext(policy, resolver=PUBLIC_RESOLVER)
    for method in ("DELETE", "CONNECT", "TRACE"):
        with pytest.raises(PolicyError) as exc_info:
            guard.authorize_request(
                "https://app.example.com/", tool="http_request", method=method, category="http_active"
            )
        assert "forbidden" in str(exc_info.value).lower()


def test_guard_private_ip_hostname_requires_explicit_cidr_or_override():
    policy = make_policy(["*.example.com"], block_private_ips=True)
    guard = GuardContext(policy, resolver=PRIVATE_RESOLVER)
    with pytest.raises(PolicyError) as exc_info:
        guard.authorize_request("https://internal.example.com/", tool="http_probe")
    assert exc_info.value.decision is not None
    assert exc_info.value.decision.kind == "private_ip"
    assert guard.stats()["denials"].get("private_ip") == 1

    # Explicit IP/CIDR entry covering the resolved address permits it
    policy_cidr = make_policy(["*.example.com", "10.0.0.0/8"], block_private_ips=True)
    guard_cidr = GuardContext(policy_cidr, resolver=PRIVATE_RESOLVER)
    assert guard_cidr.authorize_request("https://internal.example.com/", tool="http_probe").allowed

    # Lab override permits it too
    policy_lab = make_policy(["*.example.com"], block_private_ips=False)
    guard_lab = GuardContext(policy_lab, resolver=PRIVATE_RESOLVER)
    assert guard_lab.authorize_request("https://internal.example.com/", tool="http_probe").allowed


def test_guard_private_ip_literal_requires_scope_entry():
    policy = make_policy(["10.0.0.0/8"], block_private_ips=True)
    guard = GuardContext(policy)
    assert guard.authorize_request("http://10.1.2.3/", tool="http_probe").allowed
    with pytest.raises(OutOfScopeError):
        guard.authorize_request("http://10.0.0.1.evil.net/", tool="http_probe")


def test_guard_unresolvable_host_is_allowed_lexically():
    def failing_resolver(host: str) -> list[str]:
        raise OSError("dns down")

    policy = make_policy(["*.example.com"], block_private_ips=True)
    guard = GuardContext(policy, resolver=failing_resolver)
    assert guard.authorize_request("https://www.example.com/", tool="http_probe").allowed
    assert guard.authorize_host("www.example.com", tool="dns_lookup", category="dns").allowed


def test_guard_host_level_authorization_and_discovery_root():
    policy = make_policy(["*.example.com"], out_of_scope=["status.example.com"])
    guard = GuardContext(policy, resolver=PUBLIC_RESOLVER)

    assert guard.authorize_host("www.example.com", tool="dns_lookup", category="dns").allowed

    with pytest.raises(OutOfScopeError):
        guard.authorize_host("example.com", tool="subdomain_enum", category="ct", allow_discovery_root=False)
    # Apex is the discovery root of the wildcard
    assert guard.authorize_host(
        "example.com", tool="subdomain_enum", category="ct", allow_discovery_root=True
    ).allowed
    with pytest.raises(OutOfScopeError):
        guard.authorize_host("status.example.com", tool="dns_lookup", category="dns")
    with pytest.raises(OutOfScopeError):
        guard.authorize_host("evil.net", tool="dns_lookup", category="dns")


def test_guard_kill_switch_blocks_everything(tmp_path):
    stop = tmp_path / "STOP"
    stop.write_text("stop")
    policy = make_policy(["https://app.example.com/"], active_testing=True)
    guard = GuardContext(policy, kill_switch=KillSwitch(stop), resolver=PUBLIC_RESOLVER)

    with pytest.raises(KillSwitchError):
        guard.authorize_request("https://app.example.com/", tool="http_probe")
    decision = guard.evaluate_request("https://app.example.com/", tool="http_probe")
    assert not decision.allowed and decision.kind == "kill_switch"
    with pytest.raises(KillSwitchError):
        guard.authorize_host("app.example.com", tool="dns_lookup")
    assert guard.stats()["denials"].get("kill_switch", 0) >= 2


def test_guard_rejects_non_http_schemes_and_bad_urls():
    policy = make_policy(["*.example.com"])
    guard = GuardContext(policy, resolver=PUBLIC_RESOLVER)
    for bad in (
        "file:///etc/passwd",
        "ftp://app.example.com/",
        "gopher://app.example.com:70/_x",
        "https://app.example.com/admin\\..\\public",
        "https://app.example.com/admin/\x00",
        "https://app.example.com/admin/\n",
    ):
        with pytest.raises(PolicyError) as exc_info:
            guard.authorize_request(bad, tool="http_probe")
        assert not isinstance(exc_info.value, OutOfScopeError)
    decision = guard.evaluate_request("not a url", tool="http_probe")
    assert not decision.allowed
    # Double-encoded traversal against a path-restricted scope
    policy2 = make_policy(["https://app.example.com/admin/*"])
    guard2 = GuardContext(policy2, resolver=PUBLIC_RESOLVER)
    assert guard2.evaluate_request("https://app.example.com/admin/x", tool="http_probe").allowed
    assert not guard2.evaluate_request(
        "https://app.example.com/admin/%252e%252e/public", tool="http_probe"
    ).allowed
