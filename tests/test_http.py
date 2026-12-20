"""Tests for the scope-enforced HTTP client against a local server."""

from __future__ import annotations

import pytest

from argus.config import HttpSettings
from argus.http import ScopedHttpClient
from argus.safety import BudgetExceededError, GuardContext, OutOfScopeError, PolicyError
from conftest import make_policy, make_settings


def _client(base_url: str, *, active: bool = True, max_requests: int = 100, out_of_scope=None, settings=None):
    policy = make_policy(
        [base_url], out_of_scope=out_of_scope or [], active_testing=active, max_requests=max_requests
    )
    guard = GuardContext(policy, active=active)
    http_settings = settings.http if settings is not None else make_settings().http
    client = ScopedHttpClient(guard, http_settings)
    return client, guard


def test_get_and_headers(local_server):
    client, _ = _client(local_server)
    try:
        res = client.get(f"{local_server}/", tool="http_probe")
    finally:
        client.close()
    assert res.ok and res.status == 200
    assert "Home Page" in res.text
    assert "text/html" in res.header("content-type")
    assert res.error is None
    assert res.elapsed_ms >= 0


def test_redirect_inside_scope_is_followed(local_server):
    client, _ = _client(local_server)
    try:
        res = client.get(f"{local_server}/redirect-in", tool="http_probe")
    finally:
        client.close()
    assert res.status == 200
    assert res.final_url.endswith("/page2")
    assert len(res.redirects) == 1
    assert "Page 2" in res.text
    assert res.blocked_redirect is None

    client, _ = _client(local_server)
    try:
        res = client.get(f"{local_server}/redirect-chain", tool="http_probe")
    finally:
        client.close()
    assert res.final_url.endswith("/page2")
    assert len(res.redirects) == 2


def test_redirect_leaving_scope_is_blocked(local_server):
    client, guard = _client(local_server)
    try:
        res = client.get(f"{local_server}/redirect-out", tool="http_probe")
    finally:
        client.close()
    assert res.status == 302
    assert res.blocked_redirect == "http://out-of-scope.example/landing"
    assert res.block_kind == "not_in_scope"
    assert res.final_url.endswith("/redirect-out")
    assert res.redirects == []
    assert guard.stats()["denials"]
    assert guard.stats()["requests_used"] == 1  # only the first hop was sent


def test_out_of_scope_request_raises_and_sends_nothing(local_server):
    client, guard = _client(local_server, out_of_scope=[local_server + "/private"])
    try:
        with pytest.raises(OutOfScopeError):
            client.get("http://out-of-scope.example/", tool="http_probe")
        with pytest.raises(OutOfScopeError):
            client.get(f"{local_server}/private", tool="http_probe")
    finally:
        client.close()
    assert guard.stats()["requests_used"] == 0


def test_path_restricted_scope_is_enforced(local_server):
    policy = make_policy([f"{local_server}/admin"], active_testing=True)
    guard = GuardContext(policy, active=True)
    client = ScopedHttpClient(guard, make_settings().http)
    try:
        ok = client.get(f"{local_server}/admin", tool="http_probe")
        assert ok.status == 200
        with pytest.raises(OutOfScopeError):
            client.get(f"{local_server}/page2", tool="http_probe")
        with pytest.raises(OutOfScopeError):
            client.get(f"{local_server}/admin/../page2", tool="http_probe")
    finally:
        client.close()


def test_method_and_active_gates(local_server):
    # Passive guard: POST is denied, GET works
    client, _ = _client(local_server, active=False)
    try:
        assert client.request("GET", f"{local_server}/", tool="http_probe").status == 200
        with pytest.raises(PolicyError):
            client.request("POST", f"{local_server}/login", tool="http_request")
        # active=True category still gated when guard.active is False
        with pytest.raises(PolicyError):
            client.request(
                "GET", f"{local_server}/", tool="check_exposed_files", category="content_discovery"
            )
    finally:
        client.close()

    # Active guard: POST/PUT work, DELETE is always forbidden
    client, _ = _client(local_server, active=True)
    try:
        post = client.request("POST", f"{local_server}/login", tool="http_request")
        assert post.status == 200 and "login ok" in post.text
        put = client.request("PUT", f"{local_server}/login", tool="http_request")
        assert put.status == 200 and "PUT" in put.text
        with pytest.raises(PolicyError):
            client.request("DELETE", f"{local_server}/login", tool="http_request")
    finally:
        client.close()


def test_head_and_options(local_server):
    client, _ = _client(local_server)
    try:
        head = client.request("HEAD", f"{local_server}/", tool="http_probe")
        assert head.status == 200 and head.content == b""
        options = client.request("OPTIONS", f"{local_server}/", tool="http_probe")
        assert options.status == 200
    finally:
        client.close()


def test_budget_is_enforced(local_server):
    client, guard = _client(local_server, max_requests=2)
    try:
        assert client.get(f"{local_server}/", tool="http_probe").status == 200
        assert client.get(f"{local_server}/page2", tool="http_probe").status == 200
        with pytest.raises(BudgetExceededError):
            client.get(f"{local_server}/page3", tool="http_probe")
    finally:
        client.close()
    assert guard.stats()["requests_used"] == 2


def test_body_truncation(local_server):
    settings = make_settings()
    settings.http.max_body_bytes = 40
    settings.http.max_body_chars = 25
    client, _ = _client(local_server, settings=settings)
    try:
        res = client.get(f"{local_server}/", tool="http_probe")
    finally:
        client.close()
    assert res.status == 200
    assert res.truncated is True
    assert len(res.content) == 40
    assert len(res.text) == 25


def test_transport_error_returns_error_result():
    import httpx

    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    policy = make_policy(["https://app.example.test/"], active_testing=False)
    guard = GuardContext(policy, resolver=lambda h: ["93.184.216.34"])
    client = ScopedHttpClient(guard, make_settings().http, transport=httpx.MockTransport(handler))
    try:
        res = client.get("https://app.example.test/", tool="http_probe")
    finally:
        client.close()
    assert res.ok is False
    assert res.status is None
    assert res.error is not None and "ConnectError" in res.error


def test_client_with_mock_transport():
    import httpx

    calls = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append(request)
        return httpx.Response(200, text="ok", headers={"X-Test": "1"})

    policy = make_policy(["https://app.example.test/"], active_testing=False)
    guard = GuardContext(policy, resolver=lambda h: ["93.184.216.34"])
    client = ScopedHttpClient(guard, make_settings().http, transport=httpx.MockTransport(handler))
    try:
        res = client.get("https://app.example.test/hello", tool="http_probe")
    finally:
        client.close()
    assert res.status == 200 and res.text == "ok"
    assert res.header("x-test") == "1"
    assert calls[0].headers["user-agent"] == "ArgusTest/0.1"
    assert str(calls[0].url) == "https://app.example.test/hello"
