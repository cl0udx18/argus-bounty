"""Tests for scope parsing and matching."""

from __future__ import annotations

import pytest

from argus.scope import (
    ScopeError,
    entry_matches_url,
    load_scope,
    load_scope_dict,
    parse_scope_entry,
)


def test_exact_host_matching():
    entry = parse_scope_entry("api.example.com")
    assert entry_matches_url(entry, "https://api.example.com/")
    assert entry_matches_url(entry, "http://api.example.com:8080/anything?x=1")
    assert not entry_matches_url(entry, "https://www.api.example.com/")
    assert not entry_matches_url(entry, "https://example.com/")
    assert not entry_matches_url(entry, "https://api.example.com.evil.net/")


def test_wildcard_matches_subdomains_but_not_apex():
    entry = parse_scope_entry("*.example.com")
    assert entry_matches_url(entry, "https://www.example.com/")
    assert entry_matches_url(entry, "https://a.b.example.com/path")
    assert not entry_matches_url(entry, "https://example.com/")
    assert not entry_matches_url(entry, "https://notexample.com/")
    assert not entry_matches_url(entry, "https://example.com.evil.net/")


def test_port_restriction():
    entry = parse_scope_entry("example.com:8443")
    assert entry_matches_url(entry, "https://example.com:8443/")
    assert not entry_matches_url(entry, "https://example.com/")
    assert not entry_matches_url(entry, "https://example.com:443/")
    assert not entry_matches_url(entry, "https://example.com:9443/")


def test_scheme_restriction():
    entry = parse_scope_entry("https://app.example.com")
    assert entry_matches_url(entry, "https://app.example.com/")
    assert not entry_matches_url(entry, "http://app.example.com/")


def test_path_prefix_non_glob():
    entry = parse_scope_entry("example.com/admin")
    assert entry_matches_url(entry, "https://example.com/admin")
    assert entry_matches_url(entry, "https://example.com/admin/")
    assert entry_matches_url(entry, "https://example.com/admin/users")
    assert not entry_matches_url(entry, "https://example.com/administrator")
    assert not entry_matches_url(entry, "https://example.com/public/admin")
    assert not entry_matches_url(entry, "https://example.com/")


def test_path_glob():
    entry = parse_scope_entry("https://app.example.com/admin/*")
    assert entry_matches_url(entry, "https://app.example.com/admin/")
    assert entry_matches_url(entry, "https://app.example.com/admin/users/1")
    assert not entry_matches_url(entry, "https://app.example.com/admin")
    assert not entry_matches_url(entry, "https://app.example.com/administrator")
    assert not entry_matches_url(entry, "http://app.example.com/admin/x")


def test_path_traversal_and_encoding_cannot_escape_scope():
    entry = parse_scope_entry("https://app.example.com/admin/*")
    assert not entry_matches_url(entry, "https://app.example.com/admin/../public")
    assert not entry_matches_url(entry, "https://app.example.com/admin/%2e%2e/public")
    assert not entry_matches_url(entry, "https://app.example.com/admin/%2e%2e%2fpublic")
    assert not entry_matches_url(entry, "https://app.example.com/admin//..//public")
    assert entry_matches_url(entry, "https://app.example.com/admin/./users")


def test_double_encoded_traversal_and_backslashes_are_denied():
    entry = parse_scope_entry("https://app.example.com/admin/*")
    assert not entry_matches_url(entry, "https://app.example.com/admin/%252e%252e/public")
    assert not entry_matches_url(entry, "https://app.example.com/admin/%252e%252e%252fpublic")
    assert not entry_matches_url(entry, "https://app.example.com/admin/..%2fpublic")
    assert not entry_matches_url(entry, "https://app.example.com/admin\\..\\public")


def test_idna_hosts_are_normalized():
    policy = load_scope_dict(
        {"program": "p", "in_scope": ["*.bücher.example", "xn--bcher-kva.example"]}
    )
    assert entry_matches_url(parse_scope_entry("*.bücher.example"), "https://app.xn--bcher-kva.example/")
    assert entry_matches_url(parse_scope_entry("*.xn--bcher-kva.example"), "https://app.bücher.example/")
    assert policy.evaluate_url("https://api.xn--bcher-kva.example/").allowed
    assert policy.evaluate_url("https://bücher.example/").allowed


def test_ip_and_cidr():
    cidr = parse_scope_entry("10.0.0.0/8")
    assert cidr.network is not None
    assert entry_matches_url(cidr, "http://10.1.2.3/")
    assert entry_matches_url(cidr, "https://10.255.255.254:8443/x")
    assert not entry_matches_url(cidr, "http://192.168.1.1/")
    assert not entry_matches_url(cidr, "http://example.com/")

    single = parse_scope_entry("192.168.1.10")
    assert entry_matches_url(single, "http://192.168.1.10:8080/")
    assert not entry_matches_url(single, "http://192.168.1.11/")

    v6 = parse_scope_entry("2001:db8::/32")
    assert entry_matches_url(v6, "http://[2001:db8::1]/")


def test_ip_url_entry_restricts_scheme_and_port():
    entry = parse_scope_entry("http://127.0.0.1:3000")
    assert entry_matches_url(entry, "http://127.0.0.1:3000/")
    assert entry_matches_url(entry, "http://127.0.0.1:3000/api/x")
    assert not entry_matches_url(entry, "https://127.0.0.1:3000/")
    assert not entry_matches_url(entry, "http://127.0.0.1:3001/")
    assert not entry_matches_url(entry, "http://127.0.0.2:3000/")


def test_bracketed_ipv6_with_port():
    entry = parse_scope_entry("[::1]:3000")
    assert entry.network is not None
    assert entry.port == 3000
    assert entry_matches_url(entry, "http://[::1]:3000/x")
    assert not entry_matches_url(entry, "http://[::1]:3001/x")


def test_out_of_scope_takes_precedence():
    policy = load_scope_dict(
        {
            "program": "p",
            "in_scope": ["*.example.com", "example.com"],
            "out_of_scope": ["internal.example.com", "*.corp.example.com"],
        }
    )
    assert policy.evaluate_url("https://www.example.com/").allowed
    assert policy.evaluate_url("https://example.com/").allowed
    denied = policy.evaluate_url("https://internal.example.com/")
    assert not denied.allowed and denied.kind == "out_of_scope"
    denied = policy.evaluate_url("https://a.corp.example.com/")
    assert not denied.allowed and denied.kind == "out_of_scope"
    # nested under out-of-scope wildcard
    assert not policy.evaluate_url("https://x.y.corp.example.com/").allowed
    # unrelated
    missing = policy.evaluate_url("https://other.org/")
    assert not missing.allowed and missing.kind == "not_in_scope"


def test_evaluate_host_and_discovery_root():
    policy = load_scope_dict(
        {
            "program": "p",
            "in_scope": ["*.example.com", "https://app.example.com/admin/*"],
            "out_of_scope": ["status.example.com"],
        }
    )
    assert policy.evaluate_host("www.example.com").allowed
    assert not policy.evaluate_host("example.com").allowed  # apex not covered by wildcard
    assert policy.is_discovery_root("example.com")
    assert not policy.is_discovery_root("www.example.com")
    assert not policy.is_discovery_root("status.example.com")
    assert policy.evaluate_host("app.example.com").allowed
    assert not policy.evaluate_host("status.example.com").allowed
    assert not policy.evaluate_host("evil.net").allowed


def test_base_targets():
    policy = load_scope_dict(
        {
            "program": "p",
            "in_scope": [
                "*.example.com",
                "https://api.other.com/v2/*",
                "http://localhost:3000",
                "example.com",
                "10.0.0.0/8",
                "*.example.com",
            ],
        }
    )
    assert policy.base_targets() == [
        "example.com",
        "https://api.other.com/v2/",
        "http://localhost:3000/",
    ]


def test_invalid_entries_raise():
    for bad in [
        "",
        "   ",
        "ftp://example.com",
        "*.example.com/path",
        "http://*.example.com",
        "exa mple.com",
        "example.com?x=1",
        "https://example.com#frag",
        "user:pass@example.com",
        "example.com:notaport",
        "exa*mple.com",
        "*.example.com:443",
    ]:
        with pytest.raises(ScopeError):
            parse_scope_entry(bad)


def test_invalid_policy_raises():
    with pytest.raises(ScopeError):
        load_scope_dict({"program": "p", "in_scope": []})
    with pytest.raises(ScopeError):
        load_scope_dict({"program": "p"})
    with pytest.raises(ScopeError):
        load_scope_dict({"program": "p", "in_scope": "example.com"})
    with pytest.raises(ScopeError):
        load_scope_dict({"program": "p", "in_scope": ["example.com"], "forbidden": "dos"})
    with pytest.raises(ScopeError):
        load_scope_dict({"program": "p", "in_scope": ["example.com"], "rate_limit": {"requests_per_second": 0}})
    with pytest.raises(ScopeError):
        load_scope_dict({"program": "p", "in_scope": ["example.com"], "block_private_ips": "maybe"})
    with pytest.raises(ScopeError):
        load_scope_dict([1, 2, 3])
    with pytest.raises(ScopeError) as exc_info:
        load_scope_dict({"program": "p", "in_scope": ["example.com"], "out_of_scpoe": ["x.com"]})
    assert "out_of_scpoe" in str(exc_info.value)


def test_load_scope_file(tmp_path):
    scope_file = tmp_path / "scope.yaml"
    scope_file.write_text(
        """
program: Acme
platform: HackerOne
authorized_by: alice
rate_limit:
  requests_per_second: 2
  concurrency: 2
  max_requests: 100
active_testing: true
block_private_ips: false
forbidden: [DoS, " social_engineering "]
in_scope:
  - "*.acme.test"
out_of_scope:
  - "status.acme.test"
""",
        encoding="utf-8",
    )
    policy = load_scope(scope_file)
    assert policy.program == "Acme"
    assert policy.rate_limit.requests_per_second == 2
    assert policy.active_testing is True
    assert policy.block_private_ips is False
    assert policy.forbidden == ["dos", "social_engineering"]
    assert policy.evaluate_url("https://app.acme.test/").allowed
    assert not policy.evaluate_url("https://status.acme.test/").allowed
    assert policy.source_path == str(scope_file)

    with pytest.raises(ScopeError):
        load_scope(tmp_path / "missing.yaml")

    bad = tmp_path / "bad.yaml"
    bad.write_text("program: x\nin_scope: [1]\n", encoding="utf-8")
    with pytest.raises(ScopeError):
        load_scope(bad)
