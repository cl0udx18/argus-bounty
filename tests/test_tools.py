"""Tests for built-in tools (against the local test server and monkeypatched DNS)."""

from __future__ import annotations

from argus.tools import build_default_registry
from conftest import make_ctx, make_policy

PUBLIC_RESOLVER = lambda host: ["93.184.216.34"]  # noqa: E731


def _ctx(tmp_path, local_server, *, active=True, extra_policy=None, subdir="ctx"):
    path = tmp_path / subdir
    path.mkdir(parents=True, exist_ok=True)
    policy_kwargs = dict(active_testing=active, out_of_scope=[local_server + "/private"])
    if extra_policy:
        policy_kwargs.update(extra_policy)
    policy = make_policy([local_server], **policy_kwargs)
    return make_ctx(path, policy, active=active)


def test_tool_registry_lists_expected_tools():
    registry = build_default_registry()
    names = set(registry.names())
    assert {
        "dns_lookup", "subdomain_enum", "tls_info", "http_probe", "crawl_links",
        "check_security_headers", "check_exposed_files", "http_request",
        "record_finding", "list_assets", "list_findings", "get_scope",
    } <= names
    schemas = registry.llm_schemas()
    for schema in schemas:
        assert schema["name"] and schema["description"]
        assert schema["parameters"]["type"] == "object"


def test_http_probe_records_assets(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "http_probe", {"url": local_server + "/"})
        assert res["ok"], res
        result = res["result"]
        assert result["status"] == 200
        assert result["title"] == "Home Page"
        assert "headers" in result and result["body_snippet"]
        assets = store.list_assets(rid, "url")
        assert any(a["value"].rstrip("/") == local_server for a in assets)
        assert store.count_events(rid).get("tool", 0) == 1
    finally:
        ctx.http.close()
        store.close()


def test_crawl_links_extracts_and_respects_scope(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(
            ctx, "crawl_links", {"url": local_server + "/", "max_pages": 5, "max_depth": 2}
        )
        assert res["ok"], res
        result = res["result"]
        pages = {p["url"] for p in result["pages"]}
        assert local_server + "/" in pages
        assert local_server + "/page2" in pages
        assert local_server + "/admin" in pages
        assert local_server + "/private/secret" not in pages  # out of scope
        assert result["pages_crawled"] >= 3
        assert any("external.example.org" in link for link in result["external_links_sample"])
        assert any(link.endswith("/api/v1/users") for link in result["endpoints"])
        assert any(link.endswith("/api/v1/orders") for link in result["endpoints"])
        assert any(s.endswith("/app.js") for s in result["scripts"])
        login_forms = [f for f in result["forms"] if f["action"].endswith("/login")]
        assert login_forms and login_forms[0]["method"] == "post"
        assert "username" in login_forms[0]["inputs"] and "password" in login_forms[0]["inputs"]
        endpoints = store.list_assets(rid, "endpoint")
        assert any(a["value"].endswith("/api/v1/users") for a in endpoints)
        # link to private area is not queued and never fetched
        assert all("/private" not in p["url"] for p in result["pages"])
    finally:
        ctx.http.close()
        store.close()


def test_crawl_links_respects_max_pages(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "crawl_links", {"url": local_server + "/", "max_pages": 1})
        assert res["ok"]
        assert res["result"]["pages_crawled"] == 1
        assert res["result"]["limit_reached"] is True
    finally:
        ctx.http.close()
        store.close()


def test_check_security_headers_findings(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "check_security_headers", {"url": local_server + "/headers"})
        assert res["ok"], res
        result = res["result"]
        missing = {m["header"] for m in result["missing_headers"]}
        assert {"Content-Security-Policy", "X-Content-Type-Options", "X-Frame-Options"} <= missing
        assert "Strict-Transport-Security" not in missing  # plain HTTP endpoint
        titles = [i["title"] for i in result["issues"]]
        assert "Cookie 'session' missing HttpOnly flag" in titles
        assert "Cookie 'session' missing Secure flag" not in titles  # only enforced on https
        assert "X-Powered-By header present" in titles
        assert result["findings_recorded"] == []
        assert result["cors"]["reflected"] is False

        # Reflected origin + credentials => high finding recorded automatically
        res = registry.execute(ctx, "check_security_headers", {"url": local_server + "/cors-bad"})
        assert res["ok"], res
        result = res["result"]
        assert result["cors"]["reflected"] is True
        assert result["cors"]["acac"] == "true"
        assert len(result["findings_recorded"]) == 1
        findings = store.list_findings(rid)
        assert findings[0]["category"] == "cors"
        assert findings[0]["severity"] == "high"
        assert findings[0]["confidence"] == "high"
        assert "argus-cors-probe.invalid" in findings[0]["evidence"]

        # Wildcard ACAO is informational only
        res = registry.execute(ctx, "check_security_headers", {"url": local_server + "/cors-wildcard"})
        assert res["ok"], res
        result = res["result"]
        assert result["cors"]["acao"] == "*"
        assert result["findings_recorded"] == []
        assert any(i["title"] == "CORS allows any origin (*)" for i in result["issues"])
    finally:
        ctx.http.close()
        store.close()


def test_check_exposed_files_signatures_and_spa_fallback(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "check_exposed_files", {"url": local_server + "/"})
        assert res["ok"], res
        result = res["result"]
        paths = {e["path"] for e in result["exposed"]}
        assert {".env", ".git/HEAD", "backup.zip", "swagger.json"} <= paths
        # Unknown paths return an SPA fallback identical to the baseline, even
        # though its body contains something matching the .env pattern.
        assert result["spa_fallback_detected"] is True
        assert ".env.local" not in paths
        assert ".env.production" not in paths

        recorded = {f["title"]: f for f in store.list_findings(rid)}
        assert "Exposed .env file" in recorded
        assert recorded["Exposed .env file"]["severity"] == "high"
        assert recorded["Exposed .env file"]["confidence"] == "high"
        assert "APP_ENV=production" in recorded["Exposed .env file"]["evidence"]
        assert "Exposed .git directory (HEAD)" in recorded
        assert "Exposed backup archive (backup.zip)" in recorded
        assert "Public Swagger/OpenAPI spec" not in recorded  # info only, asset not finding
        exposure_assets = store.list_assets(rid, "exposure")
        assert any(a["value"].endswith("/swagger.json") for a in exposure_assets)
    finally:
        ctx.http.close()
        store.close()


def test_check_exposed_files_requires_active(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path / "passive", local_server, active=False, subdir="ctx")
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "check_exposed_files", {"url": local_server + "/"})
        assert res["ok"] is False
        assert res["denied"] is True
        assert res["error_type"] == "PolicyError"
        assert "active testing" in res["error"].lower()
    finally:
        ctx.http.close()
        store.close()


def test_http_request_tool(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "http_request", {"url": local_server + "/page2"})
        assert res["ok"], res
        assert res["result"]["status"] == 200
        assert "Page 2" in res["result"]["body_snippet"]

        res = registry.execute(
            ctx,
            "http_request",
            {
                "method": "POST",
                "url": local_server + "/login",
                "data": "username=alice&password=wrong",
                "headers": {"X-Test": "1"},
            },
        )
        assert res["ok"], res
        assert res["result"]["status"] == 200
        assert "login ok" in res["result"]["body_snippet"]

        # DELETE is not even offered to the agent (rejected by argument validation)
        res = registry.execute(ctx, "http_request", {"method": "DELETE", "url": local_server + "/page2"})
        assert res["ok"] is False and res["denied"] is False
        assert res["error_type"] == "invalid_arguments"

        # Out of scope target is denied with OutOfScopeError
        res = registry.execute(ctx, "http_request", {"url": "https://evil.example.net/"})
        assert res["ok"] is False and res["denied"] is True and res["error_type"] == "OutOfScopeError"

        # Invalid arguments never reach the handler
        res = registry.execute(ctx, "http_request", {"url": local_server + "/", "bogus": 1})
        assert res["ok"] is False and res["error_type"] == "invalid_arguments"
        res = registry.execute(ctx, "http_request", {"url": local_server + "/", "method": "BREW"})
        assert res["ok"] is False and res["error_type"] == "invalid_arguments"
    finally:
        ctx.http.close()
        store.close()

    # Passive context: POST is denied by the active gate
    ctx2, store2, rid2 = _ctx(tmp_path / "passive2", local_server, active=False, subdir="ctx")
    try:
        res = registry.execute(ctx2, "http_request", {"method": "POST", "url": local_server + "/login"})
        assert res["ok"] is False and res["denied"] is True
        assert "active testing" in res["error"].lower()
    finally:
        ctx2.http.close()
        store2.close()


def test_record_finding_tool_validation_and_dedupe(tmp_path):
    ctx, store, rid = make_ctx(
        tmp_path, make_policy(["*.example.com"]), resolver=lambda h: ["93.184.216.34"]
    )
    registry = build_default_registry()
    try:
        good = {
            "title": "Test finding",
            "category": "misconfig",
            "severity": "medium",
            "confidence": "high",
            "target": "https://api.example.com/",
            "evidence": "GET https://api.example.com/ returned X",
        }
        res = registry.execute(ctx, "record_finding", good)
        assert res["ok"], res
        assert res["result"]["recorded"] is True and res["result"]["duplicate"] is False
        fid = res["result"]["id"]

        dup = registry.execute(ctx, "record_finding", good)
        assert dup["ok"] and dup["result"]["duplicate"] is True and dup["result"]["id"] == fid

        bad_target = dict(good, target="https://evil.net/", title="Other")
        res = registry.execute(ctx, "record_finding", bad_target)
        assert res["ok"] is False and res["denied"] is False
        assert "not in scope" in res["error"]

        res = registry.execute(ctx, "record_finding", dict(good, severity="catastrophic", title="X"))
        assert res["ok"] is False and "severity" in res["error"]

        res = registry.execute(ctx, "record_finding", dict(good, evidence="", title="X"))
        assert res["ok"] is False and "evidence" in res["error"]

        res = registry.execute(ctx, "record_finding", dict(good, category="not_a_category"))
        assert res["ok"] is False and res["error_type"] == "invalid_arguments"

        missing = dict(good)
        missing.pop("evidence")
        res = registry.execute(ctx, "record_finding", missing)
        assert res["ok"] is False and res["error_type"] == "invalid_arguments"
        assert "evidence" in res["error"]

        # Findings survive only once in the store
        assert len(store.list_findings(rid)) == 1

        listed = registry.execute(ctx, "list_findings", {})
        assert listed["ok"] and listed["result"]["count"] == 1

        assets = registry.execute(ctx, "list_assets", {})
        assert assets["ok"] and "counts" in assets["result"]

        scope = registry.execute(ctx, "get_scope", {})
        assert scope["ok"]
        assert scope["result"]["program"] == "Test Program"
        assert scope["result"]["in_scope"] == ["*.example.com"]
        assert scope["result"]["budget"]["requests_max"] == 2000

        unknown = registry.execute(ctx, "does_not_exist", {})
        assert unknown["ok"] is False and unknown["error_type"] == "unknown_tool"
    finally:
        ctx.http.close()
        store.close()


def test_dns_lookup_tool(tmp_path, monkeypatch):
    ctx, store, rid = make_ctx(
        tmp_path, make_policy(["*.example.com"], block_private_ips=False), resolver=PUBLIC_RESOLVER
    )
    registry = build_default_registry()
    calls = []

    def fake_resolve(host, rtype, timeout=4.0):
        calls.append((host, rtype))
        if rtype == "A":
            return ["93.184.216.34"], None
        if rtype == "TXT":
            return [], "timeout"
        return [], None

    monkeypatch.setattr("argus.tools.recon._resolve_records", fake_resolve)
    res = registry.execute(ctx, "dns_lookup", {"host": "api.example.com", "record_types": "A,TXT"})
    assert res["ok"], res
    assert res["result"]["records"] == {"A": ["93.184.216.34"], "TXT": []}
    assert res["result"]["errors"] == {"TXT": "timeout"}
    assert calls == [("api.example.com", "A"), ("api.example.com", "TXT")]
    assert any(a["value"] == "api.example.com" for a in store.list_assets(rid, "host"))

    denied = registry.execute(ctx, "dns_lookup", {"host": "evil.net"})
    assert denied["ok"] is False and denied["denied"] is True

    bad_type = registry.execute(ctx, "dns_lookup", {"host": "api.example.com", "record_types": "BOGUS"})
    assert bad_type["ok"] is False and "unsupported" in bad_type["error"]
    ctx.http.close()
    store.close()


def test_subdomain_enum_ct_filtering_and_gates(tmp_path, monkeypatch):
    registry = build_default_registry()
    monkeypatch.setattr(
        "argus.tools.recon._crt_sh_lookup",
        lambda domain: [
            "www.example.com",
            "staging.example.com",
            "api.example.com",
            "*.wild.example.com",
            "evil.net",
            "example.com",
        ],
    )
    monkeypatch.setattr(
        "argus.tools.recon._wordlist_bruteforce",
        lambda domain: (["brute.example.com"], ["some note"]),
    )

    ctx, store, rid = make_ctx(
        tmp_path,
        make_policy(["*.example.com"], out_of_scope=["staging.example.com"], active_testing=True),
        active=True,
    )
    res = registry.execute(ctx, "subdomain_enum", {"domain": "example.com"})
    assert res["ok"], res
    result = res["result"]
    assert result["subdomains"] == ["api.example.com", "wild.example.com", "www.example.com"]
    assert "staging.example.com" not in result["subdomains"]
    assert "evil.net" not in result["subdomains"]
    assert result["sources"] == {"crt.sh": 6}
    assert len(store.list_assets(rid, "subdomain")) == 3

    # Wordlist requires active testing
    res = registry.execute(ctx, "subdomain_enum", {"domain": "example.com", "use_ct": False, "use_wordlist": True})
    assert res["ok"], res
    assert res["result"]["subdomains"] == ["brute.example.com"]
    assert "some note" in res["result"]["notes"]
    ctx.http.close()
    store.close()

    # Forbidden category blocks the wordlist even when active
    ctx2, store2, rid2 = make_ctx(
        tmp_path / "forbidden",
        make_policy(["*.example.com"], active_testing=True, forbidden=["bruteforce"]),
        active=True,
    )
    res = registry.execute(ctx2, "subdomain_enum", {"domain": "example.com", "use_ct": False, "use_wordlist": True})
    assert res["ok"] is False and res["denied"] is True
    assert "forbidden" in res["error"].lower()
    ctx2.http.close()
    store2.close()

    # Active gate blocks the wordlist when active testing is off
    ctx3, store3, rid3 = make_ctx(
        tmp_path / "inactive",
        make_policy(["*.example.com"], active_testing=False, forbidden=[]),
        active=False,
    )
    res = registry.execute(ctx3, "subdomain_enum", {"domain": "example.com", "use_ct": False, "use_wordlist": True})
    assert res["ok"] is False and res["denied"] is True
    assert "active testing" in res["error"].lower()
    ctx3.http.close()
    store3.close()


def test_tls_info_denies_out_of_scope_before_connecting(tmp_path):
    ctx, store, rid = make_ctx(
        tmp_path, make_policy(["*.example.com"], block_private_ips=False), resolver=PUBLIC_RESOLVER
    )
    registry = build_default_registry()
    res = registry.execute(ctx, "tls_info", {"host": "evil.net"})
    assert res["ok"] is False and res["denied"] is True and res["error_type"] == "OutOfScopeError"
    res = registry.execute(ctx, "tls_info", {"host": "api.example.com", "port": 70000})
    assert res["ok"] is False and res["denied"] is False
    ctx.http.close()
    store.close()
