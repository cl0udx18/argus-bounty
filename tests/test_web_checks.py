"""Offline tests for deterministic open-redirect and basic IDOR checks."""

from __future__ import annotations

import json

from argus.tools import build_default_registry
from conftest import make_ctx, make_policy

PROFILES = {
    "profiles": {
        "user": {
            "description": "Owner",
            "headers": {"Authorization": "Bearer user-token"},
            "cookies": {"session": "user-cookie"},
        },
        "admin": {
            "description": "Other role",
            "headers": {"Authorization": "Bearer admin-token"},
            "cookies": {"session": "admin-cookie"},
        },
    }
}


def _ctx(tmp_path, local_server, *, profiles=None, subdir="ctx"):
    path = tmp_path / subdir
    path.mkdir(parents=True, exist_ok=True)
    extra = {"auth": profiles} if profiles is not None else {}
    policy = make_policy(
        [local_server],
        active_testing=False,
        block_private_ips=False,
        out_of_scope=[local_server + "/private"],
        **extra,
    )
    return make_ctx(path, policy)


def test_check_open_redirect_detects_probe_reflection_without_following_offscope(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "check_open_redirect", {"url": local_server + "/open-redirect"})
        assert res["ok"], res
        result = res["result"]
        assert result["vulnerable"] is True
        assert result["redirects_followed"] is False
        assert result["tested"] == ["redirect", "url", "next", "return", "continue", "dest"]
        assert result["vulnerable_params"] == result["tested"]
        assert len(result["tests"]) == 6
        assert len(result["findings"]) == 6
        assert len(result["findings_recorded"]) == 6
        for test in result["tests"]:
            assert test["status"] == 302
            assert test["redirects_external"] is True
            assert "argus-open-redirect-probe.invalid" in test["location"]
            assert test["finding_id"] is not None

        # The external probe host was refused by the guard and never followed.
        assert ctx.guard.stats()["denials"].get("not_in_scope", 0) == 6
        auth_events = store.list_events(rid, "auth")
        blocked = [
            e for e in auth_events
            if "argus-open-redirect-probe.invalid" in (e["target"] or "")
            and e["decision"] == "denied"
        ]
        assert len(blocked) == 6

        findings = store.list_findings(rid)
        assert len(findings) == 6
        assert {f["category"] for f in findings} == {"open_redirect"}
        assert {f["severity"] for f in findings} == {"medium"}
        assert {f["source_tool"] for f in findings} == {"check_open_redirect"}
        assert any(f["title"] == "Open redirect via 'next' parameter" for f in findings)
    finally:
        ctx.http.close()
        store.close()


def test_check_open_redirect_reports_safe_endpoints_and_custom_parameters(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        # Endpoint only redirects to local paths; external probe is rejected.
        res = registry.execute(
            ctx, "check_open_redirect", {"url": local_server + "/open-redirect-safe"}
        )
        assert res["ok"], res
        result = res["result"]
        assert result["vulnerable"] is False
        assert result["vulnerable_params"] == []
        assert result["findings_recorded"] == []
        assert all(test["redirects_external"] is False for test in result["tests"])
        assert store.list_findings(rid) == []

        # An endpoint that ignores the injected parameter and redirects locally.
        res = registry.execute(ctx, "check_open_redirect", {"url": local_server + "/redirect-in"})
        assert res["ok"], res
        assert res["result"]["vulnerable"] is False
        assert res["result"]["findings_recorded"] == []

        # Custom parameter list and custom marker value.
        marker = "https://argus-open-redirect-probe.invalid/custom-target"
        res = registry.execute(
            ctx,
            "check_open_redirect",
            {
                "url": local_server + "/open-redirect",
                "parameters": ["next"],
                "value": marker,
            },
        )
        assert res["ok"], res
        result = res["result"]
        assert result["tested"] == ["next"]
        assert result["vulnerable_params"] == ["next"]
        assert len(result["findings_recorded"]) == 1
        assert result["tests"][0]["location"] == marker
        assert len(store.list_findings(rid)) == 1
    finally:
        ctx.http.close()
        store.close()


def test_check_idor_basic_detects_cross_profile_read_and_redacts_evidence(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server, profiles=PROFILES)
    registry = build_default_registry()
    try:
        target = local_server + "/api/vuln/123e4567-e89b-12d3-a456-426614174000"
        res = registry.execute(ctx, "check_idor_basic", {"url": target})
        assert res["ok"], res
        result = res["result"]
        assert "skipped" not in result
        assert result["has_object_reference"] is True
        assert result["profiles"] == ["user", "admin"]
        assert result["profile_a"] == "user"
        assert result["profile_b"] == "admin"
        assert result["status_a"] == 200 and result["status_b"] == 200
        assert result["similar_body_shape"] is True
        assert result["vulnerable"] is True
        assert len(result["findings_recorded"]) == 1

        findings = store.list_findings(rid)
        assert len(findings) == 1
        finding = findings[0]
        assert finding["category"] == "idor"
        assert finding["severity"] == "high"
        assert finding["source_tool"] == "check_idor_basic"
        assert "profile 'admin'" in finding["title"]
        evidence = finding["evidence"]
        parsed = json.loads(evidence)
        assert parsed["owner_profile"] == "user"
        assert parsed["other_profile"] == "admin"
        assert set(parsed["responses"]) == {"profile_a", "profile_b"}
        assert parsed["responses"]["profile_a"]["profile"] == "user"
        assert parsed["responses"]["profile_b"]["profile"] == "admin"
        assert parsed["responses"]["profile_a"]["status"] == 200
        assert "***" in evidence
        for secret in (
            "super-secret-token",
            "server-secret",
            "user-token",
            "admin-token",
            "user-cookie",
            "admin-cookie",
        ):
            assert secret not in evidence
    finally:
        ctx.http.close()
        store.close()


def test_check_idor_basic_does_not_flag_when_second_profile_is_forbidden(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server, profiles=PROFILES)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "check_idor_basic", {"url": local_server + "/api/safe/123"})
        assert res["ok"], res
        result = res["result"]
        assert result["status_a"] == 200
        assert result["status_b"] == 403
        assert result["similar_body_shape"] is False
        assert result["vulnerable"] is False
        assert result["findings_recorded"] == []
        assert store.list_findings(rid) == []
    finally:
        ctx.http.close()
        store.close()


def test_check_idor_basic_skips_with_fewer_than_two_profiles(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "check_idor_basic", {"url": local_server + "/api/vuln/123"})
        assert res["ok"], res
        result = res["result"]
        assert result["skipped"] is True
        assert result["vulnerable"] is False
        assert result["findings_recorded"] == []
        assert result["profiles"] == []
        assert store.list_findings(rid) == []
    finally:
        ctx.http.close()
        store.close()

    # A single profile is still insufficient.
    single_dir = tmp_path / "single"
    single_dir.mkdir()
    single_ctx, single_store, single_rid = _ctx(
        tmp_path,
        local_server,
        profiles={"user": {"headers": {"Authorization": "Bearer user-token"}}},
        subdir="single",
    )
    try:
        res = registry.execute(
            single_ctx, "check_idor_basic", {"url": local_server + "/api/vuln/123"}
        )
        assert res["ok"], res
        result = res["result"]
        assert result["skipped"] is True
        assert result["vulnerable"] is False
        assert result["findings_recorded"] == []
        assert result["profiles"] == ["user"]
    finally:
        single_ctx.http.close()
        single_store.close()


def test_check_idor_basic_validates_profiles_and_handles_query_object_refs(tmp_path, local_server):
    ctx, store, rid = _ctx(tmp_path, local_server, profiles=PROFILES)
    registry = build_default_registry()
    try:
        res = registry.execute(
            ctx,
            "check_idor_basic",
            {"url": local_server + "/api/vuln/123?id=42", "profile_a": "user", "profile_b": "user"},
        )
        assert res["ok"], res
        assert res["result"]["skipped"] is True
        assert res["result"]["vulnerable"] is False

        res = registry.execute(
            ctx,
            "check_idor_basic",
            {"url": local_server + "/api/vuln/123", "profile_a": "user", "profile_b": "ghost"},
        )
        assert res["ok"] is False
        assert res["error_type"] == "ValueError"
        assert "unknown auth profile" in res["error"]

        # Explicit profile ordering is honored.
        res = registry.execute(
            ctx,
            "check_idor_basic",
            {
                "url": local_server + "/api/vuln/123",
                "profile_a": "admin",
                "profile_b": "user",
            },
        )
        assert res["ok"], res
        result = res["result"]
        assert result["profile_a"] == "admin" and result["profile_b"] == "user"
        assert result["vulnerable"] is True
        assert len(result["findings_recorded"]) == 1
        assert store.list_findings(rid)
    finally:
        ctx.http.close()
        store.close()
