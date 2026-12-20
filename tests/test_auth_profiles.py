"""Tests for named auth session profiles: parsing, injection, exposure and redaction."""

from __future__ import annotations

import json

import pytest

from argus.config import LLMSettings
from argus.scope import ScopeError, load_scope_dict
from argus.tools import build_default_registry
from conftest import make_ctx, make_policy, make_settings


def _auth_scope(local_server: str) -> dict:
    return {
        "profiles": {
            "user": {
                "description": "Low privilege user",
                "headers": {
                    "Authorization": "Bearer user-token",
                    "X-Test": "profile-header",
                },
                "cookies": {"session": "user-cookie"},
            },
            "admin": {
                "description": "Administrator",
                "headers": {"Authorization": "Bearer admin-token"},
                "cookies": {"session": "admin-cookie"},
            },
        }
    }


def test_scope_parses_nested_and_flat_auth_profiles():
    policy = make_policy(["example.com"], auth=_auth_scope("http://unused"))
    assert policy.auth_profile_names() == ["user", "admin"]
    user = policy.get_auth_profile("user")
    assert user is not None
    assert user.description == "Low privilege user"
    assert user.header_dict() == {
        "Authorization": "Bearer user-token",
        "X-Test": "profile-header",
        "Cookie": "session=user-cookie",
    }
    admin = policy.get_auth_profile("admin")
    assert admin is not None
    assert admin.header_dict() == {
        "Authorization": "Bearer admin-token",
        "Cookie": "session=admin-cookie",
    }
    # Public metadata never contains secret values.
    public = json.dumps(user.public_info())
    assert "user-token" not in public and "user-cookie" not in public
    assert user.public_info()["headers"] == ["Authorization", "X-Test"]
    assert user.public_info()["cookies"] == ["session"]
    assert user.public_info()["authenticated"] is True

    # Flat shorthand plus cookies supplied as a "name=value; ..." string.
    flat = make_policy(
        ["example.com"],
        auth={
            "viewer": {
                "cookies": "session=flat-cookie; theme=dark",
                "headers": {"X-Test": "flat"},
            }
        },
    )
    viewer = flat.get_auth_profile("viewer")
    assert viewer is not None
    assert viewer.headers == {"X-Test": "flat"}
    assert viewer.cookies == {"session": "flat-cookie", "theme": "dark"}
    assert viewer.header_dict() == {
        "X-Test": "flat",
        "Cookie": "session=flat-cookie; theme=dark",
    }

    # An explicit Cookie header and cookies mapping are merged.
    merged = load_scope_dict(
        {
            "program": "Test",
            "in_scope": ["example.com"],
            "auth": {
                "both": {
                    "headers": {"Cookie": "pre=1"},
                    "cookies": {"session": "s"},
                }
            },
        }
    )
    both = merged.get_auth_profile("both")
    assert both is not None and both.header_dict()["Cookie"] == "pre=1; session=s"


@pytest.mark.parametrize(
    "auth",
    [
        "not-a-mapping",
        [],
        {"profiles": [], },
        {"profiles": {"user": "not-a-profile"}},
        {"profiles": {"user": {"bogus": 1}}},
        {"profiles": {"user": {"description": 123}}},
        {"profiles": {"user": {"headers": "nope"}}},
        {"profiles": {"user": {"headers": {"Bad Header": "x"}}}},
        {"profiles": {"user": {"headers": {"X-Test": "line1\nline2"}}}},
        {"profiles": {"user": {"headers": {"X-Test": "bad\rcarriage"}}}},
        {"profiles": {"user": {"headers": {"X-Test": {"nested": "x"}}}}},
        {"profiles": {"user": {"headers": {"Bad:Name": "x"}}}},
        {"profiles": {"user": {"cookies": "missing-equals"}}},
        {"profiles": {"user": {"cookies": {"session": "a;b"}}}},
        {"profiles": {"user": {"cookies": {"Bad Cookie": "x"}}}},
        {"profiles": {"user": {}}, "extra": {"headers": {"X-Test": "x"}}},
    ],
)
def test_scope_rejects_invalid_auth_profiles(auth):
    with pytest.raises(ScopeError):
        make_policy(["example.com"], auth=auth)


def test_scoped_http_client_applies_profiles_and_per_request_overrides(tmp_path, local_server):
    policy = make_policy([local_server], auth=_auth_scope(local_server))
    ctx, store, rid = make_ctx(tmp_path, policy, auth_profile="user")
    try:
        res = ctx.http.get(local_server + "/whoami", tool="http_probe")
        assert res.ok
        assert json.loads(res.text) == {
            "authorization": "Bearer user-token",
            "cookie": "session=user-cookie",
            "x_test": "profile-header",
        }

        # Per-request override picks the admin profile.
        res = ctx.http.get(local_server + "/whoami", tool="http_probe", auth_profile="admin")
        assert json.loads(res.text) == {
            "authorization": "Bearer admin-token",
            "cookie": "session=admin-cookie",
            "x_test": "",
        }

        # Explicit None sends an unauthenticated request even when a profile is active.
        res = ctx.http.get(local_server + "/whoami", tool="http_probe", auth_profile=None)
        assert json.loads(res.text) == {"authorization": "", "cookie": "", "x_test": ""}

        # Caller headers win over profile headers case-insensitively.
        res = ctx.http.get(
            local_server + "/whoami",
            tool="http_probe",
            headers={"authorization": "Bearer caller", "cookie": "session=caller", "x-test": "caller"},
        )
        assert json.loads(res.text) == {
            "authorization": "Bearer caller",
            "cookie": "session=caller",
            "x_test": "caller",
        }

        with pytest.raises(ValueError, match="unknown auth profile"):
            ctx.http.get(local_server + "/whoami", tool="http_probe", auth_profile="ghost")
    finally:
        ctx.http.close()
        store.close()


def test_default_context_is_unauthenticated_and_unknown_profile_is_rejected(tmp_path, local_server):
    policy = make_policy([local_server], auth=_auth_scope(local_server))
    ctx, store, rid = make_ctx(tmp_path, policy)
    try:
        assert ctx.auth_profile == ""
        assert ctx.auth_profile_obj is None
        res = ctx.http.get(local_server + "/whoami", tool="http_probe")
        assert json.loads(res.text) == {"authorization": "", "cookie": "", "x_test": ""}
        # Available profiles are still exposed for discovery.
        auth = ctx.auth_context()
        assert auth["active"] is None
        assert auth["available"] == ["user", "admin"]
        assert auth["profiles"]["user"]["headers"] == ["Authorization", "X-Test"]
    finally:
        ctx.http.close()
        store.close()

    with pytest.raises(ValueError, match="unknown auth profile"):
        make_ctx(tmp_path / "bad", policy, auth_profile="ghost")


def test_scope_and_inventory_tools_expose_active_auth_profile_without_secrets(tmp_path, local_server):
    policy = make_policy([local_server], auth=_auth_scope(local_server))
    ctx, store, rid = make_ctx(tmp_path, policy, auth_profile="user")
    registry = build_default_registry()
    try:
        scope_res = registry.execute(ctx, "get_scope", {})
        assert scope_res["ok"], scope_res
        result = scope_res["result"]
        assert result["auth_profile"] == "user"
        assert result["active_auth"] == "user"
        assert result["auth_profiles"] == ["user", "admin"]
        assert result["auth"]["active"] == "user"
        assert result["auth"]["active_profile"]["name"] == "user"
        assert result["auth"]["profiles"]["admin"]["headers"] == ["Authorization"]
        serialized = json.dumps(scope_res)
        for secret in ("user-token", "user-cookie", "admin-token", "admin-cookie"):
            assert secret not in serialized

        assets_res = registry.execute(ctx, "list_assets", {})
        assert assets_res["ok"], assets_res
        assets = assets_res["result"]
        assert assets["auth_profile"] == "user"
        assert assets["active_auth"] == "user"
        assert assets["auth_profiles"] == ["user", "admin"]
        assert assets["auth"]["active"] == "user"
        serialized = json.dumps(assets_res)
        for secret in ("user-token", "user-cookie", "admin-token", "admin-cookie"):
            assert secret not in serialized
    finally:
        ctx.http.close()
        store.close()


def test_audit_events_and_config_snapshot_redact_auth_and_provider_secrets(tmp_path, local_server):
    policy = make_policy(
        [local_server],
        auth={
            "profiles": {
                "user": {
                    "headers": {"Authorization": "Bearer AUDIT-SECRET-TOKEN"},
                    "cookies": {"session": "AUDIT-SECRET-COOKIE"},
                    "description": "Audit profile",
                }
            }
        },
    )
    settings = make_settings(
        llm=LLMSettings(
            api_key="sk-main-secret",
            google_api_key="google-secret",
            groq_api_key="groq-secret",
            deepseek_api_key="deepseek-secret",
        )
    )
    ctx, store, rid = make_ctx(tmp_path, policy, settings=settings, auth_profile="user")
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "http_request", {"url": local_server + "/whoami"})
        assert res["ok"], res
        # The tool result contains the reflected credentials in its body/headers,
        # but audit events must have them redacted.
        events = store.list_events(rid)
        dump = json.dumps(events)
        assert "AUDIT-SECRET-TOKEN" not in dump
        assert "AUDIT-SECRET-COOKIE" not in dump
        tool_events = store.list_events(rid, "tool")
        assert any(e["tool"] == "http_request" and e["decision"] == "ok" for e in tool_events)
        detail = next(e["detail"] for e in tool_events if e["tool"] == "http_request")
        assert "AUDIT-SECRET-TOKEN" not in detail
        assert "AUDIT-SECRET-COOKIE" not in detail
        # The raw tool result does contain the echoed credentials, and the
        # redaction helper used for audit detail masks them.
        from argus.redaction import redact_data

        raw_result = res["result"]
        assert "AUDIT-SECRET-TOKEN" in json.dumps(raw_result)
        redacted = json.dumps(redact_data(raw_result))
        assert "AUDIT-SECRET-TOKEN" not in redacted
        assert "AUDIT-SECRET-COOKIE" not in redacted
        assert "***" in redacted
    finally:
        ctx.http.close()
        store.close()

    snapshot = settings.to_dict()
    serialized = json.dumps(snapshot)
    for secret in (
        "sk-main-secret",
        "google-secret",
        "groq-secret",
        "deepseek-secret",
    ):
        assert secret not in serialized
    assert snapshot["llm"]["api_key"] == "***"
    assert snapshot["llm"]["google_api_key"] == "***"
    assert snapshot["llm"]["groq_api_key"] == "***"
    assert snapshot["llm"]["deepseek_api_key"] == "***"
    assert snapshot["llm"]["allow_paid_providers"] is False
