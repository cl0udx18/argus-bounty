"""Shared fixtures: a local HTTP test server, policy/settings/context builders."""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from argus.config import AgentSettings, HttpSettings, LLMSettings, ReconSettings, Settings
from argus.scope import load_scope_dict
from argus.storage import Store
from argus.tools import build_context

INDEX_HTML = """<!doctype html>
<html><head><title>Home Page</title></head><body>
<h1>Welcome</h1>
<a href="/page2">Page 2</a>
<a href="/private/secret">Private</a>
<a href="/admin">Admin</a>
<a href="https://external.example.org/out">External</a>
<a href="mailto:test@example.com">Mail</a>
<a href="#section">Anchor</a>
<script src="/app.js"></script>
<script>fetch("/api/v1/users"); var x = "/api/v1/orders";</script>
<form action="/login" method="post"><input name="username"><input name="password" type="password"></form>
</body></html>"""

PAGE2_HTML = """<html><head><title>Page 2</title></head><body>
<a href="/">Home</a><a href="/page3">Page 3</a></body></html>"""

PAGE3_HTML = """<html><head><title>Page 3</title></head><body>end</body></html>"""

FALLBACK_HTML = """<html><head><title>App</title></head><body><pre>APP_ENV=production</pre></body></html>"""


class TestHandler(BaseHTTPRequestHandler):
    server_version = "TestServer/1.0"

    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        pass

    def _send(self, status: int, body: str | bytes, content_type: str = "text/html; charset=utf-8", headers: dict[str, str] | None = None) -> None:
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _route(self) -> None:
        path = self.path.split("?", 1)[0]
        if self.path.startswith("/redirect-in"):
            self._send(302, "", headers={"Location": "/page2"})
            return
        if path == "/redirect-out":
            self._send(302, "", headers={"Location": "http://out-of-scope.example/landing"})
            return
        if path == "/redirect-chain":
            self._send(302, "", headers={"Location": "/redirect-in"})
            return
        if path == "/":
            self._send(200, INDEX_HTML)
        elif path == "/page2":
            self._send(200, PAGE2_HTML)
        elif path == "/page3":
            self._send(200, PAGE3_HTML)
        elif path == "/admin":
            self._send(200, "<html><title>Admin</title><body>admin area</body></html>")
        elif path in ("/private", "/private/secret"):
            self._send(200, "<html><title>Private</title><body>private area</body></html>")
        elif path == "/app.js":
            self._send(200, "console.log('hello');", "application/javascript")
        elif path == "/login":
            if self.command == "POST":
                self._send(200, "login ok")
            elif self.command in ("PUT", "PATCH", "DELETE"):
                self._send(200, f"method {self.command} received", "text/plain")
            else:
                self._send(200, "<html><title>Login</title></html>")
        elif path == "/headers":
            self._send(
                200,
                "<html><title>Headers</title></html>",
                headers={
                    "Set-Cookie": "session=abc123; Path=/",
                    "Server": "TestServer/1.0",
                    "X-Powered-By": "PHP/8.1.0",
                },
            )
        elif path == "/cors-bad":
            origin = self.headers.get("Origin", "")
            self._send(
                200,
                "ok",
                "text/plain",
                headers={
                    "Access-Control-Allow-Origin": origin or "https://none.invalid",
                    "Access-Control-Allow-Credentials": "true",
                },
            )
        elif path == "/cors-wildcard":
            self._send(200, "ok", "text/plain", headers={"Access-Control-Allow-Origin": "*"})
        elif path == "/slow-status":
            self._send(503, "unavailable", "text/plain")
        elif path == "/.env":
            self._send(200, "APP_ENV=production\nSECRET_KEY=supersecret\n", "text/plain")
        elif path == "/.git/HEAD":
            self._send(200, "ref: refs/heads/main\n", "text/plain")
        elif path == "/backup.zip":
            self._send(200, b"PK\x03\x04fakezipcontent", "application/zip")
        elif path == "/swagger.json":
            self._send(200, '{"swagger": "2.0", "paths": {}}', "application/json")
        elif path == "/whoami":
            payload = {
                "authorization": self.headers.get("Authorization", ""),
                "cookie": self.headers.get("Cookie", ""),
                "x_test": self.headers.get("X-Test", ""),
            }
            self._send(200, json.dumps(payload), "application/json")
        elif path == "/open-redirect":
            query = parse_qs(urlsplit(self.path).query)
            target = ""
            for name in ("redirect", "url", "next", "return", "continue", "dest"):
                if query.get(name):
                    target = query[name][0]
                    break
            if target:
                self._send(302, "", headers={"Location": target})
            else:
                self._send(200, "<html><title>No redirect</title></html>")
        elif path == "/open-redirect-safe":
            query = parse_qs(urlsplit(self.path).query)
            target = ""
            for name in ("redirect", "url", "next", "return", "continue", "dest"):
                if query.get(name):
                    target = query[name][0]
                    break
            if target.startswith("/") and not target.startswith("//"):
                self._send(302, "", headers={"Location": target})
            else:
                self._send(200, "<html><title>Rejected redirect</title></html>")
        elif path.startswith("/api/vuln/"):
            ident = path.rsplit("/", 1)[1]
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            if auth or cookie:
                body = json.dumps(
                    {
                        "id": ident,
                        "owner": "alice",
                        "email": "alice@example.test",
                        "token": "super-secret-token",
                        "role": "user",
                    }
                )
                self._send(
                    200,
                    body,
                    "application/json",
                    headers={"Set-Cookie": "srv=server-secret; Path=/"},
                )
            else:
                self._send(401, json.dumps({"error": "auth required"}), "application/json")
        elif path.startswith("/api/safe/"):
            ident = path.rsplit("/", 1)[1]
            auth = self.headers.get("Authorization", "")
            cookie = self.headers.get("Cookie", "")
            if "Bearer user-token" in auth or "session=user-cookie" in cookie:
                body = json.dumps(
                    {"id": ident, "owner": "alice", "email": "alice@example.test"}
                )
                self._send(200, body, "application/json")
            else:
                self._send(403, json.dumps({"error": "forbidden"}), "application/json")
        elif self.command in ("POST", "PUT", "PATCH", "DELETE"):
            self._send(200, f"method {self.command} received", "text/plain")
        else:
            # SPA-style fallback: anything unknown returns HTTP 200 with the same HTML
            self._send(200, FALLBACK_HTML)

    do_GET = _route
    do_HEAD = _route
    do_POST = _route
    do_PUT = _route
    do_PATCH = _route
    do_DELETE = _route
    do_OPTIONS = _route


@pytest.fixture
def local_server():
    server = ThreadingHTTPServer(("127.0.0.1", 0), TestHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


LLM_ENV_KEYS = (
    "ARGUS_LLM_PROVIDER",
    "ARGUS_LLM_MODEL",
    "ARGUS_LLM_BASE_URL",
    "ARGUS_LLM_API_KEY",
    "ARGUS_LLM_ALLOW_PAID_PROVIDERS",
    "ARGUS_DATA_DIR",
    "OPENAI_API_KEY",
    "OPENAI_BASE_URL",
    "ANTHROPIC_API_KEY",
    "OLLAMA_HOST",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "GOOGLE_MODEL",
    "GEMINI_MODEL",
    "GOOGLE_BASE_URL",
    "GEMINI_BASE_URL",
    "GROQ_API_KEY",
    "GROQ_MODEL",
    "GROQ_BASE_URL",
    "DEEPSEEK_API_KEY",
    "DEEPSEEK_MODEL",
    "DEEPSEEK_BASE_URL",
)


@pytest.fixture(autouse=True)
def _isolate_llm_environment(monkeypatch):
    """Keep host LLM provider credentials from leaking into tests."""
    for key in LLM_ENV_KEYS:
        monkeypatch.delenv(key, raising=False)


def make_policy(
    in_scope: list[str],
    *,
    out_of_scope: list[str] | None = None,
    forbidden: list[str] | None = None,
    forbidden_methods: list[str] | None = None,
    active_testing: bool = False,
    block_private_ips: bool = False,
    rps: float = 100.0,
    concurrency: int = 4,
    max_requests: int = 2000,
    **extra: Any,
):
    data: dict[str, Any] = {
        "program": "Test Program",
        "authorized_by": "test-suite",
        "in_scope": in_scope,
        "out_of_scope": out_of_scope or [],
        "forbidden": forbidden if forbidden is not None else [],
        "active_testing": active_testing,
        "block_private_ips": block_private_ips,
        "rate_limit": {
            "requests_per_second": rps,
            "concurrency": concurrency,
            "max_requests": max_requests,
        },
    }
    if forbidden_methods is not None:
        data["forbidden_methods"] = forbidden_methods
    data.update(extra)
    return load_scope_dict(data)


def make_settings(**overrides: Any) -> Settings:
    settings = Settings(
        llm=LLMSettings(),
        agent=AgentSettings(),
        http=HttpSettings(timeout=5.0, user_agent="ArgusTest/0.1", max_body_bytes=200_000, max_body_chars=100_000),
        recon=ReconSettings(crawl_max_pages=5, max_hosts=10, max_probe_urls=10, active_max_urls=5),
    )
    for key, value in overrides.items():
        setattr(settings, key, value)
    return settings


def make_ctx(
    tmp_path: Path,
    policy,
    *,
    active: bool | None = None,
    settings: Settings | None = None,
    resolver=None,
    transport=None,
    run_id: str | None = None,
    auth_profile: str | None = None,
):
    """Build a ToolContext backed by a temp SQLite store."""
    store = Store(tmp_path / "argus.db")
    rid = run_id or store.create_run(policy.program, "test-scope.yaml", "full")
    settings = settings or make_settings()
    ctx = build_context(
        policy,
        settings,
        store,
        rid,
        active=active,
        transport=transport,
        auth_profile=auth_profile,
    )
    if resolver is not None:
        ctx.guard.resolver = resolver
        ctx.guard.clear_dns_cache()
    return ctx, store, rid
