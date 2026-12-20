"""End-to-end CLI tests via subprocess."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from argus.storage import Store

ARGUS_BIN = Path(sys.executable).parent / "argus"

SCRUB_ENV = (
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
    "GOOGLE_API_KEY",
    "GEMINI_API_KEY",
    "GROQ_API_KEY",
    "DEEPSEEK_API_KEY",
    "ARGUS_LLM_PROVIDER",
    "ARGUS_LLM_MODEL",
    "ARGUS_LLM_BASE_URL",
    "ARGUS_LLM_API_KEY",
    "ARGUS_LLM_ALLOW_PAID_PROVIDERS",
    "ARGUS_DATA_DIR",
    "OPENAI_BASE_URL",
    "OLLAMA_HOST",
    "GOOGLE_MODEL",
    "GEMINI_MODEL",
    "GOOGLE_BASE_URL",
    "GEMINI_BASE_URL",
    "GROQ_MODEL",
    "GROQ_BASE_URL",
    "DEEPSEEK_MODEL",
    "DEEPSEEK_BASE_URL",
)


def run_cli(args: list[str], cwd: Path, extra_env: dict[str, str] | None = None) -> subprocess.CompletedProcess:
    env = os.environ.copy()
    for key in SCRUB_ENV:
        env.pop(key, None)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [str(ARGUS_BIN), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )


def write_lab_files(tmp_path: Path, local_server: str) -> None:
    (tmp_path / "scope.yaml").write_text(
        f"""
program: Local Test
platform: local
authorized_by: test-suite
in_scope:
  - "{local_server}"
out_of_scope:
  - "{local_server}/private"
block_private_ips: false
active_testing: true
forbidden: [dos, bruteforce, social_engineering]
rate_limit:
  requests_per_second: 50
  concurrency: 4
  max_requests: 500
""",
        encoding="utf-8",
    )
    (tmp_path / "argus.yaml").write_text(
        """
llm:
  provider: none
recon:
  use_ct: false
  crawl_max_pages: 3
  crawl_max_depth: 1
  max_hosts: 2
  max_probe_urls: 2
  active_max_urls: 2
""",
        encoding="utf-8",
    )


def test_init_and_scope_check_and_tools(tmp_path):
    res = run_cli(["init", "--lab"], tmp_path)
    assert res.returncode == 0, res.stderr
    assert (tmp_path / "scope.yaml").exists()
    assert (tmp_path / "argus.yaml").exists()
    assert (tmp_path / ".env.example").exists()
    assert "http://localhost:3000" in (tmp_path / "scope.yaml").read_text()

    # second init without --force skips files
    res = run_cli(["init", "--lab"], tmp_path)
    assert res.returncode == 0 and "skip" in res.stdout

    # allowed URL (IP literal + port matches lab scope; private-IP guard disabled in lab template)
    res = run_cli(["scope", "check", "http://127.0.0.1:3000/rest/products", "--scope", "scope.yaml", "--json"], tmp_path)
    assert res.returncode == 0, res.stderr
    payload = json.loads(res.stdout)
    assert payload["allowed"] is True
    assert payload["kind"] == "in_scope"
    assert payload["rule"] == "http://127.0.0.1:3000"

    # https variant is out of scope for the http-only lab rule
    res = run_cli(["scope", "check", "https://127.0.0.1:3000/", "--scope", "scope.yaml", "--json"], tmp_path)
    assert res.returncode == 1
    payload = json.loads(res.stdout)
    assert payload["allowed"] is False and payload["kind"] == "not_in_scope"

    res = run_cli(["scope", "check", "https://example.com/", "--scope", "scope.yaml"], tmp_path)
    assert res.returncode == 1

    res = run_cli(["scope", "check", "http://127.0.0.1:3000/", "--scope", "missing.yaml"], tmp_path)
    assert res.returncode == 2 and "scope error" in res.stderr

    res = run_cli(["tools", "--json"], tmp_path)
    assert res.returncode == 0
    tools = json.loads(res.stdout)
    names = {t["name"] for t in tools}
    assert {
        "http_probe", "record_finding", "check_exposed_files", "crawl_links",
        "check_open_redirect", "check_idor_basic", "nuclei_scan",
    } <= names

    res = run_cli(["--version"], tmp_path)
    assert res.returncode == 0 and "argus" in res.stdout


def test_run_end_to_end_recon_and_full(tmp_path, local_server):
    write_lab_files(tmp_path, local_server)

    # --- recon mode ---
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon",
         "--no-llm", "--yes", "--json", "--data-dir", "state"],
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["run_id"]
    assert data["mode"] == "recon"
    assert data["active_testing"] is True
    assert data["inventory"]["budget_exhausted"] is False
    live = data["inventory"]["live_urls"]
    assert len(live) == 1 and live[0]["status"] == 200 and live[0]["title"] == "Home Page"
    assert data["inventory"]["crawl"][0]["pages_crawled"] == 3  # capped by max_hosts/crawl_max_pages
    assert data["inventory"]["endpoints_total"] >= 2
    assert data["guard"]["requests_used"] > 0
    assert data["guard"]["denials"] == {}
    assert data["assets"].get("url", 0) >= 2
    assert data["findings"] == []
    assert data["hunt"] is None
    recon_run_id = data["run_id"]

    # --- full mode, deterministic (no LLM) ---
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "full",
         "--no-llm", "--yes", "--json", "--data-dir", "state"],
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["hunt"]["mode"] == "deterministic"
    titles = {f["title"] for f in data["findings"]}
    assert "Exposed .env file" in titles
    assert "Exposed .git directory (HEAD)" in titles
    assert "Exposed backup archive (backup.zip)" in titles
    assert data["hunt"]["notes"]
    assert data["guard"]["requests_used"] <= 500
    full_run_id = data["run_id"]

    # --- runs list / show ---
    res = run_cli(["runs", "list", "--json", "--data-dir", "state"], tmp_path)
    assert res.returncode == 0, res.stderr
    runs = json.loads(res.stdout)
    assert {r["id"] for r in runs} >= {recon_run_id, full_run_id}
    full_row = next(r for r in runs if r["id"] == full_run_id)
    assert full_row["status"] == "completed"
    assert len(full_row["summary"]["findings"]) == len(data["findings"])

    # ARGUS_DATA_DIR is honored by runs list/show when --data-dir is omitted
    res = run_cli(["runs", "list", "--json"], tmp_path, extra_env={"ARGUS_DATA_DIR": "state"})
    assert res.returncode == 0, res.stderr
    assert full_run_id in {r["id"] for r in json.loads(res.stdout)}

    res = run_cli(["runs", "show", full_run_id, "--json", "--data-dir", "state"], tmp_path)
    assert res.returncode == 0, res.stderr
    shown = json.loads(res.stdout)
    assert shown["run"]["id"] == full_run_id
    assert len(shown["findings"]) == len(data["findings"])
    assert any(a["kind"] == "exposure" for a in shown["assets"])
    assert any(e["kind"] == "tool" for e in shown["events"])

    res = run_cli(["runs", "show", full_run_id, "--data-dir", "state"], tmp_path)
    assert res.returncode == 0, res.stderr
    assert "Findings" in res.stdout and "Exposed .env file" in res.stdout

    res = run_cli(["runs", "show", "missing-run", "--data-dir", "state"], tmp_path)
    assert res.returncode == 1


def test_run_hunt_mode_quick_probe(tmp_path, local_server):
    write_lab_files(tmp_path, local_server)
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "hunt",
         "--no-llm", "--yes", "--json", "--data-dir", "state"],
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["inventory"]["crawl"] == []
    assert data["inventory"]["subdomains_total"] == 0
    assert data["inventory"]["live_urls"][0]["status"] == 200
    titles = {f["title"] for f in data["findings"]}
    assert "Exposed .env file" in titles


class FakeOpenAIServer:
    """Minimal OpenAI-compatible /v1/chat/completions endpoint for CLI tests."""

    def __init__(self, responses: list[dict], status: int = 200):
        self.responses = list(responses)
        self.requests: list[dict] = []
        self.headers: list[dict] = []
        self.status = status
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.requests.append(body)
                outer.headers.append(dict(self.headers))
                if outer.status != 200:
                    payload = json.dumps({"error": {"message": "fake failure"}}).encode()
                    status = outer.status
                else:
                    payload = json.dumps(outer.responses.pop(0)).encode()
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/v1"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def test_cli_agent_end_to_end_with_fake_openai_server(tmp_path, local_server):
    write_lab_files(tmp_path, local_server)
    fake = FakeOpenAIServer(
        [
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Auditing CORS configuration",
                            "tool_calls": [
                                {
                                    "id": "call_1",
                                    "type": "function",
                                    "function": {
                                        "name": "check_security_headers",
                                        "arguments": json.dumps({"url": local_server + "/cors-bad"}),
                                    },
                                }
                            ],
                        },
                        "finish_reason": "tool_calls",
                    }
                ]
            },
            {
                "choices": [
                    {
                        "message": {
                            "role": "assistant",
                            "content": "Final summary: CORS misconfiguration confirmed and recorded.",
                        },
                        "finish_reason": "stop",
                    }
                ]
            },
        ]
    )
    try:
        res = run_cli(
            ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "hunt",
             "--yes", "--json", "--data-dir", "state",
             "--provider", "openai", "--model", "fake-model", "--base-url", fake.base_url,
             "--max-steps", "4"],
            tmp_path,
            extra_env={"ARGUS_LLM_API_KEY": "test-key"},
        )
    finally:
        fake.close()
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["hunt"]["mode"] == "agent"
    assert data["hunt"]["provider"] == "openai"
    assert data["hunt"]["model"] == "fake-model"
    assert data["hunt"]["stopped_reason"] == "completed"
    assert data["hunt"]["tool_calls"] == 1
    assert "CORS misconfiguration confirmed" in data["hunt"]["final_message"]
    titles = {f["title"] for f in data["findings"]}
    assert "CORS misconfiguration: arbitrary origin reflected with credentials" in titles

    # The fake server saw two chat completions with the expected tool schema / results
    assert len(fake.requests) == 2
    assert fake.headers[0].get("Authorization") == "Bearer test-key"
    first = fake.requests[0]
    assert first["model"] == "fake-model"
    assert any(t["function"]["name"] == "check_security_headers" for t in first["tools"])
    second_messages = fake.requests[1]["messages"]
    tool_messages = [m for m in second_messages if m["role"] == "tool"]
    assert len(tool_messages) == 1 and tool_messages[0]["tool_call_id"] == "call_1"
    tool_payload = json.loads(tool_messages[0]["content"])
    assert tool_payload["ok"] is True
    assert tool_payload["result"]["findings_recorded"]


def test_cli_agent_llm_error_falls_back_to_deterministic(tmp_path, local_server):
    write_lab_files(tmp_path, local_server)
    fake = FakeOpenAIServer([], status=400)
    try:
        res = run_cli(
            ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "hunt",
             "--yes", "--json", "--data-dir", "state",
             "--provider", "openai", "--model", "fake-model", "--base-url", fake.base_url],
            tmp_path,
            extra_env={"ARGUS_LLM_API_KEY": "test-key"},
        )
    finally:
        fake.close()
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["hunt"]["mode"] == "deterministic"
    assert "llm_error" in data["hunt"]
    assert "Exposed .env file" in {f["title"] for f in data["findings"]}


def test_run_requires_confirmation_and_validates_targets(tmp_path, local_server):
    write_lab_files(tmp_path, local_server)

    # Non-interactive without --yes must refuse
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon", "--no-llm", "--json", "--data-dir", "state"],
        tmp_path,
    )
    assert res.returncode == 2
    assert "--yes" in res.stderr

    # Explicit target outside scope is rejected before running
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon",
         "--no-llm", "--yes", "--json", "--data-dir", "state", "--target", "https://evil.example/"],
        tmp_path,
    )
    assert res.returncode == 2
    assert "not in scope" in res.stderr

    # Missing scope file
    res = run_cli(["run", "--scope", "nope.yaml", "--yes", "--json"], tmp_path)
    assert res.returncode == 2 and "scope error" in res.stderr

    # Invalid mode
    res = run_cli(["run", "--scope", "scope.yaml", "--mode", "bogus", "--yes"], tmp_path)
    assert res.returncode == 2 and "invalid mode" in res.stderr

    # Kill switch file present => refuse to start
    state = tmp_path / "state"
    state.mkdir()
    (state / "STOP").write_text("halt")
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon",
         "--no-llm", "--yes", "--json", "--data-dir", "state"],
        tmp_path,
    )
    assert res.returncode == 2 and "kill switch" in res.stderr.lower()


def test_cli_auth_profile_selection_unknown_profile_and_snapshot_redaction(
    tmp_path, local_server
):
    write_lab_files(tmp_path, local_server)
    scope_path = tmp_path / "scope.yaml"
    scope_path.write_text(
        scope_path.read_text(encoding="utf-8")
        + """
auth:
  profiles:
    user:
      description: "CLI user"
      headers:
        Authorization: "Bearer CLI-SECRET-TOKEN"
      cookies:
        session: "CLI-SECRET-COOKIE"
    admin:
      description: "CLI admin"
      cookies:
        session: "CLI-ADMIN-SECRET"
""",
        encoding="utf-8",
    )
    secrets = ("CLI-SECRET-TOKEN", "CLI-SECRET-COOKIE", "CLI-ADMIN-SECRET")

    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon",
         "--no-llm", "--yes", "--json", "--data-dir", "state", "--auth-profile", "user"],
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["auth_profile"] == "user"
    for secret in secrets:
        assert secret not in res.stdout

    store = Store(tmp_path / "state" / "argus.db")
    try:
        run = store.get_run(data["run_id"])
        snapshot = run["config"]
        assert snapshot["auth"]["active"] == "user"
        assert snapshot["auth"]["available"] == ["user", "admin"]
        user_info = snapshot["auth"]["profiles"]["user"]
        assert user_info["headers"] == ["Authorization"]
        assert user_info["cookies"] == ["session"]
        assert user_info["description"] == "CLI user"
        assert snapshot["auth"]["profiles"]["admin"]["cookies"] == ["session"]
        serialized = json.dumps(snapshot)
        for secret in secrets:
            assert secret not in serialized
        events = store.list_events(data["run_id"])
        serialized_events = json.dumps(events)
        for secret in secrets:
            assert secret not in serialized_events
        assert any(
            event["kind"] == "auth"
            and event["tool"] == "build_context"
            and event["decision"] == "selected"
            for event in events
        )
    finally:
        store.close()

    # Without --auth-profile the run is unauthenticated by default.
    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon",
         "--no-llm", "--yes", "--json", "--data-dir", "state"],
        tmp_path,
    )
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["auth_profile"] is None
    store = Store(tmp_path / "state" / "argus.db")
    try:
        snapshot = store.get_run(data["run_id"])["config"]
        assert snapshot["auth"]["active"] is None
        assert snapshot["auth"]["available"] == ["user", "admin"]
    finally:
        store.close()

    res = run_cli(
        ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "recon",
         "--no-llm", "--yes", "--json", "--data-dir", "state", "--auth-profile", "ghost"],
        tmp_path,
    )
    assert res.returncode == 2
    assert "unknown auth profile" in res.stderr
    assert "user, admin" in res.stderr


class FakeGeminiServer:
    """Minimal Gemini generateContent endpoint for CLI tests."""

    def __init__(self, responses: list[dict], status: int = 200):
        self.responses = list(responses)
        self.requests: list[dict] = []
        self.paths: list[str] = []
        self.headers: list[dict] = []
        self.status = status
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format, *args):  # noqa: A002
                pass

            def do_POST(self):  # noqa: N802
                length = int(self.headers.get("Content-Length", "0"))
                body = json.loads(self.rfile.read(length) or b"{}")
                outer.requests.append(body)
                outer.paths.append(self.path)
                outer.headers.append(dict(self.headers))
                if outer.status != 200:
                    payload = json.dumps({"error": {"message": "fake failure"}}).encode()
                    status = outer.status
                else:
                    payload = json.dumps(outer.responses.pop(0)).encode()
                    status = 200
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)


def test_cli_agent_orchestrates_with_google_gemini_by_default(tmp_path, local_server):
    write_lab_files(tmp_path, local_server)
    (tmp_path / "argus.yaml").write_text(
        f"""
llm:
  provider: google
  model: gemini-fake
  base_url: "{'http://127.0.0.1:0'}"
  allow_paid_providers: false
recon:
  use_ct: false
  crawl_max_pages: 3
  crawl_max_depth: 1
  max_hosts: 2
  max_probe_urls: 2
  active_max_urls: 2
""",
        encoding="utf-8",
    )
    fake = FakeGeminiServer(
        [
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {"text": "Auditing CORS configuration"},
                                {
                                    "functionCall": {
                                        "name": "check_security_headers",
                                        "args": {"url": local_server + "/cors-bad"},
                                    }
                                },
                            ]
                        },
                        "finishReason": "STOP",
                    }
                ]
            },
            {
                "candidates": [
                    {
                        "content": {
                            "parts": [
                                {
                                    "text": "Final summary: Gemini confirmed the CORS misconfiguration."
                                }
                            ]
                        },
                        "finishReason": "STOP",
                    }
                ]
            },
        ]
    )
    # Replace the placeholder base_url with the live fake server port.
    config_path = tmp_path / "argus.yaml"
    config_path.write_text(
        config_path.read_text(encoding="utf-8").replace("http://127.0.0.1:0", fake.base_url),
        encoding="utf-8",
    )
    try:
        res = run_cli(
            ["run", "--scope", "scope.yaml", "--config", "argus.yaml", "--mode", "hunt",
             "--yes", "--json", "--data-dir", "state", "--max-steps", "4"],
            tmp_path,
            extra_env={"GOOGLE_API_KEY": "test-google-key"},
        )
    finally:
        fake.close()
    assert res.returncode == 0, res.stderr
    data = json.loads(res.stdout)
    assert data["hunt"]["mode"] == "agent"
    assert data["hunt"]["provider"] == "google"
    assert data["hunt"]["model"] == "gemini-fake"
    assert data["hunt"]["stopped_reason"] == "completed"
    assert data["hunt"]["tool_calls"] == 1
    assert "Gemini confirmed" in data["hunt"]["final_message"]
    titles = {f["title"] for f in data["findings"]}
    assert "CORS misconfiguration: arbitrary origin reflected with credentials" in titles

    assert len(fake.requests) == 2
    assert fake.paths[0] == "/v1beta/models/gemini-fake:generateContent"
    headers0 = {k.lower(): v for k, v in fake.headers[0].items()}
    assert headers0["x-goog-api-key"] == "test-google-key"
    first = fake.requests[0]
    assert "contents" in first and "systemInstruction" in first
    declarations = first["tools"][0]["functionDeclarations"]
    assert any(d["name"] == "check_security_headers" for d in declarations)
    second_parts = fake.requests[1]["contents"][-1]["parts"]
    assert any("functionResponse" in part for part in second_parts)
