# AGENTS.md — working on Argus

This document is the handoff guide for AI coding agents (and humans) working on
Argus. Read it before changing code. It describes the architecture, the
non-negotiable invariants, the current implementation status, and the work that
is still pending.

If anything here disagrees with the code, **the code wins** — update this file
as part of your change.

---

## 1. What Argus is

Argus is an agentic bug-bounty / authorized-security-testing framework.

- Python 3.11+ package under `src/argus/`, CLI entry point `argus`
  (`argus.cli:main`, Typer).
- Scope-enforced recon + optional LLM-driven testing + evidence-backed
  findings stored in SQLite.
- Runtime dependencies: `httpx`, `dnspython`, `pyyaml`, `typer`, `rich`,
  `click`. Dev: `pytest`.
- Tests: `.venv/bin/python -m pytest` → **155 passed** at the time of writing
  (fully offline; no live network, no API keys, no scanner binaries required).

### Current git state (update this when it changes)

- Branch: `dalfox-subjack-jwt-ssrf-export`
- Base work (auth profiles, `nuclei_scan`, IDOR/open-redirect, multi-model
  router) is committed as `e7dd49d` on top of `825dfa3`.
- Findings export (§8.5) is implemented. Sections 8.1–8.4 are the active
  roadmap for this branch.

---

## 2. Golden rules (do not violate)

1. **Every network action goes through `GuardContext` / `ScopedHttpClient`.**
   No raw `httpx`/`socket` calls to a target from a tool. Third-party passive
   services (crt.sh) and LLM APIs are the only documented exceptions, and they
   still go through their own clients.
2. **Register every tool in `build_default_registry()`**
   (`src/argus/tools/__init__.py`) with a schema, category and `active` flag —
   exactly like the existing tools.
3. **Tool handlers return dicts and never crash the agent.** Raise for
   validation/authorization problems; return `{"ok": False, "error": ...}` for
   recoverable tool failures (missing binary, no targets, etc.).
4. **`llm.allow_paid_providers` still gates `openai` / `anthropic`.** The
   router must raise a clear `ConfigError` rather than silently calling a paid
   API.
5. **All new tests are offline and deterministic**: loopback HTTP servers,
   `httpx.MockTransport`, fake binaries on `PATH`, monkeypatched DNS/CT, fake
   clocks. No live internet, no real API keys.
6. **Redact secrets** with `src/argus/redaction.py` anywhere a config
   snapshot, audit event or finding evidence is produced.
7. **Do not implement report generation or triage.** Out of scope by design.
8. **Do not add headless-browser / Playwright SPA crawling.** Separate
   decision, out of scope for this round.
9. **Existing tests must keep passing** after every change. Add tests for
   every new capability.
10. **Do not commit or push unless the user asks.**

---

## 3. Architecture at a glance

```
scope.yaml + argus.yaml
        │
        ▼
   argus run
   1. load + validate scope/config          (scope.py, config.py)
   2. resolve targets
   3. authorization confirmation
   4. recon: DNS → CT/wordlist → probe → crawl → headers
   5. hunt: LLM agent loop  ──or──  deterministic checks
   6. persist runs/assets/findings/events/requests (storage.py)
        │
        ▼
   ToolContext
     ├── policy  : ScopePolicy        (parsed scope + auth profiles)
     ├── guard   : GuardContext       (single choke point)
     ├── http    : ScopedHttpClient   (authorized, rate-limited HTTP)
     ├── store   : Store              (SQLite)
     └── settings: Settings           (config)
```

Request path:

```
tool → ScopedHttpClient.request()
     → GuardContext.authorize_request()  (kill switch, category, method,
                                          active gate, URL parse, scope,
                                          private-IP guard, budget)
     → RateLimiter.slot()                (token bucket + concurrency)
     → httpx request
     → manual redirect loop: each hop re-authorized; off-scope hops blocked
     → store.add_request()
```

Host-level tools (DNS, TLS, subdomain discovery) call
`GuardContext.authorize_host()` instead. External scanners (`nuclei_scan`) call
`ctx.guard.authorize_request()` for every target before shelling out.

---

## 4. File map

| File | Responsibility |
|---|---|
| `src/argus/__init__.py` | Version. |
| `src/argus/cli.py` | Typer app with `init`, `scope check`, `tools`, `run`, `runs list/show`, and `findings export`. |
| `src/argus/config.py` | `argus.yaml` + env loading, `Settings`/`LLMSettings`, provider defaults, paid-provider flag, validation, redacted snapshots. |
| `src/argus/scope.py` | Scope parsing/matching (hosts, wildcards, ports, schemes, paths, IP/CIDR), auth-profile parsing, `load_scope[_dict]`. |
| `src/argus/models.py` | `ScopeEntry`, `ScopeDecision`, `RateLimitConfig`, `AuthProfile`, `ScopePolicy`, `utcnow`. |
| `src/argus/safety.py` | `GuardContext`, `RateLimiter`, `KillSwitch`, `AuthorizationError`/`OutOfScopeError`/`PolicyError`/`BudgetExceededError`, `ACTIVE_CATEGORIES`. |
| `src/argus/http.py` | `ScopedHttpClient`, `HttpResult`, `resolve_auth_profile`, manual redirect handling, auth-profile application. |
| `src/argus/storage.py` | SQLite `Store`: runs, assets, findings, events, requests; dedupe. |
| `src/argus/redaction.py` | `REDACTED`, `is_sensitive_key/header`, `redact_headers/text/data`. |
| `src/argus/llm.py` | Neutral tool-calling format, OpenAI/Anthropic/Gemini clients, `route()`, `create_client()`. |
| `src/argus/agent.py` | Tool-calling loop, budgets, kill switch, `build_orchestrator_llm()`. |
| `src/argus/pipeline.py` | Deterministic recon, quick probe, deterministic hunt. |
| `src/argus/prompts.py` | System/user prompts (scope, rules, inventory, auth context). |
| `src/argus/templates.py` | `init` templates: scope, lab scope, config, `.env.example`. |
| `src/argus/tools/base.py` | `ToolContext`, `Tool`, `ToolRegistry`, schema validation, `build_context`. |
| `src/argus/tools/recon.py` | `dns_lookup`, `subdomain_enum`, `tls_info`. |
| `src/argus/tools/web.py` | `http_probe`, `crawl_links`, `check_security_headers`, `check_exposed_files`, `check_open_redirect`, `check_idor_basic`; helpers `normalize_url`, `_record_finding`. |
| `src/argus/tools/scanners.py` | `nuclei_scan` (external binary wrapper, JSONL parsing, auto-findings). |
| `src/argus/tools/actions.py` | `http_request`, `record_finding`, `list_assets`, `list_findings`, `get_scope`; `SEVERITIES`, `CONFIDENCES`, `CATEGORIES`. |
| `src/argus/tools/__init__.py` | `build_default_registry()` — **register new tools here**. |
| `tests/conftest.py` | Loopback test server + fixtures (`make_policy`, `make_settings`, `make_ctx`), env isolation. |
| `tests/test_*.py` | Offline suite (see §9). |

---

## 5. Core interfaces cheat sheet

### 5.1 `ToolContext` (`tools/base.py`)

```python
@dataclass
class ToolContext:
    policy: ScopePolicy
    guard: GuardContext
    http: ScopedHttpClient
    store: Store | None
    run_id: str
    settings: Settings
    auth_profile: str = ""          # active profile name ("" = unauthenticated)

    @property
    def active(self) -> bool: ...    # guard.active
    @property
    def auth_profile_obj(self) -> AuthProfile | None: ...
    def auth_context(self) -> dict: ...  # secret-free active/available profile info
```

### 5.2 Tool registration (`tools/base.py`)

```python
registry.add(
    "tool_name",
    description="...",                     # shown to the LLM
    parameters=params_schema(
        {"url": {"type": "string", "description": "..."}},
        required=["url"],
    ),
    category="http_probe",                 # see ACTIVE_CATEGORIES below
    handler=module.function,               # (ctx, args) -> dict
    active=False,                          # True = requires --active
)
```

Handler contract:

- Success: return a plain dict; registry wraps it as
  `{"ok": True, "result": <dict>}`.
- Recoverable failure: return `{"ok": False, "error": "...", ...}`; the
  registry lifts it to
  `{"ok": False, "denied": False, "error_type": ..., "error": ..., "result": <dict>}`
  and records a tool error event.
- Raise `AuthorizationError` subclasses for denials (registry sets
  `denied: true`); other exceptions become `ok: false` tool errors.
- Never return secrets unredacted in `evidence`/audit fields.

### 5.3 `GuardContext` (`safety.py`)

```python
guard.authorize_host(host, *, tool, category="dns", active=False,
                     allow_discovery_root=False) -> ScopeDecision
guard.evaluate_request(url, *, tool, category="http_probe", method="GET",
                       active=False, log_denial=True) -> ScopeDecision  # no raise
guard.authorize_request(url, *, tool, category="http_probe", method="GET",
                        active=False) -> ScopeDecision                 # raises
guard.record_event(kind, tool, target, decision, detail="") -> None
guard.authorized_urls: list[str]       # URLs authorized this run
guard.has_authorized_url(url) -> bool
guard.stats() -> dict
```

`ACTIVE_CATEGORIES = {"content_discovery", "bruteforce", "http_active"}`.
Any tool whose category is in that set, or registered with `active=True`,
requires `--active` / `active_testing: true`.

### 5.4 `ScopedHttpClient` (`http.py`)

```python
res = ctx.http.request(
    "GET", url,
    tool="my_tool", category="http_probe", active=False,
    headers=None, params=None, json_body=None, data=None, content=None,
    max_redirects=None, timeout=None,
    authorize_initial=True,
    auth_profile=<profile name | AuthProfile | None>,  # None = anonymous
)
# res: HttpResult(url, final_url, method, status, headers, text, redirects,
#                 blocked_redirect, block_reason, block_kind, error, ok)
# res.summary(body_chars=..., include_headers=True)
```

- Redirects are followed manually and re-authorized per hop.
- `auth_profile=None` explicitly sends an unauthenticated request even when
  the client has an active profile. Omitting the argument uses the client's
  active profile.
- Caller `headers` override profile headers case-insensitively.

### 5.5 `Store` (`storage.py`)

```python
run_id = store.create_run(program, scope_file, mode, config)
store.finish_run(run_id, status, summary)
store.get_run(run_id) / store.list_runs(limit)

store.add_asset(run_id, kind, value, source="", metadata={}) -> bool
store.list_assets(run_id, kind=None) -> list[dict]
store.count_assets(run_id) -> dict[str, int]

store.add_finding(run_id, title, category, severity, confidence, target,
                  evidence, reproduction="", source_tool="agent") -> (id, created)
store.list_findings(run_id) -> list[dict]
store.list_findings_across_runs() -> list[dict]  # all occurrences with shared export IDs

store.add_event(run_id, kind, tool="", target="", decision="", detail="")
store.list_events(run_id, kind=None) -> list[dict]
store.count_events(run_id) -> dict[str, int]

store.add_request(run_id, method, url, status, nbytes=0, duration_ms=0)
store.count_requests(run_id) -> int
```

Findings are unique on `(run_id, target, category, title)`.

### 5.6 `ScopePolicy` / `AuthProfile` (`models.py`)

```python
policy.program / platform / authorized_by / engagement
policy.in_scope / out_of_scope          # list[ScopeEntry]
policy.in_scope_raw() / out_of_scope_raw()
policy.forbidden / forbidden_methods
policy.rate_limit.{requests_per_second, concurrency, max_requests}
policy.block_private_ips / active_testing
policy.auth_profiles: dict[str, AuthProfile]
policy.auth_profile_names() / get_auth_profile(name)
policy.evaluate_url(url) / evaluate_host(host) / is_discovery_root(host)
policy.base_targets()

AuthProfile(name, headers, cookies, description)
  .header_dict()   # folds cookies into Cookie
  .public_info()   # secret-free metadata
```

### 5.7 Config (`config.py`)

```python
Settings(llm=LLMSettings, agent=AgentSettings, http=HttpSettings,
         recon=ReconSettings, data_dir=".argus", config_path="")
load_settings(path=None, *, provider, model, base_url, api_key,
              no_llm, data_dir) -> Settings
settings.to_dict()   # redacted snapshot
```

`LLMSettings` includes provider/model/base_url/api_key, temperature,
max_tokens, timeout, `allow_paid_providers`, and per-provider
`google_*`, `groq_*`, `deepseek_*` fields.

Unknown YAML keys are rejected. **To add a config section, add a dataclass and
a `Settings` field, then `_build_section` it in `load_settings`.**

### 5.8 LLM layer (`llm.py`)

```python
class LLMClient:
    def chat(messages, tools=None) -> LLMResponse

LLMResponse(content, tool_calls=[ToolCall(id, name, arguments, argument_error)],
            stop_reason, usage)

route(task_type, settings=None, *, provider=None, transport=None, sleep=...)
# orchestrate -> google (Gemini)
# bulk        -> groq if GROQ_API_KEY, else deepseek if DEEPSEEK_API_KEY,
#                else ollama
# local_only  -> ollama
# paid providers raise ConfigError unless allow_paid_providers

create_client(LLMSettings, *, transport=None, sleep=...)
```

Neutral message format: roles `system`, `user`, `assistant` (with
`tool_calls`), `tool` (with `tool_call_id`, `name`).

---

## 6. Tool inventory (current)

| Tool | Category | Active | Notes |
|---|---|---|---|
| `dns_lookup` | `dns` | no | A/AAAA/CNAME/MX/TXT/NS/SOA/CAA. |
| `subdomain_enum` | `ct` | no (wordlist part is active) | crt.sh + optional built-in wordlist; filters to scope; stores `subdomain` assets. |
| `tls_info` | `tls` | no | Certificate + negotiated version. |
| `http_probe` | `http_probe` | no | Status, headers, title, tech, redirect chain. |
| `crawl_links` | `crawl` | no | Same-host crawl, forms, scripts, JS endpoint extraction. |
| `check_security_headers` | `header_audit` | no | Missing headers, cookie flags, CORS reflection. |
| `check_exposed_files` | `content_discovery` | **yes** | 24 sensitive paths + signatures + SPA fallback. |
| `check_open_redirect` | `http_probe` | no | Six default params, external marker, blocks off-scope redirects. |
| `check_idor_basic` | `http_probe` | no | Two auth profiles, numeric/UUID object refs, redacted evidence. |
| `nuclei_scan` | `http_active` | **yes** | Local `nuclei`, authorized URLs only, JSONL, auto-findings. |
| `http_request` | `http_probe` | non-GET requires active | Single scoped request. |
| `record_finding` | `finding` | no | Validates target in scope, requires evidence, dedupes. |
| `list_assets` | `local` | no | Assets + auth context. |
| `list_findings` | `local` | no | Current run findings. |
| `get_scope` | `local` | no | Policy, budget, auth context. |

Finding categories (`actions.CATEGORIES`):
`exposure, misconfig, cors, xss, sqli, ssrf, idor, open_redirect, auth, authz,
csrf, info_leak, subdomain_takeover, other`.
Severities: `info, low, medium, high, critical`. Confidences: `low, medium, high`.

---

## 7. What is already done

- Scope engine with strict validation, wildcard/port/scheme/path/IP-CIDR
  matching, out-of-scope precedence, traversal/encoding defenses, discovery
  roots.
- Safety layer: kill switch, forbidden categories/methods, active gate,
  private-IP guard, token bucket + concurrency + total budget, audit events.
- `ScopedHttpClient` with per-hop redirect authorization and body limits.
- SQLite store with run/asset/finding/event/request persistence and dedupe.
- Named auth profiles (`scope.yaml` `auth`), `--auth-profile`, per-request
  overrides, secret redaction in snapshots/audit/evidence.
- Deterministic checks: headers/CORS, exposed files, open redirect, basic
  cross-profile IDOR.
- `nuclei_scan` wrapper with graceful missing-binary handling.
- LLM layer: OpenAI-compatible, Anthropic, Gemini; `route()` multi-model
  routing; paid-provider guardrail.
- Agent loop with budgets, kill switch, structured tool errors; deterministic
  recon/hunt fallbacks.
- CLI: `init`, `scope check`, `tools`, `run`, `runs list/show`, `findings export`.
- Templates (`scope.yaml`, lab scope, `argus.yaml`, `.env.example`) and README.
- 155 offline tests.

---

## 8. What has to be done (active roadmap)

Sections 8.1–8.4 describe pending capabilities on
`dalfox-subjack-jwt-ssrf-export`. Section 8.5 describes the implemented
export command.

### 8.1 `dalfox_scan` — structured XSS scanner

- Location: `src/argus/tools/scanners.py` (alongside `nuclei_scan`).
- Registration: `category="http_active"`, `active=True`.
- Behavior:
  - Shell out to a local `dalfox` binary against a **single** in-scope URL
    (`dalfox url <target> --format json` or equivalent).
  - Check `shutil.which("dalfox")` first; missing binary returns
    `{"ok": False, "error": "dalfox not found on PATH", ...}` — no crash.
  - Only scan URLs already authorized by `ctx.guard` this run (use
    `authorize_request(..., category="http_active", active=True)`; explicit
    single `url` is scope-checked, out-of-scope list entries are skipped).
  - Timeout bound from `ctx.settings.http.timeout` (plus a sane scan
    multiplier, mirroring `nuclei_scan`).
  - Parse dalfox JSON. **Only record findings dalfox itself marks as
    verified/confirmed**; discard unconfirmed/low-confidence candidates.
  - `record_finding` with `category="xss"`, evidence containing the payload
    **and the confirmation method dalfox reports** (not just a bare "poc").
- Tests: fake `dalfox` script on `PATH`, missing-binary path, argv/flags,
  active gate, scope filtering, JSON parsing, only-confirmed filtering,
  auto-recorded findings, evidence contents.

### 8.2 `subjack_scan` — subdomain takeover detection

- Location: `src/argus/tools/recon.py`.
- Registration: `category="ct"`, `active=False`.
- Behavior:
  - Read subdomains already discovered this run from
    `ctx.store.list_assets(ctx.run_id, "subdomain")` — do **not**
    re-enumerate.
  - Run `subjack` once in batch against those hosts.
  - Skip cleanly (no error) when there are no subdomain assets yet.
  - Record confirmed takeovers via `record_finding` with
    `category="subdomain_takeover"`; evidence = fingerprint match + CNAME
    target subjack reports.
  - Handle missing binary gracefully.
- Tests: seed subdomain assets directly via the store, fake `subjack`
  binary, empty-asset skip, parsing, finding evidence, category/active
  registration.

### 8.3 `jwt_analyze` — offline JWT analysis

- Location: new file `src/argus/tools/jwt.py`.
- Registration: `category="local"`, `active=False` (no scope/network needed).
- Behavior:
  - Validate the token argument is a well-formed JWT before processing
    (three base64url segments, decodable header/payload).
  - Decode header/payload without verification.
  - Flag: `alg: none` acceptance risk, weak/missing `exp`, algorithm
    confusion risk (RS256 token that could be re-signed as HS256 using the
    public key as the HMAC secret).
  - Optional weak-secret check: only when a `wordlist` path is provided,
    shell out to a local `hashcat` (mode 16500). Skip entirely if no
    wordlist or no hashcat — never the default path.
  - Record findings via `record_finding` with `category="auth"` **only for
    confirmed issues** (a cracked secret, or a working `alg:none` bypass
    verified against the live endpoint via `http_request`) — not merely
    "this JWT uses RS256".
- Tests: well-formed/invalid tokens, `alg:none`, missing/weak `exp`,
  RS256 confusion warning, optional wordlist/hashcat path mocked, no
  finding for benign RS256 alone, finding for cracked secret.

### 8.4 `oob_probe` — blind SSRF / out-of-band detection

- Location: `src/argus/tools/actions.py`.
- Registration: `category="http_active"`, `active=True`.
- Behavior:
  - Generate a unique subdomain-labeled callback URL against an
    interact.sh-compatible listener. Listener host configurable in config,
    defaulting to `interact.sh` (ProjectDiscovery hosted instance is free).
  - The agent injects that URL into a parameter via `http_request`; this
    tool only generates the canary and later polls.
  - `oob_check <canary_id>`: poll the listener for DNS/HTTP interactions
    matching that canary since generation.
  - Record a finding via `record_finding` with `category="ssrf"` and the
    interaction log entry (source IP, protocol, timestamp) **only when a
    real interaction is confirmed**.
  - Tool description must clearly state that using a public interact.sh
    instance sends the generated identifier (not target data) to a third
    party, and that a self-hosted `interactsh-server` can be configured.
- Config: add an `OobSettings` dataclass (`server`, maybe `token`,
  `poll_timeout`) to `Settings`, wire it through `load_settings` and the
  `argus.yaml` template. Unknown config keys are rejected, so the dataclass
  must exist before the template documents it.
- Tests: canary generation shape/uniqueness, configured listener host,
  polling with `httpx.MockTransport`, finding only on confirmed interaction,
  no finding on empty poll, active gate, no live network.

### 8.5 `argus findings export` — SARIF/JSON export

- Status: implemented with offline CLI coverage.
- Location: `src/argus/cli.py` (new `findings_app` Typer sub-app).
- Interface:
  - `argus findings export --run-id ID --format sarif|json --out PATH`
  - `--all-runs` exports every occurrence in the current `data_dir`. Occurrences
    with the same `(target, category, title)` share the first stored finding's
    ID in the export and retain their individual run IDs.
  - Exactly one of `--run-id` or `--all-runs` is required. Data directory
    precedence is `--data-dir`, `ARGUS_DATA_DIR`, `argus.yaml`, then `.argus`.
- Behavior:
  - Opens SQLite read-only via `Store(..., read_only=True)`.
  - Prompts to replace an existing file, choose a new path, or stop. Prompts
    before creating a missing parent directory. Closed input stops the export.
  - Publishes the output after serialization succeeds.
  - SARIF must be valid SARIF 2.1.0:
    - `ruleId` from category,
    - `level` is `note` for info/low, `warning` for medium, and `error` for high/critical,
    - message from title + evidence summary,
    - `physicalLocation` from target,
    - `properties.findingId` and `properties.runId` identify the occurrence.
  - JSON exports the full stored evidence for each occurrence.
- Tests: export a single run to SARIF and JSON, schema-required fields,
  severity→level mapping, `--all-runs` shared IDs, missing run errors, and output
  path prompts. Use a temp SQLite store and invoke the CLI in-process or via
  subprocess (see `tests/test_cli.py` patterns).

### Explicitly out of scope

- Headless browser / SPA crawling (Playwright) — heavier dependency,
  separate decision.
- Report generation and triage workflows — out of scope by project design.

---

## 9. Testing conventions

Run the suite:

```bash
.venv/bin/python -m pytest                 # full suite
.venv/bin/python -m pytest tests/test_scanners.py -q
.venv/bin/python -m pytest -k dalfox -q
```

Patterns already in use:

- **Loopback HTTP server** (`tests/conftest.py` `local_server` fixture) for
  real request/redirect/auth behavior. Add endpoints to `TestHandler` when a
  new tool needs one.
- **`make_ctx(tmp_path, policy, ...)`** builds a `ToolContext` with a temp
  SQLite store and optional `active`, `settings`, `transport`, `resolver`,
  `auth_profile`.
- **`make_policy(...)`** builds a `ScopePolicy` from a dict; pass extra
  sections (e.g. `auth=...`) as keyword args.
- **`make_settings(...)`** builds `Settings`; override `http`/`recon`/`llm`.
- **Fake external binaries**: write an executable shell script into
  `tmp_path/"bin"`, `chmod(0o755)`, prepend to `PATH` via
  `monkeypatch.setenv`. Have it dump argv and `cat` a hardcoded JSON/JSONL
  output file. Never depend on the real binary.
- **LLM endpoints**: `httpx.MockTransport` (unit) or a local fake HTTP server
  (CLI tests). Assert request shape (URL, headers, body) and response parsing.
- **DNS/CT**: set `ctx.guard.resolver` to a fake callable and
  `ctx.guard.clear_dns_cache()`; monkeypatch CT lookups.
- **Fake clocks**: `RateLimiter(..., clock=..., sleep=...)` and
  `GuardContext(..., clock=..., sleep=...)`.
- **Env isolation**: `tests/conftest.py` has an autouse fixture clearing all
  provider env vars. `tests/test_cli.py` also scrubs `SCRUB_ENV` for
  subprocess tests. Add any new env var to both.
- **CLI tests**: `tests/test_cli.py` runs `.venv/bin/argus` via subprocess
  with `run_cli(...)`, `write_lab_files(...)`, `ARGUS_BIN`, and `SCRUB_ENV`.

No live network or API calls. If a test would need one, mock it instead.

---

## 10. Adding a new tool — checklist

1. Implement `handler(ctx: ToolContext, args: dict) -> dict` in the right
   module (`recon.py`, `web.py`, `scanners.py`, `actions.py`, or a new file).
2. Use `ctx.http` for HTTP, `ctx.guard.authorize_*` for host/URL checks,
   `ctx.store` for assets/findings, `record_finding`/`_record_finding` for
   findings.
3. Register it in `build_default_registry()` with a schema, category and
   `active` flag.
4. If it introduces a new finding category, add it to `actions.CATEGORIES`.
5. Redact secrets in evidence/audit output.
6. Update `prompts.py` if the agent should know about it.
7. Update `templates.py`/`README.md` for any config/CLI surface.
8. Add offline tests (happy path, missing binary/service, scope denial,
   active gate, parsing edge cases, redaction).
9. Run the full suite; update this file if the architecture changed.

---

## 11. Known pitfalls

- **Registry error lifting.** A handler returning `{"ok": False, ...}` is
  lifted to a top-level `ok: false` envelope with `result` attached. Tests for
  missing-binary contracts should assert both the top-level `error` and
  `result["error"]`.
- **`record_finding` validates scope.** The target must be in scope and
  evidence non-empty. The internal `web._record_finding` helper bypasses the
  scope check but still needs a store/run.
- **Active gate categories.** `http_active`, `content_discovery`,
  `bruteforce` require `--active`; `subjack_scan` uses `ct` so it stays
  passive like `subdomain_enum`.
- **Auth templates are commented out.** Parsing `SCOPE_TEMPLATE` as-is yields
  no profiles; tests should assert substring presence or supply active YAML.
- **Config is strict.** Unknown YAML keys raise `ConfigError`; new settings
  need dataclass fields and `_build_section` wiring.
- **Paid providers.** `route()` raises unless `allow_paid_providers` is true;
  explicit `argus run --provider openai` still uses `create_client()` directly
  (historical CLI test path).
- **External binaries are optional.** `nuclei`/`dalfox`/`subjack` may not be
  installed. Tests must fake them. As of the last check, `nuclei`, `dalfox`
  and `subjack` were absent; `hashcat` was present at `/usr/bin/hashcat` —
  but never rely on that in tests.
- **`authorized_urls`** only contains URLs the guard authorized this run.
  External scanners must target those (or explicitly authorize a supplied
  in-scope URL first).
- **Secrets.** Use `argus.redaction` helpers; never write raw
  Authorization/Cookie/API-key values into SQLite or CLI output.

---

## 12. Useful commands

```bash
.venv/bin/python -m pytest
.venv/bin/argus tools --json
.venv/bin/argus scope check https://app.example.com/ --scope scope.yaml
.venv/bin/argus runs list
.venv/bin/argus runs show <run_id> --json
.venv/bin/argus findings export --all-runs --format sarif --out findings.sarif
.venv/bin/argus init --lab
```

---

## 13. Handoff protocol for the next agent

1. Read this file and `README.md`.
2. Run `git log --oneline -5`, `git status --short`, and
   `.venv/bin/python -m pytest`. Confirm the baseline (155 passed) before
   changing anything.
3. Confirm the previous round's features are present (auth profiles,
   `nuclei_scan`, `check_open_redirect`, `check_idor_basic`, `route()`). If
   they are missing, stop and ask — do not reimplement from scratch.
4. For implementation work, confirm the requested item, add tests, and run the full suite.
5. Update this file (status, test count, interfaces) as part of the change.
6. Do not commit/push unless asked.
