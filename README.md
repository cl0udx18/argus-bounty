# Argus — agentic bug bounty framework

[![Tests](https://github.com/cl0udx18/argus-bounty/actions/workflows/tests.yml/badge.svg)](https://github.com/cl0udx18/argus-bounty/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

Argus is a command-line framework for **authorized** security testing and bug bounty work: it performs scoped reconnaissance, feeds the discovered inventory to an LLM tool-calling agent (or a deterministic checker), and records evidence-backed findings in a local SQLite database.

Every network-touching action — DNS lookups, probes, crawls, content discovery, raw HTTP requests — is forced through a single safety guard that checks your scope file, active-testing gate, forbidden categories/methods, private-IP protection, rate limits, request budget and kill switch before a packet leaves your machine.

**Scope of this project:** recon → asset discovery → vulnerability probing → finding validation/evidence capture. Triage workflows and report generation are deliberately *not* included; findings are stored with concrete evidence and printed in the CLI summary, ready for you to triage and report through your normal process.

---

## ⚠️ Authorization and legal notice

Argus is a testing tool. Using it against systems you do not own or have explicit written permission to test is illegal in many jurisdictions and violates bug bounty program rules.

- Only test targets permitted by the program's policy and your engagement agreement.
- Keep `authorized_by` in `scope.yaml` set to the person/entity attesting authorization.
- Start with passive/recon mode, enable `--active` only when the program allows it, and respect program-specific rules (rate limits, forbidden techniques, out-of-scope assets).
- The built-in guards reduce the risk of mistakes, but they are not a substitute for reading the program's scope. You are responsible for your actions.

---

## Features

- **Scope enforcement on every action.** In-scope/out-of-scope rules with exact hosts, wildcards, scheme/port/path restrictions, IP addresses and CIDR ranges. Out-of-scope rules always win. Redirects are re-checked hop by hop and blocked if they leave scope.
- **Defense in depth.** Active-testing gate (content discovery, non-safe HTTP methods, wordlist brute force), forbidden action categories and HTTP methods, private/loopback IP protection (anti-SSRF), per-request host authorization, argument validation.
- **Rate limiting and budgets.** Token bucket per second, concurrency limit, total request budget, and agent step / tool-call budgets.
- **Kill switch.** Create `<data-dir>/STOP` at any time to halt all tool activity and the agent loop.
- **Full audit trail.** Every authorization decision (allowed/denied), tool invocation and HTTP request is stored in SQLite and inspectable with `argus runs show`.
- **Provider-agnostic LLM layer.** OpenAI-compatible endpoints (OpenAI, Ollama, vLLM, LM Studio, LiteLLM, …) and Anthropic, with deterministic fallback (`--no-llm` or automatic fallback on LLM failure).
- **15 built-in tools.** DNS, CT subdomain enumeration, TLS inspection, HTTP probe, crawler with JS endpoint extraction, security header/cookie/CORS audit, exposure/content discovery, deterministic open-redirect and basic cross-profile IDOR checks, wrapped `nuclei` scanning (when installed), raw scoped HTTP request, finding recording, inventory/scope introspection.
- **Named auth profiles.** Declare `user`, `admin`, ... header/cookie sessions in `scope.yaml`, select one per run with `--auth-profile`, and use two profiles for IDOR replay; secrets are redacted from snapshots, audit events and finding evidence.
- **Evidence-backed findings.** Findings require non-empty evidence, targets are validated against scope, duplicates are deduplicated, and CORS reflection + exposed-file findings are recorded automatically with request/response evidence.
- **Local-lab friendly.** `argus init --lab` produces a ready scope for OWASP Juice Shop at `http://localhost:3000`.

---

## Installation

Requires Python 3.11+ (developed and tested on Python 3.14).

```bash
# with uv (recommended)
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"

# or with pip inside a virtualenv
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

This installs the `argus` command into `.venv/bin/argus`.

Runtime dependencies: `httpx`, `dnspython`, `pyyaml`, `typer`, `rich`, `click`. Dev dependency: `pytest`.

---

## Quickstart: local lab (OWASP Juice Shop)

```bash
# 1. Create scope.yaml (localhost:3000), argus.yaml and .env.example
argus init --lab

# 2. Start a lab you own, e.g.:
docker run --rm -p 3000:3000 bkimminich/juice-shop

# 3. Sanity-check that the target is in scope
argus scope check http://localhost:3000/ --scope scope.yaml

# 4. Passive recon + header/CORS audit (no LLM needed)
argus run --scope scope.yaml --mode recon --no-llm --yes

# 5. Full run:
#    - with an LLM configured in argus.yaml / environment, the agent takes over after recon
#    - with --no-llm, deterministic checks run (content discovery when active testing is on)
argus run --scope scope.yaml --mode full --no-llm --yes

# 6. Inspect what happened
argus runs list
argus runs show <run-id>
```

The lab template enables active testing (`active_testing: true`) and sets `block_private_ips: false` because localhost resolves to loopback. Do not copy those settings to a real bug bounty program scope.

---

## Quickstart: bug bounty program

```bash
argus init                       # writes scope.yaml, argus.yaml, .env.example
$EDITOR scope.yaml               # put the program's real in_scope / out_of_scope rules
$EDITOR argus.yaml               # optional: provider/model (or use env vars)

# Verify targets before running anything
argus scope check https://api.example.com/ --scope scope.yaml
argus scope check https://status.example.com/ --scope scope.yaml   # should be denied

# 1. Passive reconnaissance only
argus run --scope scope.yaml --mode recon

# 2. Full assessment — only add --active if the program permits active testing
export OPENAI_API_KEY=sk-...     # or ANTHROPIC_API_KEY, or configure Ollama
argus run --scope scope.yaml --mode full --active

# 3. Deterministic mode if you do not want to use an LLM
argus run --scope scope.yaml --mode full --active --no-llm --yes

# 4. Target specific hosts/URLs (must be in scope)
argus run --scope scope.yaml --mode full --target api.example.com --target https://app.example.com/
```

For automation/CI-style use, `--json` emits a machine-readable summary and `--yes` skips the interactive authorization confirmation (non-interactive runs **without** `--yes` are refused).

---

## How it works

```
scope.yaml + argus.yaml
        │
        ▼
  ┌──────────────────────────────────────────────────────────────────┐
  │ argus run                                                     │
  │                                                                │
  │  1. Load & validate scope + config                             │
  │  2. Resolve targets (from scope entries or --target)           │
  │  3. Authorization confirmation (interactive or --yes)          │
  │  4. Recon stage                                                │
  │       DNS → CT/wordlist subdomains → HTTP probe → crawl        │
  │       → security headers / CORS audit                          │
  │  5. Hunt stage                                                 │
  │       LLM agent loop  ──or──  deterministic checks             │
  │  6. Persist summary, findings, assets, events in SQLite        │
  └──────────────────────────────────────────────────────────────────┘
        │
        ▼
  ScopedHttpClient ──► GuardContext ──► ScopePolicy
  (every request)     kill switch, gates,  URL/host matching,
                      private-IP guard,   out-of-scope precedence
                      rate limit, budget
```

### Run modes

| Mode | Recon stage | Hunt stage |
|---|---|---|
| `recon` | DNS lookup, CT subdomain enumeration (optional wordlist brute force with `--brute`), HTTP probing, crawling, security header/CORS audit | — |
| `hunt` | Lightweight probe of the targets only (no DNS/CT/crawl/header audit) | Agent (LLM) or deterministic exposure checks |
| `full` (default) | Full recon | Agent (LLM) or deterministic exposure checks |

### Deterministic vs. agent stage

- **Agent mode** is used when an LLM provider is configured and `--no-llm` is not passed. The agent receives the scope rules and the recon inventory, then calls tools in a loop until it replies with a final summary or hits a limit (`agent.max_steps`, `agent.max_tool_calls`, request budget, kill switch). Tool failures and denials are returned to the model as structured JSON (`ok`, `denied`, `error_type`, `error`) so it can adapt instead of crashing the run.
- **Deterministic mode** is used with `--no-llm`, when no provider is configured, or as an automatic fallback if the LLM client fails or errors during the run (`hunt.mode == "deterministic"`, with `hunt.llm_error` recorded when applicable). In deterministic mode, recon still runs the passive header/CORS audit; the hunt stage runs `check_exposed_files` on live URLs **only if active testing is enabled**. It does not attempt IDOR/open-redirect/injection validation — configure an LLM for that.
- If the LLM is configured but no API key can be found, `argus run` exits with a config error; use `--no-llm` to run deterministically.

### Limits that keep runs bounded

`recon.max_hosts`, `recon.max_probe_urls`, `recon.crawl_max_pages`, `recon.crawl_max_depth`, `recon.active_max_urls` cap the recon/hunt volume; `rate_limit.max_requests` caps total HTTP requests for the run; `agent.max_steps` and `agent.max_tool_calls` cap the agent loop. All are configurable in `argus.yaml`.

---

## Safety model

Every network-touching tool must go through `GuardContext` (directly or via `ScopedHttpClient`). The checks run in this order:

1. **Kill switch** — if `<data-dir>/STOP` exists, everything is denied (`KillSwitchError`) and the agent loop stops before its next step.
2. **Forbidden category** — the action's category (e.g. `dos`, `bruteforce`, `social_engineering`) is checked against the scope's `forbidden` list.
3. **Forbidden HTTP method** — checked against `forbidden_methods` (default: `DELETE`, `CONNECT`, `TRACE`).
4. **Non-safe HTTP method requires active testing** — only `GET`, `HEAD`, `OPTIONS` are allowed while active testing is disabled.
5. **Active category requires active testing** — categories `content_discovery`, `bruteforce`, `http_active` (and tools registered with `active=True`) require `active_testing: true` or `--active`.
6. **URL structure** — only `http`/`https`; control characters and backslashes are rejected.
7. **Scope match** — `out_of_scope` rules are evaluated first and always win; then `in_scope` rules. Host-level actions (DNS, TLS, subdomain discovery) are authorized separately with `authorize_host`; the apex of a `*.example.com` wildcard is permitted only as a *discovery root* for enumeration, never as an HTTP target.
8. **Private-IP guard** — if `block_private_ips` is true (default), hostnames resolving to private, loopback, link-local, reserved, multicast or unspecified addresses are denied unless every private resolved address is covered by an explicit in-scope IP/CIDR rule. IP literals must match an explicit IP/CIDR rule to be in scope at all. DNS failures fail open lexically (the request is still scope-checked) so a flaky resolver does not break passive testing of public hosts.

On top of the per-action checks:

- **Redirects are never followed blindly.** `ScopedHttpClient` follows redirects manually and re-authorizes each hop. A redirect that leaves scope is recorded (`blocked_redirect`, `block_reason`, `block_kind`) and not followed.
- **Rate limiting and budget.** A token bucket (`requests_per_second`) plus semaphore (`concurrency`) gate every HTTP request; once `max_requests` is used, `BudgetExceededError` stops further requests and the pipeline/agent loop ends that phase.
- **Argument validation.** Tool arguments are validated against declared schemas before the handler runs; `http_request` does not even accept forbidden methods such as `DELETE` at the schema level.
- **Audit trail.** Every allow/deny decision (`events` with `kind='auth'`), tool execution (`kind='tool'`) and HTTP request (`requests`) is persisted. Denials are counted by kind in the run summary (`guard.denials`).
- **Explicit confirmation.** `argus run` prints the engagement scope and asks for confirmation unless `--yes` is passed. If stdin is not a TTY and `--yes` is absent, the run is refused with exit code 2. A missing or placeholder `authorized_by` (`CHANGE-ME`) triggers a warning.
- **Kill switch.** Create `<data-dir>/STOP` from another terminal during a run (`touch .argus/STOP`) to halt all tool activity and the agent loop at the next check. While the file exists, `argus run` refuses to start. Remove the file to resume.

### Scope matching semantics

| Entry form | Matches | Notes |
|---|---|---|
| `example.com` | exact host `example.com` | any scheme/port/path |
| `*.example.com` | any subdomain (`a.example.com`, `a.b.example.com`) | apex `example.com` is **not** included; as a discovery root it can still be used for CT/DNS enumeration |
| `example.com:8443` | exact host on port 8443 | non-default port required |
| `https://app.example.com` | exact host over HTTPS only | scheme restriction |
| `http://localhost:3000` | scheme + host + port | typical local lab rule |
| `example.com/admin` | `example.com` with path prefix `/admin` and everything below it | does not match `/administrator` or `/public/admin` |
| `example.com/admin/*` | `example.com` with raw path prefix `/admin/` and everything below it | does not match `/admin` (no trailing slash) |
| `10.0.0.0/8` | any IPv4/IPv6 address in the CIDR | bare IP/CIDR rules are not auto-enumerated as targets |
| `192.168.1.10` | single IP address | any scheme/port/path |

Normalization details:

- Hostnames are lowercased, trailing dots stripped, and internationalized names converted to punycode on both the scope entries and the request URLs.
- Paths are percent-decoded repeatedly (defeating single/double-encoded traversal), duplicate slashes collapsed, and `.`/`..` segments resolved **before** matching, so `/admin/../public` cannot escape an `/admin` rule. A trailing slash is preserved so `/admin` and `/admin/` remain distinct for glob rules.
- Wildcards are only accepted as a leading `*.` on a hostname; entries containing paths, ports, userinfo, query strings or fragments with wildcards are rejected.
- Scope files are validated strictly: unknown keys (for example a typo like `out_of_scpoe`) raise a scope error rather than being silently ignored. Unknown keys in `argus.yaml` are also rejected.

Run `argus scope check <url>` to see the decision, reason, and matching rule without sending any traffic. It uses the same scope matcher and private-IP guard as real requests (as a hypothetical GET, without requiring active testing). Exit codes: `0` allowed, `1` denied, `2` scope file error.

---

## Scope file reference

Created by `argus init` (or `argus init --lab`). This file is the single source of truth for what may be tested.

```yaml
program: "Example Program"     # display name (default: "Unnamed program")
platform: "HackerOne"          # informational
engagement: ""                 # program URL / engagement reference (informational)
authorized_by: "CHANGE-ME"     # who attests authorization; placeholder triggers a warning

rate_limit:
  requests_per_second: 5       # token bucket refill rate (alias: max_requests_per_second)
  concurrency: 4               # max concurrent HTTP requests
  max_requests: 2000           # total HTTP request budget for the run

block_private_ips: true        # deny hostnames resolving to private/loopback IPs unless
                               # covered by an in-scope IP/CIDR rule (set false only for labs)

active_testing: false          # allow content discovery, wordlist brute force, non-safe methods
                               # (also enabled per-run by --active)

forbidden_methods:             # always refused; if omitted defaults to the list below
  - DELETE
  - CONNECT
  - TRACE

forbidden:                     # action categories that are always refused
  - dos                        #   matching categories: content_discovery, bruteforce,
  - bruteforce                 #   http_active, and any tool category such as dns, ct,
  - social_engineering         #   tls, http_probe, crawl, header_audit, finding, local
  - data_destruction

in_scope:                      # REQUIRED, non-empty
  - "*.example.com"
  - "example.com"

out_of_scope: []               # evaluated first; always wins over in_scope

auth:                          # optional named session profiles (default: unauthenticated)
  profiles:
    user:
      description: "Low-privilege user session"
      headers:
        Authorization: "Bearer REPLACE_ME"
      cookies:
        session: "REPLACE_ME"
    admin:
      cookies:
        session: "REPLACE_ME_ADMIN"
```

Defaults when omitted: `program="Unnamed program"`, `rate_limit={5 req/s, concurrency 4, max_requests 2000}`, `block_private_ips=true`, `active_testing=false`, `forbidden=[]`, `forbidden_methods=[DELETE, CONNECT, TRACE]`, `out_of_scope=[]`, `auth={}`.

Auth profiles accept `headers` and/or `cookies` (a mapping or a `name=value; ...` string) plus an optional `description`. The flat shorthand `auth: {user: {...}}` is also accepted. Select a profile with `argus run --auth-profile user`; profile secrets are never printed in config snapshots/audit events and are redacted from IDOR evidence.

Common examples of scope entries:

```yaml
in_scope:
  - "*.example.com"                  # all subdomains (apex excluded as an HTTP target)
  - "example.com"                    # include the apex explicitly
  - "https://api.partner.test/v2/*"  # scheme + host + path prefix
  - "http://localhost:3000"          # local lab
  - "10.10.0.0/16"                   # internal lab range
out_of_scope:
  - "status.example.com"
  - "*.internal.example.com"
  - "example.com/legacy"             # path prefix exclusion
```

Note: subdomain enumeration (`subdomain_enum`) uses crt.sh certificate transparency logs as a passive third-party source, which sends the domain name to crt.sh. Disable it with `recon.use_ct: false` (or `use_ct: false` on the tool call) if that is not acceptable for the engagement.

---

## Configuration reference (`argus.yaml`)

`argus run` loads `argus.yaml` from the current directory if present, or the file passed with `--config`. An explicit `--config` path that does not exist is an error. Unknown sections/keys are rejected.

```yaml
llm:
  provider: auto        # auto | none | google | openai | anthropic | ollama | groq | deepseek
  model: ""             # defaults per provider (see below)
  base_url: ""          # defaults per provider
  api_key: ""           # prefer env vars; config snapshot stores "***"
  allow_paid_providers: false  # route() refuses openai/anthropic unless true
  # Optional per-provider overrides (also read from GEMINI_* / GROQ_* / DEEPSEEK_* env vars):
  google_api_key: ""    # alias: gemini_api_key
  google_model: "gemini-2.5-flash"
  google_base_url: "https://generativelanguage.googleapis.com"
  groq_api_key: ""
  groq_model: "llama-3.3-70b-versatile"
  groq_base_url: "https://api.groq.com/openai/v1"
  deepseek_api_key: ""
  deepseek_model: "deepseek-chat"
  deepseek_base_url: "https://api.deepseek.com/v1"
  temperature: 0.2
  max_tokens: 2048
  timeout: 120

agent:
  max_steps: 25           # max LLM round-trips
  max_tool_calls: 60      # max tool executions across the run
  result_max_chars: 6000  # tool results returned to the model are truncated to this

http:
  timeout: 10
  user_agent: "Argus/0.1 (authorized security testing)"
  verify_tls: true
  max_body_bytes: 1000000
  max_body_chars: 60000
  max_redirects: 5

recon:
  use_ct: true              # query crt.sh for subdomains
  subdomain_bruteforce: false  # built-in DNS wordlist (also needs active testing; --brute)
  crawl_max_pages: 10
  crawl_max_depth: 2
  max_hosts: 40             # candidate hosts probed during recon
  max_probe_urls: 20        # total probe attempts during recon
  active_max_urls: 10       # live URLs checked by deterministic hunt

data_dir: ".argus"          # SQLite DB + kill switch live here
```

### Environment variables

| Variable | Effect |
|---|---|
| `ARGUS_LLM_PROVIDER` | Overrides `llm.provider` |
| `ARGUS_LLM_MODEL` | Overrides `llm.model` |
| `ARGUS_LLM_BASE_URL` | Overrides `llm.base_url` |
| `ARGUS_LLM_API_KEY` | Overrides `llm.api_key` (preferred over file) |
| `ARGUS_LLM_ALLOW_PAID_PROVIDERS` | Overrides `llm.allow_paid_providers` (`true`/`false`) |
| `OPENAI_API_KEY` | Used for OpenAI provider and for `auto` inference |
| `ANTHROPIC_API_KEY` | Used for Anthropic provider and for `auto` inference |
| `GOOGLE_API_KEY` / `GEMINI_API_KEY` | Google AI Studio key for Gemini / `auto` inference |
| `GEMINI_MODEL`, `GEMINI_BASE_URL` (aliases `GOOGLE_MODEL`, `GOOGLE_BASE_URL`) | Google provider model/base URL |
| `GROQ_API_KEY`, `GROQ_MODEL`, `GROQ_BASE_URL` | Groq bulk-parsing provider |
| `DEEPSEEK_API_KEY`, `DEEPSEEK_MODEL`, `DEEPSEEK_BASE_URL` | DeepSeek bulk-parsing provider |
| `OPENAI_BASE_URL` | Default base URL when provider is `openai` |
| `OLLAMA_HOST` | Default base URL when provider is `ollama` (normalized to `.../v1`) |
| `ARGUS_DATA_DIR` | Overrides `data_dir` (and the default for `runs --data-dir`) |

Precedence: CLI flags (`--provider`, `--model`, `--base-url`, `--data-dir`, `--no-llm`) > environment variables > `argus.yaml` > defaults.

### LLM providers

| Provider | Default model | Default base URL | Key |
|---|---|---|---|
| `google` | `gemini-2.5-flash` | `https://generativelanguage.googleapis.com` | `GOOGLE_API_KEY` or `GEMINI_API_KEY` (required) |
| `openai` | `gpt-4o-mini` | `https://api.openai.com/v1` | `ARGUS_LLM_API_KEY` or `OPENAI_API_KEY` (required; paid) |
| `anthropic` | `claude-sonnet-5` | `https://api.anthropic.com` | `ARGUS_LLM_API_KEY` or `ANTHROPIC_API_KEY` (required; paid) |
| `groq` | `llama-3.3-70b-versatile` | `https://api.groq.com/openai/v1` | `GROQ_API_KEY` (required) |
| `deepseek` | `deepseek-chat` | `https://api.deepseek.com/v1` | `DEEPSEEK_API_KEY` (required) |
| `ollama` | `qwen2.5:7b` | `http://localhost:11434/v1` | dummy (`ollama`), not required |
| `openai` + custom `base_url` | any | e.g. vLLM / LM Studio / LiteLLM / OpenRouter | whatever the endpoint expects |
| `none` | — | — | disables the agent (deterministic mode) |
| `auto` (default when unset) | inferred | inferred | `GOOGLE_API_KEY`/`GEMINI_API_KEY` → `google`; else `OPENAI_API_KEY` → `openai`; else `ANTHROPIC_API_KEY` → `anthropic`; else `GROQ_API_KEY` → `groq`; else `DEEPSEEK_API_KEY` → `deepseek`; else `none` |

Notes:

- The generated `argus.yaml` template uses `provider: auto` so setting a provider key is enough to enable the agent. Explicitly writing `provider: none` disables inference.
- **Multi-model routing.** `route("orchestrate")` (used by the main agent loop) selects Google Gemini; `route("bulk")` selects Groq when `GROQ_API_KEY` is set, else DeepSeek when `DEEPSEEK_API_KEY` is set, else local Ollama; `route("local_only")` always selects Ollama.
- **Paid-provider guardrail.** `route()` refuses `openai`/`anthropic` with a config error unless `llm.allow_paid_providers: true` (or `--allow-paid-providers` / `ARGUS_LLM_ALLOW_PAID_PROVIDERS=true`). Explicit `argus run --provider ...` selections keep the direct client path.
- Provider clients retry transient failures (HTTP 408/409/429/5xx and transport errors) twice with backoff, translate the neutral tool-calling message format to OpenAI chat-completions, Anthropic Messages or Gemini `generateContent` function calling, and parse tool calls including invalid-JSON arguments (surfaced back to the model as `invalid_arguments`).
- If the agent hits an LLM error mid-run, the run falls back to the deterministic hunt and records `llm_error` in the summary.
- Use `--base-url` with `--provider openai` to point at any OpenAI-compatible gateway. For example, local Ollama: `argus run --provider ollama --model qwen2.5:7b`.

---

## CLI reference

```
argus init [--dir/-d PATH] [--lab] [--force]
argus scope check URL [--scope/-s scope.yaml] [--json]
argus tools [--json]
argus run [OPTIONS]
argus runs list [--limit/-n 20] [--data-dir DIR] [--json]
argus runs show RUN_ID [--data-dir DIR] [--json]
argus findings export (--run-id ID | --all-runs) --format sarif|json --out PATH [--data-dir DIR]
argus --version
```

### `argus init`

Writes `scope.yaml`, `argus.yaml` and `.env.example` to the target directory. Existing files are skipped unless `--force` is passed. `--lab` uses a pre-configured local-lab scope (`http://localhost:3000`, `http://127.0.0.1:3000`, active testing enabled, private IPs allowed).

### `argus run`

| Option | Description |
|---|---|
| `--scope`, `-s PATH` | Scope file (default `scope.yaml`) |
| `--config`, `-c PATH` | Config file (default `argus.yaml` if present) |
| `--mode`, `-m recon\|hunt\|full` | Run mode (default `full`) |
| `--target`, `-t HOST_OR_URL` | Restrict to specific targets (repeatable); each must be in scope |
| `--active` | Enable active testing, overriding `active_testing: false` in the scope |
| `--brute` | Enable the built-in subdomain wordlist (needs `--active`; blocked if `bruteforce` is forbidden) |
| `--no-llm` | Skip the LLM agent; run deterministic checks only |
| `--provider`, `--model`, `--base-url` | LLM overrides: `google`, `openai`, `anthropic`, `ollama`, `groq`, `deepseek`, `none` |
| `--allow-paid-providers` | Explicitly allow paid `openai`/`anthropic` via `route()` (default: false) |
| `--auth-profile NAME` | Named auth profile from `scope.yaml` (default: unauthenticated) |
| `--max-steps N`, `--max-tool-calls N` | Override agent budgets |
| `--data-dir DIR` | State directory (default `.argus` or config `data_dir`) |
| `--yes`, `-y` | Skip the interactive authorization confirmation |
| `--json` | Emit the full machine-readable run summary |

Exit codes: `0` success, `1` run failure / aborted confirmation / missing run, `2` invalid mode, scope error, config error, out-of-scope explicit target, unknown `--auth-profile`, missing `--yes` in non-interactive mode, or engaged kill switch before start, `130` interrupted with Ctrl-C.

The `--json` summary includes: `run_id`, `program`, `scope_file`, `mode`, `active_testing`, `auth_profile`, `llm`, `targets`, `inventory`, `hunt`, `guard` (requests used/remaining/max, denials by kind, tool authorizations), `assets` (counts by kind), `findings`, `requests_recorded`, `notes`.

### `argus runs list` / `argus runs show`

`list` prints recent runs with status, mode, program, start time, finding count and request count. `show <run-id>` prints the agent summary (if any), findings with evidence, assets, notable audit events (denied / error / invalid arguments) and total event count. Both support `--json` for full data.

### `argus findings export`

```bash
argus findings export --run-id RUN_ID --format sarif --out findings.sarif
argus findings export --all-runs --format json --out findings.json
```

Choose exactly one of `--run-id` and `--all-runs`. The all-runs export includes every occurrence. Occurrences with the same `(target, category, title)` all use the first recorded finding's ID and retain their individual run IDs. JSON preserves the full stored evidence. SARIF 2.1.0 uses the category as the rule ID, the target as the physical location, and the title and a short evidence excerpt as the result message. SARIF includes the finding and run IDs in the result properties. Severity maps to `note` for info and low, `warning` for medium, and `error` for high and critical.

The command reads SQLite without changing saved runs or findings. It uses `--data-dir`, `ARGUS_DATA_DIR`, `data_dir` in `argus.yaml`, or `.argus`, in that order. If the output file exists, the command asks whether to replace it, choose another path, or stop. If the parent directory is missing, the command asks before creating it. A declined prompt, closed input, unknown run, missing database, or unwritable destination exits with status `1`.

---

## Tools

Run `argus tools` to see the registry (or `argus tools --json`). Every tool call is authorized by the guard; denied calls are returned to the agent as structured errors and skipped.

| Tool | Category | Active gate | Description | Auto-records |
|---|---|---|---|---|
| `dns_lookup` | `dns` | no | Resolve `A, AAAA, CNAME, MX, TXT, NS, SOA, CAA` via the system resolver for an in-scope host | `host` asset |
| `subdomain_enum` | `ct` | wordlist only | Enumerate subdomains via crt.sh (passive) and/or a curated DNS wordlist with wildcard detection (active; blocked if `bruteforce` is forbidden). Results are filtered to scope | `subdomain` assets |
| `tls_info` | `tls` | no | Inspect TLS certificate (subject, SANs, issuer, validity) and negotiated TLS version | `tls` asset |
| `http_probe` | `http_probe` | no | GET an in-scope URL; returns status, headers, title, detected technologies, redirect chain, body snippet. Out-of-scope redirects are blocked | `url` + `tech` assets |
| `crawl_links` | `crawl` | no | BFS crawl within the same host (bounded by `max_pages`/`max_depth`); extracts links, external link samples, scripts, forms and endpoint candidates from HTML and inline JavaScript. Out-of-scope links are never fetched | `url` + `endpoint` assets |
| `check_security_headers` | `header_audit` | no | Checks missing security headers (CSP, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, HSTS on HTTPS, X-Frame-Options), cookie flags (HttpOnly, Secure on HTTPS, SameSite), version-leaking headers, and sends a single GET with a unique `Origin` to probe CORS reflection | CORS findings (high when origin reflected + credentials, low when reflected without credentials; `*` is informational only) |
| `check_exposed_files` | `content_discovery` | **yes** | Probes 24 sensitive paths (`.git/HEAD`, `.git/config`, `.env*`, `.aws/credentials`, `.svn`, `.hg`, `.DS_Store`, backup archives, SQL dumps, `config.php.bak`, `phpinfo.php`, `server-status`, Spring Actuator, Swagger/OpenAPI) with regex/magic-byte signature matching and SPA-fallback detection via a random-path baseline | `exposure` assets + findings (except Swagger/OpenAPI specs, which are recorded as assets only) |
| `check_open_redirect` | `http_probe` | no | Probes `redirect`, `url`, `next`, `return`, `continue`, `dest` (or custom params) with an external marker URL and inspects the raw `Location`; out-of-scope redirects are blocked and never followed | `open_redirect` findings |
| `check_idor_basic` | `http_probe` | no | Replays a numeric/UUID object URL under two named auth profiles; flags when the second profile gets HTTP 200 with a similar body shape; skips when fewer than two profiles exist | `idor` finding with both redacted responses as evidence |
| `nuclei_scan` | `http_active` | **yes** | Runs local `nuclei -jsonl -severity medium,high,critical` against URLs authorized in this run, with the run's rate limit and HTTP timeout; parses JSONL and records findings. Fails gracefully (`ok: false`, `"nuclei not found on PATH"`) when the binary is absent | Findings via `record_finding` |
| `http_request` | `http_probe` / `http_active` | non-GET methods | Send a single scoped request (`GET`, `HEAD`, `OPTIONS`, `POST`, `PUT`, `PATCH`; `DELETE`/`CONNECT`/`TRACE` rejected) with headers/params/JSON/form/raw body; redirects followed with per-hop scope checks | `url` asset |
| `record_finding` | `finding` | no | Record an evidence-backed finding. Validates enums, requires non-empty evidence, checks that the target is in scope, and deduplicates identical findings | `finding` |
| `list_assets` | `local` | no | List assets discovered in the current run (optional `kind` filter) | — |
| `list_findings` | `local` | no | List findings recorded so far in the run | — |
| `get_scope` | `local` | no | Return the active scope policy, forbidden categories/methods, and remaining request budget | — |

Tool handlers never raise to the agent: failures come back as `{"ok": false, "denied": <bool>, "error_type": "<ExceptionName or invalid_arguments/unknown_tool>", "error": "..."}`. Budget exhaustion and kill switch propagate as authorization errors so the agent loop and pipeline stop rather than retrying.

---

## Findings

Findings live in SQLite and are shown in `argus run` output and `argus runs show`.

**Fields:** `title`, `category` (`exposure`, `misconfig`, `cors`, `xss`, `sqli`, `ssrf`, `idor`, `open_redirect`, `auth`, `authz`, `csrf`, `info_leak`, `subdomain_takeover`, `other`), `severity` (`info`, `low`, `medium`, `high`, `critical`), `confidence` (`low`, `medium`, `high`), `target` (must be in scope), `evidence` (required, concrete request/response evidence), optional `reproduction` and `source_tool`. New findings start with status `suspected`.

**Deduplication:** findings are unique per `(run_id, target, category, title)`; recording an identical finding returns the existing ID with `duplicate: true`.

**Who records findings:**

- `check_exposed_files` records signature-matched exposures with HTTP status, matched signature and a response snippet as evidence.
- `check_security_headers` records CORS reflection issues with the probe Origin, returned ACAO/ACAC headers as evidence.
- `check_open_redirect` records unvalidated external `Location` reflection for each vulnerable parameter.
- `check_idor_basic` records cross-profile object reads with both redacted request/response summaries.
- `nuclei_scan` records parsed nuclei matches (category inferred from template/tags, request/curl snippets redacted).
- The agent records verified issues via `record_finding` (instructed by the system prompt to cite exact tool output and never fabricate findings).
- `record_finding` rejects targets not covered by the scope policy, empty evidence, and invalid severity/confidence/category values.

Findings from different runs are stored separately. `argus findings export --all-runs` links matching occurrences through a shared export ID. Triage workflows, status transitions, report generation, and severity recalculation are outside the project's scope.

---

## Data and state

Everything is stored under `data_dir` (default `.argus/`):

```
.argus/
├── argus.db    # SQLite database (WAL)
└── STOP        # create this file to engage the kill switch
```

SQLite tables:

| Table | Contents |
|---|---|
| `runs` | `id`, `program`, `scope_file`, `mode`, `status` (`running`/`completed`/`failed`/`interrupted`), `config` (JSON snapshot with API key redacted), `summary` (JSON), `started_at`, `finished_at` |
| `assets` | deduplicated per run by `(kind, value)`: hosts, subdomains, URLs, tech, endpoints, exposures, TLS info; with `source` and JSON metadata |
| `findings` | evidence-backed findings with severity/confidence/category/target/source tool/status |
| `events` | audit trail: `auth` (allow/deny decisions with reason), `tool` (execution outcome and duration) |
| `requests` | every HTTP request that was sent: method, URL, status, elapsed ms, bytes |

The project's `.gitignore` already excludes `.argus/` and `.env` when you keep state inside the repository. Do not commit scope files, state databases or `.env` files that contain sensitive program details or credentials.

---

## Extending Argus

### Adding a tool

Register tools in `build_default_registry()` in `src/argus/tools/__init__.py`:

```python
from .base import params_schema, ToolContext
from ..safety import AuthorizationError

def my_check(ctx: ToolContext, args: dict) -> dict:
    url = args["url"]
    # All network access must go through ctx.http (ScopedHttpClient),
    # which authorizes via ctx.guard before sending anything.
    res = ctx.http.get(url, tool="my_check", category="http_probe")
    if not res.ok:
        return {"url": url, "ok": False, "error": res.error}
    return {"url": url, "status": res.status, "server": res.header("server", "")}

registry.add(
    "my_check",
    description="Describe what the tool does. Mention whether it is active.",
    parameters=params_schema(
        {"url": {"type": "string", "description": "In-scope URL"}},
        required=["url"],
    ),
    category="http_probe",   # forbidden-category checks apply to this name
    handler=my_check,
    active=False,            # set True if it must require active testing
)
```

Rules for new tools:

- Never issue network traffic outside `ctx.http` (HTTP), `ctx.guard.authorize_host` (DNS/host-level), or explicit scope checks; always authorize with the guard first, including DNS and TLS operations.
- For non-HTTP host actions, call `ctx.guard.authorize_host(host, tool=..., category=..., active=...)` before touching the host.
- Return JSON-serializable dictionaries; raise `ValueError` for bad input (the registry converts it to `invalid_arguments`).
- Use `ctx.store` with `ctx.run_id` to record assets/findings (dedup handles repeats).
- Do not catch `AuthorizationError` subclasses unless converting them into a scope-skip decision — budget exhaustion and kill switch must propagate.

### Adding an LLM provider

Implement the `LLMClient` protocol in `src/argus/llm.py` (`chat(messages, tools) -> LLMResponse`) using the neutral message format (roles `system`, `user`, `assistant` with `tool_calls`, `tool` with `tool_call_id`), then wire it into `create_client()`. `to_openai_messages` / `to_anthropic_messages` are good templates, and `OpenAICompatibleClient` already covers OpenAI, Ollama and most gateways via `base_url`.

### Adjusting prompts

The system/user prompts live in `src/argus/prompts.py`. The system prompt embeds scope rules, active-testing state, rate limits and hard behavioral rules; the user prompt embeds a truncated JSON recon inventory.

---

## Development and tests

> **Contributing with an AI agent?** Read [`AGENTS.md`](AGENTS.md) first — it
> documents the architecture, invariants, core interfaces, current status and
> the active roadmap so another agent can pick up work safely.

```bash
.venv/bin/python -m pytest          # 155 tests, fully offline
.venv/bin/argus tools               # inspect the tool registry
```

The test suite is offline and deterministic: it uses local loopback HTTP servers, `httpx.MockTransport` for LLM endpoints, monkeypatched DNS resolvers/CT lookups and fake clocks for rate limiting. No live internet or LLM API keys are required.

| File | Coverage |
|---|---|
| `tests/test_scope.py` | Scope entry parsing, exact/wildcard/port/scheme/path matching, traversal and double-encoding defenses, IDN normalization, IP/CIDR, out-of-scope precedence, invalid entries, base targets, discovery roots |
| `tests/test_safety.py` | Rate limiter token bucket + concurrency, forbidden categories/methods, active gate, private-IP guard with fake resolvers, kill switch, audit events, malformed URLs |
| `tests/test_http.py` | Scoped HTTP client against a local server: GET/HEAD/OPTIONS, redirect following and out-of-scope redirect blocking, path-restricted scope, method gating, budget enforcement, body truncation, transport errors, `MockTransport` |
| `tests/test_storage.py` | SQLite roundtrips/dedupe, config loading, env/CLI precedence, provider inference, strict error handling |
| `tests/test_tools.py` | Tool registry, `http_probe`, crawler extraction/scope limits, header/cookie/CORS audit, exposed-file signatures + SPA fallback + active gate, `http_request`, `record_finding` validation/dedupe, DNS, subdomain enum filtering, TLS scope denial |
| `tests/test_agent.py` | Agent loop, tool results, denied out-of-scope calls, step/tool-call budgets, kill switch (before and mid-run), invalid arguments, LLM error handling, OpenAI/Anthropic payload translation, retries |
| `tests/test_cli.py` | Subprocess CLI tests: `init --lab`, `scope check`, `tools`, `--version`, end-to-end recon/hunt/full runs with deterministic mode, fake OpenAI-compatible server for agent mode, LLM error fallback, confirmation/validation/kill switch errors, `runs list/show`, and `findings export` |

---

## Project layout

```
src/argus/
├── cli.py        # Typer CLI: init, scope check, tools, run, runs list/show, findings export
├── config.py     # argus.yaml + env loading, validation, provider inference
├── scope.py      # scope parsing/matching engine (core of the safety model)
├── safety.py     # GuardContext, rate limiter, kill switch, policy errors
├── http.py       # ScopedHttpClient with per-hop redirect authorization
├── models.py     # shared dataclasses
├── storage.py    # SQLite store (runs, assets, findings, events, requests)
├── llm.py        # OpenAI-compatible + Anthropic clients, message translation, retries
├── prompts.py    # agent system/user prompts
├── agent.py      # tool-calling agent loop with budgets and kill switch
├── pipeline.py   # deterministic recon, quick probe, deterministic hunt
├── templates.py  # init templates (lab scope, program scope, config, env example)
└── tools/
    ├── base.py     # ToolContext, ToolRegistry, schema validation
    ├── recon.py    # dns_lookup, subdomain_enum, tls_info
    ├── web.py      # http_probe, crawl_links, check_security_headers, check_exposed_files
    ├── actions.py  # http_request, record_finding, list_assets, list_findings, get_scope
    └── __init__.py # build_default_registry()
tests/            # offline pytest suite
```

---

## Limitations and roadmap

Known limitations of this version:

- **No triage or reporting** — by design. Findings are validated and stored with evidence only.
- **No headless browser / JavaScript execution.** Crawling parses HTML and inline JS statically; SPAs that render entirely client-side will not be fully explored.
- **Limited exploitation checks.** Beyond headers/cookies/CORS, exposed files, deterministic open-redirect/IDOR replay and optional `nuclei_scan`, vulnerability validation relies on the LLM driving `http_request` with a few targeted requests. There are no built-in SQLi/XSS/SSRF scanners.
- **Static auth profiles only.** Named header/cookie profiles cover authenticated testing and cross-profile IDOR replay, but there is no automated login flow, token refresh or cookie jar persistence.
- **Deterministic mode is conservative.** Without an LLM it only performs header/CORS audits (in recon) and exposure checks (when active), not broader validation. `nuclei_scan` is available to the agent when the local binary is installed.
- **DNS/CT/private-IP nuances.** Private-IP protection resolves the hostname at check time (DNS rebinding between check and connect is not fully mitigated), and unresolvable hosts are allowed lexically so a broken resolver does not block passive testing. CT enumeration queries crt.sh directly and is not covered by the target rate limiter.
- **In-memory rate limiter.** Request budget/rate state resets per run; there is no cross-run quota tracking.

Natural next steps (not implemented):

- More deterministic probes (open-redirect parameter checks, HTTP method/OPTIONS audit, cookie/CORS variations, TLS/certificate hygiene checks).
- Authenticated session support (header profiles / cookie jars per scope).
- Optional headless browser for SPA crawling.
- A web UI or dashboard on top of the SQLite store.

---

## Contributing and security

Contributions are welcome — see [CONTRIBUTING.md](CONTRIBUTING.md) for development setup and guidelines. To report a vulnerability in Argus itself (for example a scope-check or private-IP guard bypass), follow [SECURITY.md](SECURITY.md) instead of opening a public issue.

## License

Argus is released under the [MIT License](LICENSE).
