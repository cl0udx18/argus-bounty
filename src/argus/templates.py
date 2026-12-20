"""Templates used by `argus init`."""

SCOPE_TEMPLATE = """\
# Argus scope file — the single source of truth for what you are allowed to test.
# Every network-touching action is checked against this file before it runs.
# Docs: see README.md ("Scope file reference").

program: "Example Program"
platform: "HackerOne"          # informational
engagement: ""                 # program URL / engagement reference
authorized_by: "CHANGE-ME"     # who attests they are authorized to test

rate_limit:
  requests_per_second: 5
  concurrency: 4
  max_requests: 2000

# If true, hostnames that resolve to private/loopback IPs are denied unless an
# in-scope IP/CIDR rule explicitly covers them. Set to false ONLY for local labs.
block_private_ips: true

# Active testing (content discovery, wordlist brute force, non-GET HTTP methods)
# is blocked unless this is true or you pass --active.
active_testing: false

# HTTP methods that are always refused.
forbidden_methods:
  - DELETE
  - CONNECT
  - TRACE

# Action categories the agent is never allowed to perform.
forbidden:
  - dos
  - bruteforce
  - social_engineering
  - data_destruction

# Supported entry forms:
#   example.com                     exact host
#   *.example.com                   any subdomain (apex NOT included)
#   example.com:8443                exact host + port
#   example.com/admin               host + path prefix (/admin and below)
#   example.com/admin/*             host + raw path prefix (/admin/ and below)
#   https://api.example.com/v2/*    scheme + host + path prefix
#   10.0.0.0/8  /  192.168.1.10     CIDR / single IP
in_scope:
  - "*.example.com"
  - "example.com"

# Anything matching these rules is denied even if it also matches in_scope.
out_of_scope:
  - "status.example.com"
  - "*.internal.example.com"
"""

SCOPE_LAB_TEMPLATE = """\
# Argus scope file for a LOCAL LAB (e.g. OWASP Juice Shop at http://localhost:3000).
# Only list systems you own or are explicitly authorized to test.

program: "Local Lab"
platform: "local"
engagement: ""
authorized_by: "local-lab"

rate_limit:
  requests_per_second: 10
  concurrency: 4
  max_requests: 3000

# Local labs resolve to loopback/private addresses, so allow them explicitly.
block_private_ips: false

# Labs are meant for active testing.
active_testing: true

forbidden_methods:
  - DELETE
  - CONNECT
  - TRACE

forbidden:
  - dos
  - social_engineering
  - data_destruction

in_scope:
  - "http://localhost:3000"
  - "http://127.0.0.1:3000"

out_of_scope: []
"""

CONFIG_TEMPLATE = """\
# Argus configuration. Every value can also be overridden with environment
# variables (ARGUS_LLM_PROVIDER, ARGUS_LLM_MODEL, ARGUS_LLM_BASE_URL,
# ARGUS_LLM_API_KEY) or CLI flags.

llm:
  # auto | none | openai | anthropic | ollama
  # - auto infers the provider from OPENAI_API_KEY / ANTHROPIC_API_KEY
  #   (falling back to deterministic mode when neither is set)
  # - openai also works with any OpenAI-compatible endpoint (set base_url)
  # - ollama talks to http://localhost:11434/v1 by default
  provider: auto
  model: ""
  base_url: ""
  # Leave api_key empty to read it from ARGUS_LLM_API_KEY, OPENAI_API_KEY or
  # ANTHROPIC_API_KEY (preferred: keep secrets out of files).
  api_key: ""
  temperature: 0.2
  max_tokens: 2048
  timeout: 120

agent:
  max_steps: 25
  max_tool_calls: 60
  result_max_chars: 6000

http:
  timeout: 10
  user_agent: "Argus/0.1 (authorized security testing)"
  verify_tls: true
  max_body_bytes: 1000000
  max_body_chars: 60000
  max_redirects: 5

recon:
  use_ct: true
  subdomain_bruteforce: false
  crawl_max_pages: 10
  crawl_max_depth: 2
  max_hosts: 40
  max_probe_urls: 20
  active_max_urls: 10

data_dir: ".argus"
"""

ENV_EXAMPLE = """\
# --- LLM provider (pick one) -------------------------------------------------
# OpenAI (or any OpenAI-compatible endpoint):
# ARGUS_LLM_PROVIDER=openai
# ARGUS_LLM_MODEL=gpt-4o-mini
# OPENAI_API_KEY=sk-...

# Anthropic:
# ARGUS_LLM_PROVIDER=anthropic
# ARGUS_LLM_MODEL=claude-sonnet-4-5
# ANTHROPIC_API_KEY=sk-ant-...

# Local model via Ollama (OpenAI-compatible):
# ARGUS_LLM_PROVIDER=ollama
# ARGUS_LLM_MODEL=qwen2.5:7b
# ARGUS_LLM_BASE_URL=http://localhost:11434/v1
"""
