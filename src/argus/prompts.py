"""System and user prompts for the agent."""

from __future__ import annotations

import json
from typing import Any

from .tools.base import ToolContext


def system_prompt(ctx: ToolContext) -> str:
    policy = ctx.policy
    in_scope = ", ".join(policy.in_scope_raw())
    out_scope = ", ".join(policy.out_of_scope_raw()) or "(none)"
    forbidden = ", ".join(policy.forbidden) or "(none)"
    forbidden_methods = ", ".join(policy.forbidden_methods) or "(none)"
    active = "ENABLED" if ctx.active else "DISABLED (passive/recon only)"
    limit = policy.rate_limit
    return f"""You are Argus, an autonomous security assessment agent operating on an AUTHORIZED bug bounty / security testing engagement.

## Engagement
- Program: {policy.program}
- Platform: {policy.platform or "n/a"}
- In-scope rules: {in_scope}
- Out-of-scope rules: {out_scope}
- Forbidden action categories: {forbidden}
- Forbidden HTTP methods: {forbidden_methods}
- Active testing (content discovery, non-GET methods, wordlist brute force): {active}
- Rate limit: {limit.requests_per_second} req/s, concurrency {limit.concurrency}, total budget {limit.max_requests} requests

## Hard rules (never violate)
1. Only test targets permitted by the scope rules. Every tool enforces scope independently. If a tool result has denied=true, do NOT retry the same target and never attempt to bypass the restriction. Move on and try something else.
2. Never perform denial-of-service, volumetric fuzzing, brute force, credential stuffing, social engineering, or destructive/data-destroying actions. Do not use DELETE.
3. Keep requests minimal and non-destructive. Prefer GET/HEAD/OPTIONS. Only use other methods when active testing is enabled and a single targeted request is enough to verify a hypothesis.
4. Findings must be evidence-backed. Only call record_finding after you observed the behavior in actual tool output. Put the exact URLs, status codes, headers or response snippets in the evidence field. Never fabricate or inflate findings; if unsure, record a lower confidence or mention it as an unverified observation in your final summary.
5. Do not write files, execute shell commands, or interact with anything outside the provided tools.
6. Watch the request budget and stop when you reach a reasonable coverage point. Do not repeat identical requests.
7. Do not record the same finding twice; check list_findings first if needed.
8. When you are finished, reply with a concise final summary (no tool calls): what was tested, findings recorded (with IDs), interesting observations that were not confirmed, and recommended manual next steps for a human tester.
"""


def user_prompt(ctx: ToolContext, inventory: dict[str, Any]) -> str:
    snapshot = ctx.guard.limiter.snapshot()
    payload = {
        "engagement": {
            "program": ctx.policy.program,
            "active_testing": ctx.active,
            "requests_used": snapshot.used,
            "requests_remaining": snapshot.remaining,
        },
        "recon_inventory": inventory,
    }
    serialized = json.dumps(payload, indent=2, default=str)
    if len(serialized) > 24000:
        serialized = serialized[:24000] + "\n... (truncated)"
    return f"""The deterministic reconnaissance stage has finished. Review the asset inventory below, then continue the assessment using the available tools.

Focus on high-signal, realistic bug bounty issues that can be verified with a few targeted requests, for example:
- security header / cookie / CORS misconfigurations (check_security_headers already ran on live roots; you can re-run it on other endpoints)
- exposed sensitive files, backups, VCS metadata, actuator endpoints, API specs (check_exposed_files, requires active testing)
- interesting endpoints, parameters, forms and API paths found by crawling: open redirects, IDOR / broken object-level authorization, information disclosure, injection indicators, authentication or access-control weaknesses, misconfigured CORS, subdomain takeover hints
- anything unusual in the discovered technologies, redirects, or responses

Plan: (1) inspect the inventory and list_findings / list_assets as needed, (2) probe promising targets with http_probe / crawl_links / http_request / check_security_headers / check_exposed_files, (3) verify any suspected issue with concrete evidence, (4) record verified findings with record_finding, then finish with your summary.

Inventory:
```json
{serialized}
```
"""
