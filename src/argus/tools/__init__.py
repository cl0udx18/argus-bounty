"""Built-in tool definitions and registry."""

from __future__ import annotations

from . import actions, recon, scanners, web
from .base import (
    Tool,
    ToolContext,
    ToolRegistry,
    params_schema,
    validate_arguments,
    build_context,
)

__all__ = [
    "Tool",
    "ToolContext",
    "ToolRegistry",
    "params_schema",
    "validate_arguments",
    "build_context",
    "build_default_registry",
]


def build_default_registry() -> ToolRegistry:
    registry = ToolRegistry()

    # -- reconnaissance -------------------------------------------------------
    registry.add(
        "dns_lookup",
        description=(
            "Resolve DNS records for an in-scope host. Supports A, AAAA, CNAME, MX, TXT, NS, "
            "SOA, CAA. Passive."
        ),
        parameters=params_schema(
            {
                "host": {"type": "string", "description": "Hostname to resolve, e.g. api.example.com"},
                "record_types": {
                    "type": "string",
                    "description": "Comma-separated record types (default: A,AAAA,CNAME,MX,TXT,NS)",
                },
            },
            required=["host"],
        ),
        category="dns",
        handler=recon.dns_lookup,
    )
    registry.add(
        "subdomain_enum",
        description=(
            "Enumerate subdomains of an in-scope domain via certificate transparency (crt.sh, "
            "passive) and optionally a small DNS wordlist (active; requires --active and is "
            "blocked when 'bruteforce' is a forbidden category). Results are filtered to scope."
        ),
        parameters=params_schema(
            {
                "domain": {"type": "string", "description": "Apex/root domain, e.g. example.com"},
                "use_ct": {"type": "boolean", "description": "Query crt.sh certificate transparency logs (default true)"},
                "use_wordlist": {"type": "boolean", "description": "Also run the built-in DNS wordlist brute force (default false)"},
                "max_results": {"type": "integer", "description": "Maximum subdomains to return (default 200)"},
            },
            required=["domain"],
        ),
        category="ct",
        handler=recon.subdomain_enum,
    )
    registry.add(
        "tls_info",
        description="Inspect the TLS certificate and negotiated version of an in-scope host.",
        parameters=params_schema(
            {
                "host": {"type": "string", "description": "Hostname to inspect"},
                "port": {"type": "integer", "description": "TCP port (default 443)"},
            },
            required=["host"],
        ),
        category="tls",
        handler=recon.tls_info,
    )

    # -- web assessment -------------------------------------------------------
    registry.add(
        "http_probe",
        description=(
            "Fetch an in-scope URL (GET) and return status, headers, title, detected "
            "technologies, redirect chain and a body snippet. Redirects leaving scope are blocked."
        ),
        parameters=params_schema(
            {
                "url": {"type": "string", "description": "URL or host to probe (https assumed if no scheme)"},
            },
            required=["url"],
        ),
        category="http_probe",
        handler=web.http_probe,
    )
    registry.add(
        "crawl_links",
        description=(
            "Crawl same-host pages starting from an in-scope URL. Extracts links, forms, "
            "script sources and endpoint candidates from inline JavaScript. Respects scope "
            "and the rate limit."
        ),
        parameters=params_schema(
            {
                "url": {"type": "string", "description": "Starting URL"},
                "max_pages": {"type": "integer", "description": "Maximum pages to fetch (1-50, default 10)"},
                "max_depth": {"type": "integer", "description": "Maximum link depth (0-4, default 2)"},
            },
            required=["url"],
        ),
        category="crawl",
        handler=web.crawl_links,
    )
    registry.add(
        "check_security_headers",
        description=(
            "Audit an in-scope URL for missing security headers, cookie flag issues, version "
            "leaks and CORS misconfiguration (reflects a unique Origin header). Automatically "
            "records CORS reflection findings with evidence."
        ),
        parameters=params_schema(
            {"url": {"type": "string", "description": "URL to audit"}},
            required=["url"],
        ),
        category="header_audit",
        handler=web.check_security_headers,
    )
    registry.add(
        "check_exposed_files",
        description=(
            "Active content discovery: probe an in-scope origin for a curated list of "
            "sensitive files (.git, .env, backups, SQL dumps, actuator, API specs) using "
            "signature matching and SPA-fallback detection. Requires --active. Automatically "
            "records exposures as findings."
        ),
        parameters=params_schema(
            {"url": {"type": "string", "description": "Base URL of the target origin"}},
            required=["url"],
        ),
        category="content_discovery",
        handler=web.check_exposed_files,
        active=True,
    )

    registry.add(
        "check_open_redirect",
        description=(
            "Test an in-scope URL for an open redirect by probing common parameter "
            "names (redirect, url, next, return, continue, dest) with an external "
            "marker URL and inspecting the raw Location header. Never follows "
            "redirects off-scope. Automatically records open_redirect findings."
        ),
        parameters=params_schema(
            {
                "url": {"type": "string", "description": "URL to test"},
                "parameters": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional parameter names to test (defaults to the standard six)",
                },
                "value": {"type": "string", "description": "Optional marker URL to inject"},
            },
            required=["url"],
        ),
        category="http_probe",
        handler=web.check_open_redirect,
    )
    registry.add(
        "check_idor_basic",
        description=(
            "Basic cross-profile IDOR check: replay an in-scope URL (with a numeric/"
            "UUID path segment or query parameter) under two named auth profiles from "
            "scope.yaml and flag if the second profile gets HTTP 200 with a similar "
            "body shape. Records an 'idor' finding with both redacted responses. "
            "Skips silently when fewer than two auth profiles are configured."
        ),
        parameters=params_schema(
            {
                "url": {"type": "string", "description": "Resource URL to test"},
                "profile_a": {"type": "string", "description": "Owner profile name (default: first profile)"},
                "profile_b": {"type": "string", "description": "Other profile name (default: next profile)"},
            },
            required=["url"],
        ),
        category="http_probe",
        handler=web.check_idor_basic,
    )
    registry.add(
        "nuclei_scan",
        description=(
            "Run the local 'nuclei' scanner with -severity medium,high,critical against "
            "URLs authorized by the guard in this run (explicit URLs are scope-checked "
            "first). Uses the run's rate limit and HTTP timeout, parses JSONL output and "
            "automatically records findings. Requires --active. Fails gracefully if "
            "nuclei is not installed."
        ),
        parameters=params_schema(
            {
                "url": {"type": "string", "description": "Optional single URL to scan (must be in scope)"},
                "urls": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Optional list of URLs to scan (out-of-scope entries skipped)",
                },
                "severity": {"type": "string", "description": "Nuclei severity filter (default: medium,high,critical)"},
                "max_urls": {"type": "integer", "description": "Maximum URLs to scan (default 20, max 100)"},
            },
        ),
        category="http_active",
        handler=scanners.nuclei_scan,
        active=True,
    )

    # -- actions ----------------------------------------------------------------
    registry.add(
        "http_request",
        description=(
            "Send a single scoped HTTP request (GET, HEAD, OPTIONS, POST, PUT, PATCH; DELETE "
            "is forbidden by default). Non-GET methods require --active. Use this to verify "
            "suspected issues such as open redirects, IDOR, auth bypass or injection with "
            "minimal, non-destructive requests. Never use it for brute force, fuzzing at "
            "scale or denial of service."
        ),
        parameters=params_schema(
            {
                "method": {
                    "type": "string",
                    "enum": ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH"],
                    "description": "HTTP method (default GET)",
                },
                "url": {"type": "string", "description": "Target URL (must be in scope)"},
                "headers": {"type": "object", "description": "Request headers"},
                "params": {"type": "object", "description": "Query parameters"},
                "json_body": {"type": "object", "description": "JSON request body"},
                "data": {"type": "string", "description": "Form-encoded request body"},
                "body": {"type": "string", "description": "Raw request body"},
                "max_body_chars": {"type": "integer", "description": "Response snippet length (default 1500)"},
                "max_redirects": {"type": "integer", "description": "Maximum redirects to follow (default 3)"},
            },
            required=["url"],
        ),
        category="http_probe",
        handler=actions.http_request,
    )
    registry.add(
        "record_finding",
        description=(
            "Record a suspected security finding backed by concrete evidence. Only call this "
            "after verifying the issue with actual tool output; do not fabricate findings. "
            "Include the exact request/response evidence in 'evidence'. Identical findings "
            "are deduplicated."
        ),
        parameters=params_schema(
            {
                "title": {"type": "string", "description": "Short descriptive title"},
                "category": {"type": "string", "enum": actions.CATEGORIES, "description": "Vulnerability category"},
                "severity": {"type": "string", "enum": actions.SEVERITIES, "description": "Severity rating"},
                "confidence": {"type": "string", "enum": actions.CONFIDENCES, "description": "Confidence in the finding"},
                "target": {"type": "string", "description": "Affected in-scope URL or host"},
                "evidence": {"type": "string", "description": "Concrete evidence (requests, responses, matched content)"},
                "reproduction": {"type": "string", "description": "Optional reproduction steps"},
                "source_tool": {"type": "string", "description": "Optional source tool identifier"},
            },
            required=["title", "category", "severity", "confidence", "target", "evidence"],
        ),
        category="finding",
        handler=actions.record_finding,
    )
    registry.add(
        "list_assets",
        description="List discovered assets (hosts, subdomains, URLs, endpoints, tech, exposures) in this run.",
        parameters=params_schema(
            {"kind": {"type": "string", "description": "Optional asset kind filter (url, endpoint, subdomain, tech, host, exposure)"}},
        ),
        category="local",
        handler=actions.list_assets,
    )
    registry.add(
        "list_findings",
        description="List findings recorded so far in this run (to avoid duplicates).",
        parameters=params_schema({}),
        category="local",
        handler=actions.list_findings,
    )
    registry.add(
        "get_scope",
        description="Return the active scope policy, forbidden categories/methods, and remaining request budget.",
        parameters=params_schema({}),
        category="local",
        handler=actions.get_scope,
    )

    return registry
