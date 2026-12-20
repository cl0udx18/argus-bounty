"""Reconnaissance tools: DNS, subdomain discovery, TLS inspection."""

from __future__ import annotations

import random
import socket
import ssl
import string
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any
from urllib.parse import urlsplit

import dns.exception
import dns.resolver
import httpx

from ..config import DEFAULT_USER_AGENT
from .base import ToolContext

ALLOWED_RECORD_TYPES = ("A", "AAAA", "CNAME", "MX", "TXT", "NS", "SOA", "CAA")

# Small curated wordlist for optional DNS brute force. Not meant to be exhaustive.
SUBDOMAIN_WORDS = [
    "www", "api", "app", "admin", "dev", "staging", "test", "uat", "qa", "portal",
    "auth", "sso", "login", "mail", "smtp", "vpn", "git", "gitlab", "jenkins", "ci",
    "docs", "wiki", "status", "blog", "shop", "store", "cdn", "static", "assets", "media",
    "files", "upload", "beta", "demo", "sandbox", "internal", "intranet", "m", "mobile",
    "dashboard", "grafana", "kibana", "prometheus", "metrics", "monitor", "db", "backup",
    "old", "new", "legacy", "web", "webmail", "ftp", "gateway", "ws", "socket", "graphql",
    "api2", "v2", "partner", "support", "help", "crm", "billing", "pay", "payment",
    "secure", "account", "accounts", "oauth", "id", "dev-api", "staging-api", "test-api",
]

_CT_TIMEOUT = 20.0


def _resolve_records(host: str, rtype: str, timeout: float = 4.0) -> tuple[list[str], str | None]:
    resolver = dns.resolver.Resolver(configure=True)
    resolver.lifetime = timeout
    resolver.timeout = timeout
    try:
        answers = resolver.resolve(host, rtype, raise_on_no_answer=False)
    except dns.resolver.NXDOMAIN:
        return [], "NXDOMAIN"
    except dns.resolver.NoNameservers:
        return [], "NoNameservers"
    except dns.resolver.NoAnswer:
        return [], None
    except dns.exception.Timeout:
        return [], "timeout"
    except Exception as exc:  # noqa: BLE001 - report resolver errors to the caller
        return [], f"{type(exc).__name__}: {exc}"
    if answers.rrset is None:
        return [], None
    return [r.to_text() for r in answers], None


def _clean_host(value: str) -> str:
    value = (value or "").strip().lower().rstrip(".")
    if "://" in value:
        value = (urlsplit(value).hostname or "").lower().rstrip(".")
    return value


def dns_lookup(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    host = _clean_host(args["host"])
    if not host:
        raise ValueError("host must not be empty")
    raw_types = args.get("record_types", "A,AAAA,CNAME,MX,TXT,NS")
    if isinstance(raw_types, list):
        types = [str(t).strip().upper() for t in raw_types if str(t).strip()]
    else:
        types = [t.strip().upper() for t in str(raw_types).split(",") if t.strip()]
    if not types:
        types = ["A"]
    invalid = [t for t in types if t not in ALLOWED_RECORD_TYPES]
    if invalid:
        raise ValueError(
            f"unsupported record type(s): {', '.join(invalid)}; allowed: {', '.join(ALLOWED_RECORD_TYPES)}"
        )

    ctx.guard.authorize_host(host, tool="dns_lookup", category="dns")

    records: dict[str, list[str]] = {}
    errors: dict[str, str] = {}
    for rtype in types:
        values, error = _resolve_records(host, rtype)
        records[rtype] = values
        if error:
            errors[rtype] = error

    if ctx.store is not None and ctx.run_id:
        ctx.store.add_asset(ctx.run_id, "host", host, source="dns_lookup", metadata={"records": records})
    return {"host": host, "records": records, "errors": errors}


def _crt_sh_lookup(domain: str, timeout: float = _CT_TIMEOUT) -> list[str]:
    """Query crt.sh certificate transparency logs (third-party passive source)."""
    headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"}
    with httpx.Client(timeout=timeout, follow_redirects=True, headers=headers) as client:
        response = client.get("https://crt.sh/", params={"q": f"%.{domain}", "output": "json"})
        response.raise_for_status()
        data = response.json()
    names: set[str] = set()
    if not isinstance(data, list):
        return []
    for item in data:
        if not isinstance(item, dict):
            continue
        for name in str(item.get("name_value") or "").splitlines():
            name = name.strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if name and "*" not in name:
                names.add(name)
    return sorted(names)


def _wordlist_bruteforce(domain: str) -> tuple[list[str], list[str]]:
    """Basic DNS brute force with wildcard detection. Returns (names, notes)."""
    notes: list[str] = []
    # Wildcard DNS check: if a random label resolves, brute-force results are unreliable.
    rnd = "argus-" + "".join(random.choices(string.ascii_lowercase + string.digits, k=10))
    wildcard_values, _ = _resolve_records(f"{rnd}.{domain}", "A", timeout=3.0)
    if wildcard_values:
        notes.append(
            f"wildcard DNS detected for *.{domain} (random label resolved to "
            f"{', '.join(wildcard_values[:3])}); skipping wordlist results"
        )
        return [], notes

    found: list[str] = []

    def probe(word: str) -> str | None:
        host = f"{word}.{domain}"
        values, _ = _resolve_records(host, "A", timeout=3.0)
        return host if values else None

    with ThreadPoolExecutor(max_workers=8) as pool:
        futures = [pool.submit(probe, word) for word in SUBDOMAIN_WORDS]
        for future in as_completed(futures):
            result = future.result()
            if result:
                found.append(result)
    return sorted(set(found)), notes


def subdomain_enum(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    domain = _clean_host(args["domain"])
    if not domain:
        raise ValueError("domain must not be empty")
    use_ct = bool(args.get("use_ct", True))
    use_wordlist = bool(args.get("use_wordlist", False))
    max_results = max(1, min(int(args.get("max_results", 200)), 1000))

    notes: list[str] = []
    sources: dict[str, list[str]] = {}

    if not use_ct and not use_wordlist:
        raise ValueError("at least one of use_ct or use_wordlist must be true")

    # CT lookup is a passive third-party query rooted at the discovery root.
    if use_ct:
        ctx.guard.authorize_host(
            domain, tool="subdomain_enum", category="ct", allow_discovery_root=True
        )
        try:
            names = _crt_sh_lookup(domain)
            sources["crt.sh"] = names
        except Exception as exc:  # noqa: BLE001 - keep going, CT is flaky
            notes.append(f"crt.sh lookup failed: {type(exc).__name__}: {exc}")
            sources["crt.sh"] = []

    if use_wordlist:
        # Wordlist brute force is an active action and must pass both the active
        # gate and the forbidden-category check (category: "bruteforce").
        ctx.guard.authorize_host(
            domain,
            tool="subdomain_enum",
            category="bruteforce",
            active=True,
            allow_discovery_root=True,
        )
        names, brute_notes = _wordlist_bruteforce(domain)
        notes.extend(brute_notes)
        sources["wordlist"] = names

    # Merge and filter strictly through the scope policy.
    merged: dict[str, list[str]] = {}
    for source, names in sources.items():
        for raw_name in names:
            name = str(raw_name).strip().lower().rstrip(".")
            if name.startswith("*."):
                name = name[2:]
            if not name or "*" in name:
                continue
            if not ctx.policy.evaluate_host(name).allowed:
                continue
            merged.setdefault(name, []).append(source)

    all_names = sorted(merged)
    capped = all_names[:max_results]
    if len(all_names) > max_results:
        notes.append(f"results capped at {max_results} (of {len(all_names)} in-scope names)")

    if ctx.store is not None and ctx.run_id:
        for name in capped:
            ctx.store.add_asset(
                ctx.run_id,
                "subdomain",
                name,
                source="+".join(merged[name]),
                metadata={"sources": merged[name]},
            )

    return {
        "domain": domain,
        "count": len(capped),
        "subdomains": capped,
        "sources": {source: len(names) for source, names in sources.items()},
        "notes": notes,
    }


def _name_to_dict(name: Any) -> dict[str, Any] | str:
    # cryptography-style or ssl tuple structures
    result: dict[str, Any] = {}
    try:
        for rdn in name:
            for key, value in rdn:
                result[key] = value
        return result
    except Exception:  # noqa: BLE001
        return str(name)


def tls_info(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    host = _clean_host(args["host"])
    if not host:
        raise ValueError("host must not be empty")
    port = int(args.get("port", 443))
    if not (1 <= port <= 65535):
        raise ValueError("port must be between 1 and 65535")

    ctx.guard.authorize_host(host, tool="tls_info", category="tls")

    context = ssl.create_default_context()
    try:
        with ctx.guard.limiter.slot():
            with socket.create_connection((host, port), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=host) as ssock:
                    cert = ssock.getpeercert() or {}
                    version = ssock.version()
    except ssl.SSLCertVerificationError as exc:
        return {"host": host, "port": port, "error": f"certificate verification failed: {exc}"}
    except (OSError, ssl.SSLError) as exc:
        return {"host": host, "port": port, "error": f"{type(exc).__name__}: {exc}"}

    sans = [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"]
    result = {
        "host": host,
        "port": port,
        "tls_version": version,
        "subject": _name_to_dict(cert.get("subject", ())),
        "issuer": _name_to_dict(cert.get("issuer", ())),
        "not_before": cert.get("notBefore"),
        "not_after": cert.get("notAfter"),
        "san": sans,
    }
    if ctx.store is not None and ctx.run_id:
        ctx.store.add_asset(ctx.run_id, "tls", f"{host}:{port}", source="tls_info", metadata=result)
    return result
