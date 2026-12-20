"""Web assessment tools: probing, crawling, header audit, exposure checks."""

from __future__ import annotations

import difflib
import hashlib
import json
import re
import uuid
from collections import deque
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlsplit, urlunsplit

from ..redaction import redact_headers, redact_text
from ..safety import AuthorizationError, OutOfScopeError
from .base import ToolContext

STATIC_EXTENSIONS = (
    ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".webp", ".css", ".js", ".map",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".webm", ".mp3", ".pdf",
)

_SKIP_LINK_PREFIXES = ("mailto:", "tel:", "javascript:", "data:", "#")


def normalize_url(raw: str, default_scheme: str = "https") -> str:
    """Accept a URL or bare host and return an http(s) URL."""
    raw = (raw or "").strip()
    if not raw:
        raise ValueError("url must not be empty")
    if "://" not in raw:
        raw = f"{default_scheme}://{raw}"
    try:
        parts = urlsplit(raw)
    except ValueError as exc:
        raise ValueError(f"invalid URL: {raw!r}") from exc
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError(f"unsupported URL scheme {parts.scheme!r}; only http/https are allowed")
    if not parts.hostname:
        raise ValueError(f"URL has no host: {raw!r}")
    # normalize scheme to lowercase
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/", parts.query, ""))


def origin_of(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}"


# ---------------------------------------------------------------------------
# HTML parsing helpers
# ---------------------------------------------------------------------------
class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.title_parts: list[str] = []
        self._in_title = False
        self.links: set[str] = set()
        self.scripts: set[str] = set()
        self.forms: list[dict[str, Any]] = []
        self._form: dict[str, Any] | None = None
        self.inline_scripts: list[str] = []
        self._in_script = False
        self._script_parts: list[str] = []
        self.meta_generator = ""
        self.base_href = ""

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag = tag.lower()
        attr = {k.lower(): (v or "") for k, v in attrs}
        if tag == "title":
            self._in_title = True
        elif tag in ("a", "area", "link") and attr.get("href"):
            self.links.add(attr["href"].strip())
        elif tag == "iframe" and attr.get("src"):
            self.links.add(attr["src"].strip())
        elif tag == "script":
            if attr.get("src"):
                self.scripts.add(attr["src"].strip())
            self._in_script = True
            self._script_parts = []
        elif tag == "form":
            self._form = {
                "action": attr.get("action", ""),
                "method": (attr.get("method") or "get").lower(),
                "inputs": [],
            }
        elif tag in ("input", "textarea", "select") and self._form is not None:
            name = attr.get("name")
            if name and name not in self._form["inputs"]:
                self._form["inputs"].append(name)
        elif tag == "meta" and (attr.get("name") or "").lower() == "generator":
            self.meta_generator = attr.get("content", "")[:200]
        elif tag == "base" and attr.get("href") and not self.base_href:
            self.base_href = attr["href"].strip()

    def handle_endtag(self, tag: str) -> None:
        tag = tag.lower()
        if tag == "title":
            self._in_title = False
        elif tag == "script" and self._in_script:
            text = "".join(self._script_parts).strip()
            if text:
                self.inline_scripts.append(text)
            self._in_script = False
            self._script_parts = []
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None

    def handle_data(self, data: str) -> None:
        if self._in_title:
            self.title_parts.append(data)
        if self._in_script:
            self._script_parts.append(data)


def parse_html(text: str) -> dict[str, Any]:
    parser = _PageParser()
    try:
        parser.feed(text or "")
        parser.close()
    except Exception:  # noqa: BLE001 - malformed HTML should never crash us
        pass
    title = re.sub(r"\s+", " ", "".join(parser.title_parts)).strip()[:200]
    return {
        "title": title,
        "links": sorted(parser.links)[:500],
        "scripts": sorted(parser.scripts)[:200],
        "forms": parser.forms[:100],
        "inline_scripts": parser.inline_scripts[:50],
        "meta_generator": parser.meta_generator,
        "base_href": parser.base_href,
    }


def extract_title(text: str) -> str:
    match = re.search(r"<title[^>]*>(.*?)</title>", text or "", re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1)).strip()[:200]


_ENDPOINT_RE = re.compile(
    r"""["'`]((?:https?://[^\s"'`<>\\]+)|(?:/[A-Za-z0-9_\-./~%?=&{}$:]{1,300}))["'`]"""
)


def extract_endpoints(inline_scripts: list[str], page_host: str) -> list[str]:
    endpoints: set[str] = set()
    for script in inline_scripts:
        for match in _ENDPOINT_RE.finditer(script or ""):
            value = match.group(1)
            if value.startswith("//"):
                continue
            if value.startswith("/"):
                if value == "/" or value.lower().endswith(STATIC_EXTENSIONS):
                    continue
                endpoints.add(value)
            else:
                try:
                    host = (urlsplit(value).hostname or "").lower()
                except ValueError:
                    continue
                if host and host == page_host:
                    endpoints.add(value)
            if len(endpoints) >= 300:
                return sorted(endpoints)
    return sorted(endpoints)


_TECH_COOKIES = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    "aspnetsessionid": "ASP.NET",
    "csrftoken": "Django",
    "laravel_session": "Laravel",
    "ci_session": "CodeIgniter",
    "connect.sid": "Express",
    "wordpress_": "WordPress",
    "wordpress_logged_in": "WordPress",
    "awsalb": "AWS ALB",
}


def detect_tech(headers: dict[str, str], text: str) -> list[str]:
    tech: set[str] = set()
    server = headers.get("server", "")
    low_server = server.lower()
    for token, label in (
        ("nginx", "nginx"),
        ("apache", "Apache"),
        ("iis", "IIS"),
        ("cloudflare", "Cloudflare"),
        ("openresty", "OpenResty"),
        ("caddy", "Caddy"),
        ("gunicorn", "Gunicorn"),
        ("werkzeug", "Werkzeug"),
        ("express", "Express"),
        ("envoy", "Envoy"),
        ("litespeed", "LiteSpeed"),
    ):
        if token in low_server:
            tech.add(label)
    powered = headers.get("x-powered-by", "")
    if powered:
        tech.add(powered[:60])
        low_powered = powered.lower()
        if "php" in low_powered:
            tech.add("PHP")
        if "asp.net" in low_powered:
            tech.add("ASP.NET")
        if "express" in low_powered:
            tech.add("Express")
    for line in headers.get("set-cookie", "").splitlines():
        name = line.split("=", 1)[0].strip().lower()
        if not name:
            continue
        for prefix, label in _TECH_COOKIES.items():
            if name == prefix or (prefix.endswith("_") and name.startswith(prefix)):
                tech.add(label)
    body = (text or "")[:60_000]
    low = body.lower()
    markers = (
        ("wp-content", "WordPress"),
        ("wp-includes", "WordPress"),
        ("drupal.settings", "Drupal"),
        ("/sites/default/files", "Drupal"),
        ("__next_data__", "Next.js"),
        ("_nuxt", "Nuxt"),
        ("ng-version", "Angular"),
        ("csrfmiddlewaretoken", "Django"),
        ("data-reactroot", "React"),
        ("react-dom", "React"),
        ("vue.js", "Vue.js"),
        ("jquery", "jQuery"),
        ("bootstrap", "Bootstrap"),
    )
    for marker, label in markers:
        if marker in low:
            tech.add(label)
    meta = re.search(
        r'<meta[^>]+name=["\']generator["\'][^>]*content=["\']([^"\']+)["\']', body, re.IGNORECASE
    )
    if meta:
        tech.add(meta.group(1).strip()[:60])
    return sorted(tech)


def _record_finding(
    ctx: ToolContext,
    *,
    title: str,
    category: str,
    severity: str,
    confidence: str,
    target: str,
    evidence: str,
    source_tool: str,
) -> int | None:
    if ctx.store is None or not ctx.run_id:
        return None
    finding_id, _ = ctx.store.add_finding(
        ctx.run_id,
        title=title,
        category=category,
        severity=severity,
        confidence=confidence,
        target=target,
        evidence=evidence,
        source_tool=source_tool,
    )
    return finding_id


def _add_url_asset(ctx: ToolContext, url: str, source: str, metadata: dict[str, Any] | None = None) -> None:
    if ctx.store is not None and ctx.run_id:
        ctx.store.add_asset(ctx.run_id, "url", url, source=source, metadata=metadata or {})


# ---------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------
def http_probe(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    url = normalize_url(args["url"])
    res = ctx.http.get(url, tool="http_probe", category="http_probe")
    base: dict[str, Any] = {
        "url": res.url,
        "final_url": res.final_url,
        "status": res.status,
        "elapsed_ms": res.elapsed_ms,
    }
    if res.redirects:
        base["redirects"] = res.redirects
    if res.blocked_redirect:
        base["blocked_redirect"] = res.blocked_redirect
        base["block_reason"] = res.block_reason
    if not res.ok:
        base["ok"] = False
        base["error"] = res.error
        return base

    page = parse_html(res.text)
    title = page["title"] or extract_title(res.text)
    tech = detect_tech(res.headers, res.text)
    _add_url_asset(
        ctx,
        res.final_url,
        "http_probe",
        {"status": res.status, "title": title, "tech": tech},
    )
    if ctx.store is not None and ctx.run_id:
        for item in tech:
            ctx.store.add_asset(ctx.run_id, "tech", item, source="http_probe", metadata={"url": res.final_url})

    snippet = re.sub(r"\s+", " ", res.text[:800]).strip()
    return {
        **base,
        "ok": True,
        "title": title,
        "tech": tech,
        "content_type": res.header("content-type"),
        "body_length": len(res.content),
        "truncated": res.truncated,
        "headers": res.headers,
        "body_snippet": snippet,
    }


def crawl_links(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    start_url = normalize_url(args["url"])
    max_pages = max(1, min(int(args.get("max_pages", 10)), 50))
    max_depth = max(0, min(int(args.get("max_depth", 2)), 4))
    start_host = (urlsplit(start_url).hostname or "").lower()

    queue: deque[tuple[str, int]] = deque([(start_url, 0)])
    queued = {start_url}
    visited: set[str] = set()
    pages: list[dict[str, Any]] = []
    links: set[str] = set()
    external: set[str] = set()
    scripts: set[str] = set()
    endpoints: set[str] = set()
    forms: list[dict[str, Any]] = []
    blocked = 0

    while queue and len(pages) < max_pages:
        url, depth = queue.popleft()
        if url in visited:
            continue
        visited.add(url)
        try:
            res = ctx.http.get(url, tool="crawl_links", category="crawl")
        except OutOfScopeError:
            blocked += 1
            continue
        if not res.ok:
            pages.append({"url": url, "status": res.status, "error": res.error})
            continue
        _add_url_asset(ctx, res.final_url, "crawl", {"status": res.status})
        ctype = res.header("content-type", "").lower()
        is_html = (not ctype) or ("html" in ctype) or ("xml" in ctype)
        if not is_html:
            pages.append({"url": url, "final_url": res.final_url, "status": res.status, "depth": depth})
            continue
        page = parse_html(res.text)
        title = page["title"] or extract_title(res.text)
        pages.append(
            {
                "url": url,
                "final_url": res.final_url,
                "status": res.status,
                "title": title,
                "depth": depth,
            }
        )
        base = urljoin(res.final_url, page["base_href"]) if page["base_href"] else res.final_url
        page_host = (urlsplit(res.final_url).hostname or "").lower()

        for raw in page["links"]:
            if not raw or raw.startswith(_SKIP_LINK_PREFIXES):
                continue
            absolute = urljoin(base, raw)
            try:
                parts = urlsplit(absolute)
            except ValueError:
                continue
            if parts.scheme not in ("http", "https") or not parts.hostname:
                continue
            clean = urlunsplit((parts.scheme, parts.netloc, parts.path or "/", parts.query, ""))
            host = parts.hostname.lower()
            if host != start_host:
                external.add(clean)
                continue
            links.add(clean)
            if (
                depth < max_depth
                and clean not in visited
                and clean not in queued
                and len(queued) < 500
                and ctx.policy.evaluate_url(clean).allowed
            ):
                queued.add(clean)
                queue.append((clean, depth + 1))

        for raw in page["scripts"]:
            if not raw or raw.startswith(("data:", "javascript:")):
                continue
            scripts.add(urljoin(base, raw))
        for form in page["forms"]:
            action = urljoin(base, form["action"]) if form["action"] else res.final_url
            entry = {
                "page": res.final_url,
                "action": action,
                "method": form["method"],
                "inputs": form["inputs"][:30],
            }
            if len(forms) < 100:
                forms.append(entry)
            if (urlsplit(action).hostname or "").lower() == start_host:
                endpoints.add(action)

        for endpoint in extract_endpoints(page["inline_scripts"], page_host):
            endpoints.add(urljoin(res.final_url, endpoint) if endpoint.startswith("/") else endpoint)

    if ctx.store is not None and ctx.run_id:
        for endpoint in sorted(endpoints)[:300]:
            ctx.store.add_asset(ctx.run_id, "endpoint", endpoint, source="crawl")

    return {
        "start_url": start_url,
        "pages_crawled": len(pages),
        "pages": pages[:50],
        "links": sorted(links)[:150],
        "links_total": len(links),
        "external_links_sample": sorted(external)[:25],
        "scripts": sorted(scripts)[:50],
        "forms": forms[:50],
        "endpoints": sorted(endpoints)[:150],
        "endpoints_total": len(endpoints),
        "blocked_by_scope": blocked,
        "limit_reached": bool(queue),
    }


def _analyze_cookies(res_headers: dict[str, str], is_https: bool) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    cookies: list[dict[str, Any]] = []
    issues: list[dict[str, Any]] = []
    for line in res_headers.get("set-cookie", "").splitlines():
        line = line.strip()
        if not line or "=" not in line:
            continue
        parts = [p.strip() for p in line.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        flags_low = [p.lower() for p in parts[1:]]
        secure = any(p == "secure" for p in flags_low)
        httponly = any(p == "httponly" for p in flags_low)
        samesite = ""
        for p in parts[1:]:
            if p.lower().startswith("samesite="):
                samesite = p.split("=", 1)[1].strip()
        cookie = {"name": name, "secure": secure, "httponly": httponly, "samesite": samesite}
        cookies.append(cookie)
        if not httponly:
            issues.append({
                "severity": "low", "title": f"Cookie '{name}' missing HttpOnly flag",
                "detail": "Set-Cookie header lacks HttpOnly", "category": "cookie",
            })
        if is_https and not secure:
            issues.append({
                "severity": "low", "title": f"Cookie '{name}' missing Secure flag",
                "detail": "Set-Cookie over HTTPS lacks Secure", "category": "cookie",
            })
        if not samesite:
            issues.append({
                "severity": "info", "title": f"Cookie '{name}' missing SameSite attribute",
                "detail": "Set-Cookie header has no SameSite attribute", "category": "cookie",
            })
    return cookies, issues


def check_security_headers(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    url = normalize_url(args["url"])
    res = ctx.http.get(url, tool="check_security_headers", category="header_audit")
    if not res.ok:
        return {"url": url, "ok": False, "error": res.error}

    headers = res.headers
    final_url = res.final_url
    is_https = final_url.lower().startswith("https://")
    missing: list[dict[str, str]] = []
    issues: list[dict[str, Any]] = []
    findings: list[int] = []

    csp = headers.get("content-security-policy", "")

    def missing_header(name: str, severity: str, note: str) -> None:
        missing.append({"header": name, "severity": severity, "note": note})
        issues.append({"severity": severity, "title": f"Missing {name} header", "detail": note, "category": "headers"})

    if not csp:
        missing_header("Content-Security-Policy", "medium", "No CSP header present")
    if not headers.get("x-content-type-options"):
        missing_header("X-Content-Type-Options", "low", "MIME sniffing protection not declared")
    if not headers.get("referrer-policy"):
        missing_header("Referrer-Policy", "low", "Referrer leakage policy not declared")
    if not headers.get("permissions-policy"):
        missing_header("Permissions-Policy", "info", "Browser feature policy not declared")
    if is_https and not headers.get("strict-transport-security"):
        missing_header("Strict-Transport-Security", "medium", "HSTS not enabled on an HTTPS endpoint")
    if not headers.get("x-frame-options") and "frame-ancestors" not in csp.lower():
        missing_header("X-Frame-Options", "low", "No clickjacking protection (XFO or CSP frame-ancestors)")

    server = headers.get("server", "")
    if server and re.search(r"\d", server):
        issues.append({
            "severity": "info", "title": "Server header discloses version",
            "detail": f"Server: {server}", "category": "info_leak",
        })
    if headers.get("x-powered-by"):
        issues.append({
            "severity": "info", "title": "X-Powered-By header present",
            "detail": f"X-Powered-By: {headers['x-powered-by']}", "category": "info_leak",
        })
    for leak in ("x-aspnet-version", "x-aspnetmvc-version"):
        if headers.get(leak):
            issues.append({
                "severity": "info", "title": f"{leak} header present",
                "detail": f"{leak}: {headers[leak]}", "category": "info_leak",
            })

    cookies, cookie_issues = _analyze_cookies(headers, is_https)
    issues.extend(cookie_issues)

    # CORS reflection probe (a single harmless GET with a unique Origin).
    probe_origin = "https://argus-cors-probe.invalid"
    cors: dict[str, Any] = {"origin_sent": probe_origin}
    try:
        cors_res = ctx.http.get(
            url,
            tool="check_security_headers",
            category="header_audit",
            headers={"Origin": probe_origin},
        )
        if cors_res.ok:
            acao = cors_res.header("access-control-allow-origin", "")
            acac = cors_res.header("access-control-allow-credentials", "")
            cors.update({"acao": acao, "acac": acac, "reflected": bool(acao == probe_origin)})
            if acao == probe_origin and acac.lower() == "true":
                issue = {
                    "severity": "high",
                    "title": "CORS reflects arbitrary Origin with credentials",
                    "detail": f"Access-Control-Allow-Origin: {acao}; Access-Control-Allow-Credentials: {acac}",
                    "category": "cors",
                }
                issues.append(issue)
                fid = _record_finding(
                    ctx,
                    title="CORS misconfiguration: arbitrary origin reflected with credentials",
                    category="cors",
                    severity="high",
                    confidence="high",
                    target=final_url,
                    evidence=(
                        f"GET {final_url} with 'Origin: {probe_origin}' returned "
                        f"'Access-Control-Allow-Origin: {acao}' and "
                        f"'Access-Control-Allow-Credentials: {acac}'."
                    ),
                    source_tool="check_security_headers",
                )
                if fid is not None:
                    findings.append(fid)
            elif acao == probe_origin:
                issue = {
                    "severity": "low",
                    "title": "CORS reflects arbitrary Origin (without credentials)",
                    "detail": f"Access-Control-Allow-Origin: {acao}",
                    "category": "cors",
                }
                issues.append(issue)
                fid = _record_finding(
                    ctx,
                    title="CORS reflects arbitrary Origin header",
                    category="cors",
                    severity="low",
                    confidence="medium",
                    target=final_url,
                    evidence=(
                        f"GET {final_url} with 'Origin: {probe_origin}' returned "
                        f"'Access-Control-Allow-Origin: {acao}'."
                    ),
                    source_tool="check_security_headers",
                )
                if fid is not None:
                    findings.append(fid)
            elif acao == "*":
                note = "Access-Control-Allow-Origin is '*' (public by design unless credentials are used)"
                if acac.lower() == "true":
                    note += "; wildcard combined with credentials is invalid per spec"
                issues.append({
                    "severity": "info", "title": "CORS allows any origin (*)",
                    "detail": note, "category": "cors",
                })
        else:
            cors["error"] = cors_res.error
    except OutOfScopeError as exc:
        cors["error"] = str(exc)

    return {
        "url": url,
        "final_url": final_url,
        "status": res.status,
        "missing_headers": missing,
        "issues": issues,
        "cookies": cookies,
        "cors": cors,
        "findings_recorded": findings,
    }


# path, title, category, severity, regex pattern, magic bytes, record_as_finding
EXPOSURE_PROBES: list[dict[str, Any]] = [
    {"path": ".git/HEAD", "title": "Exposed .git directory (HEAD)", "category": "exposure", "severity": "high", "pattern": r"^(ref:\s|[0-9a-f]{40}\s*$)", "record": True},
    {"path": ".git/config", "title": "Exposed .git configuration", "category": "exposure", "severity": "high", "pattern": r"\[core\]", "record": True},
    {"path": ".env", "title": "Exposed .env file", "category": "exposure", "severity": "high", "pattern": r"(?m)^[A-Z][A-Z0-9_]{2,}=", "record": True},
    {"path": ".env.local", "title": "Exposed .env.local file", "category": "exposure", "severity": "high", "pattern": r"(?m)^[A-Z][A-Z0-9_]{2,}=", "record": True},
    {"path": ".env.production", "title": "Exposed .env.production file", "category": "exposure", "severity": "high", "pattern": r"(?m)^[A-Z][A-Z0-9_]{2,}=", "record": True},
    {"path": ".env.development", "title": "Exposed .env.development file", "category": "exposure", "severity": "high", "pattern": r"(?m)^[A-Z][A-Z0-9_]{2,}=", "record": True},
    {"path": ".aws/credentials", "title": "Exposed AWS credentials file", "category": "exposure", "severity": "critical", "pattern": r"(?im)(aws_access_key_id\s*=|^\[[A-Za-z0-9_-]+\]\s*$)", "record": True},
    {"path": ".svn/entries", "title": "Exposed .svn directory", "category": "exposure", "severity": "medium", "pattern": r"(?m)^(dir|file|\d+)\s*$", "record": True},
    {"path": ".hg/requires", "title": "Exposed Mercurial repository", "category": "exposure", "severity": "medium", "pattern": r"(?m)^(revlog|store|dotencode|fncache)", "record": True},
    {"path": ".DS_Store", "title": "Exposed .DS_Store file", "category": "exposure", "severity": "low", "pattern": r"Bud1", "record": True},
    {"path": "backup.zip", "title": "Exposed backup archive (backup.zip)", "category": "exposure", "severity": "high", "magic": b"PK\x03\x04", "record": True},
    {"path": "www.zip", "title": "Exposed website archive (www.zip)", "category": "exposure", "severity": "high", "magic": b"PK\x03\x04", "record": True},
    {"path": "site.zip", "title": "Exposed website archive (site.zip)", "category": "exposure", "severity": "high", "magic": b"PK\x03\x04", "record": True},
    {"path": "backup.tar.gz", "title": "Exposed backup archive (backup.tar.gz)", "category": "exposure", "severity": "high", "magic": b"\x1f\x8b", "record": True},
    {"path": "db.sql", "title": "Exposed SQL dump (db.sql)", "category": "exposure", "severity": "high", "pattern": r"(?i)(INSERT INTO|CREATE TABLE|DROP TABLE)", "record": True},
    {"path": "dump.sql", "title": "Exposed SQL dump (dump.sql)", "category": "exposure", "severity": "high", "pattern": r"(?i)(INSERT INTO|CREATE TABLE|DROP TABLE)", "record": True},
    {"path": "config.php.bak", "title": "Exposed PHP config backup", "category": "exposure", "severity": "high", "pattern": r"<\?php", "record": True},
    {"path": "phpinfo.php", "title": "Exposed phpinfo() page", "category": "exposure", "severity": "medium", "pattern": r"phpinfo\(\)|PHP Version", "record": True},
    {"path": "server-status", "title": "Apache server-status exposed", "category": "exposure", "severity": "medium", "pattern": r"Apache Server Status", "record": True},
    {"path": "actuator/env", "title": "Spring Boot Actuator /env exposed", "category": "exposure", "severity": "high", "pattern": r"(?i)propertySources", "record": True},
    {"path": "actuator", "title": "Spring Boot Actuator index exposed", "category": "exposure", "severity": "low", "pattern": r'"_links"', "record": True},
    {"path": "swagger.json", "title": "Public Swagger/OpenAPI spec", "category": "discovery", "severity": "info", "pattern": r'"swagger"\s*:', "record": False},
    {"path": "openapi.json", "title": "Public OpenAPI spec", "category": "discovery", "severity": "info", "pattern": r'"openapi"\s*:', "record": False},
]


def check_exposed_files(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    base_url = normalize_url(args["url"])
    origin = origin_of(base_url)

    # Baseline: a random nonexistent path, to detect SPA fallbacks returning 200 HTML.
    baseline_hash: str | None = None
    baseline_url = f"{origin}/argus-nonexistent-{uuid.uuid4().hex[:10]}"
    try:
        base_res = ctx.http.get(
            baseline_url, tool="check_exposed_files", category="content_discovery", active=True
        )
        if base_res.status == 200 and base_res.content:
            baseline_hash = hashlib.sha256(base_res.content).hexdigest()
    except OutOfScopeError:
        # Path-restricted scope: still proceed, just without a baseline.
        # Policy errors (inactive testing, budget, kill switch) propagate.
        pass

    exposed: list[dict[str, Any]] = []
    findings: list[int] = []
    checked = 0
    skipped = 0

    for probe in EXPOSURE_PROBES:
        candidate = f"{origin}/{probe['path']}"
        if not ctx.policy.evaluate_url(candidate).allowed:
            skipped += 1
            continue
        try:
            res = ctx.http.get(
                candidate, tool="check_exposed_files", category="content_discovery", active=True
            )
        except OutOfScopeError:
            skipped += 1
            continue
        checked += 1
        if not res.ok or res.status not in (200, 206):
            continue
        if baseline_hash is not None and res.content:
            if hashlib.sha256(res.content).hexdigest() == baseline_hash:
                continue  # SPA fallback, identical to nonexistent path
        matched = False
        signature = ""
        if "magic" in probe:
            if probe["magic"] in res.content:
                matched = True
                signature = f"magic bytes {probe['magic']!r}"
        elif "pattern" in probe:
            if re.search(probe["pattern"], res.text, re.IGNORECASE | re.MULTILINE):
                matched = True
                signature = f"pattern /{probe['pattern']}/"
        if not matched:
            continue

        snippet = re.sub(r"\s+", " ", res.text[:200]).strip()
        entry = {
            "url": candidate,
            "path": probe["path"],
            "title": probe["title"],
            "category": probe["category"],
            "severity": probe["severity"],
            "status": res.status,
            "evidence": f"HTTP {res.status} from GET {candidate} matched {signature}. Snippet: {snippet[:160]}",
        }
        if ctx.store is not None and ctx.run_id:
            ctx.store.add_asset(
                ctx.run_id,
                "exposure",
                candidate,
                source="check_exposed_files",
                metadata={"title": probe["title"], "severity": probe["severity"]},
            )
        if probe.get("record", True):
            fid = _record_finding(
                ctx,
                title=probe["title"],
                category=probe["category"],
                severity=probe["severity"],
                confidence="high",
                target=candidate,
                evidence=entry["evidence"],
                source_tool="check_exposed_files",
            )
            if fid is not None:
                entry["finding_id"] = fid
                findings.append(fid)
        exposed.append(entry)

    return {
        "base_url": base_url,
        "checked": checked,
        "skipped_out_of_scope": skipped,
        "exposed": exposed,
        "findings_recorded": findings,
        "spa_fallback_detected": baseline_hash is not None,
    }


# ---------------------------------------------------------------------------
# Deterministic open-redirect and basic IDOR checks
# ---------------------------------------------------------------------------
OPEN_REDIRECT_PARAMS = ("redirect", "url", "next", "return", "continue", "dest")
OPEN_REDIRECT_PROBE = "https://argus-open-redirect-probe.invalid/redirected"


def _url_with_param(url: str, name: str, value: str) -> str:
    parts = urlsplit(url)
    pairs = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    pairs.append((name, value))
    return urlunsplit((parts.scheme, parts.netloc, parts.path or "/", urlencode(pairs), ""))


def _is_open_redirect_location(target_url: str, location: str, probe: str = OPEN_REDIRECT_PROBE) -> bool:
    if not location:
        return False
    probe_host = (urlsplit(probe).hostname or "").lower()
    try:
        resolved = urljoin(target_url, location.strip())
        location_parts = urlsplit(resolved)
        target_host = (urlsplit(target_url).hostname or "").lower()
    except ValueError:
        return False
    if location_parts.scheme.lower() not in ("http", "https"):
        return False
    host = (location_parts.hostname or "").lower()
    if not host or host == target_host:
        return False
    decoded_location = unquote(location)
    return bool(
        host == probe_host
        or probe_host in host
        or probe in decoded_location
        or probe in resolved
    )


def check_open_redirect(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    """Probe common redirect parameter names for unvalidated Location reflection."""
    url = normalize_url(args["url"])
    raw_params = args.get("parameters")
    if isinstance(raw_params, list) and raw_params:
        parameters = [str(p).strip() for p in raw_params if str(p).strip()]
    else:
        parameters = list(OPEN_REDIRECT_PARAMS)
    probe = str(args.get("value") or OPEN_REDIRECT_PROBE)
    tests: list[dict[str, Any]] = []
    findings: list[int] = []
    vulnerable_params: list[str] = []

    for name in parameters:
        candidate = _url_with_param(url, name, probe)
        res = ctx.http.get(
            candidate,
            tool="check_open_redirect",
            category="http_probe",
            active=False,
        )
        location = res.header("location", "") or (res.blocked_redirect or "")
        external = _is_open_redirect_location(candidate, location, probe)
        entry: dict[str, Any] = {
            "parameter": name,
            "request_url": candidate,
            "status": res.status,
            "location": location,
            "redirects_external": external,
        }
        if res.blocked_redirect:
            entry["blocked_redirect"] = res.blocked_redirect
            entry["block_reason"] = res.block_reason
        if res.error:
            entry["error"] = res.error
        tests.append(entry)
        if not external:
            continue
        vulnerable_params.append(name)
        evidence = (
            f"GET {candidate} returned HTTP {res.status} with Location: {location!r}. "
            f"The unvalidated '{name}' parameter redirects to an external host; "
            "the out-of-scope redirect was not followed."
        )
        fid = _record_finding(
            ctx,
            title=f"Open redirect via '{name}' parameter",
            category="open_redirect",
            severity="medium",
            confidence="high",
            target=url,
            evidence=redact_text(evidence),
            source_tool="check_open_redirect",
        )
        if fid is not None:
            findings.append(fid)
            entry["finding_id"] = fid

    return {
        "url": url,
        "tested": [t["parameter"] for t in tests],
        "tests": tests,
        "vulnerable": bool(vulnerable_params),
        "vulnerable_params": vulnerable_params,
        "findings": [t for t in tests if t.get("redirects_external")],
        "findings_recorded": findings,
        "redirects_followed": False,
    }


_UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_NUMERIC_SEGMENT_RE = re.compile(r"(?:^|/)\d+(?:/|$)")


def _has_object_reference(url: str) -> bool:
    parts = urlsplit(url)
    if _NUMERIC_SEGMENT_RE.search(parts.path or "") or _UUID_RE.search(parts.path or ""):
        return True
    for _key, value in parse_qsl(parts.query, keep_blank_values=True):
        if value.isdigit() or _UUID_RE.fullmatch(value):
            return True
    return bool(_NUMERIC_SEGMENT_RE.search(parts.query or "") or _UUID_RE.search(parts.query or ""))


def _json_shape(value: Any, depth: int = 0) -> Any:
    if depth >= 6:
        return type(value).__name__
    if isinstance(value, dict):
        return {str(k): _json_shape(v, depth + 1) for k, v in sorted(value.items(), key=lambda kv: str(kv[0]))}
    if isinstance(value, list):
        if not value:
            return ["list"]
        return ["list", _json_shape(value[0], depth + 1)]
    if value is None:
        return "null"
    return type(value).__name__


def _json_key_similarity(a: Any, b: Any) -> bool:
    if isinstance(a, dict) and isinstance(b, dict):
        keys_a, keys_b = set(a), set(b)
        if not keys_a or not keys_b:
            return False
        overlap = len(keys_a & keys_b) / max(1, len(keys_a | keys_b))
        if overlap < 0.75:
            return False
        for key in keys_a & keys_b:
            if isinstance(a[key], dict) and isinstance(b[key], dict):
                if not _json_key_similarity(a[key], b[key]):
                    return False
        return True
    if isinstance(a, list) and isinstance(b, list):
        if not a or not b:
            return True
        return _json_key_similarity(a[0], b[0])
    if isinstance(a, dict) or isinstance(b, dict) or isinstance(a, list) or isinstance(b, list):
        return type(a) is type(b)
    return type(a) is type(b)


def _bodies_similar(text_a: str, text_b: str) -> bool:
    if not text_a.strip() or not text_b.strip():
        return False
    try:
        json_a = json.loads(text_a)
        json_b = json.loads(text_b)
    except (json.JSONDecodeError, TypeError, ValueError):
        parsed_both = False
    else:
        parsed_both = True
        return _json_key_similarity(json_a, json_b)
    # If only one side looks like JSON, treat them as different shapes.
    if not parsed_both:
        for text in (text_a, text_b):
            try:
                json.loads(text)
            except (json.JSONDecodeError, TypeError, ValueError):
                continue
            return False

    norm_a = re.sub(r"\s+", " ", text_a).strip()
    norm_b = re.sub(r"\s+", " ", text_b).strip()
    if norm_a == norm_b:
        return True
    len_a, len_b = len(norm_a), len(norm_b)
    if min(len_a, len_b) / max(1, max(len_a, len_b)) < 0.4:
        return False
    tokens_a = set(re.findall(r"[A-Za-z0-9_.@:-]+", norm_a.lower()))
    tokens_b = set(re.findall(r"[A-Za-z0-9_.@:-]+", norm_b.lower()))
    if tokens_a and tokens_b:
        jaccard = len(tokens_a & tokens_b) / max(1, len(tokens_a | tokens_b))
        if jaccard >= 0.6:
            return True
    return difflib.SequenceMatcher(None, norm_a[:4000], norm_b[:4000]).ratio() >= 0.65


def _redacted_response(res: Any, profile_name: str) -> dict[str, Any]:
    body = redact_text(res.text[:600])
    headers = redact_headers(res.headers)
    return {
        "profile": profile_name,
        "request_url": redact_text(res.url),
        "status": res.status,
        "headers": headers,
        "body_length": len(res.content),
        "body_snippet": body,
    }


def check_idor_basic(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    """Replay a URL under two auth profiles and flag cross-profile reads."""
    url = normalize_url(args["url"])
    available = list(ctx.policy.auth_profiles)
    if len(available) < 2:
        return {
            "url": url,
            "skipped": True,
            "reason": "requires at least two auth profiles in scope.yaml",
            "profiles": available,
            "vulnerable": False,
            "findings_recorded": [],
        }

    profile_a = str(args.get("profile_a") or available[0])
    profile_b = str(args.get("profile_b") or next((p for p in available if p != profile_a), ""))
    if not profile_b:
        return {
            "url": url,
            "skipped": True,
            "reason": "requires two distinct auth profiles",
            "profiles": available,
            "vulnerable": False,
            "findings_recorded": [],
        }
    if profile_a not in ctx.policy.auth_profiles:
        raise ValueError(
            f"unknown auth profile {profile_a!r}; available profiles: {', '.join(available)}"
        )
    if profile_b not in ctx.policy.auth_profiles:
        raise ValueError(
            f"unknown auth profile {profile_b!r}; available profiles: {', '.join(available)}"
        )
    if profile_a == profile_b:
        return {
            "url": url,
            "skipped": True,
            "reason": "requires two distinct auth profiles",
            "profiles": available,
            "vulnerable": False,
            "findings_recorded": [],
        }

    url_norm = url
    res_a = ctx.http.request(
        "GET",
        url_norm,
        tool="check_idor_basic",
        category="http_probe",
        active=False,
        max_redirects=0,
        auth_profile=profile_a,
    )
    res_b = ctx.http.request(
        "GET",
        url_norm,
        tool="check_idor_basic",
        category="http_probe",
        active=False,
        max_redirects=0,
        auth_profile=profile_b,
    )
    similar = _bodies_similar(res_a.text, res_b.text)
    vulnerable = bool(res_a.status == 200 and res_b.status == 200 and similar)
    findings: list[int] = []
    evidence_text = ""
    if vulnerable:
        response_a = _redacted_response(res_a, profile_a)
        response_b = _redacted_response(res_b, profile_b)
        evidence_text = json.dumps(
            {
                "owner_profile": profile_a,
                "other_profile": profile_b,
                "request": {"method": "GET", "url": url_norm},
                "responses": {
                    "profile_a": response_a,
                    "profile_b": response_b,
                },
                "note": "Both profiles returned HTTP 200 with a similar response body shape; credential headers/cookies are redacted.",
            },
            indent=2,
            default=str,
        )
        fid = _record_finding(
            ctx,
            title=f"IDOR: profile '{profile_b}' can read resource accessible to '{profile_a}'",
            category="idor",
            severity="high",
            confidence="high",
            target=url,
            evidence=redact_text(evidence_text)[:5000],
            source_tool="check_idor_basic",
        )
        if fid is not None:
            findings.append(fid)

    return {
        "url": url,
        "has_object_reference": _has_object_reference(url),
        "profiles": available,
        "profile_a": profile_a,
        "profile_b": profile_b,
        "status_a": res_a.status,
        "status_b": res_b.status,
        "similar_body_shape": similar,
        "vulnerable": vulnerable,
        "findings_recorded": findings,
    }
