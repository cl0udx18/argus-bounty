"""Web assessment tools: probing, crawling, header audit, exposure checks."""

from __future__ import annotations

import hashlib
import re
import uuid
from collections import deque
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlsplit, urlunsplit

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
