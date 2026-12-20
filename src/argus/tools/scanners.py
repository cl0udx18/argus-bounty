"""External scanner integrations (nuclei) constrained by the scope guard."""

from __future__ import annotations

import json
import math
import shutil
import subprocess
from typing import Any
from urllib.parse import urlsplit

from ..redaction import redact_text
from ..safety import OutOfScopeError
from . import actions
from .base import ToolContext
from .web import normalize_url

NUCLEI_SEVERITIES = "medium,high,critical"
NUCLEI_NOT_FOUND = "nuclei not found on PATH"

_TEMPLATE_CATEGORY_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("open-redirect", "open_redirect", "redirect"), "open_redirect"),
    (("idor", "insecure-direct-object", "bola"), "idor"),
    (("cors",), "cors"),
    (("xss", "cross-site-scripting"), "xss"),
    (("sqli", "sql-injection"), "sqli"),
    (("ssrf",), "ssrf"),
    (("csrf",), "csrf"),
    (("takeover",), "subdomain_takeover"),
    (("exposure", "exposed", "backup", "git", "env", "disclosure", "leak"), "exposure"),
    (("auth", "default-login", "login"), "auth"),
    (("misconfig", "headers", "tls"), "misconfig"),
)


def _category_for(result: dict[str, Any], template_id: str) -> str:
    info = result.get("info") if isinstance(result.get("info"), dict) else {}
    haystack_parts: list[str] = [template_id.lower()]
    tags = info.get("tags")
    if isinstance(tags, list):
        haystack_parts.extend(str(t).lower() for t in tags)
    elif isinstance(tags, str):
        haystack_parts.extend(part.strip().lower() for part in tags.split(","))
    classification = info.get("classification")
    if isinstance(classification, dict):
        for key in ("cve-id", "cwe-id"):
            value = classification.get(key)
            if isinstance(value, list):
                haystack_parts.extend(str(v).lower() for v in value)
    haystack = " ".join(haystack_parts)
    for needles, category in _TEMPLATE_CATEGORY_HINTS:
        if any(needle in haystack for needle in needles):
            return category
    return "other"


def _parse_nuclei_output(stdout: str) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    text = (stdout or "").strip()
    if not text:
        return results
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(obj, list):
            results.extend(item for item in obj if isinstance(item, dict))
        elif isinstance(obj, dict):
            results.append(obj)
    if results:
        return results
    # Fallback for a pretty-printed single JSON document/array.
    try:
        whole = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return results
    if isinstance(whole, list):
        results.extend(item for item in whole if isinstance(item, dict))
    elif isinstance(whole, dict):
        results.append(whole)
    return results


def _coerce_finding_target(
    ctx: ToolContext,
    matched_at: str,
    host: str,
    targets: list[str],
) -> str:
    candidates: list[str] = []
    if matched_at:
        candidates.append(matched_at)
    if host:
        candidates.append(host)
    for candidate in candidates:
        if "://" in candidate:
            try:
                normalized = normalize_url(candidate)
            except ValueError:
                continue
            if ctx.policy.evaluate_url(normalized).allowed:
                return normalized
        else:
            host_part = candidate.split("/", 1)[0].lower()
            for target in targets:
                try:
                    if (urlsplit(target).hostname or "").lower() == host_part:
                        return target
                except ValueError:
                    continue
    # Fall back to the first authorized target; nuclei was only pointed at
    # authorized URLs, so this can never point outside scope.
    return targets[0]


def _summarize_result(
    result: dict[str, Any],
    *,
    targets: list[str],
    ctx: ToolContext,
) -> dict[str, Any]:
    info = result.get("info") if isinstance(result.get("info"), dict) else {}
    template_id = str(
        result.get("template-id")
        or result.get("template_id")
        or result.get("templateID")
        or info.get("template-id")
        or "nuclei"
    )
    name = str(info.get("name") or result.get("name") or template_id or "nuclei finding")
    severity = str(info.get("severity") or result.get("severity") or "medium").strip().lower()
    if severity not in actions.SEVERITIES:
        severity = "medium"
    matched_at = str(
        result.get("matched-at")
        or result.get("matched_at")
        or result.get("url")
        or result.get("host")
        or (targets[0] if targets else "")
    )
    host = str(result.get("host") or "")
    target = _coerce_finding_target(ctx, matched_at, host, targets)
    category = _category_for(result, template_id)
    tags = info.get("tags")
    if isinstance(tags, str):
        tags = [part.strip() for part in tags.split(",") if part.strip()]
    elif isinstance(tags, list):
        tags = [str(t) for t in tags]
    else:
        tags = []
    extracted = result.get("extracted-results")
    if not isinstance(extracted, list):
        extracted = [] if extracted in (None, "") else [str(extracted)]
    extracted = [str(item) for item in extracted[:10]]
    matcher = str(result.get("matcher-name") or result.get("matcher_name") or "")

    description = str(info.get("description") or "").strip()
    evidence_parts = [
        f"Nuclei template {template_id!r} ({name}) matched {matched_at or target}.",
        f"Severity: {severity}",
    ]
    if matcher:
        evidence_parts.append(f"Matcher: {matcher}")
    if extracted:
        evidence_parts.append(f"Extracted: {', '.join(extracted)}")
    if description:
        evidence_parts.append(f"Description: {description[:400]}")
    for key in ("request", "response"):
        snippet = result.get(key)
        if isinstance(snippet, str) and snippet.strip():
            evidence_parts.append(f"{key.capitalize()} snippet: {snippet[:500]}")
    evidence = redact_text("\n".join(evidence_parts))[:5000]

    reproduction = ""
    curl_command = result.get("curl-command") or result.get("curl_command")
    if isinstance(curl_command, str) and curl_command.strip():
        reproduction = redact_text(f"Reproduce with:\n{curl_command}")[:2500]

    title = f"Nuclei: {name}"[:200]
    finding_args: dict[str, Any] = {
        "title": title,
        "category": category,
        "severity": severity,
        "confidence": "high" if extracted or matcher else "medium",
        "target": target,
        "evidence": evidence,
        "reproduction": reproduction,
        "source_tool": "nuclei_scan",
    }
    finding_id: int | None = None
    duplicate = False
    try:
        recorded = actions.record_finding(ctx, finding_args)
        if recorded.get("recorded") and isinstance(recorded.get("id"), int):
            finding_id = recorded["id"]
            duplicate = bool(recorded.get("duplicate"))
    except ValueError:
        # Finding target was not in scope (should not happen with the target
        # coercion above); keep the scan result without recording it.
        finding_id = None

    summary: dict[str, Any] = {
        "template_id": template_id,
        "name": name,
        "severity": severity,
        "category": category,
        "matched_at": matched_at,
        "target": target,
        "matcher": matcher,
        "extracted_results": extracted,
        "tags": tags,
        "finding_id": finding_id,
        "duplicate": duplicate,
    }
    return summary


def nuclei_scan(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    """Run the local ``nuclei`` binary against URLs authorized in this run."""
    explicit_single = isinstance(args.get("url"), str) and bool(str(args["url"]).strip())
    requested: list[str] = []
    if explicit_single:
        requested.append(str(args["url"]))
    raw_urls = args.get("urls")
    if isinstance(raw_urls, list):
        requested.extend(str(item) for item in raw_urls if str(item).strip())

    max_urls = max(1, min(int(args.get("max_urls", 20)), 100))
    severity = str(args.get("severity") or NUCLEI_SEVERITIES).strip()
    if not severity:
        severity = NUCLEI_SEVERITIES

    targets: list[str] = []
    seen: set[str] = set()
    skipped: list[str] = []

    def add_target(candidate_raw: str, *, from_list: bool) -> None:
        candidate = normalize_url(candidate_raw)
        if candidate in seen:
            return
        if len(targets) >= max_urls:
            return
        try:
            ctx.guard.authorize_request(
                candidate,
                tool="nuclei_scan",
                category="http_active",
                method="GET",
                active=True,
            )
        except OutOfScopeError as exc:
            if from_list:
                skipped.append(candidate_raw)
                return
            raise exc
        seen.add(candidate)
        targets.append(candidate)

    if requested:
        for raw in requested:
            add_target(raw, from_list=not explicit_single or raw != requested[0])
    else:
        for raw in list(ctx.guard.authorized_urls)[:max_urls]:
            try:
                add_target(raw, from_list=False)
            except OutOfScopeError:
                skipped.append(raw)
        if not targets:
            binary = shutil.which("nuclei")
            if not binary:
                return {
                    "ok": False,
                    "error": NUCLEI_NOT_FOUND,
                    "scanned": 0,
                    "targets": [],
                    "skipped": skipped,
                    "results": [],
                    "findings_found": 0,
                    "findings_recorded": [],
                }

    if not targets:
        return {
            "ok": False,
            "error": "no authorized URLs to scan; probe a target or pass an in-scope url first",
            "scanned": 0,
            "targets": [],
            "skipped": skipped,
            "results": [],
            "findings_found": 0,
            "findings_recorded": [],
        }

    binary = shutil.which("nuclei")
    if not binary:
        return {
            "ok": False,
            "error": NUCLEI_NOT_FOUND,
            "scanned": 0,
            "targets": targets,
            "skipped": skipped,
            "results": [],
            "findings_found": 0,
            "findings_recorded": [],
        }

    rate_limit = max(1, int(round(float(ctx.policy.rate_limit.requests_per_second))))
    try:
        http_timeout = max(1, int(math.ceil(float(ctx.settings.http.timeout))))
    except (TypeError, ValueError):
        http_timeout = 10
    command = [
        binary,
        "-jsonl",
        "-silent",
        "-nc",
        "-disable-update-check",
        "-severity",
        severity,
        "-rate-limit",
        str(rate_limit),
        "-timeout",
        str(http_timeout),
    ]
    for target in targets:
        command.extend(["-target", target])

    scan_timeout = max(30.0, float(ctx.settings.http.timeout) * max(1, len(targets)) * 2.0)
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=scan_timeout,
            check=False,
        )
    except FileNotFoundError:
        return {
            "ok": False,
            "error": NUCLEI_NOT_FOUND,
            "scanned": 0,
            "targets": targets,
            "results": [],
            "findings_found": 0,
            "findings_recorded": [],
        }
    except subprocess.TimeoutExpired as exc:
        stdout = exc.stdout or ""
        if isinstance(stdout, bytes):
            stdout = stdout.decode("utf-8", errors="replace")
        parsed_timeout = _parse_nuclei_output(stdout)
        return {
            "ok": False,
            "error": f"nuclei scan timed out after {int(scan_timeout)}s",
            "scanned": len(targets),
            "targets": targets,
            "results": parsed_timeout,
            "findings_found": len(parsed_timeout),
            "findings_recorded": [],
        }
    except OSError as exc:
        return {
            "ok": False,
            "error": f"failed to execute nuclei: {exc}",
            "scanned": 0,
            "targets": targets,
            "results": [],
            "findings_found": 0,
            "findings_recorded": [],
        }

    returncode = getattr(proc, "returncode", 0)
    stdout = getattr(proc, "stdout", "") or ""
    stderr = getattr(proc, "stderr", "") or ""
    if isinstance(stdout, bytes):
        stdout = stdout.decode("utf-8", errors="replace")
    if isinstance(stderr, bytes):
        stderr = stderr.decode("utf-8", errors="replace")
    parsed = _parse_nuclei_output(stdout)
    if returncode not in (0, None) and not parsed:
        return {
            "ok": False,
            "error": f"nuclei exited with code {returncode}: {stderr.strip()[:300]}".strip(),
            "scanned": len(targets),
            "targets": targets,
            "returncode": returncode,
            "results": [],
            "findings_found": 0,
            "findings_recorded": [],
        }

    summaries: list[dict[str, Any]] = []
    findings_recorded: list[int] = []
    for raw_result in parsed:
        summary = _summarize_result(raw_result, targets=targets, ctx=ctx)
        summaries.append(summary)
        if summary.get("finding_id") is not None:
            findings_recorded.append(int(summary["finding_id"]))

    response: dict[str, Any] = {
        "ok": True,
        "targets": targets,
        "scanned": len(targets),
        "severity_filter": severity,
        "rate_limit": rate_limit,
        "timeout_seconds": http_timeout,
        "returncode": returncode,
        "results": summaries,
        "findings_found": len(summaries),
        "findings_recorded": findings_recorded,
    }
    if skipped:
        response["skipped"] = skipped
    if returncode not in (0, None):
        response["warning"] = f"nuclei exited with code {returncode}"
    if stderr.strip() and returncode not in (0, None):
        response["stderr"] = stderr.strip()[:500]
    return response
