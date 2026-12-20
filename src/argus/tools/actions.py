"""Agent action tools: generic HTTP request, finding recording, inventory access."""

from __future__ import annotations

from typing import Any

from ..safety import SAFE_METHODS
from .base import ToolContext
from .web import normalize_url

SEVERITIES = ["info", "low", "medium", "high", "critical"]
CONFIDENCES = ["low", "medium", "high"]
CATEGORIES = [
    "exposure", "misconfig", "cors", "xss", "sqli", "ssrf", "idor", "open_redirect",
    "auth", "authz", "csrf", "info_leak", "subdomain_takeover", "other",
]


def http_request(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    method = str(args.get("method", "GET")).upper()
    url = normalize_url(args["url"])
    raw_headers = args.get("headers")
    headers = dict(raw_headers) if isinstance(raw_headers, dict) and raw_headers else None
    params = args.get("params") or None
    json_body = args.get("json_body")
    data = args.get("data")
    body = args.get("body")
    if isinstance(data, str) and data:
        has_content_type = headers and any(k.lower() == "content-type" for k in headers)
        if not has_content_type:
            headers = dict(headers or {})
            headers["Content-Type"] = "application/x-www-form-urlencoded"
    max_body_chars = max(100, min(int(args.get("max_body_chars", 1500)), 20000))
    max_redirects = max(0, min(int(args.get("max_redirects", 3)), ctx.settings.http.max_redirects))

    is_safe = method in SAFE_METHODS
    category = "http_probe" if is_safe else "http_active"
    content = body.encode("utf-8") if isinstance(body, str) else None

    res = ctx.http.request(
        method,
        url,
        tool="http_request",
        category=category,
        active=not is_safe,
        headers=headers,
        params=params,
        json_body=json_body,
        data=data,
        content=content,
        max_redirects=max_redirects,
    )
    if ctx.store is not None and ctx.run_id and res.ok:
        ctx.store.add_asset(
            ctx.run_id,
            "url",
            res.final_url,
            source="http_request",
            metadata={"method": method, "status": res.status},
        )
    summary = res.summary(body_chars=max_body_chars)
    summary["ok"] = res.ok
    return summary


def record_finding(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    title = str(args["title"]).strip()
    category = str(args["category"]).strip().lower()
    severity = str(args["severity"]).strip().lower()
    confidence = str(args["confidence"]).strip().lower()
    target = str(args["target"]).strip()
    evidence = str(args["evidence"]).strip()
    reproduction = str(args.get("reproduction", "")).strip()
    source_tool = str(args.get("source_tool", "agent")).strip() or "agent"

    if not title:
        raise ValueError("title must not be empty")
    if not evidence:
        raise ValueError("evidence must not be empty - findings require concrete evidence")
    if severity not in SEVERITIES:
        raise ValueError(f"severity must be one of {SEVERITIES}")
    if confidence not in CONFIDENCES:
        raise ValueError(f"confidence must be one of {CONFIDENCES}")

    # The reported target must itself be in scope (integrity check on findings).
    if "://" in target:
        decision = ctx.policy.evaluate_url(target)
    else:
        decision = ctx.policy.evaluate_host(target)
    if not decision.allowed:
        raise ValueError(f"finding target is not in scope: {decision.reason} ({target})")

    if ctx.store is None or not ctx.run_id:
        return {"recorded": False, "message": "no store attached to this session"}

    finding_id, created = ctx.store.add_finding(
        ctx.run_id,
        title=title[:200],
        category=category[:40],
        severity=severity,
        confidence=confidence,
        target=target,
        evidence=evidence[:5000],
        reproduction=reproduction[:3000],
        source_tool=source_tool[:60],
    )
    if created:
        return {
            "recorded": True,
            "duplicate": False,
            "id": finding_id,
            "message": f"finding recorded (id={finding_id})",
        }
    return {
        "recorded": True,
        "duplicate": True,
        "id": finding_id,
        "message": f"identical finding already exists (id={finding_id}); not duplicated",
    }


def list_assets(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    auth = ctx.auth_context()
    if ctx.store is None or not ctx.run_id:
        return {
            "assets": [],
            "counts": {},
            "auth_profile": auth["active"],
            "active_auth": auth["active"],
            "auth_profiles": auth["available"],
            "auth": auth,
        }
    kind = args.get("kind")
    assets = ctx.store.list_assets(ctx.run_id, kind)
    counts = ctx.store.count_assets(ctx.run_id)
    limit = 300
    items = [
        {
            "kind": a["kind"],
            "value": a["value"],
            "source": a["source"],
            "metadata": a["metadata"],
        }
        for a in assets[:limit]
    ]
    return {
        "kind_filter": kind or "all",
        "counts": counts,
        "returned": len(items),
        "total": len(assets),
        "assets": items,
        "auth_profile": auth["active"],
        "active_auth": auth["active"],
        "auth_profiles": auth["available"],
        "auth": auth,
    }


def list_findings(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    if ctx.store is None or not ctx.run_id:
        return {"findings": []}
    findings = ctx.store.list_findings(ctx.run_id)
    return {
        "count": len(findings),
        "findings": [
            {
                "id": f["id"],
                "title": f["title"],
                "category": f["category"],
                "severity": f["severity"],
                "confidence": f["confidence"],
                "target": f["target"],
                "evidence": f["evidence"][:600],
            }
            for f in findings[:100]
        ],
    }


def get_scope(ctx: ToolContext, args: dict[str, Any]) -> dict[str, Any]:
    snapshot = ctx.guard.limiter.snapshot()
    auth = ctx.auth_context()
    return {
        "program": ctx.policy.program,
        "platform": ctx.policy.platform,
        "in_scope": ctx.policy.in_scope_raw(),
        "out_of_scope": ctx.policy.out_of_scope_raw(),
        "forbidden_categories": ctx.policy.forbidden,
        "forbidden_methods": ctx.policy.forbidden_methods,
        "active_testing": ctx.active,
        "block_private_ips": ctx.policy.block_private_ips,
        "rate_limit": {
            "requests_per_second": ctx.policy.rate_limit.requests_per_second,
            "concurrency": ctx.policy.rate_limit.concurrency,
            "max_requests": ctx.policy.rate_limit.max_requests,
        },
        "budget": {
            "requests_used": snapshot.used,
            "requests_remaining": snapshot.remaining,
            "requests_max": snapshot.max_requests,
        },
        "auth_profile": auth["active"],
        "active_auth": auth["active"],
        "auth_profiles": auth["available"],
        "auth": auth,
    }
