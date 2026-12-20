"""Deterministic recon pipeline and non-LLM hunt fallback."""

from __future__ import annotations

from typing import Any, Callable

from .tools.base import ToolContext, ToolRegistry

ProgressFn = Callable[[str], None]


def _noop(message: str) -> None:  # pragma: no cover - trivial
    pass


def _is_budget_error(res: dict[str, Any]) -> bool:
    return res.get("error_type") in ("BudgetExceededError", "KillSwitchError")


def run_recon(
    ctx: ToolContext,
    registry: ToolRegistry,
    targets: list[str],
    *,
    on_progress: ProgressFn = _noop,
) -> dict[str, Any]:
    """Passive-first reconnaissance: DNS, CT subdomains, probing, crawling, headers."""
    settings = ctx.settings
    policy = ctx.policy
    notes: list[str] = []
    errors: list[str] = []
    budget_exhausted = False

    def execute(tool: str, args: dict[str, Any]) -> dict[str, Any]:
        nonlocal budget_exhausted
        if ctx.guard.kill_switch.engaged():
            budget_exhausted = True
            return {
                "ok": False,
                "denied": True,
                "error_type": "KillSwitchError",
                "error": ctx.guard.kill_switch.message(),
            }
        res = registry.execute(ctx, tool, args)
        if _is_budget_error(res):
            budget_exhausted = True
            notes.append(f"{tool}: {res.get('error')}")
        return res

    # ---- 1. DNS + subdomain enumeration on bare-host targets ----------------
    discovered: list[str] = []
    discovered_seen: set[str] = set()

    def add_discovered(host: str) -> None:
        host = host.strip().lower().rstrip(".")
        if host and host not in discovered_seen:
            discovered_seen.add(host)
            discovered.append(host)

    for target in targets:
        if budget_exhausted:
            break
        if "://" in target:
            continue
        host = target.strip().lower().rstrip(".")
        on_progress(f"DNS lookup: {host}")
        dns_res = execute("dns_lookup", {"host": host})
        if dns_res.get("ok"):
            records = dns_res["result"].get("records", {})
            a_records = records.get("A", [])
            if a_records:
                on_progress(f"  A {host} -> {', '.join(a_records[:4])}")
            elif dns_res["result"].get("errors"):
                notes.append(f"dns_lookup({host}): {dns_res['result']['errors']}")
        elif dns_res.get("denied"):
            errors.append(f"dns_lookup({host}): {dns_res.get('error')}")
        else:
            errors.append(f"dns_lookup({host}): {dns_res.get('error')}")
        if budget_exhausted:
            break

        use_ct = bool(settings.recon.use_ct)
        use_wordlist = bool(settings.recon.subdomain_bruteforce and ctx.active)
        if not use_ct and not use_wordlist:
            continue
        on_progress(f"Subdomain enumeration: {host} (ct={use_ct}, wordlist={use_wordlist})")
        sub_res = execute(
            "subdomain_enum",
            {"domain": host, "use_ct": use_ct, "use_wordlist": use_wordlist},
        )
        if sub_res.get("ok"):
            result = sub_res["result"]
            subs = result.get("subdomains", [])
            for note in result.get("notes", []):
                notes.append(f"subdomain_enum({host}): {note}")
            for sub in subs:
                add_discovered(sub)
            on_progress(f"  {len(subs)} in-scope subdomain(s) discovered")
        elif sub_res.get("denied"):
            notes.append(f"subdomain_enum({host}) skipped: {sub_res.get('error')}")
        elif not _is_budget_error(sub_res):
            notes.append(f"subdomain_enum({host}) failed: {sub_res.get('error')}")

    # ---- 2. Probe candidates for live HTTP services --------------------------
    candidates: list[str] = []
    seen_candidates: set[str] = set()
    for item in list(targets) + discovered:
        key = item.lower()
        if key not in seen_candidates:
            seen_candidates.add(key)
            candidates.append(item)

    max_hosts = max(1, settings.recon.max_hosts)
    if len(candidates) > max_hosts:
        notes.append(f"candidate hosts capped at {max_hosts} (of {len(candidates)})")
        candidates = candidates[:max_hosts]

    max_probe_urls = max(1, settings.recon.max_probe_urls)
    live_urls: list[dict[str, Any]] = []
    probed = 0

    for candidate in candidates:
        if budget_exhausted:
            break
        if probed >= max_probe_urls:
            notes.append(f"HTTP probing capped at {max_probe_urls} URLs")
            break
        if "://" in candidate:
            attempts = [candidate]
        else:
            host = candidate.lower().rstrip(".")
            attempts = [f"https://{host}/", f"http://{host}/"]
        for url in attempts:
            if probed >= max_probe_urls or budget_exhausted:
                break
            # Lexical pre-filter to avoid wasted requests on apexes outside a wildcard.
            if not policy.evaluate_url(url).allowed:
                continue
            probed += 1
            res = execute("http_probe", {"url": url})
            if res.get("ok"):
                result = res["result"]
                live = {
                    "url": url,
                    "final_url": result.get("final_url", url),
                    "status": result.get("status"),
                    "title": result.get("title", ""),
                    "tech": result.get("tech", []),
                }
                live_urls.append(live)
                on_progress(f"Live: {live['final_url']} [{live['status']}] {live['title'][:70]}")
                break
            if res.get("error_type") == "OutOfScopeError":
                # https denied vs http allowed is handled by the lexical pre-filter;
                # an out-of-scope denial here is final for this candidate.
                break
            if res.get("denied"):
                errors.append(f"http_probe {url}: {res.get('error')}")
                break
            if res.get("error_type") == "BudgetExceededError":
                break
            # Transport error: remember it and try the next scheme.
            err = res.get("error") or "request failed"
            if "://" in candidate:
                errors.append(f"http_probe {url}: {err}")
            if res.get("ok") is False and isinstance(res.get("result"), dict):
                errors.append(f"http_probe {url}: {err}")

    # ---- 3. Crawl live roots ---------------------------------------------------
    crawl_summaries: list[dict[str, Any]] = []
    endpoints_all: set[str] = set()
    forms_all: list[dict[str, Any]] = []
    scripts_all: set[str] = set()
    endpoint_total = 0

    for live in live_urls:
        if budget_exhausted:
            break
        target_url = live.get("final_url") or live["url"]
        on_progress(f"Crawling: {target_url}")
        res = execute(
            "crawl_links",
            {
                "url": target_url,
                "max_pages": settings.recon.crawl_max_pages,
                "max_depth": settings.recon.crawl_max_depth,
            },
        )
        if res.get("ok"):
            result = res["result"]
            endpoints_all.update(result.get("endpoints", []))
            forms_all.extend(result.get("forms", []))
            scripts_all.update(result.get("scripts", []))
            endpoint_total += int(result.get("endpoints_total", 0))
            crawl_summaries.append(
                {
                    "url": live["url"],
                    "pages_crawled": result.get("pages_crawled", 0),
                    "links_total": result.get("links_total", 0),
                    "endpoints_total": result.get("endpoints_total", 0),
                    "forms": len(result.get("forms", [])),
                    "blocked_by_scope": result.get("blocked_by_scope", 0),
                }
            )
            on_progress(
                f"  crawled {result.get('pages_crawled', 0)} page(s), "
                f"{result.get('endpoints_total', 0)} endpoint candidate(s)"
            )
        elif not _is_budget_error(res) and not res.get("denied"):
            errors.append(f"crawl_links {target_url}: {res.get('error')}")

    # ---- 4. Security header audits ------------------------------------------------
    header_checks: list[dict[str, Any]] = []
    for live in live_urls[:max_probe_urls]:
        if budget_exhausted:
            break
        target_url = live.get("final_url") or live["url"]
        res = execute("check_security_headers", {"url": target_url})
        if res.get("ok"):
            result = res["result"]
            header_checks.append(
                {
                    "url": result.get("final_url", target_url),
                    "missing_headers": [m["header"] for m in result.get("missing_headers", [])],
                    "issues_count": len(result.get("issues", [])),
                    "findings_recorded": result.get("findings_recorded", []),
                    "cors": result.get("cors", {}),
                }
            )
        elif not _is_budget_error(res) and not res.get("denied"):
            errors.append(f"check_security_headers {target_url}: {res.get('error')}")

    inventory: dict[str, Any] = {
        "targets": targets,
        "live_urls": live_urls,
        "subdomains_total": len(discovered),
        "subdomains_sample": discovered[:200],
        "endpoints_total": endpoint_total,
        "endpoints_sample": sorted(endpoints_all)[:100],
        "forms_sample": forms_all[:30],
        "scripts_sample": sorted(scripts_all)[:30],
        "header_checks": header_checks,
        "crawl": crawl_summaries,
        "notes": notes[:40],
        "errors": errors[:20],
        "budget_exhausted": budget_exhausted,
    }
    return inventory


def run_quick_probe(
    ctx: ToolContext,
    registry: ToolRegistry,
    targets: list[str],
    *,
    on_progress: ProgressFn = _noop,
) -> dict[str, Any]:
    """Lightweight inventory for ``--mode hunt``: probe targets, no enumeration/crawl."""
    policy = ctx.policy
    notes: list[str] = []
    errors: list[str] = []
    live_urls: list[dict[str, Any]] = []
    max_probe_urls = max(1, ctx.settings.recon.max_probe_urls)
    probed = 0
    for candidate in targets:
        if ctx.guard.kill_switch.engaged():
            notes.append("kill switch engaged; stopping")
            break
        if "://" in candidate:
            attempts = [candidate]
        else:
            host = candidate.lower().rstrip(".")
            attempts = [f"https://{host}/", f"http://{host}/"]
        for url in attempts:
            if probed >= max_probe_urls:
                notes.append(f"HTTP probing capped at {max_probe_urls} URLs")
                break
            if not policy.evaluate_url(url).allowed:
                continue
            probed += 1
            on_progress(f"Probing: {url}")
            res = registry.execute(ctx, "http_probe", {"url": url})
            if res.get("ok"):
                result = res["result"]
                live_urls.append(
                    {
                        "url": url,
                        "final_url": result.get("final_url", url),
                        "status": result.get("status"),
                        "title": result.get("title", ""),
                        "tech": result.get("tech", []),
                    }
                )
                on_progress(f"Live: {result.get('final_url', url)} [{result.get('status')}]")
                break
            if res.get("denied") or res.get("error_type") in ("BudgetExceededError", "KillSwitchError"):
                if not res.get("error_type") == "OutOfScopeError":
                    errors.append(f"http_probe {url}: {res.get('error')}")
                break
            errors.append(f"http_probe {url}: {res.get('error')}")
    return {
        "targets": targets,
        "live_urls": live_urls,
        "subdomains_total": 0,
        "subdomains_sample": [],
        "endpoints_total": 0,
        "endpoints_sample": [],
        "forms_sample": [],
        "scripts_sample": [],
        "header_checks": [],
        "crawl": [],
        "notes": notes,
        "errors": errors,
        "budget_exhausted": bool(notes and "kill switch" in notes[-1]),
    }


def run_deterministic_hunt(
    ctx: ToolContext,
    registry: ToolRegistry,
    inventory: dict[str, Any],
    *,
    on_progress: ProgressFn = _noop,
) -> dict[str, Any]:
    """Deterministic hunt used when no LLM is configured or --no-llm is passed."""
    notes: list[str] = []
    ran: list[dict[str, Any]] = []
    findings: list[int] = []

    live_urls = [item.get("final_url") or item["url"] for item in inventory.get("live_urls", [])]
    if not live_urls:
        notes.append("no live URLs were discovered during recon; nothing to test")
        return {"mode": "deterministic", "ran": ran, "findings_recorded": findings, "notes": notes}

    if not ctx.active:
        notes.append(
            "no LLM configured (or --no-llm): deterministic mode only runs content-discovery "
            "checks when active testing is enabled. Re-run with --active or configure an LLM "
            "provider for agentic testing."
        )
        return {"mode": "deterministic", "ran": ran, "findings_recorded": findings, "notes": notes}

    for url in live_urls[: max(1, ctx.settings.recon.active_max_urls)]:
        if ctx.guard.kill_switch.engaged():
            notes.append("kill switch engaged; stopping")
            break
        on_progress(f"Exposure checks: {url}")
        res = registry.execute(ctx, "check_exposed_files", {"url": url})
        if res.get("ok"):
            result = res["result"]
            exposed = result.get("exposed", [])
            findings.extend(result.get("findings_recorded", []))
            ran.append(
                {
                    "tool": "check_exposed_files",
                    "url": url,
                    "checked": result.get("checked", 0),
                    "exposed": [
                        {"url": e["url"], "title": e["title"], "severity": e["severity"]} for e in exposed
                    ],
                }
            )
            on_progress(f"  {len(exposed)} exposure(s) found ({result.get('checked', 0)} paths checked)")
        else:
            notes.append(f"check_exposed_files({url}): {res.get('error')}")
            if res.get("error_type") in ("BudgetExceededError", "KillSwitchError"):
                break

    notes.append(
        "deterministic mode runs header audits (in recon) and exposure checks only; configure an "
        "LLM provider for agentic validation of IDOR, open redirect, injection, etc."
    )
    return {"mode": "deterministic", "ran": ran, "findings_recorded": findings, "notes": notes}
