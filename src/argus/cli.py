"""Argus command line interface."""

from __future__ import annotations

import json
import os
import re
import sqlite3
import sys
from contextlib import closing
from enum import Enum
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import Any, List, Optional
from urllib.parse import quote, urlsplit, urlunsplit

import click
import typer
from rich.console import Console
from rich.markup import escape
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .agent import build_orchestrator_llm, run_agent
from .config import ConfigError, load_settings
from .llm import LLMError, create_client
from .pipeline import run_deterministic_hunt, run_quick_probe, run_recon
from .redaction import redact_text
from .safety import GuardContext, KillSwitch
from .scope import ScopeError, load_scope
from .storage import Store
from .templates import CONFIG_TEMPLATE, ENV_EXAMPLE, SCOPE_LAB_TEMPLATE, SCOPE_TEMPLATE
from .tools import build_context, build_default_registry

app = typer.Typer(
    add_completion=False,
    no_args_is_help=True,
    help="Argus — agentic bug bounty framework (scoped recon, LLM-driven testing, evidence-backed findings).",
)
scope_app = typer.Typer(help="Scope utilities.", no_args_is_help=True)
runs_app = typer.Typer(help="Inspect previous runs.", no_args_is_help=True)
findings_app = typer.Typer(help="Export findings from previous runs.", no_args_is_help=True)
app.add_typer(scope_app, name="scope")
app.add_typer(runs_app, name="runs")
app.add_typer(findings_app, name="findings")

console = Console()
err_console = Console(stderr=True)


def _esc(value: Any) -> str:
    return escape(str(value))


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"argus {__version__}")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False, "--version", callback=_version_callback, is_eager=True, help="Show version and exit."
    ),
) -> None:
    """Argus — agentic bug bounty framework."""


# ---------------------------------------------------------------------------
# init
# ---------------------------------------------------------------------------
@app.command("init")
def init_command(
    directory: Path = typer.Option(Path("."), "--dir", "-d", help="Directory to write files into."),
    lab: bool = typer.Option(False, "--lab", help="Write a scope file for a local lab (localhost:3000)."),
    force: bool = typer.Option(False, "--force", help="Overwrite existing files."),
) -> None:
    """Create scope.yaml, argus.yaml and .env.example templates."""
    directory.mkdir(parents=True, exist_ok=True)
    files = {
        "scope.yaml": SCOPE_LAB_TEMPLATE if lab else SCOPE_TEMPLATE,
        "argus.yaml": CONFIG_TEMPLATE,
        ".env.example": ENV_EXAMPLE,
    }
    for name, content in files.items():
        path = directory / name
        if path.exists() and not force:
            console.print(f"[yellow]skip[/yellow] {_esc(path)} (already exists; use --force to overwrite)")
            continue
        path.write_text(content, encoding="utf-8")
        console.print(f"[green]wrote[/green] {_esc(path)}")

    console.print("\n[bold]Next steps[/bold]")
    console.print(f"  1. Review {_esc(directory / 'scope.yaml')} and make sure it matches your authorized scope.")
    if lab:
        console.print("  2. Start your lab, e.g. `docker run --rm -p 3000:3000 bkimminich/juice-shop`.")
        console.print("  3. Optional: configure an LLM in argus.yaml or via ARGUS_LLM_* env vars.")
        console.print("  4. Check a URL: [bold]argus scope check http://localhost:3000/ --scope scope.yaml[/bold]")
        console.print("  5. Run: [bold]argus run --scope scope.yaml --mode full[/bold]")
    else:
        console.print("  2. Optional: configure an LLM in argus.yaml or via ARGUS_LLM_* env vars.")
        console.print("  3. Check a URL: [bold]argus scope check https://app.example.com/ --scope scope.yaml[/bold]")
        console.print("  4. Run: [bold]argus run --scope scope.yaml --mode full[/bold]")


# ---------------------------------------------------------------------------
# scope check
# ---------------------------------------------------------------------------
@scope_app.command("check")
def scope_check(
    url: str = typer.Argument(..., help="URL (or host) to check against the scope."),
    scope: Path = typer.Option(Path("scope.yaml"), "--scope", "-s", help="Scope file path."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Check whether a URL is allowed by the scope policy (includes private-IP guard)."""
    try:
        policy = load_scope(scope)
    except ScopeError as exc:
        err_console.print(f"[red]scope error:[/red] {_esc(exc)}")
        raise typer.Exit(2)
    target = url.strip()
    if "://" not in target:
        target = "https://" + target
    guard = GuardContext(policy, active=False)
    decision = guard.evaluate_request(
        target, tool="scope_check", category="http_probe", method="GET", log_denial=False
    )
    payload = {
        "target": target,
        "allowed": decision.allowed,
        "kind": decision.kind,
        "reason": decision.reason,
        "rule": decision.entry.raw if decision.entry else None,
        "program": policy.program,
        "active_testing": policy.active_testing,
    }
    if json_output:
        typer.echo(json.dumps(payload, indent=2))
    else:
        colour = "green" if decision.allowed else "red"
        console.print(f"[{colour}]<{decision.kind}>[/{colour}] {_esc(target)}")
        console.print(f"  reason: {_esc(decision.reason)}")
        if decision.entry is not None:
            console.print(f"  rule:   {_esc(decision.entry.raw)}")
        console.print(f"  program: {_esc(policy.program)}")
    if not decision.allowed:
        raise typer.Exit(1)


# ---------------------------------------------------------------------------
# tools
# ---------------------------------------------------------------------------
@app.command("tools")
def tools_command(as_json: bool = typer.Option(False, "--json", help="Emit JSON.")) -> None:
    """List the tools available to the agent."""
    registry = build_default_registry()
    tools = [
        {
            "name": t.name,
            "category": t.category,
            "active": t.active,
            "description": t.description,
        }
        for t in registry.all()
    ]
    if as_json:
        typer.echo(json.dumps(tools, indent=2))
        return
    table = Table(title="Argus tools")
    table.add_column("Tool", style="bold cyan")
    table.add_column("Category")
    table.add_column("Active gate")
    table.add_column("Description", overflow="fold")
    for t in tools:
        table.add_row(
            _esc(t["name"]),
            _esc(t["category"]),
            "yes" if t["active"] else "no",
            _esc(t["description"]),
        )
    console.print(table)


# ---------------------------------------------------------------------------
# run
# ---------------------------------------------------------------------------
def _print_scope_panel(
    policy: Any,
    mode: str,
    targets: list[str],
    active: bool,
    llm_label: str,
    auth_profile: str = "",
) -> None:
    grid = Table.grid(padding=(0, 2))
    grid.add_column(style="bold")
    grid.add_column()
    grid.add_row("Program", _esc(policy.program) + (f" ({_esc(policy.platform)})" if policy.platform else ""))
    grid.add_row("Authorized by", _esc(policy.authorized_by or "(not set)"))
    grid.add_row("In scope", _esc(", ".join(policy.in_scope_raw())))
    grid.add_row("Out of scope", _esc(", ".join(policy.out_of_scope_raw()) or "(none)"))
    grid.add_row("Forbidden", _esc(", ".join(policy.forbidden) or "(none)"))
    grid.add_row("Forbidden methods", _esc(", ".join(policy.forbidden_methods) or "(none)"))
    grid.add_row(
        "Rate limit",
        f"{policy.rate_limit.requests_per_second} req/s · concurrency {policy.rate_limit.concurrency} · "
        f"max {policy.rate_limit.max_requests} requests",
    )
    grid.add_row("Active testing", "ENABLED" if active else "disabled (passive/recon only)")
    grid.add_row("Private IPs", "blocked" if policy.block_private_ips else "allowed")
    available_profiles = ", ".join(policy.auth_profiles) or "(none)"
    grid.add_row(
        "Auth profile",
        f"{auth_profile or '(unauthenticated)'} · available: {available_profiles}",
    )
    grid.add_row("Mode", mode)
    grid.add_row("Targets", _esc(", ".join(targets)))
    grid.add_row("Agent", _esc(llm_label))
    console.print(Panel(grid, title="Engagement scope", border_style="cyan"))


def _tool_event_printer(progress: Any):
    def on_tool_event(name: str, args: dict[str, Any], result: dict[str, Any]) -> None:
        if result.get("denied"):
            status = "DENIED"
        elif result.get("ok"):
            status = "ok"
        else:
            status = "error"
        target = ""
        for key in ("url", "target", "host", "domain", "title"):
            value = args.get(key)
            if isinstance(value, str) and value:
                target = value
                break
        message = f"tool {name} [{status}] {target}".strip()
        if not result.get("ok"):
            message += f" — {str(result.get('error', ''))[:200]}"
        progress(message)

    return on_tool_event


def _print_run_summary(summary: dict[str, Any], db_path: Path, data_dir: Path) -> None:
    hunted = summary.get("hunt") or {}
    if hunted.get("mode") == "agent":
        final_message = hunted.get("final_message") or "(agent returned no summary)"
        console.print(Panel(_esc(final_message), title="Agent summary", border_style="green"))

    findings = summary.get("findings") or []
    if findings:
        table = Table(title=f"Findings ({len(findings)})")
        table.add_column("ID", justify="right")
        table.add_column("Severity")
        table.add_column("Confidence")
        table.add_column("Category")
        table.add_column("Title", overflow="fold")
        table.add_column("Target", overflow="fold")
        severity_colours = {
            "critical": "bold red", "high": "red", "medium": "yellow", "low": "cyan", "info": "dim",
        }
        for f in findings:
            sev = str(f.get("severity", ""))
            colour = severity_colours.get(sev, "white")
            table.add_row(
                str(f.get("id")),
                f"[{colour}]{_esc(sev)}[/{colour}]",
                _esc(f.get("confidence", "")),
                _esc(f.get("category", "")),
                _esc(f.get("title", "")),
                _esc(f.get("target", "")),
            )
        console.print(table)
    else:
        console.print("[dim]No findings were recorded.[/dim]")

    notes = summary.get("notes") or []
    if notes:
        console.print("[bold]Notes[/bold]")
        for note in notes:
            console.print(f"  • {_esc(note)}")

    guard = summary.get("guard") or {}
    stats = Table(title="Run stats")
    stats.add_column("Metric", style="bold")
    stats.add_column("Value")
    stats.add_row("Run ID", _esc(summary.get("run_id", "")))
    stats.add_row("Mode", _esc(summary.get("mode", "")))
    stats.add_row("Active testing", "yes" if summary.get("active_testing") else "no")
    stats.add_row("HTTP requests", f"{guard.get('requests_used', 0)} / {guard.get('requests_max', '?')}")
    denials = guard.get("denials") or {}
    stats.add_row(
        "Scope/policy denials",
        _esc(", ".join(f"{k}={v}" for k, v in denials.items()) if denials else "none"),
    )
    assets = summary.get("assets") or {}
    stats.add_row(
        "Assets",
        _esc(", ".join(f"{k}={v}" for k, v in assets.items()) if assets else "none"),
    )
    if hunted:
        stats.add_row("Hunt mode", _esc(hunted.get("mode", "")))
        if hunted.get("mode") == "agent":
            stats.add_row(
                "Agent",
                f"{hunted.get('provider')} / {hunted.get('model')} · steps={hunted.get('steps')} · "
                f"tool_calls={hunted.get('tool_calls')} · stopped={hunted.get('stopped_reason')}",
            )
    console.print(stats)
    console.print(
        f"[dim]State: {_esc(db_path)} · Kill switch: create {_esc(data_dir / 'STOP')} to halt the agent.[/dim]"
    )


@app.command("run")
def run_command(
    scope: Path = typer.Option(Path("scope.yaml"), "--scope", "-s", help="Scope file path."),
    config: Optional[Path] = typer.Option(
        None, "--config", "-c", help="Config file path (default: argus.yaml if present)."
    ),
    mode: str = typer.Option("full", "--mode", "-m", help="recon | hunt | full."),
    target: Optional[List[str]] = typer.Option(
        None, "--target", "-t", help="Restrict to specific host/URL (repeatable)."
    ),
    active: bool = typer.Option(
        False, "--active", help="Enable active testing (overrides active_testing: false)."
    ),
    brute: bool = typer.Option(
        False, "--brute", help="Enable built-in subdomain wordlist (needs --active; blocked if 'bruteforce' is forbidden)."
    ),
    no_llm: bool = typer.Option(False, "--no-llm", help="Skip the LLM agent; run deterministic checks only."),
    provider: Optional[str] = typer.Option(
        None, "--provider",
        help="LLM provider override: google|openai|anthropic|ollama|groq|deepseek|none.",
    ),
    model: Optional[str] = typer.Option(None, "--model", help="LLM model override."),
    base_url: Optional[str] = typer.Option(None, "--base-url", help="LLM API base URL override."),
    allow_paid_providers: bool = typer.Option(
        False,
        "--allow-paid-providers",
        help="Explicitly allow paid OpenAI/Anthropic providers (default: false).",
    ),
    auth_profile: Optional[str] = typer.Option(
        None,
        "--auth-profile",
        help="Named auth profile from scope.yaml (default: unauthenticated).",
    ),
    max_steps: Optional[int] = typer.Option(None, "--max-steps", help="Override agent.max_steps."),
    max_tool_calls: Optional[int] = typer.Option(None, "--max-tool-calls", help="Override agent.max_tool_calls."),
    data_dir: Optional[str] = typer.Option(None, "--data-dir", help="Directory for state (default: .argus)."),
    yes: bool = typer.Option(False, "--yes", "-y", help="Skip the authorization confirmation prompt."),
    json_output: bool = typer.Option(False, "--json", help="Emit a machine-readable JSON summary."),
) -> None:
    """Run recon and (optionally) the agent against an authorized scope."""
    mode = (mode or "full").strip().lower()
    if mode not in ("recon", "hunt", "full"):
        err_console.print(f"[red]invalid mode:[/red] {_esc(mode)} (expected recon, hunt or full)")
        raise typer.Exit(2)

    try:
        policy = load_scope(scope)
    except ScopeError as exc:
        err_console.print(f"[red]scope error:[/red] {_esc(exc)}")
        raise typer.Exit(2)

    try:
        settings = load_settings(
            config,
            provider=provider,
            model=model,
            base_url=base_url,
            no_llm=no_llm,
            data_dir=data_dir,
        )
    except ConfigError as exc:
        err_console.print(f"[red]config error:[/red] {_esc(exc)}")
        raise typer.Exit(2)
    if max_steps is not None:
        if max_steps < 1:
            err_console.print("[red]--max-steps must be >= 1[/red]")
            raise typer.Exit(2)
        settings.agent.max_steps = max_steps
    if max_tool_calls is not None:
        if max_tool_calls < 1:
            err_console.print("[red]--max-tool-calls must be >= 1[/red]")
            raise typer.Exit(2)
        settings.agent.max_tool_calls = max_tool_calls
    if allow_paid_providers:
        settings.llm.allow_paid_providers = True
    if brute:
        settings.recon.subdomain_bruteforce = True
    selected_auth_profile = ""
    if auth_profile:
        selected_auth_profile = auth_profile.strip()
        if not policy.get_auth_profile(selected_auth_profile):
            available = ", ".join(policy.auth_profiles) or "(none)"
            err_console.print(
                f"[red]unknown auth profile:[/red] {_esc(auth_profile)} "
                f"(available: {_esc(available)})"
            )
            raise typer.Exit(2)

    effective_active = bool(active or policy.active_testing)

    # Resolve and validate targets
    targets: list[str] = []
    if target:
        for raw in target:
            item = raw.strip()
            if not item:
                continue
            if "://" in item:
                decision = policy.evaluate_url(item)
                ok = decision.allowed
            else:
                host = item.lower().rstrip("/")
                decision = policy.evaluate_host(host)
                ok = decision.allowed or (decision.kind == "not_in_scope" and policy.is_discovery_root(host))
            if not ok:
                err_console.print(f"[red]target not in scope:[/red] {_esc(item)} ({_esc(decision.reason)})")
                raise typer.Exit(2)
            if item not in targets:
                targets.append(item)
    else:
        targets = policy.base_targets()
    if not targets:
        err_console.print(
            "[red]no targets:[/red] the scope has no enumerable hosts/URLs; pass --target explicitly"
        )
        raise typer.Exit(2)

    if not policy.authorized_by or policy.authorized_by.strip().upper() == "CHANGE-ME":
        err_console.print(
            "[yellow]warning:[/yellow] scope file has no 'authorized_by' attestation; "
            "set it to confirm who is authorizing this test."
        )

    llm_label = (
        "deterministic (no LLM)"
        if settings.llm.provider == "none"
        else f"{settings.llm.provider} / {settings.llm.model}"
    )

    if not yes:
        if not sys.stdin.isatty():
            err_console.print(
                "[red]refusing to run non-interactively without --yes[/red] "
                "(confirmation is required to attest authorization)"
            )
            raise typer.Exit(2)
        if not json_output:
            _print_scope_panel(
                policy, mode, targets, effective_active, llm_label, selected_auth_profile
            )
        try:
            confirmed = click.confirm(
                "Do you confirm you are authorized to test every target in this scope and accept the program's rules?",
                default=False,
                err=json_output,
            )
        except (click.Abort, EOFError, KeyboardInterrupt):
            confirmed = False
        if not confirmed:
            err_console.print("Aborted.")
            raise typer.Exit(1)

    data_dir_path = Path(settings.data_dir)
    data_dir_path.mkdir(parents=True, exist_ok=True)
    kill_switch_path = data_dir_path / "STOP"
    if kill_switch_path.exists():
        err_console.print(
            f"[red]kill switch engaged:[/red] {_esc(kill_switch_path)} exists. Remove it to run."
        )
        raise typer.Exit(2)
    db_path = data_dir_path / "argus.db"

    progress_log: list[str] = []

    def progress(message: str) -> None:
        if json_output:
            progress_log.append(message)
        else:
            console.print(f"[dim]· {_esc(message)}[/dim]")

    store = Store(db_path)
    config_snapshot = settings.to_dict()
    config_snapshot["targets"] = targets
    config_snapshot["active_testing"] = effective_active
    config_snapshot["brute"] = bool(brute)
    config_snapshot["auth"] = {
        "active": selected_auth_profile or None,
        "available": list(policy.auth_profiles),
        "profiles": {
            name: profile.public_info() for name, profile in policy.auth_profiles.items()
        },
    }
    run_id = store.create_run(policy.program, str(scope), mode, config_snapshot)

    ctx = build_context(
        policy,
        settings,
        store,
        run_id,
        active=effective_active,
        kill_switch=KillSwitch(kill_switch_path),
        auth_profile=selected_auth_profile or None,
    )
    registry = build_default_registry()

    if not json_output:
        console.print(
            f"[bold]Run {_esc(run_id)}[/bold] · {_esc(policy.program)} · mode={_esc(mode)} · "
            f"active={'yes' if effective_active else 'no'} · agent={_esc(llm_label)}"
        )

    hunted: dict[str, Any] | None = None
    try:
        if mode == "recon":
            inventory = run_recon(ctx, registry, targets, on_progress=progress)
        elif mode == "hunt":
            inventory = run_quick_probe(ctx, registry, targets, on_progress=progress)
        else:
            inventory = run_recon(ctx, registry, targets, on_progress=progress)

        if mode in ("full", "hunt"):
            llm = None
            llm_error: str | None = None
            if not no_llm and settings.llm.provider != "none":
                try:
                    if provider is not None:
                        # Explicit CLI provider selection keeps the historical
                        # direct-client path (useful for self-hosted OpenAI-
                        # compatible test endpoints).
                        llm = create_client(settings.llm)
                    else:
                        llm = build_orchestrator_llm(settings)
                except (LLMError, ConfigError) as exc:
                    llm_error = str(exc)
            if llm is not None:
                active_llm_settings = getattr(llm, "settings", settings.llm)
                progress(
                    f"Starting agent loop (model={active_llm_settings.model}, max_steps={settings.agent.max_steps}, "
                    f"max_tool_calls={settings.agent.max_tool_calls})"
                )
                try:
                    outcome = run_agent(
                        ctx,
                        registry,
                        llm,
                        inventory,
                        max_steps=settings.agent.max_steps,
                        max_tool_calls=settings.agent.max_tool_calls,
                        on_tool_event=_tool_event_printer(progress),
                    )
                    hunted = {
                        "mode": "agent",
                        "provider": active_llm_settings.provider,
                        "model": active_llm_settings.model,
                        "final_message": outcome.final_message,
                        "steps": outcome.steps,
                        "tool_calls": outcome.tool_calls,
                        "stopped_reason": outcome.stopped_reason,
                        "denied_calls": outcome.denied_calls,
                        "failed_calls": outcome.failed_calls,
                    }
                except LLMError as exc:
                    progress(f"LLM error ({exc}); falling back to deterministic hunt")
                    hunted = run_deterministic_hunt(ctx, registry, inventory, on_progress=progress)
                    hunted["llm_error"] = str(exc)
            else:
                if llm_error:
                    progress(f"LLM unavailable ({llm_error}); falling back to deterministic hunt")
                hunted = run_deterministic_hunt(ctx, registry, inventory, on_progress=progress)
    except KeyboardInterrupt:
        store.finish_run(run_id, "interrupted", {"error": "interrupted by user"})
        ctx.http.close()
        store.close()
        err_console.print("\n[yellow]Interrupted.[/yellow]")
        raise typer.Exit(130)
    except Exception as exc:  # noqa: BLE001
        store.finish_run(run_id, "failed", {"error": f"{type(exc).__name__}: {exc}"})
        ctx.http.close()
        store.close()
        err_console.print(f"[red]run failed:[/red] {type(exc).__name__}: {_esc(exc)}")
        raise typer.Exit(1)

    findings = store.list_findings(run_id)
    asset_counts = store.count_assets(run_id)
    guard_stats = ctx.guard.stats()
    requests_recorded = store.count_requests(run_id)
    notes = list(inventory.get("notes", []))
    if hunted:
        notes.extend(hunted.get("notes", []))

    summary: dict[str, Any] = {
        "run_id": run_id,
        "program": policy.program,
        "scope_file": str(scope),
        "mode": mode,
        "active_testing": effective_active,
        "auth_profile": selected_auth_profile or None,
        "llm": {"provider": settings.llm.provider, "model": settings.llm.model},
        "targets": targets,
        "inventory": inventory,
        "hunt": hunted,
        "guard": guard_stats,
        "assets": asset_counts,
        "findings": findings,
        "requests_recorded": requests_recorded,
        "notes": notes,
    }
    store.finish_run(run_id, "completed", summary)
    ctx.http.close()
    store.close()

    if json_output:
        typer.echo(json.dumps(summary, indent=2, default=str))
    else:
        _print_run_summary(summary, db_path, data_dir_path)


# ---------------------------------------------------------------------------
# runs
# ---------------------------------------------------------------------------
def _open_store(data_dir: Optional[str]) -> Store:
    db_path = Path(data_dir or os.environ.get("ARGUS_DATA_DIR") or ".argus") / "argus.db"
    if not db_path.exists():
        err_console.print(f"[red]no runs database found at {_esc(db_path)}[/red]")
        raise typer.Exit(1)
    return Store(db_path)


@runs_app.command("list")
def runs_list(
    limit: int = typer.Option(20, "--limit", "-n", help="Maximum runs to show."),
    data_dir: Optional[str] = typer.Option(None, "--data-dir", help="Directory for state (default: .argus)."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """List previous runs."""
    store = _open_store(data_dir)
    runs = store.list_runs(limit)
    store.close()
    if json_output:
        typer.echo(json.dumps(runs, indent=2, default=str))
        return
    if not runs:
        console.print("[dim]No runs recorded yet.[/dim]")
        return
    table = Table(title="Runs")
    table.add_column("Run ID", style="bold cyan", no_wrap=True)
    table.add_column("Status")
    table.add_column("Mode")
    table.add_column("Program", overflow="fold")
    table.add_column("Started")
    table.add_column("Findings", justify="right")
    table.add_column("Requests", justify="right")
    for run in runs:
        summary = run.get("summary") or {}
        table.add_row(
            _esc(run["id"]),
            _esc(run["status"]),
            _esc(run.get("mode") or ""),
            _esc(run.get("program") or ""),
            _esc(run.get("started_at") or ""),
            str(len(summary.get("findings", []))) if isinstance(summary, dict) else "?",
            str(summary.get("requests_recorded", "?")) if isinstance(summary, dict) else "?",
        )
    console.print(table)


@runs_app.command("show")
def runs_show(
    run_id: str = typer.Argument(..., help="Run ID."),
    data_dir: Optional[str] = typer.Option(None, "--data-dir", help="Directory for state (default: .argus)."),
    json_output: bool = typer.Option(False, "--json", help="Emit JSON."),
) -> None:
    """Show assets, findings and audit events for a run."""
    store = _open_store(data_dir)
    run = store.get_run(run_id)
    if run is None:
        store.close()
        err_console.print(f"[red]run not found:[/red] {_esc(run_id)}")
        raise typer.Exit(1)
    assets = store.list_assets(run_id)
    findings = store.list_findings(run_id)
    events = store.list_events(run_id)
    store.close()

    if json_output:
        typer.echo(
            json.dumps({"run": run, "assets": assets, "findings": findings, "events": events}, indent=2, default=str)
        )
        return

    console.print(f"[bold]Run {_esc(run['id'])}[/bold] · {_esc(run['program'])} · {_esc(run['status'])} · started {_esc(run['started_at'])}")
    hunted = (run.get("summary") or {}).get("hunt") or {}
    if hunted.get("final_message"):
        console.print(Panel(_esc(hunted["final_message"]), title="Agent summary", border_style="green"))

    if findings:
        table = Table(title=f"Findings ({len(findings)})")
        table.add_column("ID", justify="right")
        table.add_column("Severity")
        table.add_column("Confidence")
        table.add_column("Category")
        table.add_column("Title", overflow="fold")
        table.add_column("Target", overflow="fold")
        for f in findings:
            table.add_row(
                str(f["id"]), _esc(f["severity"]), _esc(f["confidence"]),
                _esc(f["category"]), _esc(f["title"]), _esc(f["target"]),
            )
        console.print(table)
        for f in findings:
            console.print(f"[bold]#{f['id']} {_esc(f['title'])}[/bold]")
            console.print(f"  evidence: {_esc(f['evidence'])}")
    else:
        console.print("[dim]No findings.[/dim]")

    if assets:
        counts: dict[str, int] = {}
        for asset in assets:
            counts[asset["kind"]] = counts.get(asset["kind"], 0) + 1
        table = Table(title="Assets")
        table.add_column("Kind")
        table.add_column("Value", overflow="fold")
        table.add_column("Source")
        for asset in assets[:80]:
            table.add_row(_esc(asset["kind"]), _esc(asset["value"]), _esc(asset.get("source") or ""))
        console.print(table)
        console.print("[dim]Asset counts: " + _esc(", ".join(f"{k}={v}" for k, v in counts.items())) + "[/dim]")
        if len(assets) > 80:
            console.print(f"[dim]... {len(assets) - 80} more (use --json for the full list)[/dim]")

    notable = [e for e in events if e.get("decision") in ("denied", "error", "invalid_arguments")]
    if notable:
        table = Table(title=f"Notable audit events ({len(notable)})")
        table.add_column("Time")
        table.add_column("Kind")
        table.add_column("Tool")
        table.add_column("Decision")
        table.add_column("Detail", overflow="fold")
        for event in notable[-40:]:
            table.add_row(
                _esc(event["ts"]), _esc(event["kind"]), _esc(event.get("tool") or ""),
                _esc(event.get("decision") or ""), _esc((event.get("detail") or "")[:250]),
            )
        console.print(table)
    console.print(f"[dim]Total audit events: {len(events)}[/dim]")


# ---------------------------------------------------------------------------
# findings
# ---------------------------------------------------------------------------
class FindingsFormat(str, Enum):
    json = "json"
    sarif = "sarif"


SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json"
SARIF_LEVELS = {
    "info": "note",
    "low": "note",
    "medium": "warning",
    "high": "error",
    "critical": "error",
}


def _sarif_target_uri(target: str) -> str:
    target = re.sub(r"%(?![0-9a-fA-F]{2})", "%25", redact_text(target))
    if "://" not in target:
        return quote(target, safe="/%")
    scheme, authority, path, query, fragment = urlsplit(target)
    path_chars = "/:@%&=+!$'()*,;"
    return urlunsplit((
        scheme,
        quote(authority, safe=":@[]%"),
        quote(path, safe=path_chars),
        quote(query, safe=path_chars + "?"),
        quote(fragment, safe=path_chars + "?"),
    ))


def _findings_sarif(findings: list[dict[str, Any]]) -> dict[str, Any]:
    results = []
    for finding in findings:
        evidence = " ".join(redact_text(finding["evidence"]).split())
        if len(evidence) > 500:
            evidence = evidence[:497].rstrip() + "..."
        title = redact_text(finding["title"])
        results.append({
            "ruleId": finding["category"],
            "level": SARIF_LEVELS.get(finding["severity"], "note"),
            "message": {"text": f"{title}\n\n{evidence}" if evidence else title},
            "properties": {"findingId": finding["id"], "runId": finding["run_id"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_target_uri(finding["target"])},
                },
            }],
        })
    categories = sorted({finding["category"] for finding in findings})
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Argus",
                "version": __version__,
                "rules": [{"id": category} for category in categories],
            }},
            "results": results,
        }],
    }


def _choose_export_destination(out: Path, db_path: Path) -> tuple[Path, bool]:
    database_paths = {db_path.with_name(db_path.name + suffix) for suffix in ("", "-wal", "-shm", "-journal")}
    while True:
        if out.resolve() in database_paths:
            raise OSError("output path would overwrite the runs database or one of its sidecar files")
        if out.exists() or out.is_symlink():
            if not out.is_file() and not out.is_symlink():
                raise OSError("output path is not a regular file")
            choice = click.prompt(
                f"{out} already exists. Replace it or choose a new filename?",
                type=click.Choice(["replace", "rename", "stop"]), default="stop", err=True,
            )
            if choice == "replace":
                return out, True
            if choice == "stop":
                raise click.Abort()
            out = click.prompt("New output path", type=click.Path(path_type=Path), err=True)
            continue
        if not out.parent.exists():
            if not click.confirm(f"Create the output directory {out.parent}?", default=False, err=True):
                raise click.Abort()
            out.parent.mkdir(parents=True, exist_ok=True)
        return out, False


@findings_app.command("export")
def findings_export(
    output_format: FindingsFormat = typer.Option(..., "--format", help="Export format."),
    out: Path = typer.Option(..., "--out", help="Path to the output file."),
    run_id: Optional[str] = typer.Option(None, "--run-id", help="Export a single run."),
    all_runs: bool = typer.Option(False, "--all-runs", help="Export every occurrence, sharing IDs across runs."),
    data_dir: Optional[str] = typer.Option(None, "--data-dir", help="Directory for run state."),
) -> None:
    """Export stored findings to a JSON or SARIF file."""
    if (run_id is not None) == all_runs:
        raise typer.BadParameter("choose exactly one of --run-id or --all-runs")

    try:
        state_dir = data_dir or os.environ.get("ARGUS_DATA_DIR") or load_settings(no_llm=True).data_dir
        db_path = (Path(state_dir) / "argus.db").resolve()
        if not db_path.is_file():
            err_console.print(f"[red]no runs database found at {_esc(db_path)}[/red]")
            raise typer.Exit(1)
        with closing(Store(db_path, read_only=True)) as store:
            if run_id is None:
                findings = store.list_findings_across_runs()
            else:
                if store.get_run(run_id) is None:
                    err_console.print(f"[red]run not found:[/red] {_esc(run_id)}")
                    raise typer.Exit(1)
                findings = store.list_findings(run_id)
    except (ConfigError, OSError, sqlite3.Error) as exc:
        err_console.print(f"[red]could not read findings:[/red] {_esc(exc)}")
        raise typer.Exit(1) from exc

    payload = _findings_sarif(findings) if output_format == FindingsFormat.sarif else findings
    temp_path = None
    try:
        out, replace = _choose_export_destination(out, db_path)
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=out.parent, delete=False) as output:
            temp_path = Path(output.name)
            json.dump(payload, output, indent=2)
            output.write("\n")
        if replace:
            temp_path.replace(out)
        else:
            out.hardlink_to(temp_path)
    except click.Abort as exc:
        err_console.print("Export stopped.")
        raise typer.Exit(1) from exc
    except OSError as exc:
        err_console.print(f"[red]could not write export to {_esc(out)}:[/red] {_esc(exc)}")
        raise typer.Exit(1) from exc
    finally:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)

    console.print(f"Exported {len(findings)} findings to {_esc(out)}")


def main() -> None:
    app()


if __name__ == "__main__":  # pragma: no cover
    main()
