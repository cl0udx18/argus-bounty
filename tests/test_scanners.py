"""Offline tests for the wrapped nuclei_scan tool."""

from __future__ import annotations

import json
import os
import shlex

from argus.tools import build_default_registry
from argus.tools.scanners import NUCLEI_NOT_FOUND
from conftest import make_ctx, make_policy

PUBLIC_RESOLVER = lambda host: ["93.184.216.34"]  # noqa: E731


def _write_fake_nuclei(tmp_path, results: list[dict], *, exit_code: int = 0):
    bin_dir = tmp_path / "fakebin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    output_file = tmp_path / "nuclei-output.jsonl"
    output_file.write_text(
        "".join(json.dumps(item) + "\n" for item in results), encoding="utf-8"
    )
    args_file = tmp_path / "nuclei-args.txt"
    script = bin_dir / "nuclei"
    script.write_text(
        "#!/bin/sh\n"
        f"printf '%s\\n' \"$@\" > {shlex.quote(str(args_file))}\n"
        f"cat {shlex.quote(str(output_file))}\n"
        f"exit {exit_code}\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    return bin_dir, args_file


def _read_args(args_file) -> list[str]:
    if not args_file.exists():
        return []
    return args_file.read_text(encoding="utf-8").splitlines()


def test_nuclei_registered_as_active_http_tool():
    registry = build_default_registry()
    tool = registry.get("nuclei_scan")
    assert tool is not None
    assert tool.category == "http_active"
    assert tool.active is True
    assert "nuclei" in tool.description.lower()


def test_nuclei_scan_missing_binary_fails_gracefully(tmp_path, monkeypatch, local_server):
    empty_bin = tmp_path / "emptybin"
    empty_bin.mkdir()
    monkeypatch.setenv("PATH", str(empty_bin))
    policy = make_policy([local_server], active_testing=True, block_private_ips=False)
    ctx, store, rid = make_ctx(tmp_path, policy, active=True)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "nuclei_scan", {"url": local_server + "/"})
        assert res["ok"] is False
        assert res["error"] == NUCLEI_NOT_FOUND == "nuclei not found on PATH"
        assert res["result"]["error"] == NUCLEI_NOT_FOUND
        assert res["result"]["findings_found"] == 0
        assert res["result"]["targets"] == [local_server + "/"]
    finally:
        ctx.http.close()
        store.close()


def test_nuclei_scan_requires_active_testing(tmp_path, local_server, monkeypatch):
    fake_bin, args_file = _write_fake_nuclei(tmp_path, [])
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")
    policy = make_policy(
        [local_server], active_testing=False, block_private_ips=False
    )
    ctx, store, rid = make_ctx(tmp_path, policy, active=False)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "nuclei_scan", {"url": local_server + "/"})
        assert res["ok"] is False and res["denied"] is True
        assert res["error_type"] == "PolicyError"
        assert "active testing" in res["error"].lower()
        assert _read_args(args_file) == []

        # Previously authorized URLs must still be behind the active gate.
        probe = registry.execute(ctx, "http_probe", {"url": local_server + "/"})
        assert probe["ok"], probe
        res = registry.execute(ctx, "nuclei_scan", {})
        assert res["ok"] is False and res["denied"] is True
        assert "active testing" in res["error"].lower()
        assert _read_args(args_file) == []
    finally:
        ctx.http.close()
        store.close()


def test_nuclei_scan_parses_jsonl_invokes_expected_flags_and_records_findings(
    tmp_path, local_server, monkeypatch
):
    results = [
        {
            "template-id": "open-redirect",
            "info": {
                "name": "Open Redirect",
                "severity": "medium",
                "tags": ["redirect", "open-redirect"],
                "description": "Reflected redirect parameter",
            },
            "matched-at": local_server + "/vuln?next=https://evil.example",
            "host": local_server,
            "matcher-name": "location",
            "extracted-results": ["https://evil.example"],
            "request": "GET /vuln HTTP/1.1\nHost: local\nAuthorization: Bearer NUCLEI-REQUEST-SECRET",
            "curl-command": "curl -H 'Authorization: Bearer NUCLEI-CURL-SECRET' " + local_server + "/vuln",
        },
        {
            "template-id": "exposed-env",
            "info": {
                "name": "Exposed .env",
                "severity": "critical",
                "tags": "exposure,env",
            },
            "matched-at": local_server + "/.env",
            "host": local_server,
        },
    ]
    fake_bin, args_file = _write_fake_nuclei(tmp_path, results)
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")
    policy = make_policy(
        [local_server],
        active_testing=True,
        block_private_ips=False,
        rps=5.0,
        out_of_scope=[local_server + "/private"],
    )
    ctx, store, rid = make_ctx(tmp_path, policy, active=True)
    registry = build_default_registry()
    try:
        res = registry.execute(
            ctx,
            "nuclei_scan",
            {
                "url": local_server + "/vuln",
                "urls": [local_server + "/ok", "https://evil.example/x"],
            },
        )
        assert res["ok"], res
        result = res["result"]
        assert result["ok"] is True
        assert result["targets"] == [local_server + "/vuln", local_server + "/ok"]
        assert result["scanned"] == 2
        assert result["skipped"] == ["https://evil.example/x"]
        assert result["findings_found"] == 2
        assert len(result["findings_recorded"]) == 2
        assert result["severity_filter"] == "medium,high,critical"
        assert result["rate_limit"] == 5
        assert result["timeout_seconds"] == 5

        summaries = {item["template_id"]: item for item in result["results"]}
        assert summaries["open-redirect"]["category"] == "open_redirect"
        assert summaries["open-redirect"]["severity"] == "medium"
        assert summaries["open-redirect"]["finding_id"] is not None
        assert summaries["exposed-env"]["category"] == "exposure"
        assert summaries["exposed-env"]["severity"] == "critical"
        assert summaries["open-redirect"]["finding_id"] != summaries["exposed-env"]["finding_id"]

        argv = _read_args(args_file)
        assert "-jsonl" in argv and "-silent" in argv and "-nc" in argv
        assert "-disable-update-check" in argv
        assert argv[argv.index("-severity") + 1] == "medium,high,critical"
        assert argv[argv.index("-rate-limit") + 1] == "5"
        assert argv[argv.index("-timeout") + 1] == "5"
        targets = [argv[i + 1] for i, value in enumerate(argv) if value == "-target"]
        assert targets == [local_server + "/vuln", local_server + "/ok"]
        assert "https://evil.example/x" not in argv

        findings = store.list_findings(rid)
        assert len(findings) == 2
        assert {f["category"] for f in findings} == {"open_redirect", "exposure"}
        assert {f["source_tool"] for f in findings} == {"nuclei_scan"}
        open_redirect = next(f for f in findings if f["category"] == "open_redirect")
        assert "Nuclei template 'open-redirect'" in open_redirect["evidence"]
        assert "NUCLEI-REQUEST-SECRET" not in open_redirect["evidence"]
        assert "NUCLEI-CURL-SECRET" not in open_redirect["reproduction"]
        assert "Authorization: ***" in open_redirect["evidence"]
    finally:
        ctx.http.close()
        store.close()


def test_nuclei_scan_only_targets_urls_authorized_this_run(tmp_path, local_server, monkeypatch):
    results = [
        {
            "template-id": "missing-header",
            "info": {"name": "Missing Header", "severity": "high", "tags": ["headers", "misconfig"]},
            "matched-at": local_server + "/",
            "host": local_server,
        }
    ]
    fake_bin, args_file = _write_fake_nuclei(tmp_path, results)
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")
    policy = make_policy([local_server], active_testing=True, block_private_ips=False)
    ctx, store, rid = make_ctx(tmp_path, policy, active=True)
    registry = build_default_registry()
    try:
        # Before any request there is nothing authorized to scan.
        res = registry.execute(ctx, "nuclei_scan", {})
        assert res["ok"] is False
        assert "no authorized URLs" in res["error"]
        assert _read_args(args_file) == []

        probe = registry.execute(ctx, "http_probe", {"url": local_server + "/"})
        assert probe["ok"], probe
        assert ctx.guard.authorized_urls == [local_server + "/"]
        assert ctx.guard.has_authorized_url(local_server)

        res = registry.execute(ctx, "nuclei_scan", {"max_urls": 5})
        assert res["ok"], res
        result = res["result"]
        assert result["targets"] == [local_server + "/"]
        assert result["scanned"] == 1
        assert result["findings_found"] == 1
        assert result["results"][0]["category"] == "misconfig"
        argv = _read_args(args_file)
        targets = [argv[i + 1] for i, value in enumerate(argv) if value == "-target"]
        assert targets == [local_server + "/"]
    finally:
        ctx.http.close()
        store.close()


def test_nuclei_scan_rejects_explicit_out_of_scope_single_url(tmp_path, local_server, monkeypatch):
    fake_bin, args_file = _write_fake_nuclei(tmp_path, [])
    monkeypatch.setenv("PATH", f"{fake_bin}:{os.environ.get('PATH', '')}")
    policy = make_policy([local_server], active_testing=True, block_private_ips=False)
    ctx, store, rid = make_ctx(tmp_path, policy, active=True)
    registry = build_default_registry()
    try:
        res = registry.execute(ctx, "nuclei_scan", {"url": "https://evil.example/"})
        assert res["ok"] is False and res["denied"] is True
        assert res["error_type"] == "OutOfScopeError"
        assert _read_args(args_file) == []
    finally:
        ctx.http.close()
        store.close()
