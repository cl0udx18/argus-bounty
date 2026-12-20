"""SQLite persistence for runs, assets, findings, audit events and requests."""

from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from pathlib import Path
from typing import Any

from .models import utcnow

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
    id TEXT PRIMARY KEY,
    program TEXT NOT NULL,
    scope_file TEXT,
    mode TEXT,
    status TEXT NOT NULL,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    config_json TEXT,
    summary_json TEXT
);
CREATE TABLE IF NOT EXISTS assets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source TEXT,
    metadata TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, kind, value)
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    target TEXT NOT NULL,
    evidence TEXT NOT NULL,
    reproduction TEXT,
    status TEXT NOT NULL DEFAULT 'suspected',
    source_tool TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(run_id, target, category, title)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    kind TEXT NOT NULL,
    tool TEXT,
    target TEXT,
    decision TEXT,
    detail TEXT
);
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    ts TEXT NOT NULL,
    method TEXT,
    url TEXT,
    status INTEGER,
    bytes INTEGER,
    duration_ms INTEGER
);
"""


class Store:
    """Small thread-safe wrapper around a SQLite database."""

    def __init__(self, path: str | Path, *, read_only: bool = False):
        self.path = Path(path)
        self._lock = threading.Lock()
        if read_only:
            uri = self.path.resolve().as_uri() + "?mode=ro"
            self._conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
        else:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        if not read_only:
            with self._lock:
                self._conn.execute("PRAGMA journal_mode=WAL")
                self._conn.execute("PRAGMA busy_timeout=5000")
                self._conn.executescript(SCHEMA)
                self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    # -- runs ----------------------------------------------------------------
    def create_run(
        self,
        program: str,
        scope_file: str = "",
        mode: str = "full",
        config: dict[str, Any] | None = None,
    ) -> str:
        run_id = uuid.uuid4().hex[:12]
        with self._lock:
            self._conn.execute(
                "INSERT INTO runs (id, program, scope_file, mode, status, started_at, config_json) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, program, scope_file, mode, "running", utcnow(), json.dumps(config or {})),
            )
            self._conn.commit()
        return run_id

    def finish_run(
        self, run_id: str, status: str, summary: dict[str, Any] | None = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE runs SET status = ?, finished_at = ?, summary_json = ? WHERE id = ?",
                (status, utcnow(), json.dumps(summary or {}), run_id),
            )
            self._conn.commit()

    def get_run(self, run_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM runs WHERE id = ?", (run_id,)).fetchone()
        if row is None:
            return None
        data = dict(row)
        data["config"] = json.loads(data.pop("config_json") or "{}")
        data["summary"] = json.loads(data.pop("summary_json") or "{}")
        return data

    def list_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM runs ORDER BY started_at DESC LIMIT ?", (limit,)
            ).fetchall()
        runs = []
        for row in rows:
            data = dict(row)
            data["summary"] = json.loads(data.pop("summary_json") or "{}")
            data.pop("config_json", None)
            runs.append(data)
        return runs

    # -- assets ----------------------------------------------------------------
    def add_asset(
        self,
        run_id: str,
        kind: str,
        value: str,
        source: str = "",
        metadata: dict[str, Any] | None = None,
    ) -> bool:
        """Insert an asset; returns True if it was newly created."""
        value = str(value).strip()
        if not value:
            return False
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO assets (run_id, kind, value, source, metadata, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (run_id, kind, value, source, json.dumps(metadata or {}), utcnow()),
            )
            self._conn.commit()
            return cur.rowcount > 0

    def list_assets(self, run_id: str, kind: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if kind:
                rows = self._conn.execute(
                    "SELECT * FROM assets WHERE run_id = ? AND kind = ? ORDER BY id",
                    (run_id, kind),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM assets WHERE run_id = ? ORDER BY id", (run_id,)
                ).fetchall()
        assets = []
        for row in rows:
            data = dict(row)
            data["metadata"] = json.loads(data.get("metadata") or "{}")
            assets.append(data)
        return assets

    def count_assets(self, run_id: str) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind, COUNT(*) AS n FROM assets WHERE run_id = ? GROUP BY kind",
                (run_id,),
            ).fetchall()
        return {row["kind"]: row["n"] for row in rows}

    # -- findings --------------------------------------------------------------
    def add_finding(
        self,
        run_id: str,
        title: str,
        category: str,
        severity: str,
        confidence: str,
        target: str,
        evidence: str,
        reproduction: str = "",
        source_tool: str = "agent",
    ) -> tuple[int, bool]:
        """Insert a finding (deduplicated). Returns (id, created)."""
        with self._lock:
            cur = self._conn.execute(
                "INSERT OR IGNORE INTO findings "
                "(run_id, title, category, severity, confidence, target, evidence, reproduction, source_tool, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    run_id,
                    title.strip(),
                    category.strip().lower(),
                    severity.strip().lower(),
                    confidence.strip().lower(),
                    target.strip(),
                    evidence.strip(),
                    reproduction.strip(),
                    source_tool,
                    utcnow(),
                ),
            )
            created = cur.rowcount > 0
            row = self._conn.execute(
                "SELECT id FROM findings WHERE run_id = ? AND target = ? AND category = ? AND title = ?",
                (run_id, target.strip(), category.strip().lower(), title.strip()),
            ).fetchone()
            self._conn.commit()
        return (int(row["id"]) if row else -1, created)

    def list_findings(self, run_id: str) -> list[dict[str, Any]]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM findings WHERE run_id = ? ORDER BY id", (run_id,)
            ).fetchall()
        return [dict(r) for r in rows]

    def list_findings_across_runs(self) -> list[dict[str, Any]]:
        """Return every occurrence with the first recorded ID for its finding."""
        with self._lock:
            rows = self._conn.execute(
                "SELECT findings.*, MIN(id) OVER (PARTITION BY target, category, title) AS shared_id "
                "FROM findings WHERE run_id IN (SELECT id FROM runs) ORDER BY id"
            ).fetchall()
        findings = []
        for row in rows:
            finding = dict(row)
            finding["id"] = finding.pop("shared_id")
            findings.append(finding)
        return findings

    # -- events ----------------------------------------------------------------
    def add_event(
        self,
        run_id: str,
        kind: str,
        tool: str = "",
        target: str = "",
        decision: str = "",
        detail: str = "",
    ) -> None:
        if not run_id:
            return
        detail = (detail or "")[:2000]
        with self._lock:
            self._conn.execute(
                "INSERT INTO events (run_id, ts, kind, tool, target, decision, detail) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, utcnow(), kind, tool, target, decision, detail),
            )
            self._conn.commit()

    def list_events(self, run_id: str, kind: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if kind:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE run_id = ? AND kind = ? ORDER BY id",
                    (run_id, kind),
                ).fetchall()
            else:
                rows = self._conn.execute(
                    "SELECT * FROM events WHERE run_id = ? ORDER BY id", (run_id,)
                ).fetchall()
        return [dict(r) for r in rows]

    def count_events(self, run_id: str) -> dict[str, int]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT kind, COUNT(*) AS n FROM events WHERE run_id = ? GROUP BY kind",
                (run_id,),
            ).fetchall()
        return {row["kind"]: row["n"] for row in rows}

    # -- requests --------------------------------------------------------------
    def add_request(
        self,
        run_id: str,
        method: str,
        url: str,
        status: int | None,
        nbytes: int = 0,
        duration_ms: int = 0,
    ) -> None:
        if not run_id:
            return
        with self._lock:
            self._conn.execute(
                "INSERT INTO requests (run_id, ts, method, url, status, bytes, duration_ms) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (run_id, utcnow(), method, url, status, nbytes, duration_ms),
            )
            self._conn.commit()

    def count_requests(self, run_id: str) -> int:
        with self._lock:
            row = self._conn.execute(
                "SELECT COUNT(*) AS n FROM requests WHERE run_id = ?", (run_id,)
            ).fetchone()
        return int(row["n"]) if row else 0
