"""
db.py — SQLite persistence layer for scan results and findings.

WHY THIS EXISTS
────────────────
Without a database, every scan result disappears when you close the terminal.
This module lets you:
  • Store results from every scan automatically
  • Query across previous scans ("what ports were open last time?")
  • Compare scans to detect new subdomains, open ports, or new CVEs
  • Never scan the same target twice in a session

DATABASE LOCATION:  ~/.harvestx/harvestx.db   (SQLite, single file)

HOW TO USE IN A MODULE
────────────────────────
    from harvestx.db import DB

    # Save results
    scan_id = DB.new_scan("example.com")
    DB.save_result(scan_id, "dns", {"A": ["1.2.3.4"]})
    DB.save_finding(scan_id, "HIGH", "No SPF", "Domain is spoofable", "email_security")

    # Query previous results
    last = DB.last_scan("example.com")
    history = DB.scan_history("example.com", limit=5)
    diff = DB.diff_scans(old_id, new_id)

SCHEMA
───────
  scans    — one row per scan session (id, target, started_at, ended_at)
  results  — module outputs stored as JSON blobs
  findings — structured security findings (severity, title, detail, module)
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any

from harvestx.utils import console, ok, warn, err, info, Table, box

# ─────────────────────────────────────────────────────────────────────────────
# Database location — same directory as the config file
# ─────────────────────────────────────────────────────────────────────────────

DB_DIR = Path.home() / ".harvestx"
DB_PATH = DB_DIR / "harvestx.db"

# ─────────────────────────────────────────────────────────────────────────────
# Schema
# ─────────────────────────────────────────────────────────────────────────────

_SCHEMA = """
          CREATE TABLE IF NOT EXISTS scans
          (
              id
              INTEGER
              PRIMARY
              KEY
              AUTOINCREMENT,
              target
              TEXT
              NOT
              NULL,
              started_at
              TEXT
              NOT
              NULL,
              ended_at
              TEXT,
              notes
              TEXT
              DEFAULT
              ''
          );

          CREATE TABLE IF NOT EXISTS results
          (
              id
              INTEGER
              PRIMARY
              KEY
              AUTOINCREMENT,
              scan_id
              INTEGER
              NOT
              NULL
              REFERENCES
              scans
          (
              id
          ) ON DELETE CASCADE,
              module TEXT NOT NULL,
              data TEXT NOT NULL -- JSON blob
              );

          CREATE TABLE IF NOT EXISTS findings
          (
              id
              INTEGER
              PRIMARY
              KEY
              AUTOINCREMENT,
              scan_id
              INTEGER
              NOT
              NULL
              REFERENCES
              scans
          (
              id
          ) ON DELETE CASCADE,
              severity TEXT NOT NULL,
              title TEXT NOT NULL,
              detail TEXT NOT NULL,
              module TEXT DEFAULT ''
              );

          CREATE INDEX IF NOT EXISTS idx_scans_target ON scans(target);
          CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity); \
          """

# Severity rank for sorting (lower = more severe)
_SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ─────────────────────────────────────────────────────────────────────────────
# Database class
# ─────────────────────────────────────────────────────────────────────────────

class HarvestXDB:
    """Thin SQLite wrapper — one connection per process, lazily opened.

    Use the module-level `DB` singleton rather than instantiating this directly.
    """

    def __init__(self, path: Path = DB_PATH) -> None:
        self._path = path
        self._conn: sqlite3.Connection | None = None

    # ── Connection management ─────────────────────────────────────────────────

    def _connect(self) -> sqlite3.Connection:
        """Open (or return the cached) database connection."""
        if self._conn is None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._conn = sqlite3.connect(str(self._path), check_same_thread=False)
            self._conn.row_factory = sqlite3.Row  # rows behave like dicts
            self._conn.execute("PRAGMA journal_mode=WAL")  # better concurrency
            self._conn.execute("PRAGMA foreign_keys=ON")
            self._conn.executescript(_SCHEMA)
            self._conn.commit()
        return self._conn

    @property
    def conn(self) -> sqlite3.Connection:
        return self._connect()

    def close(self) -> None:
        """Explicitly close the connection (called on exit)."""
        if self._conn:
            self._conn.close()
            self._conn = None

    # ── Scan lifecycle ────────────────────────────────────────────────────────

    def new_scan(self, target: str, notes: str = "") -> int:
        """Create a new scan record and return its ID.

        Args:
            target: Domain being scanned.
            notes:  Optional free-text annotation.

        Returns:
            Integer scan ID to pass to save_result() and save_finding().
        """
        cur = self.conn.execute(
            "INSERT INTO scans (target, started_at, notes) VALUES (?, ?, ?)",
            (target, datetime.now().isoformat(), notes),
        )
        self.conn.commit()
        return cur.lastrowid  # type: ignore[return-value]

    def finish_scan(self, scan_id: int) -> None:
        """Record the scan end time."""
        self.conn.execute(
            "UPDATE scans SET ended_at = ? WHERE id = ?",
            (datetime.now().isoformat(), scan_id),
        )
        self.conn.commit()

    # ── Storing results ───────────────────────────────────────────────────────

    def save_result(self, scan_id: int, module: str, data: Any) -> None:
        """Persist a module's output as a JSON blob.

        Args:
            scan_id: From new_scan().
            module:  Short name (e.g. "dns", "whois").
            data:    Any JSON-serialisable value.
        """
        self.conn.execute(
            "INSERT INTO results (scan_id, module, data) VALUES (?, ?, ?)",
            (scan_id, module, json.dumps(data, default=str)),
        )
        self.conn.commit()

    def save_finding(self, scan_id: int, severity: str, title: str,
                     detail: str, module: str = "") -> None:
        """Persist a security finding.

        Args:
            scan_id:  From new_scan().
            severity: CRITICAL | HIGH | MEDIUM | LOW | INFO.
            title:    One-line label.
            detail:   Evidence or explanation string.
            module:   Module that produced this finding.
        """
        self.conn.execute(
            "INSERT INTO findings (scan_id, severity, title, detail, module) "
            "VALUES (?, ?, ?, ?, ?)",
            (scan_id, severity.upper(), title, detail, module),
        )
        self.conn.commit()

    # ── Querying results ──────────────────────────────────────────────────────

    def last_scan(self, target: str) -> dict | None:
        """Return the most recent scan row for a target, or None.

        Args:
            target: Domain name.

        Returns:
            Dict with scan metadata, or None if never scanned.
        """
        row = self.conn.execute(
            "SELECT * FROM scans WHERE target = ? ORDER BY id DESC LIMIT 1",
            (target,),
        ).fetchone()
        return dict(row) if row else None

    def scan_history(self, target: str, limit: int = 10) -> list[dict]:
        """Return the last N scan summaries for a target.

        Args:
            target: Domain name.
            limit:  Maximum number of rows to return.

        Returns:
            List of scan dicts, most recent first.
        """
        rows = self.conn.execute(
            "SELECT s.*, "
            "  (SELECT COUNT(*) FROM results  WHERE scan_id = s.id) AS module_count, "
            "  (SELECT COUNT(*) FROM findings WHERE scan_id = s.id) AS finding_count "
            "FROM scans s WHERE s.target = ? ORDER BY s.id DESC LIMIT ?",
            (target, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_result(self, scan_id: int, module: str) -> Any:
        """Retrieve a specific module's stored output.

        Args:
            scan_id: Scan to query.
            module:  Module name.

        Returns:
            Parsed JSON data, or None if not found.
        """
        row = self.conn.execute(
            "SELECT data FROM results WHERE scan_id = ? AND module = ?",
            (scan_id, module),
        ).fetchone()
        return json.loads(row["data"]) if row else None

    def get_findings(self, scan_id: int) -> list[dict]:
        """Return all findings for a scan, sorted by severity.

        Args:
            scan_id: Scan to query.

        Returns:
            List of finding dicts.
        """
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE scan_id = ? ORDER BY severity",
            (scan_id,),
        ).fetchall()
        return sorted(
            [dict(r) for r in rows],
            key=lambda f: _SEV_RANK.get(f["severity"], 99),
        )

    def all_targets(self) -> list[str]:
        """Return a deduplicated list of all targets ever scanned."""
        rows = self.conn.execute(
            "SELECT DISTINCT target FROM scans ORDER BY target"
        ).fetchall()
        return [r["target"] for r in rows]

    # ── Change detection ──────────────────────────────────────────────────────

    def diff_scans(self, old_id: int, new_id: int,
                   module: str = "subdomains") -> dict:
        """Compare a module's output between two scans to detect changes.

        Works best with list-type results (subdomains, ports, CVEs).

        Args:
            old_id: Earlier scan ID.
            new_id: Later scan ID.
            module: Module name to compare.

        Returns:
            Dict with "added", "removed", "unchanged" lists.
        """

        def _to_set(scan_id: int) -> set:
            data = self.get_result(scan_id, module)
            if isinstance(data, list):
                return set(str(x) for x in data)
            if isinstance(data, dict):
                # Flatten dict values for comparison
                items: set = set()
                for v in data.values():
                    if isinstance(v, list):
                        items.update(str(x) for x in v)
                    else:
                        items.add(str(v))
                return items
            return set()

        old_set = _to_set(old_id)
        new_set = _to_set(new_id)

        return {
            "added": sorted(new_set - old_set),
            "removed": sorted(old_set - new_set),
            "unchanged": sorted(old_set & new_set),
        }

    # ── Display helpers ───────────────────────────────────────────────────────

    def print_history(self, target: str) -> None:
        """Print a Rich table of scan history for a target."""
        history = self.scan_history(target, limit=20)
        if not history:
            warn(f"No previous scans found for [bold]{target}[/bold]")
            return

        t = Table(
            box=box.ROUNDED,
            header_style="bold cyan",
            border_style="cyan",
            title=f"[bold cyan]Scan History: {target}[/bold cyan]",
        )
        t.add_column("ID", style="dim", width=6)
        t.add_column("Started", style="white", width=20)
        t.add_column("Duration", style="dim", width=10)
        t.add_column("Modules", style="cyan", width=8)
        t.add_column("Findings", style="bold red", width=10)
        t.add_column("Notes", style="dim")

        for row in history:
            started = row.get("started_at", "")[:19]
            ended = row.get("ended_at", "")
            duration = ""
            if started and ended:
                try:
                    s = datetime.fromisoformat(started)
                    e = datetime.fromisoformat(ended[:19])
                    duration = f"{(e - s).seconds}s"
                except Exception:
                    pass
            t.add_row(
                str(row["id"]),
                started,
                duration,
                str(row.get("module_count", "?")),
                str(row.get("finding_count", "0")),
                row.get("notes", "")[:40],
            )

        console.print(t)

    def print_all_targets(self) -> None:
        """Print every target that has ever been scanned."""
        targets = self.all_targets()
        if not targets:
            warn("Database is empty — no scans recorded yet.")
            return
        t = Table(box=box.ROUNDED, border_style="blue",
                  title=f"[bold blue]{len(targets)} targets in database[/bold blue]")
        t.add_column("#", style="dim", width=4)
        t.add_column("Target", style="cyan")
        t.add_column("Scans", style="white", width=6)
        for i, target in enumerate(targets, 1):
            count = self.conn.execute(
                "SELECT COUNT(*) FROM scans WHERE target = ?", (target,)
            ).fetchone()[0]
            t.add_row(str(i), target, str(count))
        console.print(t)

    def print_diff(self, old_id: int, new_id: int, module: str) -> None:
        """Display a coloured diff between two scan results."""
        diff = self.diff_scans(old_id, new_id, module)

        from harvestx.utils import heading
        heading(f"Change Detection: {module} (scan {old_id} → {new_id})", "yellow")

        if diff["added"]:
            ok(f"[bold green]{len(diff['added'])}[/bold green] NEW items:")
            for item in diff["added"]:
                console.print(f"    [bold green]+[/bold green]  {item}")

        if diff["removed"]:
            err(f"[bold red]{len(diff['removed'])}[/bold red] REMOVED items:")
            for item in diff["removed"]:
                console.print(f"    [bold red]-[/bold red]  {item}")

        if not diff["added"] and not diff["removed"]:
            info("No changes detected.")
        else:
            info(f"{len(diff['unchanged'])} unchanged items")


# ─────────────────────────────────────────────────────────────────────────────
# Module-level singleton — import `DB` everywhere
# ─────────────────────────────────────────────────────────────────────────────

DB = HarvestXDB()
