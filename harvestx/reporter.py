"""
reporter.py — Scan session tracking, findings aggregation, and report export.

HOW TO USE
──────────
    from harvestx.reporter import ScanSession

    session = ScanSession("example.com")
    session.add("dns", run_dns("example.com"))
    session.flag("HIGH", "No DMARC policy", "Domain is spoofable for phishing")
    session.export_json("report.json")
    session.export_markdown("report.md")
    session.print_summary()

HOW TO ADD A REPORT FORMAT
────────────────────────────
1. Add an export_<format>() method to ScanSession.
2. Add it to the format dispatch in generate_report().
3. Optionally wire it to the CLI in cli.py → cmd "report".

SEVERITY LEVELS
───────────────
    CRITICAL — immediate exploitation possible
    HIGH     — significant risk, easy to exploit
    MEDIUM   — meaningful weakness requiring conditions
    LOW      — informational or minor issue
    INFO     — neutral observation
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any


def _strip_rich(text: str) -> str:
    """Remove Rich markup tags like [green]...[/green] from a string."""
    return re.sub(r"\[/?[a-zA-Z0-9_ :#,]+\]", "", text)

from harvestx.utils import (
    console, heading, ok, warn, err, info,
    Panel, Table, Rule, Text, Align, box,
)

# ─────────────────────────────────────────────────────────────────────────────
# Threat Correlation Engine
#
# Each rule is a function:  (results: dict) -> Finding | None
# Rules inspect cross-module data and return a compound Finding when multiple
# conditions align into a threat chain that no single module could surface.
# ─────────────────────────────────────────────────────────────────────────────

def _rule_phishing_ready(r: dict):
    """No SPF + no DMARC + MX records = domain spoofable for phishing."""
    em = r.get("email_security", {})
    dns = r.get("dns", {})
    if not em.get("SPF") and not em.get("DMARC") and dns.get("MX"):
        return Finding("CRITICAL", "Phishing-ready domain",
            "No SPF, no DMARC, but MX records exist — domain can be trivially spoofed "
            "to send convincing phishing email. Email security modules confirm zero protection.",
            "correlation")

def _rule_full_dns_exposure(r: dict):
    """Zone transfer allowed + DNSSEC unsigned = total DNS control surrendered."""
    zt = r.get("zone_transfer", {})
    ds = r.get("dnssec", {})
    if zt.get("vulnerable") and not ds.get("signed"):
        n = len(zt.get("records", []))
        return Finding("CRITICAL", "Total DNS exposure chain",
            f"Zone transfer leaks {n} DNS record(s) AND DNSSEC is unsigned — attacker gets "
            "the full zone map AND can forge arbitrary DNS responses. Combined impact: full DNS hijack.",
            "correlation")

def _rule_credential_multibleed(r: dict):
    """JS secrets + GitHub leaks = credentials exposed in two independent places."""
    js = r.get("js_analysis", {})
    gh = r.get("github", {})
    if js.get("secrets") and gh.get("leaks"):
        return Finding("CRITICAL", "Multi-vector credential exposure",
            f"{len(js['secrets'])} secret(s) in JS files + {len(gh['leaks'])} GitHub leak(s) — "
            "credentials are confirmed across two independent channels. Rotate all keys immediately.",
            "correlation")

def _rule_xss_cors_chain(r: dict):
    """CORS misconfigured + no Content-Security-Policy = XSS can exfiltrate cross-origin data."""
    cors = r.get("cors", {})
    headers = r.get("headers", {})
    has_csp = any(k.lower() == "content-security-policy" for k in headers)
    if cors.get("vulnerable") and not has_csp:
        return Finding("CRITICAL", "XSS → CORS exfiltration chain",
            "CORS reflects arbitrary origins AND Content-Security-Policy is absent — "
            "any XSS vulnerability immediately enables cross-origin data exfiltration with no browser barrier.",
            "correlation")

def _rule_naked_cve_host(r: dict):
    """No WAF + known CVEs = direct unprotected exploitation path."""
    waf = r.get("waf", {})
    idb = r.get("internetdb", {})
    no_waf = not waf  # empty dict = nothing detected
    if no_waf and idb.get("vulns"):
        cves = idb["vulns"][:4]
        return Finding("CRITICAL", "Unprotected host with exploitable CVEs",
            f"No WAF or CDN detected + {len(idb['vulns'])} CVE(s) on this IP ({', '.join(cves)}) — "
            "there is no network-layer barrier between the internet and known vulnerable services.",
            "correlation")

def _rule_oauth_theft_chain(r: dict):
    """Open redirect + CORS vulnerable = OAuth token can be stolen."""
    if r.get("open_redirect", {}).get("vulnerable") and r.get("cors", {}).get("vulnerable"):
        return Finding("HIGH", "OAuth token theft chain",
            "Open redirect + CORS misconfiguration: attacker can craft an OAuth flow that redirects "
            "the victim through the open redirect to their server, leaking the OAuth token cross-origin.",
            "correlation")

def _rule_breached_emails(r: dict):
    """Domain has known breaches + emails were harvested = those accounts are likely compromised."""
    breach = r.get("breach", {})
    harvest = r.get("harvest", {})
    if breach.get("breach_count") and harvest.get("emails"):
        return Finding("HIGH", "Harvested emails are likely breached",
            f"Domain has {breach['breach_count']} known breach(es) ({breach.get('pwned_accounts',0):,} accounts) "
            f"AND {len(harvest['emails'])} email(s) harvested from the site — these accounts are high-value targets.",
            "correlation")

def _rule_active_threat_open_storage(r: dict):
    """OTX threat pulses + public S3 buckets = threat actor has easy data target."""
    otx = r.get("otx", {})
    s3 = r.get("s3_buckets", {})
    public = [b for b in s3.get("found", []) if "PUBLIC" in b.get("status", "")]
    if otx.get("pulses") and public:
        return Finding("HIGH", "Active threat intelligence + exposed storage",
            f"{len(otx['pulses'])} OTX threat pulse(s) reference this domain AND "
            f"{len(public)} public S3 bucket(s) are exposed — known threat actors have an easy data target.",
            "correlation")

def _rule_wayback_confirmed_live(r: dict):
    """Historical interesting paths + live directory hits = forgotten endpoints confirmed active."""
    wb = r.get("wayback", {})
    dirs = r.get("dirs", {})
    if wb.get("interesting") and dirs.get("found"):
        return Finding("MEDIUM", "Historical endpoints confirmed live",
            f"Wayback Machine found {len(wb['interesting'])} interesting historical path(s) AND "
            f"directory brute-force found {len(dirs['found'])} live path(s) — "
            "forgotten admin paths or old API endpoints may still be reachable.",
            "correlation")

def _rule_greynoise_malicious_cve(r: dict):
    """IP classified malicious by GreyNoise + has known CVEs = actively targeted."""
    gn = r.get("greynoise", {})
    idb = r.get("internetdb", {})
    if gn.get("classification") == "malicious" and idb.get("vulns"):
        return Finding("HIGH", "Actively targeted host with unpatched CVEs",
            f"GreyNoise classifies this IP as malicious (actively scanning/attacking) "
            f"AND {len(idb['vulns'])} unpatched CVE(s) exist — this host is likely already being probed.",
            "correlation")


_CORR_RULES = [
    _rule_phishing_ready,
    _rule_full_dns_exposure,
    _rule_credential_multibleed,
    _rule_xss_cors_chain,
    _rule_naked_cve_host,
    _rule_oauth_theft_chain,
    _rule_breached_emails,
    _rule_active_threat_open_storage,
    _rule_wayback_confirmed_live,
    _rule_greynoise_malicious_cve,
]

# ─────────────────────────────────────────────────────────────────────────────
# Finding dataclass
# Each flag() call produces one Finding stored in session.findings.
# ─────────────────────────────────────────────────────────────────────────────

# Colour map used in the summary table
_SEV_COLORS: dict[str, str] = {
    "CRITICAL": "bold red",
    "HIGH": "red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}

_SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


@dataclass
class Finding:
    severity: str  # CRITICAL | HIGH | MEDIUM | LOW | INFO
    title: str  # short one-line label
    detail: str  # full explanation / evidence
    module: str = ""  # which module produced this finding


# ─────────────────────────────────────────────────────────────────────────────
# ScanSession
# Created once per target; accumulates results and findings from all modules.
# ─────────────────────────────────────────────────────────────────────────────

class ScanSession:
    """Accumulates module results and security findings for one target.

    Args:
        target: The domain being investigated.
    """

    def __init__(self, target: str) -> None:
        self.target = target
        self.started_at = datetime.now()
        self.ended_at: datetime | None = None
        self.results: dict[str, Any] = {}  # module_name → raw output
        self.findings: list[Finding] = []  # security flags
        self._alerted_correlations: set[str] = set()  # titles already shown live

    # ── Data collection ───────────────────────────────────────────────────────

    def add(self, module: str, data: Any) -> None:
        """Store a module's raw output.

        Args:
            module: Short name (e.g. "dns", "whois").
            data:   Whatever the module returned.
        """
        self.results[module] = data

    def flag(self, severity: str, title: str, detail: str,
             module: str = "") -> None:
        """Record a security finding.

        Args:
            severity: One of CRITICAL / HIGH / MEDIUM / LOW / INFO.
            title:    Short label (shown in summary table).
            detail:   Full explanation or evidence string.
            module:   Name of the module that produced this finding.
        """
        self.findings.append(Finding(
            severity=severity.upper(),
            title=title,
            detail=detail,
            module=module,
        ))

    def finish(self) -> None:
        """Mark the session as complete (records end time)."""
        self.ended_at = datetime.now()

    # ── Correlation ───────────────────────────────────────────────────────────

    def correlate(self) -> list[Finding]:
        """Run all cross-module correlation rules against accumulated results.

        Returns:
            List of compound Findings produced by rules that fired.
        """
        compound: list[Finding] = []
        for rule in _CORR_RULES:
            result = rule(self.results)
            if result is not None:
                compound.append(result)
        return compound

    def correlate_and_alert(self) -> None:
        """Run correlation rules and immediately print any NEW compound threats.

        Call this after each module completes. Only newly triggered rules are
        printed — previously alerted rules are silenced to avoid repetition.
        """
        new = [f for f in self.correlate() if f.title not in self._alerted_correlations]
        if not new:
            return
        console.print()
        console.print(Rule(
            "[bold color(208)]  ⚡  Threat Correlation[/bold color(208)]",
            style="color(208)",
        ))
        for f in new:
            color = _SEV_COLORS.get(f.severity, "white")
            console.print(
                f"  [{color}][{f.severity}][/{color}] "
                f"[bold white]{f.title}[/bold white]"
            )
            console.print(f"  [dim]{f.detail}[/dim]")
            self._alerted_correlations.add(f.title)
        console.print(Rule(style="color(208)"))
        console.print()

    # ── Display ───────────────────────────────────────────────────────────────

    def print_summary(self) -> None:
        """Print a rich summary panel: stats, findings, and module coverage."""
        self.finish()
        elapsed = "—"
        if self.ended_at and self.started_at:
            secs = (self.ended_at - self.started_at).total_seconds()
            if secs >= 60:
                elapsed = f"{int(secs // 60)}m {int(secs % 60)}s"
            else:
                elapsed = f"{secs:.1f}s"

        heading("Scan Summary", "bold cyan")

        # ── Stats row ─────────────────────────────────────────────────────────
        stats = Table(box=box.SIMPLE, show_header=False, padding=(0, 2))
        stats.add_column("k", style="dim", width=12)
        stats.add_column("v", style="bold white")
        stats.add_row("Target", f"[bold green]{self.target}[/bold green]")
        stats.add_row("Started", self.started_at.strftime("%Y-%m-%d %H:%M:%S"))
        stats.add_row("Duration", elapsed)
        stats.add_row("Modules", str(len(self.results)))
        stats.add_row("Findings", str(len(self.findings)))
        console.print(stats)
        console.print()

        # ── Findings table (sorted by severity) ───────────────────────────────
        if self.findings:
            sorted_findings = sorted(
                self.findings,
                key=lambda f: _SEV_ORDER.get(f.severity, 99),
            )
            t = Table(
                box=box.ROUNDED,
                header_style="bold white",
                border_style="dim",
                title="[bold white]Security Findings[/bold white]",
            )
            t.add_column("Sev", width=10)
            t.add_column("Module", style="dim", width=14)
            t.add_column("Finding", style="white")
            t.add_column("Detail", style="dim")

            for f in sorted_findings:
                color = _SEV_COLORS.get(f.severity, "white")
                detail_preview = (f.detail[:77] + "…") if len(f.detail) > 80 else f.detail
                t.add_row(
                    f"[{color}]{f.severity}[/{color}]",
                    f.module,
                    f.title,
                    detail_preview,
                )
            console.print(t)
        else:
            info("No findings flagged — [dim]clean scan or more modules needed[/dim]")

        # ── Compound threat correlations ──────────────────────────────────────
        compound = self.correlate()
        if compound:
            console.print()
            console.print(Rule(
                "[bold color(208)]  ⚡  Compound Threat Correlations[/bold color(208)]",
                style="color(208)",
            ))
            ct = Table(
                box=box.ROUNDED,
                header_style="bold color(208)",
                border_style="color(208)",
                title="[bold color(208)]Cross-Module Risk Chains[/bold color(208)]",
            )
            ct.add_column("Sev", width=10)
            ct.add_column("Threat Chain", style="bold white", width=36)
            ct.add_column("Analysis", style="dim")
            for f in compound:
                color = _SEV_COLORS.get(f.severity, "white")
                detail_preview = (f.detail[:107] + "…") if len(f.detail) > 110 else f.detail
                ct.add_row(
                    f"[{color}]{f.severity}[/{color}]",
                    f.title,
                    detail_preview,
                )
            console.print(ct)

        # ── Module coverage ───────────────────────────────────────────────────
        if self.results:
            console.print()
            mods = ", ".join(self.results.keys())
            info(f"[dim]Modules run:[/dim] [bold]{mods}[/bold]")
            console.print()

    # ── Export: JSON ──────────────────────────────────────────────────────────

    def export_json(self, path: str) -> None:
        """Write the full session to a JSON file.

        The output is machine-readable and suitable for import into other tools.

        Args:
            path: Destination file path.
        """
        compound = self.correlate()
        payload = {
            "target": self.target,
            "started_at": self.started_at.isoformat(),
            "ended_at": self.ended_at.isoformat() if self.ended_at else None,
            "findings": [
                {
                    "severity": f.severity,
                    "title": f.title,
                    "detail": f.detail,
                    "module": f.module,
                }
                for f in self.findings
            ],
            "compound_threats": [
                {
                    "severity": f.severity,
                    "title": f.title,
                    "detail": f.detail,
                }
                for f in compound
            ],
            "results": _json_safe(self.results),
        }
        try:
            Path(path).write_text(
                json.dumps(payload, indent=2, default=str),
                encoding="utf-8",
            )
            ok(f"JSON report → [bold]{path}[/bold]")
        except OSError as e:
            err(f"Could not write JSON report: {e}")

    # ── Export: Markdown ──────────────────────────────────────────────────────

    def export_markdown(self, path: str) -> None:
        """Write a human-readable Markdown report.

        Args:
            path: Destination .md file path.
        """
        lines: list[str] = []
        ts = self.started_at.strftime("%Y-%m-%d %H:%M:%S")

        lines.append(f"# HARVESTX Recon Report")
        lines.append(f"")
        lines.append(f"| Field    | Value |")
        lines.append(f"|----------|-------|")
        lines.append(f"| Target   | `{self.target}` |")
        lines.append(f"| Date     | {ts} |")
        lines.append(f"| Modules  | {len(self.results)} |")
        lines.append(f"| Findings | {len(self.findings)} |")
        lines.append(f"")

        # Findings section
        if self.findings:
            lines.append(f"## Security Findings")
            lines.append(f"")
            lines.append(f"| Severity | Module | Finding | Detail |")
            lines.append(f"|----------|--------|---------|--------|")
            for f in sorted(self.findings, key=lambda x: _SEV_ORDER.get(x.severity, 99)):
                detail = f.detail.replace("|", "\\|").replace("\n", " ")
                lines.append(f"| **{f.severity}** | {f.module} | {f.title} | {detail} |")
            lines.append(f"")

        # Compound threat correlations
        compound = self.correlate()
        if compound:
            lines.append(f"## ⚡ Compound Threat Correlations")
            lines.append(f"")
            lines.append(f"| Severity | Threat Chain | Analysis |")
            lines.append(f"|----------|-------------|---------|")
            for f in compound:
                detail = f.detail.replace("|", "\\|").replace("\n", " ")
                lines.append(f"| **{f.severity}** | {f.title} | {detail} |")
            lines.append(f"")

        # Module results
        lines.append(f"## Module Results")
        lines.append(f"")
        for module, data in self.results.items():
            lines.append(f"### {module.upper()}")
            lines.append(f"")
            lines.append(f"```json")
            lines.append(json.dumps(_json_safe(data), indent=2, default=str)[:3000])
            lines.append(f"```")
            lines.append(f"")

        try:
            Path(path).write_text("\n".join(lines), encoding="utf-8")
            ok(f"Markdown report → [bold]{path}[/bold]")
        except OSError as e:
            err(f"Could not write Markdown report: {e}")

    # ── Export: HTML ──────────────────────────────────────────────────────────

    def export_html(self, path: str) -> None:
        """Write a styled HTML report with findings highlighted by severity.

        Args:
            path: Destination .html file path.
        """
        ts = self.started_at.strftime("%Y-%m-%d %H:%M:%S")

        sev_css = {
            "CRITICAL": "#ff4444",
            "HIGH": "#ff8800",
            "MEDIUM": "#ffcc00",
            "LOW": "#44aaff",
            "INFO": "#888888",
        }

        # Build findings rows
        finding_rows = ""
        for f in sorted(self.findings, key=lambda x: _SEV_ORDER.get(x.severity, 99)):
            color = sev_css.get(f.severity, "#ffffff")
            finding_rows += (
                f'<tr>'
                f'<td style="color:{color};font-weight:bold">{f.severity}</td>'
                f'<td>{f.module}</td>'
                f'<td>{_strip_rich(f.title)}</td>'
                f'<td>{_strip_rich(f.detail[:120])}</td>'
                f'</tr>\n'
            )

        # Build compound threat rows
        compound = self.correlate()
        compound_rows = ""
        for f in compound:
            color = sev_css.get(f.severity, "#ffffff")
            compound_rows += (
                f'<tr>'
                f'<td style="color:{color};font-weight:bold">{f.severity}</td>'
                f'<td style="color:{color}">{_strip_rich(f.title)}</td>'
                f'<td>{_strip_rich(f.detail)}</td>'
                f'</tr>\n'
            )

        # Build module result blocks — strip Rich markup and skip internal keys
        result_blocks = ""
        for module, data in self.results.items():
            clean = _strip_rich(json.dumps(_json_safe(data), indent=2, default=str))
            # Remove internal underscore keys (e.g. _missing_headers used for flagging)
            import re as _re
            clean = _re.sub(r'^\s*"_[^"]+":.*\n?', "", clean, flags=_re.MULTILINE)
            clean = clean[:8000]
            result_blocks += (
                f'<h3>{module.upper()}</h3>'
                f'<pre style="background:#1a1a2e;padding:12px;border-radius:6px;'
                f'overflow-x:auto;font-size:12px">{clean}</pre>\n'
            )

        html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>HARVESTX Report — {self.target}</title>
<style>
  * {{ box-sizing: border-box; }}
  body  {{ font-family: 'Segoe UI', system-ui, monospace; background: #0d1117; color: #c9d1d9; margin: 0; padding: 24px 32px; max-width: 1400px; }}
  h1    {{ color: #ff6b35; border-bottom: 2px solid #ff6b35; padding-bottom: 10px; font-size: 1.6rem; letter-spacing: .5px; }}
  h2    {{ color: #58a6ff; margin-top: 36px; margin-bottom: 12px; font-size: 1.15rem; letter-spacing: .3px; }}
  h3    {{ color: #79c0ff; margin-top: 20px; font-size: 1rem; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0; font-size: 13px; }}
  th    {{ background: #161b22; color: #58a6ff; padding: 9px 12px; text-align: left; border: 1px solid #30363d; font-weight: 600; letter-spacing: .2px; }}
  td    {{ padding: 7px 12px; border: 1px solid #21262d; vertical-align: top; word-break: break-word; line-height: 1.5; }}
  tr:nth-child(even) {{ background: #0d1117; }}
  tr:nth-child(odd)  {{ background: #161b22; }}
  tr:hover           {{ background: #1c2128; }}
  .meta-table td:first-child {{ color: #8b949e; width: 120px; font-weight: 500; }}
  pre   {{ color: #a8ff78; font-size: 12px; line-height: 1.45; margin: 0; white-space: pre-wrap; word-break: break-all; }}
  code  {{ background: #161b22; padding: 1px 5px; border-radius: 4px; font-size: 12px; }}
  hr    {{ border: none; border-top: 1px solid #21262d; margin-top: 40px; }}
</style>
</head>
<body>
<h1>&#x1F50D; HARVESTX Recon Report</h1>

<h2>Scan Metadata</h2>
<table class="meta-table">
  <tr><td>Target</td>  <td><code>{self.target}</code></td></tr>
  <tr><td>Date</td>    <td>{ts}</td></tr>
  <tr><td>Modules</td> <td>{len(self.results)}</td></tr>
  <tr><td>Findings</td><td>{len(self.findings)}</td></tr>
</table>

<h2>Security Findings</h2>
{"<table><tr><th>Severity</th><th>Module</th><th>Finding</th><th>Detail</th></tr>" + finding_rows + "</table>" if self.findings else "<p style='color:#888'>No findings flagged.</p>"}

<h2>&#x26A1; Compound Threat Correlations</h2>
<p style="color:#8b949e;font-size:13px">Cross-module risk chains detected by the correlation engine — threats that only emerge when multiple findings combine.</p>
{"<table><tr><th>Severity</th><th>Threat Chain</th><th>Analysis</th></tr>" + compound_rows + "</table>" if compound else "<p style='color:#888'>No compound threats detected — run more modules for deeper correlation.</p>"}

<h2>Module Results</h2>
{result_blocks}

<hr style="border-color:#30363d;margin-top:40px">
<p style="color:#444;font-size:12px">Generated by HARVESTX v1.0.0 — for authorized use only</p>
</body>
</html>"""

        try:
            Path(path).write_text(html, encoding="utf-8")
            ok(f"HTML report → [bold]{path}[/bold]")
        except OSError as e:
            err(f"Could not write HTML report: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# Helper: make arbitrary Python objects JSON-serialisable
# ─────────────────────────────────────────────────────────────────────────────

def _json_safe(obj: Any) -> Any:
    """Recursively convert objects that json.dumps() can't handle.

    Converts sets → sorted lists and falls back to str() for anything else.
    """
    if isinstance(obj, dict):
        return {k: _json_safe(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_json_safe(i) for i in obj]
    if isinstance(obj, set):
        return sorted(_json_safe(i) for i in obj)
    if isinstance(obj, (str, int, float, bool)) or obj is None:
        return obj
    return str(obj)


# ─────────────────────────────────────────────────────────────────────────────
# Convenience function for interactive mode
# ─────────────────────────────────────────────────────────────────────────────

def generate_report(session: ScanSession, fmt: str = "json",
                    output_dir: str = ".") -> None:
    """Generate a report in the chosen format.

    Args:
        session:    Populated ScanSession instance.
        fmt:        "json" | "markdown" | "html"
        output_dir: Directory to write the report into.
    """
    session.finish()
    ts = session.started_at.strftime("%Y%m%d_%H%M%S")
    stem = f"harvestx_{session.target.replace('.', '_')}_{ts}"
    base = str(Path(output_dir) / stem)

    if fmt == "json":
        session.export_json(base + ".json")
    elif fmt in ("markdown", "md"):
        session.export_markdown(base + ".md")
    elif fmt == "html":
        session.export_html(base + ".html")
    else:
        warn(f"Unknown report format '{fmt}'. Use: json | markdown | html")
