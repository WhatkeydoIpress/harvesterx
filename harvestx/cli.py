"""
cli.py — Banner, interactive menu, argument parser, and entry point.

HOW TO ADD A NEW TOOL  (5 steps)
──────────────────────────────────
1. Write run_mytool() in modules.py or advanced.py
2. Import it here in the `from harvestx.modules import` or `from harvestx.advanced import` block
3. Add to MENU_SECTIONS:   ("31", "My Tool", "One-line description")
4. Add dispatch in interactive_mode():   elif choice == "31":  run_mytool(target)
5. Add CLI subcommand in build_parser():  sp = sub.add_parser("mytool"); sp.add_argument("target")
   And the elif branch in main():         elif cmd == "mytool":  run_mytool(target)

MENU NUMBER MAP
────────────────
  Recon       1  – 10
  Enumeration 11 – 20
  Harvest     21 – 30
  Session     s, t, r, cfg, q
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from harvestx.utils import (
    console, heading, ok, warn, err, info,
    clean_domain, ensure_url,
    Prompt, Confirm, Rule, Panel, Table, Columns, Text, Align,
    box,
)
from harvestx.config import CONFIG, show_config
from harvestx.reporter import ScanSession, generate_report
from harvestx.modules import (
    # Recon
    run_whois, run_dns, run_ssl_info, run_ip_geo,
    run_ct_logs, run_email_security, run_reverse_ip,
    run_waf_detect, run_asn_lookup,
    # Enumeration
    run_subdomain_enum, run_port_scan, run_http_headers,
    run_tech_fingerprint, run_dir_bruteforce,
    # Harvest
    run_js_analysis, harvest_page, run_dork_generator, run_email_permutator,
    # Pipeline
    run_full_recon,
)
from harvestx.advanced import (
    # Enumeration (extra)
    run_cors_check, run_tls_audit, run_open_redirect,
    run_s3_buckets, run_http2_check,
    # Harvest (extra)
    run_robots_sitemap, run_favicon_hash, run_dnssec_check,
    run_internetdb, run_urlhaus_check,
    # Deep OSINT (31-40)
    run_wayback_urls, run_urlscan_lookup, run_github_osint,
    run_otx_lookup, run_zone_transfer, run_breach_check,
    run_hunter_emails, run_social_discovery, run_greynoise_check,
    run_deep_osint,
)

# ─────────────────────────────────────────────────────────────────────────────
# Banner  (gradient red → orange → yellow)
# ─────────────────────────────────────────────────────────────────────────────

BANNER_LINES: list[tuple[str, str]] = [
    (r"  ██╗  ██╗ █████╗ ██████╗ ██╗   ██╗███████╗███████╗████████╗██╗  ██╗", "color(196)"),
    (r"  ██║  ██║██╔══██╗██╔══██╗██║   ██║██╔════╝██╔════╝╚══██╔══╝╚██╗██╔╝", "color(202)"),
    (r"  ███████║███████║██████╔╝██║   ██║█████╗  ███████╗   ██║    ╚███╔╝ ", "color(208)"),
    (r"  ██╔══██║██╔══██║██╔══██╗╚██╗ ██╔╝██╔══╝  ╚════██║   ██║    ██╔██╗ ", "color(214)"),
    (r"  ██║  ██║██║  ██║██║  ██║ ╚████╔╝ ███████╗███████║   ██║   ██╔╝ ██╗", "color(220)"),
    (r"  ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝  ╚═══╝  ╚══════╝╚══════╝   ╚═╝   ╚═╝  ╚═╝", "color(226)"),
]

SUB_LINE = "  [bold white]Recon & Deep OSINT Intelligence Toolkit[/bold white]"
VER_LINE = "  [dim]v1.0.0  ·  40 modules  ·  authorized targets only[/dim]"


def print_banner() -> None:
    console.print()
    for line, color in BANNER_LINES:
        console.print(f"[{color}]{line}[/{color}]")
    console.print(SUB_LINE)
    console.print(VER_LINE)
    console.print()


# ─────────────────────────────────────────────────────────────────────────────
# Menu definition
#
# MENU_SECTIONS = [(section_name, [(key, display_name, description), ...]), ...]
#
# Keys:
#   1-30  → numbered modules (Recon 1-10, Enumeration 11-20, Harvest 21-30)
#   s     → save last results to file
#   t     → change target
#   r     → generate report (JSON/Markdown/HTML)
#   cfg   → show current configuration
#   q     → quit
# ─────────────────────────────────────────────────────────────────────────────

MENU_SECTIONS: list[tuple[str, list[tuple[str, str, str]]]] = [
    ("Recon", [
        ("1", "Full Recon", "Run all modules in sequence"),
        ("2", "WHOIS Lookup", "Registrar, dates, nameservers"),
        ("3", "DNS Records", "A/AAAA/MX/NS/TXT/CNAME/SOA/SRV"),
        ("4", "SSL / TLS Info", "Cert issuer, expiry, cipher, SANs"),
        ("5", "IP Geolocation", "Country, ASN, ISP, proxy flag"),
        ("6", "CT Log Discovery", "Subdomains from crt.sh CT logs"),
        ("7", "Email Security", "SPF, DMARC, DKIM, MTA-STS audit"),
        ("8", "Reverse IP Lookup", "Co-hosted domains on same IP"),
        ("9", "WAF Detection", "WAF, CDN & server fingerprinting"),
        ("10", "ASN & IP Ranges", "Autonomous System & prefix data"),
    ]),
    ("Enumeration", [
        ("11", "Subdomain Enum", "Wordlist-based subdomain discovery"),
        ("12", "Port Scan", "TCP connect scan on common ports"),
        ("13", "HTTP Headers", "Security headers & server info"),
        ("14", "Tech Fingerprint", "CMS, framework, CDN detection"),
        ("15", "Dir Bruteforce", "HTTP path & file discovery"),
        ("16", "CORS Check", "CORS misconfiguration detection"),
        ("17", "TLS Cipher Audit", "Deprecated protocols & weak ciphers"),
        ("18", "Open Redirect", "Redirect parameter fuzzing"),
        ("19", "HTTP/2 Detection", "H2/H3 protocol support check"),
        ("20", "S3 Bucket Discovery", "Cloud storage exposure check"),
    ]),
    ("Harvest", [
        ("21", "JS Analysis", "Endpoints, secrets & links in JS"),
        ("22", "Page Harvest", "Emails, phones, links from pages"),
        ("23", "Google Dorks", "Premade dork queries for a domain"),
        ("24", "Email Permutator", "Generate staff email addresses"),
        ("25", "Robots / Sitemap", "Parse robots.txt & all sitemaps"),
        ("26", "Favicon Hash", "Shodan MurmurHash fingerprint"),
        ("27", "DNSSEC Check", "DNSSEC chain validation"),
        ("28", "InternetDB Lookup", "Shodan free: ports, CPEs, CVEs"),
        ("29", "URLhaus Check", "Malware URL database lookup"),
        ("30", "Reputation Check", "Run modules 28+29 together"),
    ]),
    ("OSINT", [
        ("31", "Wayback URLs", "Historical URLs, params & deleted pages"),
        ("32", "URLScan.io", "Historical scans, IPs & technologies"),
        ("33", "GitHub OSINT", "Code search, org repos & leaked secrets"),
        ("34", "AlienVault OTX", "Threat pulses, passive DNS & malware"),
        ("35", "Zone Transfer", "DNS AXFR attempt on all nameservers"),
        ("36", "Breach Check", "HaveIBeenPwned domain breach lookup"),
        ("37", "Hunter.io Emails", "Employee email discovery (key req'd)"),
        ("38", "Social Discovery", "Map social media presence"),
        ("39", "GreyNoise", "IP classification & abuse context"),
        ("40", "Deep OSINT", "Full pipeline: run modules 31-39"),
    ]),
    ("Session", [
        ("r", "Generate Report", "Export JSON / Markdown / HTML report"),
        ("g", "Open GUI Viewer", "View last report in GUI window"),
        ("s", "Save Results", "Save last module output to file"),
        ("t", "Change Target", "Switch to a different domain"),
        ("cfg", "Configuration", "View API keys and settings"),
        ("m", "Show Menu", "Reprint the full module menu"),
        ("q", "Quit", "Exit HARVESTX"),
    ]),
]

_SECTION_COLORS: dict[str, str] = {
    "Recon": "bold cyan",
    "Enumeration": "bold yellow",
    "Harvest": "bold magenta",
    "OSINT": "bold color(208)",
    "Session": "bold white",
}


def print_menu(current_target: str = "", session: ScanSession | None = None) -> None:
    """Render the menu as four Rich Panels arranged in columns.

    Args:
        current_target: Shown centred above the panels when set.
        session:        Current scan session (shows finding count if available).
    """
    panels: list[Any] = []
    for section, items in MENU_SECTIONS:
        color = _SECTION_COLORS.get(section, "bold white")
        tbl = Table(box=box.SIMPLE, show_header=False, padding=(0, 1))
        tbl.add_column("key", style="bold cyan", no_wrap=True, width=5)
        tbl.add_column("name", style="white", no_wrap=True, width=22)
        tbl.add_column("desc", style="dim", no_wrap=False)
        for key, name, desc in items:
            tbl.add_row(f"[{color}]{key}[/{color}]", name, desc)
        panels.append(Panel(tbl, title=f"[{color}]{section}[/{color}]",
                            border_style="dim", box=box.ROUNDED))

    console.print()
    console.print(Rule(style="dim"))

    # Status line between rules
    parts: list[tuple[str, str]] = []
    if current_target:
        parts += [("  target: ", "dim"), (current_target, "bold green")]
    if session and session.results:
        parts += [("  modules: ", "dim"), (str(len(session.results)), "bold white")]
    if session and session.findings:
        sev_counts: dict[str, int] = {}
        for f in session.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        badge_parts: list[tuple[str, str]] = [("   findings: ", "dim")]
        for sev, color in [("CRITICAL", "bold red"), ("HIGH", "red"),
                           ("MEDIUM", "yellow"), ("LOW", "cyan")]:
            if sev in sev_counts:
                badge_parts += [(f" {sev}:{sev_counts[sev]}", color)]
        parts += badge_parts
    if parts:
        console.print(Align.center(Text.assemble(*parts)))

    console.print(Columns(panels, equal=True, expand=True))
    console.print(Rule(style="dim"))
    console.print()


# ─────────────────────────────────────────────────────────────────────────────
# Output / prompt helpers
# ─────────────────────────────────────────────────────────────────────────────

def save_output(results: list[str], default_name: str = "harvestx_output.txt") -> None:
    if not results:
        warn("Nothing to save.")
        return
    fname = Prompt.ask("  Save to file", default=default_name)
    try:
        with open(fname, "w", encoding="utf-8") as fh:
            fh.write("\n".join(str(r) for r in results))
        ok(f"Saved {len(results)} lines → [bold]{fname}[/bold]")
    except OSError as exc:
        err(f"Could not write file: {exc}")


def ask_target(prompt: str = "Target domain / URL") -> str:
    raw = Prompt.ask(f"  [bold cyan]{prompt}[/bold cyan]")
    return clean_domain(raw)


def ask_save(results: list) -> None:
    if results and Confirm.ask("  Save results to file?", default=False):
        save_output(results if isinstance(results, list) else [str(results)])


def ask_report(session: ScanSession) -> None:
    """Prompt for report format and generate it."""
    fmt = Prompt.ask(
        "  Format",
        choices=["json", "markdown", "html"],
        default="json",
    )
    out_dir = CONFIG.output_dir
    generate_report(session, fmt=fmt, output_dir=out_dir)
    session.print_summary()


def _launch_gui(session: ScanSession | None) -> None:
    """Export the current session to a temp JSON file and open the GUI viewer."""
    import tempfile
    import threading

    if session is None:
        warn("No scan session yet — run a module first.")
        return

    try:
        from harvestx.gui import launch as _gui_launch
    except ImportError:
        err("tkinter is not available in this Python environment.")
        return

    # Write a temporary JSON report to pass into the GUI
    with tempfile.NamedTemporaryFile(
        suffix=".json", prefix="harvestx_gui_", delete=False, mode="w", encoding="utf-8"
    ) as tmp:
        tmp_path = tmp.name

    session.finish()
    session.export_json(tmp_path)
    info(f"Opening GUI viewer for [bold green]{session.target}[/bold green]")

    # Run in a background thread so the REPL stays responsive
    threading.Thread(target=_gui_launch, args=(tmp_path,), daemon=True).start()


# ─────────────────────────────────────────────────────────────────────────────
# ReconArgs dataclass — used in interactive mode instead of argparse.Namespace
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class ReconArgs:
    target: str
    depth: int = 1
    threads: int = CONFIG.threads  # pull defaults from config
    timeout: int = CONFIG.timeout
    ports: str = ""
    wordlist: str = ""
    first: str = ""
    last: str = ""
    domain: str = ""
    output: str = ""
    subcommand: str = "recon"


# ─────────────────────────────────────────────────────────────────────────────
# Interactive REPL
# ─────────────────────────────────────────────────────────────────────────────

def _print_status_line(target: str, session: ScanSession | None) -> None:
    """Print a compact one-line status bar instead of the full menu."""
    parts: list[tuple[str, str]] = [("  ", "")]
    if target:
        parts += [("target: ", "dim"), (target, "bold green"), ("  ", "")]
    else:
        parts += [("no target  ", "dim")]
    if session and session.results:
        parts += [("modules: ", "dim"), (str(len(session.results)), "bold white"), ("  ", "")]
    if session and session.findings:
        sev_counts: dict[str, int] = {}
        for f in session.findings:
            sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1
        parts += [("findings: ", "dim")]
        for sev, color in [("CRITICAL", "bold red"), ("HIGH", "red"),
                           ("MEDIUM", "yellow"), ("LOW", "cyan")]:
            if sev in sev_counts:
                parts += [(f"{sev}:{sev_counts[sev]} ", color)]
        parts += [("  ", "")]
    parts += [("[dim]m=menu  q=quit[/dim]", "")]
    console.print(Rule(style="dim"))
    console.print(Text.assemble(*parts))


def interactive_mode() -> None:
    """Run the interactive menu loop with session and reporting support."""
    print_banner()

    last_target: str = ""
    last_results: list = []
    session: ScanSession | None = None  # created when first target is set

    # Print the full menu once at startup
    print_menu(last_target, session)

    while True:
        _print_status_line(last_target, session)
        choice = Prompt.ask(
            "  [bold white]harvestx[/bold white] [bold cyan]›[/bold cyan]",
            default="q",
        ).strip().lower()

        # ── Session-level commands ────────────────────────────────────────────
        if choice == "q":
            console.print("\n  [bold red]Session terminated.[/bold red]  [dim]Stay authorized.[/dim]\n")
            break

        if choice == "m":
            print_menu(last_target, session)
            continue

        if choice == "cfg":
            show_config()
            continue

        if choice == "r":
            if session is None:
                warn("No scan session yet — run a module first.")
            else:
                ask_report(session)
            continue

        if choice == "g":
            _launch_gui(session)
            continue

        if choice == "s":
            ask_save(last_results)
            continue

        if choice == "t":
            last_target = ask_target("New target domain / URL")
            session = ScanSession(last_target)  # fresh session for new target
            info(f"Target set to [bold green]{last_target}[/bold green]")
            continue

        # ── Ensure a target is available ──────────────────────────────────────
        if not last_target:
            last_target = ask_target()
            session = ScanSession(last_target)

        target = last_target
        last_results = []

        # Ensure session exists (shouldn't be None here but guard it)
        if session is None:
            session = ScanSession(target)

        # ── Recon dispatch (1–10) ─────────────────────────────────────────────
        if choice == "1":
            run_full_recon(target, ReconArgs(target=target))

        elif choice == "2":
            data = run_whois(target)
            session.add("whois", data)
            last_results = list(data.values()) if isinstance(data, dict) else []

        elif choice == "3":
            data = run_dns(target)
            session.add("dns", data)

        elif choice == "4":
            data = run_ssl_info(target)
            session.add("ssl", data)

        elif choice == "5":
            data = run_ip_geo(target)
            session.add("geo", data)

        elif choice == "6":
            data = run_ct_logs(target)
            session.add("ct_logs", data)
            last_results = data

        elif choice == "7":
            data = run_email_security(target)
            session.add("email_security", data)
            # Auto-flag missing DMARC / SPF
            if not data.get("SPF"):
                session.flag("HIGH", "No SPF record", "Domain can be used to send spoofed emails", "email_security")
            if not data.get("DMARC"):
                session.flag("HIGH", "No DMARC policy", "Phishing emails from this domain won't be flagged",
                             "email_security")

        elif choice == "8":
            data = run_reverse_ip(target)
            session.add("reverse_ip", data)
            last_results = data

        elif choice == "9":
            data = run_waf_detect(ensure_url(target))
            session.add("waf", data)

        elif choice == "10":
            data = run_asn_lookup(target)
            session.add("asn", data)

        # ── Enumeration dispatch (11–20) ──────────────────────────────────────
        elif choice == "11":
            threads = _ask_int("Threads", CONFIG.threads, 1, 200)
            data = run_subdomain_enum(target, threads=threads)
            session.add("subdomains", data)
            last_results = data

        elif choice == "12":
            threads = _ask_int("Threads", CONFIG.threads, 1, 500)
            timeout = _ask_int("Timeout (s)", CONFIG.timeout, 1, 30)
            data = run_port_scan(target, threads=threads, timeout=timeout)
            session.add("ports", data)

        elif choice == "13":
            data = run_http_headers(ensure_url(target))
            session.add("headers", data)

        elif choice == "14":
            data = run_tech_fingerprint(ensure_url(target))
            session.add("tech", data)

        elif choice == "15":
            threads = _ask_int("Threads", 20, 1, 100)
            data = run_dir_bruteforce(ensure_url(target), threads=threads)
            session.add("dirs", data)

        elif choice == "16":
            data = run_cors_check(ensure_url(target))
            session.add("cors", data)
            if data.get("vulnerable"):
                session.flag("HIGH", "CORS misconfiguration",
                             "; ".join(data.get("issues", [])), "cors")

        elif choice == "17":
            data = run_tls_audit(target)
            session.add("tls_audit", data)
            for issue in data.get("issues", []):
                session.flag("MEDIUM", issue, "TLS configuration weakness", "tls_audit")

        elif choice == "18":
            data = run_open_redirect(ensure_url(target))
            session.add("open_redirect", data)
            if data.get("vulnerable"):
                session.flag("MEDIUM", "Open redirect",
                             "; ".join(data.get("issues", [])), "open_redirect")

        elif choice == "19":
            data = run_http2_check(ensure_url(target))
            session.add("http2", data)

        elif choice == "20":
            data = run_s3_buckets(target)
            session.add("s3_buckets", data)
            public = [b for b in data.get("found", []) if "PUBLIC" in b.get("status", "")]
            if public:
                session.flag("CRITICAL", f"{len(public)} public S3 bucket(s)",
                             "; ".join(b["url"] for b in public), "s3_buckets")

        # ── Harvest dispatch (21–30) ──────────────────────────────────────────
        elif choice == "21":
            data = run_js_analysis(ensure_url(target))
            session.add("js_analysis", data)
            if data.get("secrets"):
                session.flag("CRITICAL", f"{len(data['secrets'])} credential(s) in JS",
                             "Exposed API keys / secrets in JavaScript files", "js_analysis")

        elif choice == "22":
            depth = _ask_int("Crawl depth", CONFIG.depth, 1, 5)
            data = harvest_page(ensure_url(target), depth=depth)
            session.add("harvest", data)
            if data.get("emails"):
                last_results = data["emails"]

        elif choice == "23":
            data = run_dork_generator(target)
            session.add("dorks", data)

        elif choice == "24":
            first = Prompt.ask("  First name").strip()
            last = Prompt.ask("  Last name").strip()
            dom = Prompt.ask("  Company domain", default=target).strip()
            data = run_email_permutator(first, last, dom)
            session.add("email_permutator", data)
            last_results = data.get("permutations", [])

        elif choice == "25":
            data = run_robots_sitemap(ensure_url(target))
            session.add("robots_sitemap", data)
            last_results = data.get("disallowed", [])

        elif choice == "26":
            data = run_favicon_hash(ensure_url(target))
            session.add("favicon_hash", data)

        elif choice == "27":
            data = run_dnssec_check(target)
            session.add("dnssec", data)
            for issue in data.get("issues", []):
                session.flag("LOW", issue, "DNSSEC configuration issue", "dnssec")

        elif choice == "28":
            data = run_internetdb(target)
            session.add("internetdb", data)
            if data.get("vulns"):
                session.flag("HIGH", f"{len(data['vulns'])} CVE(s) on this IP",
                             ", ".join(data["vulns"][:5]), "internetdb")

        elif choice == "29":
            data = run_urlhaus_check(target)
            session.add("urlhaus", data)
            if data.get("status") == "flagged":
                session.flag("HIGH", "Domain in URLhaus malware DB",
                             f"{len(data.get('urls_found', []))} malware URLs found", "urlhaus")

        elif choice == "30":
            # Combined reputation: InternetDB + URLhaus
            heading("Reputation Check")
            d1 = run_internetdb(target)
            d2 = run_urlhaus_check(target)
            session.add("internetdb", d1)
            session.add("urlhaus", d2)
            if d1.get("vulns"):
                session.flag("HIGH", f"{len(d1['vulns'])} CVE(s)", ", ".join(d1["vulns"][:5]), "internetdb")
            if d2.get("status") == "flagged":
                session.flag("HIGH", "Malware domain", "Found in URLhaus", "urlhaus")

        # ── Deep OSINT dispatch (31–40) ───────────────────────────────────────
        elif choice == "31":
            limit = _ask_int("Max URLs to retrieve", 500, 50, 5000)
            data = run_wayback_urls(target, limit=limit)
            session.add("wayback", data)
            last_results = data.get("urls", [])
            if data.get("interesting"):
                session.flag("MEDIUM", f"{len(data['interesting'])} interesting Wayback URLs",
                             "Historical URLs may reveal hidden endpoints or removed files", "wayback")

        elif choice == "32":
            data = run_urlscan_lookup(target)
            session.add("urlscan", data)
            if data.get("ips"):
                session.flag("INFO", f"{len(data['ips'])} historical IPs via URLScan",
                             ", ".join(data["ips"][:5]), "urlscan")

        elif choice == "33":
            data = run_github_osint(target)
            session.add("github", data)
            if data.get("leaks"):
                session.flag("CRITICAL", f"{len(data['leaks'])} potential GitHub credential leak(s)",
                             "; ".join(r["url"] for r in data["leaks"][:3]), "github")

        elif choice == "34":
            data = run_otx_lookup(target)
            session.add("otx", data)
            if data.get("pulses"):
                session.flag("HIGH", f"{len(data['pulses'])} OTX threat pulse(s)",
                             data["pulses"][0]["name"] if data["pulses"] else "", "otx")

        elif choice == "35":
            data = run_zone_transfer(target)
            session.add("zone_transfer", data)
            if data.get("vulnerable"):
                session.flag("CRITICAL", "DNS Zone Transfer Allowed",
                             f"{len(data.get('records', []))} DNS records leaked via AXFR",
                             "zone_transfer")

        elif choice == "36":
            data = run_breach_check(target)
            session.add("breach", data)
            if data.get("breach_count"):
                session.flag("HIGH", f"{data['breach_count']} domain breach(es) in HIBP",
                             f"{data.get('pwned_accounts', 0):,} accounts compromised", "breach")

        elif choice == "37":
            data = run_hunter_emails(target)
            session.add("hunter", data)
            last_results = [e["email"] for e in data.get("emails", [])]
            if data.get("emails"):
                session.flag("MEDIUM", f"{len(data['emails'])} employee emails discovered",
                             f"Format: {data.get('pattern', 'unknown')}@{target}", "hunter")

        elif choice == "38":
            data = run_social_discovery(target)
            session.add("social", data)
            if data.get("found"):
                session.flag("INFO", f"{len(data['found'])} social media profiles mapped",
                             "; ".join(f"{e['platform']}: {e['url']}" for e in data["found"][:3]),
                             "social")

        elif choice == "39":
            data = run_greynoise_check(target)
            session.add("greynoise", data)
            cls = data.get("classification", "")
            if cls == "malicious":
                session.flag("HIGH", "GreyNoise: IP classified as MALICIOUS",
                             f"IP: {data.get('ip', target)}", "greynoise")

        elif choice == "40":
            data = run_deep_osint(target)
            session.add("deep_osint", data)
            # Auto-flag critical findings from the pipeline
            if data.get("zone_transfer", {}).get("vulnerable"):
                session.flag("CRITICAL", "Zone Transfer Allowed", "DNS AXFR succeeded", "deep_osint")
            if data.get("github", {}).get("leaks"):
                session.flag("CRITICAL", "GitHub credential leaks found",
                             f"{len(data['github']['leaks'])} potential leaks", "deep_osint")
            if data.get("breach", {}).get("breach_count"):
                session.flag("HIGH", f"Domain in {data['breach']['breach_count']} breach(es)",
                             f"{data['breach'].get('pwned_accounts', 0):,} accounts", "deep_osint")
            if data.get("otx", {}).get("pulses"):
                session.flag("HIGH", f"OTX: {len(data['otx']['pulses'])} threat pulse(s)",
                             "Domain mentioned in threat intelligence reports", "deep_osint")

        else:
            warn(f"Unknown choice: [bold]{choice}[/bold]")
            continue

        # Run the correlation engine after every module — surfaces compound threats
        # that only emerge when multiple modules have been run together.
        if session is not None:
            session.correlate_and_alert()

        ask_save(last_results)


def _ask_int(label: str, default: int, lo: int, hi: int) -> int:
    while True:
        raw = Prompt.ask(f"  {label}", default=str(default))
        try:
            val = int(raw)
            if lo <= val <= hi:
                return val
            warn(f"Enter a value between {lo} and {hi}.")
        except ValueError:
            warn("Please enter a whole number.")


# ─────────────────────────────────────────────────────────────────────────────
# Multi-target support
# ─────────────────────────────────────────────────────────────────────────────

def run_target_list(path: str, fmt: str = "json") -> None:
    """Run full recon against every domain in a line-separated file.

    Args:
        path: Path to a text file with one domain per line.
        fmt:  Report format for each target.
    """
    try:
        targets = [
            ln.strip() for ln in Path(path).read_text().splitlines()
            if ln.strip() and not ln.startswith("#")
        ]
    except OSError as e:
        err(f"Cannot read target file: {e}")
        return

    info(f"Running recon against [bold]{len(targets)}[/bold] targets from {path}")
    for i, target in enumerate(targets, 1):
        heading(f"Target {i}/{len(targets)}: {target}", "cyan")
        session = ScanSession(target)
        args = ReconArgs(target=target)
        results = run_full_recon(target, args)
        session.results = results
        session.finish()
        generate_report(session, fmt=fmt, output_dir=CONFIG.output_dir)


# ─────────────────────────────────────────────────────────────────────────────
# Argument parser
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="harvestx",
        description="HARVESTX v1.0.0 — Recon & Web Intelligence Toolkit",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  harvestx                           # interactive menu\n"
            "  harvestx recon example.com         # full recon\n"
            "  harvestx dns example.com           # DNS only\n"
            "  harvestx cors https://example.com  # CORS check\n"
            "  harvestx -f targets.txt            # batch mode\n"
        ),
    )
    p.add_argument("-o", "--output", metavar="FILE", help="Write output to FILE")
    p.add_argument("-f", "--file", metavar="FILE", help="Batch: one target per line")
    p.add_argument("--format", metavar="FMT",
                   choices=["json", "markdown", "html"], default="json",
                   help="Report format for batch mode (default: json)")

    sub = p.add_subparsers(dest="subcommand")

    # ── Full recon ────────────────────────────────────────────────────────────
    r = sub.add_parser("recon", help="Full recon pipeline (all modules)")
    r.add_argument("target")
    r.add_argument("--depth", type=int, default=CONFIG.depth)
    r.add_argument("--threads", type=int, default=CONFIG.threads)
    r.add_argument("--timeout", type=int, default=CONFIG.timeout)
    r.add_argument("--report", action="store_true", help="Generate report after scan")
    r.add_argument("--format", choices=["json", "markdown", "html"], default="json")

    # ── Single-target, target-only modules ───────────────────────────────────
    for cmd, help_str in [
        # Recon
        ("dns", "DNS record enumeration"),
        ("whois", "WHOIS domain lookup"),
        ("ssl", "SSL/TLS certificate info"),
        ("geo", "IP geolocation"),
        ("ct", "Certificate Transparency log search"),
        ("emailsec", "SPF / DMARC / DKIM audit"),
        ("reverseip", "Reverse IP lookup"),
        ("waf", "WAF & CDN detection"),
        ("asn", "ASN & IP range lookup"),
        # Enumeration
        ("headers", "HTTP security headers"),
        ("tech", "Technology fingerprinting"),
        ("cors", "CORS misconfiguration check"),
        ("tls", "TLS cipher audit"),
        ("redirect", "Open redirect test"),
        ("http2", "HTTP/2 & protocol detection"),
        ("s3", "S3 cloud storage bucket discovery"),
        # Harvest
        ("js", "JavaScript file analysis"),
        ("dorks", "Google dork generator"),
        ("robots", "Robots.txt & sitemap parser"),
        ("favicon", "Favicon MurmurHash (Shodan fingerprint)"),
        ("dnssec", "DNSSEC chain validation"),
        ("idb", "Shodan InternetDB lookup (free)"),
        ("urlhaus", "URLhaus malware database check"),
        # Deep OSINT
        ("github", "GitHub code search and org discovery"),
        ("otx", "AlienVault OTX threat intelligence"),
        ("zone", "DNS zone transfer attempt (AXFR)"),
        ("breach", "HaveIBeenPwned domain breach check"),
        ("social", "Social media profile discovery"),
        ("greynoise", "GreyNoise IP classification"),
        ("deeposint", "Full OSINT pipeline (all 9 OSINT modules)"),
    ]:
        sp = sub.add_parser(cmd, help=help_str)
        sp.add_argument("target")

    sp = sub.add_parser("wayback", help="Wayback Machine URL discovery")
    sp.add_argument("target")
    sp.add_argument("--limit", type=int, default=500, help="Max URLs to retrieve")

    sp = sub.add_parser("urlscan", help="URLScan.io historical scan lookup")
    sp.add_argument("target")

    sp = sub.add_parser("hunter", help="Hunter.io email discovery")
    sp.add_argument("target")

    # ── Modules with extra flags ──────────────────────────────────────────────
    sp = sub.add_parser("subs", help="Subdomain enumeration")
    sp.add_argument("target")
    sp.add_argument("--threads", type=int, default=CONFIG.threads)
    sp.add_argument("--wordlist", metavar="FILE", default="")

    sp = sub.add_parser("ports", help="Port scanning")
    sp.add_argument("target")
    sp.add_argument("--ports", metavar="LIST", default="",
                    help="Comma-separated port list (default: built-in)")
    sp.add_argument("--threads", type=int, default=CONFIG.threads)
    sp.add_argument("--timeout", type=int, default=CONFIG.timeout)

    sp = sub.add_parser("dirs", help="Directory brute-force")
    sp.add_argument("target")
    sp.add_argument("--threads", type=int, default=20)

    sp = sub.add_parser("harvest", help="Page harvest (emails, phones, links)")
    sp.add_argument("target")
    sp.add_argument("--depth", type=int, default=CONFIG.depth)

    sp = sub.add_parser("permute", help="Email permutation generator")
    sp.add_argument("first", help="First name")
    sp.add_argument("last", help="Last name")
    sp.add_argument("domain", help="Company domain")

    # ── Config / utility commands ─────────────────────────────────────────────
    sub.add_parser("config", help="Show current configuration and API key status")

    # ── GUI viewer ────────────────────────────────────────────────────────────
    sp = sub.add_parser("gui", help="Open the GUI report viewer")
    sp.add_argument("report", nargs="?", default="",
                    help="Path to a JSON report file (optional)")

    return p


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    # ── Batch mode: -f targets.txt ────────────────────────────────────────────
    if getattr(args, "file", None):
        print_banner()
        run_target_list(args.file, fmt=getattr(args, "format", "json"))
        return

    # ── No subcommand → interactive menu ──────────────────────────────────────
    if args.subcommand is None:
        interactive_mode()
        return

    print_banner()
    cmd = args.subcommand
    target = getattr(args, "target", "")

    # ── Utility ───────────────────────────────────────────────────────────────
    if cmd == "config":
        show_config()
        return

    if cmd == "gui":
        try:
            from harvestx.gui import launch as _gui_launch
        except ImportError:
            err("tkinter is not available in this Python environment.")
            return
        report_path = getattr(args, "report", "") or None
        _gui_launch(report_path)
        return

    # ── Full recon with optional report ───────────────────────────────────────
    if cmd == "recon":
        session = ScanSession(target)
        rargs = ReconArgs(
            target=target, depth=args.depth,
            threads=args.threads, timeout=args.timeout,
        )
        results = run_full_recon(target, rargs)
        session.results = results
        if getattr(args, "report", False):
            generate_report(session, fmt=args.format, output_dir=CONFIG.output_dir)
            session.print_summary()
        return

    # ── Recon modules ─────────────────────────────────────────────────────────
    _dispatch = {
        "dns": lambda: run_dns(target),
        "whois": lambda: run_whois(target),
        "ssl": lambda: run_ssl_info(target),
        "geo": lambda: run_ip_geo(target),
        "ct": lambda: run_ct_logs(target),
        "emailsec": lambda: run_email_security(target),
        "reverseip": lambda: run_reverse_ip(target),
        "waf": lambda: run_waf_detect(ensure_url(target)),
        "asn": lambda: run_asn_lookup(target),
        # Enumeration
        "headers": lambda: run_http_headers(ensure_url(target)),
        "tech": lambda: run_tech_fingerprint(ensure_url(target)),
        "cors": lambda: run_cors_check(ensure_url(target)),
        "tls": lambda: run_tls_audit(target),
        "redirect": lambda: run_open_redirect(ensure_url(target)),
        "http2": lambda: run_http2_check(ensure_url(target)),
        "s3": lambda: run_s3_buckets(target),
        "subs": lambda: run_subdomain_enum(
            target, threads=args.threads,
            wordlist=args.wordlist or None,
        ),
        "ports": lambda: run_port_scan(
            target,
            ports=[int(p) for p in args.ports.split(",") if p.strip()] or None,
            threads=args.threads, timeout=args.timeout,
        ) if args.ports else run_port_scan(target, threads=args.threads,
                                           timeout=args.timeout),
        "dirs": lambda: run_dir_bruteforce(ensure_url(target),
                                           threads=args.threads),
        # Harvest
        "js": lambda: run_js_analysis(ensure_url(target)),
        "harvest": lambda: harvest_page(ensure_url(target), depth=args.depth),
        "dorks": lambda: run_dork_generator(target),
        "permute": lambda: run_email_permutator(args.first, args.last, args.domain),
        "robots": lambda: run_robots_sitemap(ensure_url(target)),
        "favicon": lambda: run_favicon_hash(ensure_url(target)),
        "dnssec": lambda: run_dnssec_check(target),
        "idb": lambda: run_internetdb(target),
        "urlhaus": lambda: run_urlhaus_check(target),
        # Deep OSINT
        "wayback": lambda: run_wayback_urls(target, limit=getattr(args, "limit", 500)),
        "urlscan": lambda: run_urlscan_lookup(target),
        "github": lambda: run_github_osint(target),
        "otx": lambda: run_otx_lookup(target),
        "zone": lambda: run_zone_transfer(target),
        "breach": lambda: run_breach_check(target),
        "hunter": lambda: run_hunter_emails(target),
        "social": lambda: run_social_discovery(target),
        "greynoise": lambda: run_greynoise_check(target),
        "deeposint": lambda: run_deep_osint(target),
    }

    fn = _dispatch.get(cmd)
    if fn:
        fn()
    else:
        err(f"Unknown subcommand: {cmd}")
