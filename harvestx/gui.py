"""
gui.py — Interactive scanner and report viewer for HARVESTX.

All 40 modules can be run directly from the GUI. Results populate in real
time across Overview, Findings, Modules, Correlations, and Log tabs.

Usage:
    python -m harvestx.gui                # empty launcher
    python -m harvestx.gui report.json    # open an existing JSON report
    harvestx gui [report.json]            # via CLI entry point
    from harvestx.gui import launch; launch()
"""

from __future__ import annotations

import json
import math
import queue
import re
import sqlite3
import sys
import threading
import time
import tkinter as tk
from datetime import datetime
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any, Callable

# ─────────────────────────────────────────────────────────────────────────────
# Persistent target history
# ─────────────────────────────────────────────────────────────────────────────

_HISTORY_FILE   = Path.home() / ".harvestx" / "history.json"
_DB_FILE        = Path.home() / ".harvestx" / "scans.db"
_TEMPLATES_FILE = Path.home() / ".harvestx" / "templates.json"


def _load_history() -> list[str]:
    try:
        if _HISTORY_FILE.exists():
            return json.loads(_HISTORY_FILE.read_text(encoding="utf-8"))[:10]
    except Exception:
        pass
    return []


def _save_history(target: str) -> None:
    hist = [t for t in _load_history() if t != target]
    hist.insert(0, target)
    try:
        _HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        _HISTORY_FILE.write_text(json.dumps(hist[:10]), encoding="utf-8")
    except Exception:
        pass


# ── SQLite scan history ───────────────────────────────────────────────────────

def _init_db() -> None:
    _DB_FILE.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(_DB_FILE)
    con.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            target      TEXT    NOT NULL,
            scanned_at  TEXT    NOT NULL,
            duration_s  REAL,
            modules     INTEGER,
            findings    INTEGER,
            risk_level  TEXT,
            data        TEXT
        )
    """)
    con.commit()
    con.close()


def _db_insert(target: str, scanned_at: str, duration_s: float,
               modules: int, findings: int, risk_level: str,
               data: dict) -> None:
    try:
        con = sqlite3.connect(_DB_FILE)
        con.execute(
            "INSERT INTO scans "
            "(target,scanned_at,duration_s,modules,findings,risk_level,data) "
            "VALUES (?,?,?,?,?,?,?)",
            (target, scanned_at, duration_s, modules, findings,
             risk_level, json.dumps(data, default=str)),
        )
        con.commit()
        con.close()
    except Exception:
        pass


def _db_all() -> list[tuple]:
    try:
        con = sqlite3.connect(_DB_FILE)
        rows = con.execute(
            "SELECT id,target,scanned_at,duration_s,modules,findings,risk_level "
            "FROM scans ORDER BY id DESC"
        ).fetchall()
        con.close()
        return rows
    except Exception:
        return []


def _db_load(row_id: int) -> dict | None:
    try:
        con = sqlite3.connect(_DB_FILE)
        row = con.execute(
            "SELECT data FROM scans WHERE id=?", (row_id,)
        ).fetchone()
        con.close()
        return json.loads(row[0]) if row else None
    except Exception:
        return None


def _db_delete(row_id: int) -> None:
    try:
        con = sqlite3.connect(_DB_FILE)
        con.execute("DELETE FROM scans WHERE id=?", (row_id,))
        con.commit()
        con.close()
    except Exception:
        pass


def _db_delete_all() -> None:
    try:
        con = sqlite3.connect(_DB_FILE)
        con.execute("DELETE FROM scans")
        con.commit()
        con.close()
    except Exception:
        pass


# ── Scan templates ────────────────────────────────────────────────────────────

def _load_templates() -> dict[str, list[str]]:
    try:
        if _TEMPLATES_FILE.exists():
            return json.loads(_TEMPLATES_FILE.read_text(encoding="utf-8"))
    except Exception:
        pass
    return {}


def _save_templates_file(templates: dict[str, list[str]]) -> None:
    try:
        _TEMPLATES_FILE.parent.mkdir(parents=True, exist_ok=True)
        _TEMPLATES_FILE.write_text(
            json.dumps(templates, indent=2), encoding="utf-8"
        )
    except Exception:
        pass

# ─────────────────────────────────────────────────────────────────────────────
# Colour palette  (mirrors the Rich terminal theme)
# ─────────────────────────────────────────────────────────────────────────────

BG        = "#0d1117"
BG2       = "#161b22"
BG3       = "#1c2128"
BORDER    = "#30363d"
TEXT      = "#c9d1d9"
TEXT_DIM  = "#8b949e"
ACCENT    = "#58a6ff"
ORANGE    = "#ff6b35"
GREEN     = "#3fb950"
RED       = "#f85149"

SEV_FG: dict[str, str] = {
    "CRITICAL": "#ff4444",
    "HIGH":     "#ff8800",
    "MEDIUM":   "#e3b341",
    "LOW":      "#79c0ff",
    "INFO":     "#8b949e",
}
SEV_BG: dict[str, str] = {
    "CRITICAL": "#2d1a1a",
    "HIGH":     "#2d1e0a",
    "MEDIUM":   "#2d250a",
    "LOW":      "#0d1e2d",
    "INFO":     "#1a1a22",
}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# ─────────────────────────────────────────────────────────────────────────────
# Module descriptions  (name, explanation shown in sidebar info panel)
# ─────────────────────────────────────────────────────────────────────────────

# Input hints shown in the info panel  (what the target field must contain)
MODULE_INPUTS: dict[str, str] = {
    # domain-only
    "whois":     "domain  ·  e.g. example.com",
    "dns":       "domain  ·  e.g. example.com",
    "ssl":       "domain  ·  e.g. example.com",
    "geo":       "domain or IP  ·  e.g. example.com  /  93.184.216.34",
    "ct":        "domain  ·  e.g. example.com",
    "emailsec":  "domain  ·  e.g. example.com",
    "subs":      "domain  ·  e.g. example.com  (no https://)",
    "ports":     "domain or IP  ·  e.g. example.com  /  93.184.216.34",
    "tls":       "domain  ·  e.g. example.com  (port 443 is tested)",
    "s3":        "domain  ·  e.g. example.com  (derives bucket names)",
    "dorks":     "domain  ·  e.g. example.com  (generates Google queries)",
    "robots":    "URL  ·  e.g. https://example.com",
    "favicon":   "URL  ·  e.g. https://example.com",
    "idb":       "domain  ·  resolves to IP, then queries InternetDB",
    "urlhaus":   "domain  ·  e.g. example.com",
    "urlscan":   "domain  ·  e.g. example.com",
    "github":    "domain  ·  e.g. example.com  (searches GitHub API)",
    "zone":      "domain  ·  e.g. example.com  (attempts AXFR on all NS)",
    "breach":    "domain  ·  e.g. example.com  (queries HIBP by domain)",
    "hunter":    "domain  ·  e.g. example.com  (requires Hunter.io API key)",
    "social":    "domain  ·  e.g. example.com",
    "greynoise": "domain  ·  resolves to IP, then queries GreyNoise",
    # URL-primary
    "waf":       "URL  ·  e.g. https://example.com",
    "headers":   "URL  ·  e.g. https://example.com",
    "tech":      "URL  ·  e.g. https://example.com",
    "dirs":      "URL  ·  e.g. https://example.com  (brute-forces paths)",
    "cors":      "URL  ·  e.g. https://example.com",
    "harvest":   "URL  ·  e.g. https://example.com  (crawls pages)",
    # special
    "permute":   "domain  +  first / last name prompt  ·  e.g. example.com",
    # profiles (use both domain + URL, auto-derived from target)
    "quick_scan":   "domain or URL  ·  URL auto-derived if domain given",
    "dns_deep":     "domain  ·  e.g. example.com",
    "email_audit":  "domain  ·  e.g. example.com",
    "infra_map":    "domain  ·  e.g. example.com",
    "threat_intel": "domain  ·  e.g. example.com",
    "osint_sweep":  "domain  ·  e.g. example.com",
}

MODULE_DESCRIPTIONS: dict[str, tuple[str, str]] = {
    "whois":     ("WHOIS Lookup",
                  "Queries domain registration data — registrar, creation date, name servers, registrant contact, and expiry."),
    "dns":       ("DNS Records",
                  "Resolves all DNS record types (A, AAAA, MX, NS, TXT, CNAME, SOA) to map the domain's infrastructure."),
    "ssl":       ("SSL / TLS Info",
                  "Retrieves the SSL certificate chain — issuer, validity dates, SANs, cipher suite, and protocol version."),
    "geo":       ("IP Geolocation",
                  "Resolves the target IP and looks up country, city, ISP, ASN, and approximate coordinates."),
    "ct":        ("CT Log Discovery",
                  "Searches public Certificate Transparency logs for all certificates ever issued for the domain and subdomains."),
    "emailsec":  ("Email Security",
                  "Checks SPF, DMARC, and DKIM records to assess whether the domain is protected against email spoofing and phishing."),
    "waf":       ("WAF Detection",
                  "Probes the target for Web Application Firewall signatures (Cloudflare, Akamai, AWS Shield, Imperva, etc.)."),
    "subs":      ("Subdomain Enum",
                  "Brute-forces and passively discovers subdomains via dictionaries, DNS wildcards, and public passive-DNS datasets."),
    "ports":     ("Port Scan",
                  "Fast TCP connect scan across common service ports — identifies open services and captures service banners."),
    "headers":   ("HTTP Headers",
                  "Fetches and grades HTTP response headers — flags missing security headers like CSP, HSTS, and X-Frame-Options."),
    "tech":      ("Tech Fingerprint",
                  "Identifies web technologies (CMS, frameworks, CDN, analytics, JS libraries) from HTTP responses and HTML."),
    "dirs":      ("Dir Bruteforce",
                  "Brute-forces common web paths to discover hidden admin panels, backups, config files, and sensitive endpoints."),
    "cors":      ("CORS Check",
                  "Tests cross-origin resource sharing policy for misconfigurations that could allow data theft from a victim's browser."),
    "tls":       ("TLS Cipher Audit",
                  "Enumerates supported TLS versions and cipher suites — flags weak ciphers (RC4, 3DES, EXPORT) and legacy protocols."),
    "s3":        ("S3 Bucket Discovery",
                  "Searches for AWS S3 buckets derived from the domain name and checks whether any are publicly readable or listable."),
    "harvest":   ("Page Harvest",
                  "Crawls the site to extract links, email addresses, forms, HTML comments, and metadata from page source."),
    "dorks":     ("Google Dorks",
                  "Generates targeted Google dork queries to surface exposed files, login panels, and sensitive data in search indexes."),
    "permute":   ("Email Permutator",
                  "Generates likely email addresses from a name + domain using common corporate patterns (first.last, flast, etc.)."),
    "robots":    ("Robots / Sitemap",
                  "Fetches robots.txt and sitemap.xml to discover disallowed paths and the full site URL structure."),
    "favicon":   ("Favicon Hash",
                  "Computes the Shodan-compatible MurmurHash of the favicon — used to identify related servers and infrastructure."),
    "idb":       ("InternetDB Lookup",
                  "Queries Shodan's InternetDB for known open ports, CVEs, tags, and hostnames associated with the resolved IP."),
    "urlhaus":   ("URLhaus Check",
                  "Cross-references the domain against the URLhaus malware URL database to detect known malware distribution."),
    "urlscan":   ("URLScan.io",
                  "Queries urlscan.io for previous scans of the target — surfaces screenshots, cookies, loaded resources, and linked domains."),
    "github":    ("GitHub OSINT",
                  "Searches GitHub for repositories and gists referencing the domain — looks for accidentally committed secrets and credentials."),
    "zone":      ("Zone Transfer",
                  "Attempts a DNS AXFR zone transfer against all authoritative name servers to dump the full DNS record set."),
    "breach":    ("Breach Check",
                  "Queries HaveIBeenPwned for domain-level breach counts and estimates the number of compromised accounts on record."),
    "hunter":    ("Hunter.io Emails",
                  "Uses Hunter.io's API to discover publicly indexed email addresses associated with the target organisation."),
    "social":    ("Social Discovery",
                  "Searches for the domain's presence on social networks and infers company size, handles, and key personnel."),
    "greynoise": ("GreyNoise",
                  "Queries GreyNoise to classify the IP as malicious, benign background noise, or unknown based on global scan data."),
    # Profiles
    "quick_scan":   ("⚡ Quick Scan",
                     "6-module parallel profile: WHOIS · DNS · SSL · Geolocation · WAF · HTTP Headers. Best starting point for any target."),
    "dns_deep":     ("🔍 DNS Deep Dive",
                     "3-module parallel profile: DNS Records · Zone Transfer · CT Logs. Full DNS infrastructure analysis."),
    "email_audit":  ("📧 Email Audit",
                     "4-module parallel profile: Email Security · Breach Check · Hunter.io · DNS. Grades A–F on email posture."),
    "infra_map":    ("🗺 Infrastructure Map",
                     "4-module parallel profile: Subdomains · Port Scan · WAF · S3 Buckets. Flags dangerous ports."),
    "threat_intel": ("🛡 Threat Intelligence",
                     "4-module parallel profile: GreyNoise · URLhaus · InternetDB · Breach. Cross-correlates threat signals."),
    "osint_sweep":  ("🕵 OSINT Sweep",
                     "5-module parallel profile: URLScan · GitHub · Social · Hunter.io · Dorks. Counts exposed data points."),
}

# ─────────────────────────────────────────────────────────────────────────────
# Module catalogue
# (section, section_color_key, [(module_key, display_name), ...])
# ─────────────────────────────────────────────────────────────────────────────

MODULES: list[tuple[str, str, list[tuple[str, str]]]] = [
    ("Recon", ACCENT, [
        ("whois",     "WHOIS Lookup"),
        ("dns",       "DNS Records"),
        ("ssl",       "SSL / TLS Info"),
        ("geo",       "IP Geolocation"),
        ("ct",        "CT Log Discovery"),
        ("emailsec",  "Email Security"),
        ("waf",       "WAF Detection"),
    ]),
    ("Enumeration", "#e3b341", [
        ("subs",     "Subdomain Enum"),
        ("ports",    "Port Scan"),
        ("headers",  "HTTP Headers"),
        ("tech",     "Tech Fingerprint"),
        ("dirs",     "Dir Bruteforce"),
        ("cors",     "CORS Check"),
        ("tls",      "TLS Cipher Audit"),
        ("s3",       "S3 Bucket Discovery"),
    ]),
    ("Harvest", "#bc8cff", [
        ("harvest",  "Page Harvest"),
        ("dorks",    "Google Dorks"),
        ("permute",  "Email Permutator"),
        ("robots",   "Robots / Sitemap"),
        ("favicon",  "Favicon Hash"),
        ("idb",      "InternetDB Lookup"),
        ("urlhaus",  "URLhaus Check"),
    ]),
    ("OSINT", ORANGE, [
        ("urlscan",   "URLScan.io"),
        ("github",    "GitHub OSINT"),
        ("zone",      "Zone Transfer"),
        ("breach",    "Breach Check"),
        ("hunter",    "Hunter.io Emails"),
        ("social",    "Social Discovery"),
        ("greynoise", "GreyNoise"),
    ]),
    ("Profiles", GREEN, [
        ("quick_scan",   "⚡ Quick Scan"),
        ("dns_deep",     "🔍 DNS Deep Dive"),
        ("email_audit",  "📧 Email Audit"),
        ("infra_map",    "🗺  Infrastructure Map"),
        ("threat_intel", "🛡  Threat Intelligence"),
        ("osint_sweep",  "🕵  OSINT Sweep"),
    ]),
]

# flat lookup: key → display_name
_MOD_NAMES: dict[str, str] = {
    k: n for _, _, items in MODULES for k, n in items
}

# Profile definitions: key → list of individual module keys it groups
PROFILE_MODULES: dict[str, list[str]] = {
    "quick_scan":   ["whois", "dns", "ssl", "geo", "waf", "headers"],
    "dns_deep":     ["dns", "zone", "ct"],
    "email_audit":  ["emailsec", "breach", "hunter", "dns"],
    "infra_map":    ["subs", "ports", "waf", "s3"],
    "threat_intel": ["greynoise", "urlhaus", "idb", "breach"],
    "osint_sweep":  ["urlscan", "github", "social", "hunter", "dorks"],
}

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _ts() -> str:
    return datetime.now().strftime("%H:%M:%S")


def _fmt_ts(iso: str | None) -> str:
    if not iso:
        return "—"
    try:
        dt = datetime.fromisoformat(iso)
        return dt.strftime("%Y-%m-%d  %H:%M:%S")
    except Exception:
        return iso


def _elapsed(start: str | None, end: str | None) -> str:
    if not start or not end:
        return "—"
    try:
        s = datetime.fromisoformat(start)
        e = datetime.fromisoformat(end)
        secs = (e - s).total_seconds()
        if secs >= 60:
            return f"{int(secs // 60)}m {int(secs % 60)}s"
        return f"{secs:.1f}s"
    except Exception:
        return "—"


def _scrolled_text(parent: tk.Widget, **kw) -> tuple[tk.Frame, tk.Text]:
    kw.setdefault("font", ("Consolas", 10))
    frame = tk.Frame(parent, bg=BG2, bd=0)
    sb = tk.Scrollbar(frame, bg=BG2, troughcolor=BG, activebackground=BORDER)
    txt = tk.Text(
        frame, bg=BG2, fg=TEXT,
        insertbackground=ACCENT,
        selectbackground=BG3, selectforeground=TEXT,
        relief="flat", bd=0,
        wrap="word",
        yscrollcommand=sb.set,
        **kw,
    )
    sb.config(command=txt.yview)
    txt.pack(side="left", fill="both", expand=True)
    sb.pack(side="right", fill="y")
    return frame, txt


# ─────────────────────────────────────────────────────────────────────────────
# Module runner + auto-flag logic
# ─────────────────────────────────────────────────────────────────────────────

def _build_runners(domain: str, url: str) -> dict[str, tuple[str, Callable]]:
    """Return {module_key: (session_key, callable)} for all modules.

    Imports are deferred here so GUI startup is fast.
    """
    from harvestx.config import CONFIG
    from harvestx.utils import ensure_url
    from harvestx.modules import (
        run_whois, run_dns, run_ssl_info, run_ip_geo,
        run_ct_logs, run_email_security,
        run_waf_detect,
        run_subdomain_enum, run_port_scan, run_http_headers,
        run_tech_fingerprint, run_dir_bruteforce,
        harvest_page, run_dork_generator,
        run_email_permutator,
    )
    from harvestx.advanced import (
        run_cors_check, run_tls_audit,
        run_s3_buckets,
        run_robots_sitemap, run_favicon_hash,
        run_internetdb, run_urlhaus_check,
        run_urlscan_lookup, run_github_osint,
        run_zone_transfer, run_breach_check,
        run_hunter_emails, run_social_discovery, run_greynoise_check,
        # ── Scan profiles ────────────────────────────────────────────────────
        run_quick_scan, run_dns_deep, run_email_audit,
        run_infra_map, run_threat_intel, run_osint_sweep,
    )

    return {
        # ── Recon ────────────────────────────────────────────────────────────
        "whois":     ("whois",        lambda: run_whois(domain)),
        "dns":       ("dns",          lambda: run_dns(domain)),
        "ssl":       ("ssl",          lambda: run_ssl_info(domain)),
        "geo":       ("geo",          lambda: run_ip_geo(domain)),
        "ct":        ("ct_logs",      lambda: run_ct_logs(domain)),
        "emailsec":  ("email_security", lambda: run_email_security(domain)),
        "waf":       ("waf",          lambda: run_waf_detect(url)),
        # ── Enumeration ──────────────────────────────────────────────────────
        "subs":      ("subdomains",   lambda: run_subdomain_enum(domain,
                          threads=CONFIG.threads)),
        "ports":     ("ports",        lambda: run_port_scan(domain,
                          threads=CONFIG.threads, timeout=CONFIG.timeout)),
        "headers":   ("headers",      lambda: run_http_headers(url)),
        "tech":      ("tech",         lambda: run_tech_fingerprint(url)),
        "dirs":      ("dirs",         lambda: run_dir_bruteforce(url,
                          threads=20)),
        "cors":      ("cors",         lambda: run_cors_check(url)),
        "tls":       ("tls_audit",    lambda: run_tls_audit(domain)),
        "s3":        ("s3_buckets",   lambda: run_s3_buckets(domain)),
        # ── Harvest ──────────────────────────────────────────────────────────
        "harvest":   ("harvest",      lambda: harvest_page(url,
                          depth=CONFIG.depth)),
        "dorks":     ("dorks",        lambda: run_dork_generator(domain)),
        "robots":    ("robots_sitemap", lambda: run_robots_sitemap(url)),
        "favicon":   ("favicon_hash", lambda: run_favicon_hash(url)),
        "idb":       ("internetdb",   lambda: run_internetdb(domain)),
        "urlhaus":   ("urlhaus",      lambda: run_urlhaus_check(domain)),
        # ── OSINT ────────────────────────────────────────────────────────────
        "urlscan":   ("urlscan",      lambda: run_urlscan_lookup(domain)),
        "github":    ("github",       lambda: run_github_osint(domain)),
        "zone":      ("zone_transfer", lambda: run_zone_transfer(domain)),
        "breach":    ("breach",       lambda: run_breach_check(domain)),
        "hunter":    ("hunter",       lambda: run_hunter_emails(domain)),
        "social":    ("social",       lambda: run_social_discovery(domain)),
        "greynoise": ("greynoise",    lambda: run_greynoise_check(domain)),
        # ── Scan profiles (each triggers multiple sub-scans in parallel) ─────
        "quick_scan":   ("quick_scan",   lambda: run_quick_scan(domain, url)),
        "dns_deep":     ("dns_deep",     lambda: run_dns_deep(domain)),
        "email_audit":  ("email_audit",  lambda: run_email_audit(domain)),
        "infra_map":    ("infra_map",    lambda: run_infra_map(domain)),
        "threat_intel": ("threat_intel", lambda: run_threat_intel(domain)),
        "osint_sweep":  ("osint_sweep",  lambda: run_osint_sweep(domain)),
        # email permutator is handled separately (needs dialog)
    }


def _auto_flag(session: Any, key: str, data: Any) -> None:
    """Mirror the auto-flagging from cli.py's interactive dispatch."""
    if not isinstance(data, dict):
        return
    if key == "ssl":
        days = data.get("Days Until Expiry")
        if days is not None:
            if days <= 0:
                session.flag("CRITICAL", "SSL certificate has EXPIRED",
                             f"Certificate expired {abs(days)} day(s) ago", key)
            elif days <= 14:
                session.flag("HIGH", f"SSL certificate expires in {days} day(s)",
                             "Imminent expiry — service will show security warnings", key)
            elif days <= 30:
                session.flag("MEDIUM", f"SSL certificate expires in {days} day(s)",
                             "Renew soon to avoid service disruption", key)
    elif key == "emailsec":
        spf = data.get("SPF", "")
        dmarc = data.get("DMARC", "")
        if not spf:
            session.flag("HIGH", "No SPF record",
                         "Domain can be used to send spoofed emails", key)
        else:
            if "+all" in spf:
                session.flag("CRITICAL", "SPF allows ALL senders (+all)",
                             "Any server can send as this domain — completely open", key)
            elif "~all" in spf:
                session.flag("MEDIUM", "SPF soft-fail (~all) — spoofing possible",
                             "Emails from unauthorized servers are accepted, not rejected", key)
            elif "?all" in spf:
                session.flag("MEDIUM", "SPF neutral policy (?all) — no enforcement",
                             "SPF provides no protection; receiving servers ignore failures", key)
        if not dmarc:
            session.flag("HIGH", "No DMARC policy",
                         "Phishing emails from this domain won't be flagged", key)
        else:
            if "p=none" in dmarc:
                session.flag("MEDIUM", "DMARC policy is 'none' (monitoring only)",
                             "Spoofed emails are not blocked — policy provides no enforcement", key)
    elif key == "headers":
        # Missing critical security headers
        _critical_hdrs = {"Content-Security-Policy", "Strict-Transport-Security"}
        _medium_hdrs   = {"X-Frame-Options", "X-Content-Type-Options"}
        for hdr in data.get("_missing_headers", []):
            if hdr in _critical_hdrs:
                session.flag("MEDIUM", f"Missing header: {hdr}",
                             "Critical browser protection header absent", key)
            elif hdr in _medium_hdrs:
                session.flag("LOW", f"Missing header: {hdr}",
                             "Browser protection header not set", key)
        # xmlrpc.php exposed via X-Pingback
        if data.get("X-Pingback"):
            session.flag("MEDIUM", "xmlrpc.php exposed (X-Pingback present)",
                         "WordPress XML-RPC endpoint enables brute-force and SSRF attacks", key)
        # Version disclosure
        powered = data.get("X-Powered-By", "")
        if powered and any(v in powered for v in ("PHP/", "ASP.NET", "Express")):
            session.flag("LOW", f"Server technology disclosed: {powered}",
                         "Exact version in headers aids targeted exploit selection", key)
    elif key == "ports":
        _dangerous = {
            "21": "FTP (cleartext credentials)",
            "23": "Telnet (cleartext protocol)",
            "25": "SMTP (potential open relay)",
            "445": "SMB (ransomware / lateral movement)",
            "3306": "MySQL exposed to internet",
            "3389": "RDP (brute-force / BlueKeep risk)",
            "5432": "PostgreSQL exposed to internet",
            "6379": "Redis (often unauthenticated)",
            "27017": "MongoDB (often unauthenticated)",
            "5900": "VNC (remote desktop exposed)",
            "2375": "Docker daemon (unauthenticated API)",
            "9200": "Elasticsearch (often unauthenticated)",
        }
        for port, info_d in data.items():
            if port in _dangerous:
                session.flag("HIGH", f"Dangerous port open: {port} — {info_d.get('service', '')}",
                             _dangerous[port], key)
            elif port not in ("80", "443"):
                session.flag("INFO", f"Non-standard port open: {port}/{info_d.get('service', 'unknown')}",
                             f"Banner: {info_d.get('banner', '')[:80]}", key)
    elif key == "dirs":
        for item in data.get("found", []):
            path   = item.get("path", "")
            status = item.get("status", 0)
            if "wp-login" in path or ("wp-admin" in path and "wp-admin/admin-ajax" not in path):
                session.flag("MEDIUM", f"WordPress login panel found: {path}",
                             f"HTTP {status} — brute-force and credential stuffing risk", key)
            elif ".env" in path and ".env." not in path:
                sev = "CRITICAL" if status == 200 else "MEDIUM"
                session.flag(sev, f".env file {'exposed' if status == 200 else 'detected (blocked)'}: {path}",
                             "Environment files contain DB passwords, API keys, and secrets", key)
            elif "wp-config" in path:
                if status == 200:
                    session.flag("CRITICAL", f"wp-config.php exposed: {path}",
                                 "WordPress config file contains database credentials", key)
    elif key == "tech":
        all_tech: list[str] = []
        for techs in data.values():
            if isinstance(techs, list):
                all_tech.extend(techs)
        if "WordPress" in all_tech:
            session.flag("INFO", "WordPress CMS detected",
                         "Check for plugin vulnerabilities, xmlrpc.php, and wp-login.php", key)
    elif key == "cors":
        if data.get("vulnerable"):
            session.flag("HIGH", "CORS misconfiguration",
                         "; ".join(data.get("issues", [])), key)
    elif key == "tls":
        for issue in data.get("issues", []):
            session.flag("MEDIUM", issue, "TLS configuration weakness", key)
    elif key == "s3":
        public = [b for b in data.get("found", [])
                  if "PUBLIC" in b.get("status", "")]
        if public:
            session.flag("CRITICAL", f"{len(public)} public S3 bucket(s)",
                         "; ".join(b["url"] for b in public), key)
    elif key == "idb":
        if data.get("vulns"):
            session.flag("HIGH", f"{len(data['vulns'])} CVE(s) on this IP",
                         ", ".join(data["vulns"][:5]), key)
    elif key == "urlhaus":
        if data.get("status") == "flagged":
            session.flag("HIGH", "Domain in URLhaus malware DB",
                         f"{len(data.get('urls_found', []))} malware URLs found", key)
    elif key == "github":
        if data.get("leaks"):
            session.flag("CRITICAL",
                         f"{len(data['leaks'])} potential GitHub credential leak(s)",
                         "; ".join(r["url"] for r in data["leaks"][:3]), key)
    elif key == "zone":
        if data.get("vulnerable"):
            session.flag("CRITICAL", "DNS Zone Transfer Allowed",
                         f"{len(data.get('records', []))} DNS records leaked via AXFR", key)
    elif key == "breach":
        if data.get("breach_count"):
            session.flag("HIGH", f"{data['breach_count']} domain breach(es) in HIBP",
                         f"{data.get('pwned_accounts', 0):,} accounts compromised", key)
    elif key == "greynoise":
        if data.get("classification") == "malicious":
            session.flag("HIGH", "GreyNoise: IP classified as MALICIOUS",
                         f"IP: {data.get('ip', '')}", key)
    # ── Profile compound results — flag from embedded findings list ───────────
    elif key in ("quick_scan", "dns_deep", "email_audit",
                 "infra_map", "threat_intel", "osint_sweep"):
        score = data.get("score", "")
        if score in ("CRITICAL", "HIGH", "MEDIUM"):
            for chain in data.get("attack_chains", []):
                session.flag("CRITICAL", f"Attack chain: {chain[:80]}", chain, key)
        for insight in data.get("insights", []):
            if any(kw in insight.upper() for kw in ("CRITICAL", "VULNERABLE", "EXPOSED", "LEAKED")):
                session.flag("HIGH", insight[:80], insight, key)
        grade = data.get("grade", "")
        if grade in ("D", "F"):
            session.flag("HIGH", f"{_MOD_NAMES.get(key, key)} grade: {grade}",
                         "Security posture needs immediate attention", key)


# ─────────────────────────────────────────────────────────────────────────────
# Background scan worker
# ─────────────────────────────────────────────────────────────────────────────

def _scan_worker(
    keys: list[str],
    domain: str,
    url: str,
    session: Any,
    result_q: queue.Queue,
    stop_event: threading.Event,
    permute_params: dict | None,
) -> None:
    """Run selected modules sequentially; post events to result_q."""
    try:
        runners = _build_runners(domain, url)
    except Exception as exc:
        result_q.put(("error", "import", str(exc)))
        result_q.put(("done",))
        return

    total = len(keys)
    for i, key in enumerate(keys, 1):
        if stop_event.is_set():
            result_q.put(("log", _ts(), "warn",
                          f"Scan stopped after {i - 1}/{total} modules"))
            break

        display = _MOD_NAMES.get(key, key)
        result_q.put(("start", key, display, i, total))

        try:
            if key == "permute":
                # Needs first/last name — passed via permute_params
                if permute_params:
                    from harvestx.modules import run_email_permutator
                    data = run_email_permutator(
                        permute_params["first"],
                        permute_params["last"],
                        permute_params["domain"],
                    )
                else:
                    result_q.put(("log", _ts(), "warn",
                                  "Email Permutator skipped — no name provided"))
                    continue
            elif key in runners:
                _, fn = runners[key]
                data = fn()
            else:
                result_q.put(("log", _ts(), "warn",
                              f"No runner for module: {key}"))
                continue

            sess_key, _ = runners.get(key, (key, None))
            session.add(sess_key, data)
            _auto_flag(session, key, data)
            session.correlate_and_alert()

            result_q.put(("result", key, sess_key, data, i, total))
            result_q.put(("findings", list(session.findings)))
            result_q.put(("log", _ts(), "ok",
                          f"{display} complete"))

        except Exception as exc:
            result_q.put(("error", key, str(exc)))
            result_q.put(("log", _ts(), "err",
                          f"{display} failed: {exc}"))

    result_q.put(("done",))


# ─────────────────────────────────────────────────────────────────────────────
# Main application window
# ─────────────────────────────────────────────────────────────────────────────

class HarvestXGui(tk.Tk):
    def __init__(self, report_path: str | None = None) -> None:
        super().__init__()

        # State
        self._data: dict = {}
        self._session: Any = None
        self._scan_thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._result_q: queue.Queue = queue.Queue()
        self._running = False
        self._checkboxes: dict[str, tk.BooleanVar] = {}
        self._mod_status_dots: dict[str, tk.Label] = {}
        self._mod_rows: dict[str, tk.Frame] = {}
        self._scan_start_time: float = 0.0
        self._total_modules: int = 0
        self._history_popup: tk.Toplevel | None = None
        self._templates: dict[str, list[str]] = _load_templates()
        self._scan_settings: dict = {"threads": 40, "timeout": 4, "depth": 1}
        self._bulk_stop = threading.Event()
        _init_db()

        self._build_window()
        self._build_menu()
        self._build_layout()
        self._apply_ttk_style()
        self._poll_queue()  # start polling loop

        if report_path:
            self._load_file(report_path)

    # ── Window ────────────────────────────────────────────────────────────────

    def _build_window(self) -> None:
        self.title("HARVESTX v2 — Scanner & Report Viewer")
        self.configure(bg=BG)
        self.minsize(1100, 680)
        self.geometry("1380, 820".replace(", ", "x"))
        try:
            self.tk.call("tk", "scaling", 1.2)
        except Exception:
            pass

    def _build_menu(self) -> None:
        mb = tk.Menu(self, bg=BG2, fg=TEXT,
                     activebackground=ACCENT, activeforeground=BG,
                     relief="flat", bd=0)
        self.config(menu=mb)

        fm = tk.Menu(mb, tearoff=False, bg=BG2, fg=TEXT,
                     activebackground=ACCENT, activeforeground=BG)
        fm.add_command(label="Open Report…",  accelerator="Ctrl+O",
                       command=self._open_file)
        fm.add_command(label="Export JSON…",   command=self._export_json)
        fm.add_command(label="Export HTML…",   command=self._export_html)
        fm.add_separator()
        fm.add_command(label="Exit",           command=self.destroy)
        mb.add_cascade(label="File", menu=fm)

        sm = tk.Menu(mb, tearoff=False, bg=BG2, fg=TEXT,
                     activebackground=ACCENT, activeforeground=BG)
        sm.add_command(label="Select All",      command=self._select_all)
        sm.add_command(label="Deselect All",    command=self._deselect_all)
        sm.add_separator()
        sm.add_command(label="Run Selected",    accelerator="F5",
                       command=self._start_scan)
        sm.add_command(label="Bulk Scan…",      accelerator="Ctrl+B",
                       command=self._show_bulk_scan_dialog)
        sm.add_command(label="Scan Settings…",  accelerator="Ctrl+,",
                       command=self._show_scan_settings)
        sm.add_separator()
        sm.add_command(label="Stop",            accelerator="Escape",
                       command=self._stop_scan)
        mb.add_cascade(label="Scan", menu=sm)

        tm = tk.Menu(mb, tearoff=False, bg=BG2, fg=TEXT,
                     activebackground=ACCENT, activeforeground=BG)
        tm.add_command(label="Save Template…",  command=self._save_template_dialog)
        tm.add_command(label="Manage Templates", command=self._manage_templates)
        tm.add_separator()
        tm.add_command(label="Scan History",
                       command=lambda: self._nb.select(self._tab_history))
        mb.add_cascade(label="Tools", menu=tm)

        self.bind_all("<Control-o>", lambda _: self._open_file())
        self.bind_all("<F5>",        lambda _: self._start_scan())
        self.bind_all("<Escape>",    lambda _: self._stop_scan())
        self.bind_all("<Control-b>", lambda _: self._show_bulk_scan_dialog())
        self.bind_all("<Control-comma>", lambda _: self._show_scan_settings())

    # ── Layout ────────────────────────────────────────────────────────────────

    def _build_layout(self) -> None:
        # ── Title bar ─────────────────────────────────────────────────────────
        title_bar = tk.Frame(self, bg=BG, pady=0)
        title_bar.pack(side="top", fill="x")

        # Left orange accent stripe
        tk.Frame(title_bar, bg=ORANGE, width=4).pack(side="left", fill="y")

        inner_title = tk.Frame(title_bar, bg=BG, pady=10, padx=14)
        inner_title.pack(side="left", fill="both", expand=True)

        tk.Label(inner_title, text="HARVESTX", bg=BG, fg=ORANGE,
                 font=("Consolas", 16, "bold")).pack(side="left")
        tk.Label(inner_title, text=" v2.0.0", bg=BG, fg=BORDER,
                 font=("Consolas", 9)).pack(side="left", pady=(4, 0))
        tk.Label(inner_title, text="   /   Recon & OSINT Scanner", bg=BG,
                 fg=TEXT_DIM, font=("Segoe UI", 9)).pack(side="left")

        # Right-side status dots
        dot_frame = tk.Frame(inner_title, bg=BG)
        dot_frame.pack(side="right", padx=8)
        self._scan_dot = tk.Label(dot_frame, text="●", bg=BG, fg=BORDER,
                                   font=("Consolas", 10))
        self._scan_dot.pack(side="right")
        tk.Label(dot_frame, text="IDLE  ", bg=BG, fg=TEXT_DIM,
                 font=("Consolas", 8)).pack(side="right")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        # ── API key strip (collapsible) ───────────────────────────────────────
        self._build_api_strip()

        # ── Target / control bar ──────────────────────────────────────────────
        ctrl = tk.Frame(self, bg=BG2, pady=8, padx=14)
        ctrl.pack(fill="x")

        # Left orange accent stripe on control bar too
        tk.Frame(ctrl, bg=BG3, width=4).pack(side="left", fill="y",
                                              padx=(0, 10))

        tk.Label(ctrl, text="TARGET", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left", padx=(0, 6))

        self._target_var = tk.StringVar()
        self._target_entry = tk.Entry(
            ctrl, textvariable=self._target_var,
            bg=BG, fg=TEXT, insertbackground=ACCENT,
            relief="flat", bd=0, font=("Consolas", 11),
            width=32,
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ORANGE,
        )
        self._target_entry.pack(side="left", padx=(0, 0), ipady=5)
        self._target_entry.bind("<Return>", lambda _: self._start_scan())
        self._target_entry.bind("<FocusIn>",
            lambda _: self._target_entry.config(highlightbackground=ORANGE))
        self._target_entry.bind("<FocusOut>",
            lambda _: self._target_entry.config(highlightbackground=BORDER))

        # History dropdown button
        tk.Button(
            ctrl, text="▾",
            bg=BG3, fg=TEXT_DIM,
            activebackground=BG3, activeforeground=ACCENT,
            relief="flat", bd=0,
            font=("Consolas", 11), padx=4, pady=4,
            cursor="hand2",
            command=self._show_history,
        ).pack(side="left", padx=(0, 10))

        self._run_btn = tk.Button(
            ctrl, text="▶  RUN SELECTED",
            bg=GREEN, fg="#0d1117", activebackground="#2ea043",
            activeforeground="#0d1117", relief="flat", bd=0,
            font=("Consolas", 9, "bold"), padx=14, pady=5,
            cursor="hand2",
            command=self._start_scan,
        )
        self._run_btn.pack(side="left", padx=(0, 6))

        self._stop_btn = tk.Button(
            ctrl, text="■  STOP",
            bg=BG3, fg=TEXT_DIM, activebackground=RED,
            activeforeground=BG, relief="flat", bd=0,
            font=("Consolas", 9, "bold"), padx=10, pady=5,
            cursor="hand2",
            command=self._stop_scan,
            state="disabled",
        )
        self._stop_btn.pack(side="left", padx=(0, 16))

        tk.Frame(ctrl, bg=BORDER, width=1).pack(side="left", fill="y",
                                                 pady=4, padx=4)

        tk.Button(
            ctrl, text="📂  Open Report",
            bg=BG2, fg=TEXT_DIM, activebackground=BG3,
            activeforeground=TEXT, relief="flat", bd=0,
            font=("Segoe UI", 9), padx=10, pady=5,
            cursor="hand2",
            command=self._open_file,
        ).pack(side="left", padx=4)

        # Right side: progress bar + counter
        self._progress_var = tk.StringVar(value="")
        tk.Label(ctrl, textvariable=self._progress_var,
                 bg=BG2, fg=ORANGE, font=("Consolas", 9, "bold")
                 ).pack(side="right", padx=(0, 8))

        self._progress_bar = ttk.Progressbar(
            ctrl, style="Scan.Horizontal.TProgressbar",
            length=140, mode="determinate",
        )
        self._progress_bar.pack(side="right", padx=(0, 6))

        # ── Output directory bar ──────────────────────────────────────────────
        out_bar = tk.Frame(self, bg=BG3, pady=4, padx=14)
        out_bar.pack(fill="x")

        tk.Frame(out_bar, bg=BG3, width=4).pack(side="left", fill="y",
                                                  padx=(0, 10))
        tk.Label(out_bar, text="OUTPUT", bg=BG3, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left", padx=(0, 6))

        from harvestx.config import CONFIG as _cfg
        self._output_var = tk.StringVar(value=_cfg.output_dir or ".")
        _out_entry = tk.Entry(
            out_bar, textvariable=self._output_var,
            bg=BG, fg=TEXT, insertbackground=ACCENT,
            relief="flat", bd=0, font=("Consolas", 10),
            width=40,
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ORANGE,
        )
        _out_entry.pack(side="left", ipady=3, padx=(0, 4))

        tk.Button(
            out_bar, text="📁  Browse",
            bg=BG3, fg=TEXT_DIM, activebackground=BG,
            activeforeground=TEXT, relief="flat", bd=0,
            font=("Consolas", 8), padx=8, pady=3,
            cursor="hand2",
            command=self._browse_output_dir,
        ).pack(side="left", padx=(0, 8))

        tk.Label(out_bar, text="Auto-saved reports go here",
                 bg=BG3, fg=BORDER, font=("Consolas", 7)).pack(side="left")

        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")

        # ── Body ──────────────────────────────────────────────────────────────
        body = tk.Frame(self, bg=BG)
        body.pack(fill="both", expand=True)

        self._build_sidebar(body)
        tk.Frame(body, bg=BORDER, width=1).pack(side="left", fill="y")
        self._build_notebook(body)

        # ── Status bar ────────────────────────────────────────────────────────
        tk.Frame(self, bg=BORDER, height=1).pack(fill="x")
        sb = tk.Frame(self, bg=BG2, pady=4, padx=12)
        sb.pack(side="bottom", fill="x")
        self._status_var = tk.StringVar(
            value="Ready  —  enter a target and select modules, or open a report")
        tk.Label(sb, textvariable=self._status_var, bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 9)).pack(side="left")
        self._findings_badge = tk.Label(sb, text="", bg=BG2, fg=GREEN,
                                        font=("Consolas", 9, "bold"))
        self._findings_badge.pack(side="right", padx=8)
        self._timer_var = tk.StringVar(value="")
        tk.Label(sb, textvariable=self._timer_var, bg=BG2, fg=ACCENT,
                 font=("Consolas", 9)).pack(side="right", padx=4)
        self.bind_all("<Control-l>", lambda _: (
            self._target_entry.focus_set(),
            self._target_entry.select_range(0, "end")))

    # ── API key strip ─────────────────────────────────────────────────────────

    def _build_api_strip(self) -> None:
        from harvestx.config import CONFIG

        self._api_expanded = False

        # All API fields: (config_attr, short_label, tooltip_url, dot_tracked)
        self._api_fields = [
            ("shodan_key",     "Shodan",        "account.shodan.io",              True),
            ("virustotal_key", "VirusTotal",    "virustotal.com/gui/join-us",     True),
            ("abuseipdb_key",  "AbuseIPDB",     "abuseipdb.com/api",              True),
            ("hunter_key",     "Hunter.io",     "hunter.io/api-keys",             True),
            ("otx_key",        "OTX",           "otx.alienvault.com/api",         True),
            ("github_token",   "GitHub",        "github.com/settings/tokens",     True),
            ("greynoise_key",  "GreyNoise",     "greynoise.io/viz/signup",        True),
            ("urlscan_key",    "URLScan",       "urlscan.io/user/signup",         True),
            ("censys_id",      "Censys ID",     "search.censys.io/account/api",   True),
            ("censys_secret",  "Censys Secret", "search.censys.io/account/api",   False),
        ]

        outer = tk.Frame(self, bg=BG2)
        outer.pack(fill="x")

        # ── Collapsed header (always visible) ────────────────────────────────
        hdr = tk.Frame(outer, bg=BG2, pady=5, padx=14)
        hdr.pack(fill="x")

        tk.Label(hdr, text="🔑", bg=BG2, fg=TEXT_DIM,
                 font=("Segoe UI", 9)).pack(side="left")
        tk.Label(hdr, text="  API KEYS", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left", padx=(2, 10))

        # Status dot per key (only the dot_tracked ones)
        self._api_dot_labels: dict[str, tk.Label] = {}
        for attr, short, _, tracked in self._api_fields:
            if not tracked:
                continue
            val = getattr(CONFIG, attr, "")
            pill = tk.Frame(hdr, bg=BG2)
            pill.pack(side="left", padx=3)
            dot = tk.Label(pill, text="●", bg=BG2,
                           fg=GREEN if val else BORDER,
                           font=("Consolas", 9), cursor="hand2")
            dot.pack(side="left")
            lbl = tk.Label(pill, text=short, bg=BG2,
                           fg=TEXT_DIM if val else BORDER,
                           font=("Consolas", 7), cursor="hand2")
            lbl.pack(side="left", padx=(1, 0))
            for w in (dot, lbl, pill):
                w.bind("<Button-1>", lambda e: self._toggle_api_strip())
            self._api_dot_labels[attr] = dot

        # Summary count
        dot_attrs = [a for a, _, _, t in self._api_fields if t]
        configured = sum(1 for a in dot_attrs if getattr(CONFIG, a, ""))
        total_tracked = len(dot_attrs)
        self._api_count_lbl = tk.Label(
            hdr,
            text=f"  {configured}/{total_tracked} configured",
            bg=BG2,
            fg=GREEN if configured == total_tracked else TEXT_DIM,
            font=("Consolas", 7),
        )
        self._api_count_lbl.pack(side="left", padx=6)

        # Arrow toggle button
        self._api_arrow = tk.Label(hdr, text="▼", bg=BG2, fg=TEXT_DIM,
                                    font=("Consolas", 8), cursor="hand2")
        self._api_arrow.pack(side="right", padx=4)
        self._api_arrow.bind("<Button-1>", lambda e: self._toggle_api_strip())

        hdr.bind("<Double-Button-1>", lambda e: self._toggle_api_strip())

        # ── Expanded body (hidden by default) ────────────────────────────────
        self._api_body = tk.Frame(outer, bg=BG3, padx=14, pady=10)
        # Not packed yet

        grid = tk.Frame(self._api_body, bg=BG3)
        grid.pack(fill="x")

        self._api_entry_vars: dict[str, tk.StringVar] = {}
        self._api_show_state: dict[str, bool] = {}

        for i, (attr, label, url, _) in enumerate(self._api_fields):
            col_base = (i % 2) * 4   # columns 0-3 or 4-7
            row = i // 2

            tk.Label(grid, text=label, bg=BG3, fg=TEXT_DIM,
                     font=("Consolas", 8), anchor="e", width=13,
                     ).grid(row=row, column=col_base, sticky="e",
                            padx=(8 if col_base else 0, 4), pady=4)

            var = tk.StringVar(value=getattr(CONFIG, attr, ""))
            self._api_entry_vars[attr] = var
            self._api_show_state[attr] = False

            entry = tk.Entry(
                grid, textvariable=var,
                bg=BG, fg=TEXT, insertbackground=ACCENT,
                relief="flat", bd=0,
                font=("Consolas", 9), width=26,
                highlightthickness=1, highlightbackground=BORDER,
                highlightcolor=ORANGE,
                show="●",
            )
            entry.grid(row=row, column=col_base + 1, sticky="ew",
                       padx=(0, 4), pady=4, ipady=4)

            def _make_eye(e=entry, a=attr):
                def _toggle_show():
                    self._api_show_state[a] = not self._api_show_state[a]
                    e.config(show="" if self._api_show_state[a] else "●")
                return _toggle_show

            eye_btn = tk.Button(
                grid, text="○", bg=BG3, fg=TEXT_DIM,
                activebackground=BG3, activeforeground=ACCENT,
                relief="flat", bd=0,
                font=("Consolas", 9), cursor="hand2",
                command=_make_eye(),
            )
            eye_btn.grid(row=row, column=col_base + 2, sticky="w",
                         padx=(0, 6), pady=4)

            # URL hint shown as dimmed label
            tk.Label(grid, text=url, bg=BG3, fg=BORDER,
                     font=("Consolas", 7), anchor="w",
                     ).grid(row=row, column=col_base + 3, sticky="w",
                            padx=(0, 10), pady=4)

        for c in range(8):
            if c in (1, 5):      # entry columns stretch
                grid.columnconfigure(c, weight=1)

        # ── Save / bottom bar ────────────────────────────────────────────────
        bot = tk.Frame(self._api_body, bg=BG3)
        bot.pack(fill="x", pady=(8, 0))

        tk.Frame(bot, bg=BORDER, height=1).pack(fill="x", pady=(0, 8))

        tk.Button(
            bot, text="💾  Save Keys",
            bg=GREEN, fg=BG, activebackground="#2ea043",
            activeforeground=BG, relief="flat", bd=0,
            font=("Consolas", 9, "bold"), padx=12, pady=4,
            cursor="hand2",
            command=self._save_api_keys,
        ).pack(side="left")

        tk.Button(
            bot, text="Clear All",
            bg=BG3, fg=TEXT_DIM,
            activebackground=BG, activeforeground=RED,
            relief="flat", bd=0,
            font=("Consolas", 8), padx=8, pady=4,
            cursor="hand2",
            command=self._clear_api_keys,
        ).pack(side="left", padx=8)

        self._api_save_lbl = tk.Label(bot, text="", bg=BG3, fg=GREEN,
                                       font=("Consolas", 8))
        self._api_save_lbl.pack(side="left", padx=6)

        tk.Label(bot, text="Keys are masked · saved to ~/.harvestx/config.yml",
                 bg=BG3, fg=BORDER, font=("Consolas", 7)).pack(side="right")

        tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")

    def _toggle_api_strip(self) -> None:
        self._api_expanded = not self._api_expanded
        if self._api_expanded:
            self._api_body.pack(fill="x")
            self._api_arrow.config(text="▲")
        else:
            self._api_body.pack_forget()
            self._api_arrow.config(text="▼")

    def _save_api_keys(self) -> None:
        from harvestx.config import CONFIG, CONFIG_FILE

        # Update in-memory CONFIG and dots
        for attr, var in self._api_entry_vars.items():
            val = var.get().strip()
            setattr(CONFIG, attr, val)
            dot = self._api_dot_labels.get(attr)
            if dot:
                dot.config(fg=GREEN if val else BORDER)

        # Update summary count
        dot_attrs = [a for a, _, _, t in self._api_fields if t]
        configured = sum(1 for a in dot_attrs if getattr(CONFIG, a, ""))
        total_tracked = len(dot_attrs)
        self._api_count_lbl.config(
            text=f"  {configured}/{total_tracked} configured",
            fg=GREEN if configured == total_tracked else TEXT_DIM,
        )

        # Persist to file
        try:
            try:
                import yaml
                with open(CONFIG_FILE, encoding="utf-8") as fh:
                    data = yaml.safe_load(fh) or {}
                for attr, var in self._api_entry_vars.items():
                    data[attr] = var.get().strip()
                with open(CONFIG_FILE, "w", encoding="utf-8") as fh:
                    yaml.dump(data, fh, default_flow_style=False,
                              allow_unicode=True, sort_keys=False)
            except ImportError:
                import re
                text = CONFIG_FILE.read_text(encoding="utf-8")
                for attr, var in self._api_entry_vars.items():
                    val = var.get().strip()
                    text = re.sub(
                        rf'^({re.escape(attr)}:\s*).*$',
                        lambda m, v=val: f'{m.group(1)}"{v}"',
                        text, flags=re.MULTILINE,
                    )
                CONFIG_FILE.write_text(text, encoding="utf-8")

            self._api_save_lbl.config(text="✔  Saved", fg=GREEN)
        except Exception as exc:
            self._api_save_lbl.config(text=f"✘  {exc}", fg=RED)

        self.after(3000, lambda: self._api_save_lbl.config(text=""))

    def _clear_api_keys(self) -> None:
        for var in self._api_entry_vars.values():
            var.set("")

    # ── Sidebar: module checkboxes + info panel ──────────────────────────────

    def _build_sidebar(self, parent: tk.Frame) -> None:
        outer = tk.Frame(parent, bg=BG2, width=252)
        outer.pack(side="left", fill="y")
        outer.pack_propagate(False)

        # ── Scan profiles strip ───────────────────────────────────────────────
        prof_hdr = tk.Frame(outer, bg=BG2, padx=10, pady=6)
        prof_hdr.pack(fill="x")
        tk.Label(prof_hdr, text="SCAN PROFILES", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left")

        _profiles = [
            ("quick_scan",   "⚡ Quick",     GREEN,     "#0d2b0d"),
            ("dns_deep",     "🔍 DNS Deep",  ACCENT,    "#0d1a2b"),
            ("email_audit",  "📧 Email",     "#bc8cff",  "#1a0d2b"),
            ("infra_map",    "🗺 Infra",      ORANGE,    "#2b1a0d"),
            ("threat_intel", "🛡 Threat",    RED,       "#2b0d0d"),
            ("osint_sweep",  "🕵 OSINT",     "#79c0ff",  "#0d1e2d"),
        ]

        # Two columns of profile buttons with tinted backgrounds
        grid = tk.Frame(outer, bg=BG2)
        grid.pack(fill="x", padx=8, pady=(2, 6))
        for i, (key, label, fg_color, tint) in enumerate(_profiles):
            def _make_cb(k=key, fg=fg_color):
                def _enter(e, b=None):
                    b.config(bg=fg, fg=BG)
                def _leave(e, b=None, t=tint):
                    b.config(bg=t, fg=fg)
                return _enter, _leave

            _on_enter, _on_leave = _make_cb()

            def _make_profile_cmd(k=key, fgi=fg_color):
                return lambda: (self._show_module_info(k),
                                self._run_profile(k))

            btn = tk.Button(
                grid, text=label,
                bg=tint, fg=fg_color,
                activebackground=fg_color, activeforeground=BG,
                relief="flat", bd=0,
                font=("Segoe UI", 8, "bold"), padx=4, pady=5,
                cursor="hand2",
                command=_make_profile_cmd(),
                anchor="w",
            )
            btn.grid(row=i // 2, column=i % 2, sticky="ew",
                     padx=2, pady=2)
            btn.bind("<Enter>",
                     lambda e, b=btn, k=key, f=fg_color, t=tint:
                     (b.config(bg=f, fg=BG),
                      self._show_module_info(k)))
            btn.bind("<Leave>",
                     lambda e, b=btn, f=fg_color, t=tint:
                     b.config(bg=t, fg=f))

        grid.columnconfigure(0, weight=1)
        grid.columnconfigure(1, weight=1)

        tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")

        # ── Templates strip ───────────────────────────────────────────────────
        th = tk.Frame(outer, bg=BG2, padx=10, pady=4)
        th.pack(fill="x")
        tk.Label(th, text="TEMPLATES", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left")
        tk.Button(th, text="+ Save", bg=BG2, fg=GREEN,
                  relief="flat", bd=0, font=("Consolas", 7),
                  cursor="hand2",
                  command=self._save_template_dialog).pack(side="right")

        self._template_frame = tk.Frame(outer, bg=BG2)
        self._template_frame.pack(fill="x", padx=6, pady=2)
        self._refresh_templates_ui()

        tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")

        # ── Module list header ────────────────────────────────────────────────
        hdr = tk.Frame(outer, bg=BG2, padx=10, pady=5)
        hdr.pack(fill="x")
        tk.Label(hdr, text="MODULES", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left")
        tk.Button(
            hdr, text="all", bg=BG2, fg=ACCENT,
            relief="flat", bd=0, font=("Consolas", 8),
            cursor="hand2", command=self._select_all,
        ).pack(side="right")
        tk.Button(
            hdr, text="none", bg=BG2, fg=TEXT_DIM,
            relief="flat", bd=0, font=("Consolas", 8),
            cursor="hand2", command=self._deselect_all,
        ).pack(side="right", padx=4)

        # Search filter
        sf = tk.Frame(outer, bg=BG2, padx=8, pady=3)
        sf.pack(fill="x")
        tk.Label(sf, text="⌕", bg=BG2, fg=TEXT_DIM,
                 font=("Segoe UI", 10)).pack(side="left")
        self._search_var = tk.StringVar()
        self._search_var.trace_add("write", self._filter_modules)
        search_entry = tk.Entry(
            sf, textvariable=self._search_var,
            bg=BG, fg=TEXT, insertbackground=ACCENT,
            relief="flat", bd=0, font=("Consolas", 8),
            highlightthickness=1, highlightbackground=BORDER,
            highlightcolor=ACCENT,
        )
        search_entry.pack(side="left", fill="x", expand=True,
                          ipady=3, padx=(4, 0))
        tk.Button(
            sf, text="✕", bg=BG2, fg=BORDER,
            activebackground=BG2, activeforeground=RED,
            relief="flat", bd=0, font=("Consolas", 8),
            cursor="hand2",
            command=lambda: self._search_var.set(""),
        ).pack(side="left", padx=2)

        tk.Frame(outer, bg=BORDER, height=1).pack(fill="x")

        # ── Module info panel (shown at bottom — fixed height) ────────────────
        info_panel = tk.Frame(outer, bg=BG3, height=116)
        info_panel.pack(side="bottom", fill="x")
        info_panel.pack_propagate(False)
        tk.Frame(info_panel, bg=ORANGE, height=2).pack(fill="x")
        ip_inner = tk.Frame(info_panel, bg=BG3, padx=10, pady=6)
        ip_inner.pack(fill="both", expand=True)
        self._info_name_lbl = tk.Label(
            ip_inner, text="Hover or click a module for details",
            bg=BG3, fg=ACCENT,
            font=("Consolas", 8, "bold"), anchor="w", wraplength=228,
        )
        self._info_name_lbl.pack(fill="x")
        self._info_desc_lbl = tk.Label(
            ip_inner, text="",
            bg=BG3, fg=TEXT_DIM,
            font=("Segoe UI", 8), anchor="nw",
            justify="left", wraplength=228,
        )
        self._info_desc_lbl.pack(fill="x")
        # Input requirement row
        tk.Frame(ip_inner, bg=BORDER, height=1).pack(fill="x", pady=(4, 2))
        input_row = tk.Frame(ip_inner, bg=BG3)
        input_row.pack(fill="x")
        tk.Label(input_row, text="INPUT ", bg=BG3, fg=TEXT_DIM,
                 font=("Consolas", 7, "bold")).pack(side="left")
        self._info_input_lbl = tk.Label(
            input_row, text="",
            bg=BG3, fg="#e3b341",
            font=("Consolas", 8), anchor="w", wraplength=200,
        )
        self._info_input_lbl.pack(side="left", fill="x", expand=True)

        tk.Frame(outer, bg=BORDER, height=1).pack(side="bottom", fill="x")

        # Scrollable inner frame
        canvas = tk.Canvas(outer, bg=BG2, highlightthickness=0)
        sb = tk.Scrollbar(outer, command=canvas.yview,
                          bg=BG2, troughcolor=BG)
        canvas.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        canvas.pack(side="left", fill="both", expand=True)

        inner = tk.Frame(canvas, bg=BG2)
        _win = canvas.create_window((0, 0), window=inner, anchor="nw")
        inner.bind("<Configure>", lambda e: canvas.configure(
            scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>",
                    lambda e: canvas.itemconfig(_win, width=e.width))

        # Scroll only when mouse is over the sidebar, not the notebook
        self._mouse_in_sidebar = False

        def _sidebar_enter(e):
            self._mouse_in_sidebar = True
        def _sidebar_leave(e):
            self._mouse_in_sidebar = False

        canvas.bind("<Enter>", _sidebar_enter)
        canvas.bind("<Leave>", _sidebar_leave)
        inner.bind("<Enter>", _sidebar_enter)
        inner.bind("<Leave>", _sidebar_leave)

        # bind_all so child widgets (checkboxes) forward scroll to us,
        # but _on_sidebar_scroll checks the flag before acting
        canvas.bind_all("<MouseWheel>", self._on_sidebar_scroll)
        canvas.bind_all("<Button-4>",   self._on_sidebar_scroll)  # Linux up
        canvas.bind_all("<Button-5>",   self._on_sidebar_scroll)  # Linux down

        self._sidebar_canvas = canvas

        for section, sec_color, items in MODULES:
            # Section header with left accent bar
            sh_wrap = tk.Frame(inner, bg=BG2)
            sh_wrap.pack(fill="x", pady=(4, 0))
            tk.Frame(sh_wrap, bg=sec_color, width=3).pack(side="left",
                                                            fill="y")
            sh = tk.Frame(sh_wrap, bg=BG2, pady=4, padx=8)
            sh.pack(side="left", fill="both", expand=True)
            tk.Label(sh, text=section.upper(), bg=BG2, fg=sec_color,
                     font=("Consolas", 8, "bold")).pack(side="left")

            # Select-section toggle
            def _make_toggle(sec=section):
                def _toggle():
                    for s, c, its in MODULES:
                        if s == sec:
                            keys = [k for k, _ in its]
                            break
                    all_on = all(self._checkboxes[k].get() for k in keys
                                 if k in self._checkboxes)
                    for k in keys:
                        if k in self._checkboxes:
                            self._checkboxes[k].set(not all_on)
                return _toggle
            tk.Button(
                sh, text="±", bg=BG2, fg=TEXT_DIM,
                relief="flat", bd=0, font=("Consolas", 8),
                cursor="hand2", command=_make_toggle(section),
            ).pack(side="right")

            for key, name in items:
                var = tk.BooleanVar(value=False)
                self._checkboxes[key] = var

                row = tk.Frame(inner, bg=BG2, cursor="hand2")
                row.pack(fill="x", padx=0, pady=0)
                self._mod_rows[key] = row

                # Left accent pip (hidden by default, shown on hover)
                pip = tk.Frame(row, bg=BG2, width=3)
                pip.pack(side="left", fill="y")

                cb = tk.Checkbutton(
                    row, text=f" {name}",
                    variable=var,
                    bg=BG2, fg=TEXT,
                    selectcolor=BG3,
                    activebackground=BG2, activeforeground=TEXT,
                    relief="flat", bd=0,
                    font=("Consolas", 9),
                    anchor="w",
                )
                cb.pack(side="left", fill="x", expand=True, ipady=2)

                # Status dot (right side) — shows scan progress per module
                status_dot = tk.Label(row, text="○", bg=BG2, fg=BORDER,
                                      font=("Consolas", 9))
                status_dot.pack(side="right", padx=4)
                self._mod_status_dots[key] = status_dot

                # Hover: highlight row + show description
                def _enter(e, r=row, p=pip, c_=sec_color, k=key):
                    r.config(bg=BG3)
                    p.config(bg=c_)
                    # re-find children by index to avoid stale closures
                    kids = r.winfo_children()
                    if len(kids) > 1:
                        kids[1].config(bg=BG3, activebackground=BG3)
                    self._show_module_info(k)

                def _leave(e, r=row, p=pip):
                    r.config(bg=BG2)
                    p.config(bg=BG2)
                    kids = r.winfo_children()
                    if len(kids) > 1:
                        kids[1].config(bg=BG2, activebackground=BG2)

                row.bind("<Enter>", _enter)
                row.bind("<Leave>", _leave)
                cb.bind("<Enter>", _enter)
                cb.bind("<Leave>", _leave)
                cb.bind("<Button-1>",
                        lambda e, k=key: self._show_module_info(k))

            tk.Frame(inner, bg=BORDER, height=1).pack(fill="x",
                                                       padx=6, pady=2)

    def _show_module_info(self, key: str | None) -> None:
        """Update the sidebar info panel with module description + input hint."""
        if not key or key not in MODULE_DESCRIPTIONS:
            return
        name, desc = MODULE_DESCRIPTIONS[key]
        hint = MODULE_INPUTS.get(key, "")
        self._info_name_lbl.config(text=name)
        self._info_desc_lbl.config(text=desc)
        self._info_input_lbl.config(text=hint)

    def _on_sidebar_scroll(self, event: tk.Event) -> None:
        if not getattr(self, "_mouse_in_sidebar", False):
            return
        if event.num == 4:          # Linux scroll up
            self._sidebar_canvas.yview_scroll(-1, "units")
        elif event.num == 5:        # Linux scroll down
            self._sidebar_canvas.yview_scroll(1, "units")
        else:                       # Windows / macOS delta
            delta = -1 * (event.delta // 120)
            self._sidebar_canvas.yview_scroll(delta, "units")

    def _select_all(self) -> None:
        for v in self._checkboxes.values():
            v.set(True)

    def _deselect_all(self) -> None:
        for v in self._checkboxes.values():
            v.set(False)

    def _filter_modules(self, *_) -> None:
        """Show/hide module rows based on search text."""
        q = self._search_var.get().lower().strip()
        for key, row in self._mod_rows.items():
            name = _MOD_NAMES.get(key, key).lower()
            if not q or q in name or q in key.lower():
                row.pack(fill="x", padx=0, pady=0)
            else:
                row.pack_forget()

    def _show_history(self) -> None:
        """Open a small popup below the target entry with recent targets."""
        if self._history_popup and self._history_popup.winfo_exists():
            self._history_popup.destroy()
            self._history_popup = None
            return

        hist = _load_history()
        if not hist:
            self._status_var.set("No scan history yet.")
            self.after(2000, lambda: self._status_var.set(
                "Ready  —  enter a target and select modules, or open a report"))
            return

        # Position popup below target entry
        x = self._target_entry.winfo_rootx()
        y = self._target_entry.winfo_rooty() + self._target_entry.winfo_height() + 2
        w = self._target_entry.winfo_width() + 30

        pop = tk.Toplevel(self)
        pop.wm_overrideredirect(True)
        pop.geometry(f"{w}x{min(len(hist) * 28, 240)}+{x}+{y}")
        pop.configure(bg=BORDER)
        self._history_popup = pop

        lb = tk.Listbox(
            pop, bg=BG2, fg=TEXT,
            selectbackground=ORANGE, selectforeground=BG,
            font=("Consolas", 10), relief="flat", bd=0,
            activestyle="none",
            highlightthickness=1, highlightbackground=BORDER,
        )
        lb.pack(fill="both", expand=True)
        for t in hist:
            lb.insert("end", f"  {t}")

        def _pick(e=None):
            sel = lb.curselection()
            if sel:
                self._target_var.set(hist[sel[0]])
                self._target_entry.icursor("end")
            pop.destroy()
            self._history_popup = None

        lb.bind("<Double-Button-1>", _pick)
        lb.bind("<Return>", _pick)
        lb.bind("<Escape>", lambda e: (pop.destroy(),
                                       setattr(self, "_history_popup", None)))
        lb.focus_set()
        pop.bind("<FocusOut>", lambda e: (pop.destroy(),
                                           setattr(self, "_history_popup", None))
                 if pop.winfo_exists() else None)

    def _start_timer(self) -> None:
        self._scan_start_time = time.time()
        self._tick_timer()

    def _tick_timer(self) -> None:
        if not self._running:
            self._timer_var.set("")
            return
        elapsed = time.time() - self._scan_start_time
        if elapsed >= 60:
            t = f"{int(elapsed // 60)}m {int(elapsed % 60)}s"
        else:
            t = f"{elapsed:.0f}s"
        self._timer_var.set(f"⏱ {t}")
        self.after(1000, self._tick_timer)

    def _update_tab_badges(self) -> None:
        findings_n = len(self._data.get("findings", []))
        modules_n  = len(self._data.get("results", {}))
        corr_n     = len(self._data.get("compound_threats", []))
        history_n  = len(_db_all())
        self._nb.tab(self._tab_findings,
                     text=f"  Findings ({findings_n})  " if findings_n
                     else "  Findings  ")
        self._nb.tab(self._tab_modules,
                     text=f"  Modules ({modules_n})  " if modules_n
                     else "  Modules  ")
        self._nb.tab(self._tab_threats,
                     text=f"  Correlations ({corr_n})  " if corr_n
                     else "  Correlations  ")
        self._nb.tab(self._tab_history,
                     text=f"  History ({history_n})  " if history_n
                     else "  History  ")

    # ── Notebook + tabs ───────────────────────────────────────────────────────

    def _build_notebook(self, parent: tk.Frame) -> None:
        right = tk.Frame(parent, bg=BG)
        right.pack(side="left", fill="both", expand=True)

        self._nb = ttk.Notebook(right)
        self._nb.pack(fill="both", expand=True)

        # Dashboard (first — visual analytics)
        self._tab_dashboard = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_dashboard, text="  Dashboard  ")
        self._build_dashboard_tab()

        # Overview
        self._tab_overview = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_overview, text="  Overview  ")
        f, self._txt_overview = _scrolled_text(self._tab_overview)
        f.pack(fill="both", expand=True)
        self._txt_overview.config(state="disabled")

        # Findings
        self._tab_findings = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_findings, text="  Findings  ")
        self._build_findings_tab()

        # Modules
        self._tab_modules = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_modules, text="  Modules  ")
        self._build_modules_tab()

        # Asset Map
        self._tab_map = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_map, text="  Map  ")
        self._build_map_tab()

        # Correlations
        self._tab_threats = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_threats, text="  Correlations  ")
        f, self._txt_threats = _scrolled_text(self._tab_threats)
        f.pack(fill="both", expand=True)
        self._txt_threats.config(state="disabled")

        # Log
        self._tab_log = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_log, text="  Log  ")
        self._build_log_tab()

        # Raw JSON
        self._tab_raw = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_raw, text="  Raw JSON  ")
        f, self._txt_raw = _scrolled_text(self._tab_raw, font=("Consolas", 9))
        f.pack(fill="both", expand=True)
        self._txt_raw.config(state="disabled")

        # Scan History (last)
        self._tab_history = tk.Frame(self._nb, bg=BG)
        self._nb.add(self._tab_history, text="  History  ")
        self._build_history_tab()

    def _build_findings_tab(self) -> None:
        bar = tk.Frame(self._tab_findings, bg=BG2, pady=6, padx=12)
        bar.pack(fill="x")
        tk.Label(bar, text="Filter:", bg=BG2, fg=TEXT_DIM,
                 font=("Segoe UI", 9)).pack(side="left", padx=(0, 6))
        self._sev_filter = tk.StringVar(value="ALL")
        for sev in ("ALL", "CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            fg = SEV_FG.get(sev, ACCENT) if sev != "ALL" else ACCENT
            tk.Radiobutton(
                bar, text=sev, variable=self._sev_filter, value=sev,
                command=self._refresh_findings_ui,
                bg=BG2, fg=fg, selectcolor=BG3,
                activebackground=BG2, activeforeground=fg,
                relief="flat", bd=0, font=("Consolas", 9, "bold"),
                indicatoron=False, padx=8, pady=3,
            ).pack(side="left", padx=2)
        tk.Frame(self._tab_findings, bg=BORDER, height=1).pack(fill="x")

        container = tk.Frame(self._tab_findings, bg=BG)
        container.pack(fill="both", expand=True)
        self._finds_canvas = tk.Canvas(container, bg=BG, highlightthickness=0)
        fsb = tk.Scrollbar(container, command=self._finds_canvas.yview,
                           bg=BG2, troughcolor=BG)
        self._finds_canvas.configure(yscrollcommand=fsb.set)
        self._finds_canvas.pack(side="left", fill="both", expand=True)
        fsb.pack(side="right", fill="y")
        self._finds_inner = tk.Frame(self._finds_canvas, bg=BG)
        _w = self._finds_canvas.create_window((0, 0), window=self._finds_inner,
                                              anchor="nw")
        self._finds_inner.bind(
            "<Configure>",
            lambda e: self._finds_canvas.configure(
                scrollregion=self._finds_canvas.bbox("all")))
        self._finds_canvas.bind(
            "<Configure>",
            lambda e: self._finds_canvas.itemconfig(_w, width=e.width))

    def _build_modules_tab(self) -> None:
        pane = tk.PanedWindow(self._tab_modules, orient="horizontal",
                              bg=BG, sashwidth=4, bd=0)
        pane.pack(fill="both", expand=True)

        left = tk.Frame(pane, bg=BG2, width=210)
        pane.add(left, minsize=160)

        tk.Label(left, text="  Results", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 8, "bold"), pady=8, anchor="w"
                 ).pack(fill="x")
        tk.Frame(left, bg=BORDER, height=1).pack(fill="x")

        lf = tk.Frame(left, bg=BG2)
        lf.pack(fill="both", expand=True)
        lsb = tk.Scrollbar(lf, bg=BG2, troughcolor=BG)
        self._module_lb = tk.Listbox(
            lf, bg=BG2, fg=TEXT,
            selectbackground=ACCENT, selectforeground=BG,
            font=("Consolas", 10), relief="flat", bd=0,
            yscrollcommand=lsb.set, activestyle="none",
        )
        lsb.config(command=self._module_lb.yview)
        self._module_lb.pack(side="left", fill="both", expand=True)
        lsb.pack(side="right", fill="y")
        self._module_lb.bind("<<ListboxSelect>>", self._on_module_select)

        right = tk.Frame(pane, bg=BG)
        pane.add(right, minsize=400)

        dh = tk.Frame(right, bg=BG2, pady=6, padx=14)
        dh.pack(fill="x")
        self._module_name_lbl = tk.Label(dh, text="Select a module result",
                                          bg=BG2, fg=ACCENT,
                                          font=("Consolas", 11, "bold"),
                                          anchor="w")
        self._module_name_lbl.pack(side="left")
        tk.Frame(right, bg=BORDER, height=1).pack(fill="x")
        f, self._txt_module = _scrolled_text(right, font=("Consolas", 9))
        f.pack(fill="both", expand=True)
        self._txt_module.config(state="disabled")

    def _build_log_tab(self) -> None:
        hdr = tk.Frame(self._tab_log, bg=BG2, pady=6, padx=14)
        hdr.pack(fill="x")
        tk.Label(hdr, text="Scan Log", bg=BG2, fg=TEXT_DIM,
                 font=("Consolas", 8, "bold")).pack(side="left")
        tk.Button(
            hdr, text="Clear", bg=BG2, fg=TEXT_DIM,
            relief="flat", bd=0, font=("Consolas", 8),
            cursor="hand2", command=self._clear_log,
        ).pack(side="right")
        tk.Frame(self._tab_log, bg=BORDER, height=1).pack(fill="x")
        f, self._txt_log = _scrolled_text(self._tab_log, font=("Consolas", 10))
        f.pack(fill="both", expand=True)
        # Log tag config
        self._txt_log.tag_configure("ts",  foreground=TEXT_DIM,
                                    font=("Consolas", 9))
        self._txt_log.tag_configure("ok",  foreground=GREEN,
                                    font=("Consolas", 10, "bold"))
        self._txt_log.tag_configure("warn", foreground="#e3b341",
                                    font=("Consolas", 10))
        self._txt_log.tag_configure("err", foreground=RED,
                                    font=("Consolas", 10, "bold"))
        self._txt_log.tag_configure("run", foreground=ACCENT,
                                    font=("Consolas", 10, "bold"))
        self._txt_log.tag_configure("dim", foreground=TEXT_DIM,
                                    font=("Consolas", 9))
        self._txt_log.config(state="disabled")

    def _clear_log(self) -> None:
        self._txt_log.config(state="normal")
        self._txt_log.delete("1.0", "end")
        self._txt_log.config(state="disabled")

    # ── Scan profile launcher ─────────────────────────────────────────────────

    def _run_profile(self, profile_key: str) -> None:
        """Select the profile's module key and immediately start the scan."""
        if self._running:
            messagebox.showinfo("Scan Running",
                                "Stop the current scan before starting a new profile.")
            return

        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning("No Target",
                                   "Enter a target domain before running a profile.")
            self._target_entry.focus_set()
            return

        # Deselect all individual modules
        self._deselect_all()

        # Also un-check any existing profile keys
        for k in PROFILE_MODULES:
            if k in self._checkboxes:
                self._checkboxes[k].set(False)

        # Check only the chosen profile key (compound function)
        if profile_key in self._checkboxes:
            self._checkboxes[profile_key].set(True)

        # Also check the constituent individual modules (for visual reference)
        for k in PROFILE_MODULES.get(profile_key, []):
            if k in self._checkboxes:
                self._checkboxes[k].set(True)

        display = _MOD_NAMES.get(profile_key, profile_key)
        self._log(_ts(), "run", f"Profile selected: {display}")
        self._start_scan()

    def _log(self, ts: str, level: str, msg: str) -> None:
        """Append a line to the log tab."""
        self._txt_log.config(state="normal")
        icons = {"ok": "✔", "warn": "⚠", "err": "✘", "run": "▶", "dim": "·"}
        icon = icons.get(level, "·")
        self._txt_log.insert("end", f"[{ts}] ", "ts")
        self._txt_log.insert("end", f"{icon}  {msg}\n", level)
        self._txt_log.see("end")
        self._txt_log.config(state="disabled")

    # ── TTK style ─────────────────────────────────────────────────────────────

    def _apply_ttk_style(self) -> None:
        s = ttk.Style(self)
        s.theme_use("clam")
        s.configure("TNotebook", background=BG2, borderwidth=0,
                     tabmargins=[0, 0, 0, 0])
        s.configure("TNotebook.Tab", background=BG2, foreground=TEXT_DIM,
                     padding=[14, 7], font=("Consolas", 9), borderwidth=0)
        s.map("TNotebook.Tab",
              background=[("selected", BG), ("active", BG3)],
              foreground=[("selected", ORANGE), ("active", TEXT)])
        s.configure("Treeview", background=BG2, foreground=TEXT,
                     fieldbackground=BG2, borderwidth=0,
                     font=("Consolas", 9), rowheight=22)
        s.map("Treeview",
              background=[("selected", ACCENT)],
              foreground=[("selected", BG)])
        s.configure("Scan.Horizontal.TProgressbar",
                     troughcolor=BG3, background=ORANGE,
                     borderwidth=0, lightcolor=ORANGE, darkcolor=ORANGE)

    # ── Scan execution ────────────────────────────────────────────────────────

    def _start_scan(self) -> None:
        if self._running:
            return

        target = self._target_var.get().strip()
        if not target:
            messagebox.showwarning("No Target",
                                   "Enter a domain or URL before scanning.")
            return

        selected = [k for k, v in self._checkboxes.items() if v.get()]
        if not selected:
            messagebox.showwarning("No Modules",
                                   "Check at least one module in the sidebar.")
            return

        # Handle email permutator if selected
        permute_params: dict | None = None
        if "permute" in selected:
            first = simpledialog.askstring(
                "Email Permutator", "First name:", parent=self)
            last  = simpledialog.askstring(
                "Email Permutator", "Last name:",  parent=self)
            if not first or not last:
                messagebox.showinfo("Skipped",
                                    "Email Permutator will be skipped.")
                selected = [k for k in selected if k != "permute"]
            else:
                domain_input = simpledialog.askstring(
                    "Email Permutator",
                    f"Company domain (default: {target}):",
                    parent=self, initialvalue=target)
                permute_params = {
                    "first": first, "last": last,
                    "domain": domain_input or target,
                }

        # Normalise target
        from harvestx.utils import clean_domain, ensure_url
        domain = clean_domain(target)
        url    = ensure_url(domain)

        # Fresh session
        from harvestx.reporter import ScanSession
        self._session = ScanSession(domain)

        # Reset UI
        self._data = {}
        self._clear_log()
        self._clear_results_ui()

        self._log(_ts(), "run",
                  f"Starting scan: {domain}  ({len(selected)} modules)")

        _save_history(target)
        self._total_modules = len(selected)
        self._progress_bar.config(maximum=max(self._total_modules, 1), value=0)

        # Reset module status dots
        for dot in self._mod_status_dots.values():
            dot.config(text="○", fg=BORDER)

        self._running = True
        self._stop_event.clear()
        self._run_btn.config(state="disabled", bg=BG3, fg=TEXT_DIM)
        self._stop_btn.config(state="normal", fg=RED)
        self._status_var.set(f"Scanning {domain}…")
        self._scan_dot.config(fg=GREEN)
        self._start_timer()

        self._scan_thread = threading.Thread(
            target=_scan_worker,
            args=(selected, domain, url, self._session,
                  self._result_q, self._stop_event, permute_params),
            daemon=True,
        )
        self._scan_thread.start()

    def _stop_scan(self) -> None:
        if self._running:
            self._stop_event.set()
            self._running = False
            self._run_btn.config(state="normal", bg=GREEN, fg=BG)
            self._stop_btn.config(state="disabled", fg=TEXT_DIM)
            self._progress_var.set("")
            self._scan_dot.config(fg=BORDER)
            self._status_var.set("Scan stopped.")

    def _scan_finished(self) -> None:
        if not self._running:
            return  # Already reset by _stop_scan
        self._running = False
        self._run_btn.config(state="normal", bg=GREEN, fg=BG)
        self._stop_btn.config(state="disabled", fg=TEXT_DIM)
        self._progress_var.set("")
        self._progress_bar.config(value=self._total_modules)
        self._scan_dot.config(fg=BORDER)

        if self._session:
            self._session.finish()
            findings = len(self._session.findings)
            modules  = len(self._session.results)
            compound = len(self._session.correlate())
            elapsed  = time.time() - self._scan_start_time
            elapsed_s = (f"{int(elapsed // 60)}m {int(elapsed % 60)}s"
                         if elapsed >= 60 else f"{elapsed:.1f}s")
            msg = (f"✔  Scan complete  ·  {modules} modules  ·  "
                   f"{findings} findings  ·  {compound} correlations  ·  {elapsed_s}")
            self._status_var.set(msg)
            self._log(_ts(), "ok",
                      f"Done — {modules} modules, {findings} findings, "
                      f"{compound} correlations in {elapsed_s}")
            self._sync_data_from_session()
            self._render_all()

            # Determine risk level for DB
            sevs = [f.get("severity", "INFO")
                    for f in self._data.get("findings", [])]
            if "CRITICAL" in sevs:    risk_lv = "CRITICAL"
            elif "HIGH" in sevs:      risk_lv = "HIGH"
            elif "MEDIUM" in sevs:    risk_lv = "MEDIUM"
            elif "LOW" in sevs:       risk_lv = "LOW"
            elif sevs:                risk_lv = "INFO"
            else:                     risk_lv = "CLEAR"

            # Persist to history DB
            _db_insert(
                target=self._session.target,
                scanned_at=self._session.started_at.isoformat(),
                duration_s=elapsed,
                modules=modules,
                findings=findings,
                risk_level=risk_lv,
                data=self._data,
            )
            self._refresh_history_tab()

            # Auto-save JSON
            try:
                out_dir = Path(self._output_var.get() or ".")
                out_dir.mkdir(parents=True, exist_ok=True)
                ts_str = datetime.now().strftime("%Y%m%d_%H%M%S")
                target_slug = re.sub(r"[^\w]", "_", self._session.target)
                fname = out_dir / f"harvestx_{target_slug}_{ts_str}.json"
                fname.write_text(
                    json.dumps(self._data, indent=2, default=str),
                    encoding="utf-8",
                )
                self._log(_ts(), "dim", f"Auto-saved → {fname}")
            except Exception as exc:
                self._log(_ts(), "warn", f"Auto-save failed: {exc}")

    def _sync_data_from_session(self) -> None:
        """Populate self._data from the live ScanSession."""
        if not self._session:
            return
        from harvestx.reporter import _json_safe
        compound = self._session.correlate()
        self._data = {
            "target":     self._session.target,
            "started_at": self._session.started_at.isoformat(),
            "ended_at":   (self._session.ended_at.isoformat()
                           if self._session.ended_at else None),
            "findings": [
                {"severity": f.severity, "title": f.title,
                 "detail": f.detail, "module": f.module}
                for f in self._session.findings
            ],
            "compound_threats": [
                {"severity": f.severity, "title": f.title, "detail": f.detail}
                for f in compound
            ],
            "results": {
                k: {ik: iv for ik, iv in (v.items() if isinstance(v, dict) else {}.items())
                    if not ik.startswith("_")}
                if isinstance(v, dict) else v
                for k, v in _json_safe(self._session.results).items()
            },
        }

    # ── Queue polling ─────────────────────────────────────────────────────────

    def _poll_queue(self) -> None:
        try:
            while True:
                msg = self._result_q.get_nowait()
                self._handle_msg(msg)
        except queue.Empty:
            pass
        self.after(120, self._poll_queue)

    def _handle_msg(self, msg: tuple) -> None:
        kind = msg[0]

        if kind == "start":
            _, key, display, i, total = msg
            self._status_var.set(f"Running: {display}  ({i}/{total})")
            self._progress_var.set(f"{i}/{total}")
            self._progress_bar.config(value=i - 1)
            self._log(_ts(), "run", f"[{i}/{total}]  {display}…")
            self._nb.select(self._tab_log)
            dot = self._mod_status_dots.get(key)
            if dot:
                dot.config(text="⟳", fg=ORANGE)

        elif kind == "result":
            _, key, sess_key, data, i, total = msg
            existing = list(self._module_lb.get(0, "end"))
            if sess_key not in existing:
                self._module_lb.insert("end", sess_key)
            self._sync_data_from_session()
            self._progress_bar.config(value=i)
            dot = self._mod_status_dots.get(key)
            if dot:
                dot.config(text="✔", fg=GREEN)

        elif kind == "findings":
            _, findings = msg
            n = len(findings)
            self._findings_badge.config(
                text=f"findings: {n}" if n else "")
            self._refresh_findings_ui()
            self._render_overview()
            self._update_tab_badges()
            # Alert on new CRITICAL findings
            for f in findings:
                if f.get("severity") == "CRITICAL":
                    self._show_critical_alert(f.get("title", "Critical finding"))

        elif kind == "log":
            _, ts, level, msg_text = msg
            self._log(ts, level, msg_text)

        elif kind == "error":
            _, key, err_text = msg
            self._log(_ts(), "err", f"[{key}] {err_text}")
            self._status_var.set(f"Error in module: {key}")
            dot = self._mod_status_dots.get(key)
            if dot:
                dot.config(text="✘", fg=RED)

        elif kind == "done":
            self._scan_finished()
            self._render_threats()
            self._render_raw()
            self._update_tab_badges()

    # ── Clear helpers ─────────────────────────────────────────────────────────

    def _clear_results_ui(self) -> None:
        self._module_lb.delete(0, "end")
        for txt in (self._txt_overview, self._txt_module,
                    self._txt_threats, self._txt_raw):
            txt.config(state="normal")
            txt.delete("1.0", "end")
            txt.config(state="disabled")
        for w in self._finds_inner.winfo_children():
            w.destroy()
        self._module_name_lbl.config(text="Select a module result")
        self._findings_badge.config(text="")
        for dot in self._mod_status_dots.values():
            dot.config(text="○", fg=BORDER)
        self._progress_bar.config(value=0)
        self._timer_var.set("")

    # ── File I/O ──────────────────────────────────────────────────────────────

    def _browse_output_dir(self) -> None:
        path = filedialog.askdirectory(
            title="Select Output Directory for Saved Reports",
            initialdir=self._output_var.get() or ".",
        )
        if path:
            self._output_var.set(path)

    def _open_file(self) -> None:
        path = filedialog.askopenfilename(
            title="Open HARVESTX JSON Report",
            filetypes=[("JSON reports", "*.json"), ("All files", "*.*")],
        )
        if path:
            self._load_file(path)

    def _load_file(self, path: str) -> None:
        try:
            self._data = json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception as exc:
            messagebox.showerror("Load Error", f"Could not load report:\n{exc}")
            return
        target = self._data.get("target", "unknown")
        self._target_var.set(target)
        self.title(f"HARVESTX — {target}")
        self._status_var.set(
            f"Loaded: {Path(path).name}   ·   "
            f"findings: {len(self._data.get('findings', []))}")
        self._log(_ts(), "ok", f"Opened report: {path}")
        self._render_all()

    def _export_json(self) -> None:
        if not self._data:
            messagebox.showinfo("No Data", "Run a scan or open a report first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".json",
            filetypes=[("JSON", "*.json")],
            initialfile=f"harvestx_{self._data.get('target', 'report')}.json",
        )
        if path:
            Path(path).write_text(
                json.dumps(self._data, indent=2, default=str), encoding="utf-8")
            self._log(_ts(), "ok", f"Exported JSON → {path}")

    def _export_html(self) -> None:
        if not self._session and not self._data:
            messagebox.showinfo("No Data", "Run a scan or open a report first.")
            return
        path = filedialog.asksaveasfilename(
            defaultextension=".html",
            filetypes=[("HTML", "*.html")],
            initialfile=f"harvestx_{self._data.get('target', 'report')}.html",
        )
        if path and self._session:
            self._session.export_html(path)
            self._log(_ts(), "ok", f"Exported HTML → {path}")
        elif path:
            messagebox.showinfo("Note",
                                "HTML export requires a live scan session.")

    # ── Full render ───────────────────────────────────────────────────────────

    def _render_all(self) -> None:
        self._render_dashboard()
        self._render_overview()
        self._refresh_findings_ui()
        self._render_modules_list()
        self._render_asset_map()
        self._render_threats()
        self._render_raw()
        self._update_tab_badges()

    # ── Overview tab ──────────────────────────────────────────────────────────

    def _render_overview(self) -> None:
        d = self._data
        txt = self._txt_overview
        txt.config(state="normal")
        txt.delete("1.0", "end")

        for tag, cfg in {
            "h1":  dict(foreground=ORANGE, font=("Consolas", 14, "bold"),
                        spacing1=12, spacing3=4),
            "h2":  dict(foreground=ACCENT,  font=("Consolas", 11, "bold"),
                        spacing1=10, spacing3=2),
            "key": dict(foreground=TEXT_DIM, font=("Consolas", 10)),
            "val": dict(foreground=TEXT,     font=("Consolas", 10, "bold")),
            "dim": dict(foreground=TEXT_DIM, font=("Consolas", 9)),
            "sep": dict(foreground=BORDER,   font=("Consolas", 9)),
        }.items():
            txt.tag_configure(tag, **cfg)

        def line(t="", tag="val"):
            txt.insert("end", t + "\n", tag)

        def kv(k, v):
            txt.insert("end", f"  {k:<18}", "key")
            txt.insert("end", v + "\n", "val")

        line("  HARVESTX SCAN REPORT", "h1")
        line("  " + "─" * 54, "sep")

        # ── Risk meter ────────────────────────────────────────────────────────
        findings_all = d.get("findings", [])
        if findings_all:
            sevs = [f.get("severity", "INFO") for f in findings_all]
            if "CRITICAL" in sevs:
                risk, risk_color, risk_bg = "CRITICAL", SEV_FG["CRITICAL"], SEV_BG["CRITICAL"]
            elif "HIGH" in sevs:
                risk, risk_color, risk_bg = "HIGH",     SEV_FG["HIGH"],     SEV_BG["HIGH"]
            elif "MEDIUM" in sevs:
                risk, risk_color, risk_bg = "MEDIUM",   SEV_FG["MEDIUM"],   SEV_BG["MEDIUM"]
            elif "LOW" in sevs:
                risk, risk_color, risk_bg = "LOW",      SEV_FG["LOW"],      SEV_BG["LOW"]
            else:
                risk, risk_color, risk_bg = "INFO",     SEV_FG["INFO"],     BG2
        else:
            risk, risk_color, risk_bg = "CLEAR", GREEN, "#0d1e0d"
        txt.tag_configure("risk_meter", foreground=risk_color,
                          font=("Consolas", 15, "bold"), background=risk_bg,
                          spacing1=10, spacing3=6)
        txt.tag_configure("risk_label", foreground=TEXT_DIM,
                          font=("Consolas", 8), background=BG)
        txt.insert("end", "\n")
        txt.insert("end", f"  ▌ RISK LEVEL  {risk}  ", "risk_meter")
        txt.insert("end", "\n\n")

        line("\n  Scan Metadata", "h2")
        kv("Target",   d.get("target", "—"))
        kv("Started",  _fmt_ts(d.get("started_at")))
        kv("Finished", _fmt_ts(d.get("ended_at")))
        kv("Duration", _elapsed(d.get("started_at"), d.get("ended_at")))
        kv("Modules",  str(len(d.get("results", {}))))
        kv("Findings", str(len(d.get("findings", []))))
        kv("Correlations", str(len(d.get("compound_threats", []))))

        findings = d.get("findings", [])
        if findings:
            line("\n  Severity Breakdown", "h2")
            counts: dict[str, int] = {}
            for f in findings:
                s = f.get("severity", "INFO")
                counts[s] = counts.get(s, 0) + 1
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                n = counts.get(sev, 0)
                if n:
                    tag = f"sev_{sev}"
                    txt.tag_configure(tag, foreground=SEV_FG.get(sev, TEXT),
                                      font=("Consolas", 10, "bold"))
                    bar = "█" * min(n * 3, 36)
                    txt.insert("end", f"  {sev:<12}", tag)
                    txt.insert("end", f"  {bar}  {n}\n", tag)

        compound = d.get("compound_threats", [])
        if compound:
            line("\n  Compound Threat Correlations", "h2")
            for t in compound:
                sev = t.get("severity", "INFO")
                tag = f"ct_{sev}"
                txt.tag_configure(tag, foreground=SEV_FG.get(sev, TEXT),
                                  font=("Consolas", 10, "bold"))
                txt.insert("end", f"  [{sev}]  {t.get('title', '')}\n", tag)
                txt.insert("end",
                           f"    {t.get('detail', '')[:110]}\n", "dim")

        results = d.get("results", {})
        if results:
            line("\n  Modules Run", "h2")
            names = list(results.keys())
            for i in range(0, len(names), 3):
                row = [f"  {m:<22}" for m in names[i:i+3]]
                txt.insert("end", "".join(row) + "\n", "dim")

        txt.config(state="disabled")

    # ── Findings tab ──────────────────────────────────────────────────────────

    def _refresh_findings_ui(self) -> None:
        for w in self._finds_inner.winfo_children():
            w.destroy()

        findings = self._data.get("findings", [])
        filt = self._sev_filter.get()
        if filt != "ALL":
            findings = [f for f in findings if f.get("severity") == filt]
        findings = sorted(findings,
                          key=lambda f: SEV_ORDER.get(f.get("severity", "INFO"), 5))

        if not findings:
            tk.Label(self._finds_inner,
                     text="  No findings match the current filter.",
                     fg=TEXT_DIM, bg=BG,
                     font=("Segoe UI", 10), pady=20).pack(fill="x")
            return

        for f in findings:
            self._finding_card(self._finds_inner, f)

    def _finding_card(self, parent: tk.Frame, f: dict) -> None:
        sev  = f.get("severity", "INFO")
        fg   = SEV_FG.get(sev, TEXT)
        bgc  = SEV_BG.get(sev, BG2)

        # Outer wrapper for the left accent strip
        wrapper = tk.Frame(parent, bg=fg)
        wrapper.pack(fill="x", padx=10, pady=4)

        # Left severity color strip
        tk.Frame(wrapper, bg=fg, width=4).pack(side="left", fill="y")

        card = tk.Frame(wrapper, bg=bgc, pady=10, padx=14)
        card.pack(side="left", fill="both", expand=True)

        hdr = tk.Frame(card, bg=bgc)
        hdr.pack(fill="x")
        tk.Label(hdr, text=f" {sev} ", bg=fg, fg=BG,
                 font=("Consolas", 8, "bold"),
                 padx=6, pady=2).pack(side="left")
        tk.Label(hdr, text=f"  {f.get('title', '')}", bg=bgc, fg=TEXT,
                 font=("Consolas", 10, "bold")).pack(side="left")
        if f.get("module"):
            tk.Label(hdr, text=f"  ·  {f['module']}",
                     bg=bgc, fg=TEXT_DIM,
                     font=("Consolas", 8)).pack(side="left")

        detail = f.get("detail", "")
        if detail:
            tk.Label(card, text=detail, bg=bgc, fg=TEXT_DIM,
                     font=("Segoe UI", 9), anchor="w",
                     wraplength=920, justify="left",
                     pady=4).pack(fill="x")

        def _copy_finding(e=None, finding=f):
            txt = (f"[{finding.get('severity','')}] {finding.get('title','')}\n"
                   f"{finding.get('detail','')}\nModule: {finding.get('module','')}")
            self.clipboard_clear()
            self.clipboard_append(txt)
            self._status_var.set("✔  Finding copied to clipboard")
            self.after(2000, lambda: self._status_var.set(
                self._status_var.get().replace(
                    "✔  Finding copied to clipboard", "").strip() or
                "Ready"))

        for w in (wrapper, card, hdr):
            w.bind("<Button-3>", _copy_finding)
        # Tiny copy hint on right side of header
        tk.Label(hdr, text="⌘c", bg=bgc, fg=BORDER,
                 font=("Consolas", 7), cursor="hand2",
                 ).pack(side="right", padx=6)
        hdr.winfo_children()[-1].bind("<Button-1>", _copy_finding)

    # ── Modules tab ───────────────────────────────────────────────────────────

    def _render_modules_list(self) -> None:
        self._module_lb.delete(0, "end")
        for name in self._data.get("results", {}):
            self._module_lb.insert("end", name)
        self._txt_module.config(state="normal")
        self._txt_module.delete("1.0", "end")
        self._txt_module.config(state="disabled")
        self._module_name_lbl.config(text="Select a module result")

    def _on_module_select(self, _e: tk.Event) -> None:
        sel = self._module_lb.curselection()
        if not sel:
            return
        name = self._module_lb.get(sel[0])
        data = self._data.get("results", {}).get(name)
        self._module_name_lbl.config(text=f"  {name.upper()}")

        txt = self._txt_module
        txt.config(state="normal")
        txt.delete("1.0", "end")
        for tag, fg, font in [
            ("key",  ACCENT,    ("Consolas", 9)),
            ("str",  "#a8ff78", ("Consolas", 9)),
            ("num",  "#79c0ff", ("Consolas", 9)),
            ("bool", "#e3b341", ("Consolas", 9)),
            ("null", TEXT_DIM,  ("Consolas", 9)),
        ]:
            txt.tag_configure(tag, foreground=fg, font=font)
        if data is None:
            txt.insert("end", "  (no data)", "null")
        elif isinstance(data, dict):
            self._render_dict(txt, data)
        elif isinstance(data, list):
            self._render_list(txt, data)
        else:
            txt.insert("end", str(data), "str")
        txt.config(state="disabled")

    def _render_dict(self, txt: tk.Text, d: dict, indent: int = 0) -> None:
        pad = "  " * indent
        for k, v in d.items():
            txt.insert("end", f"{pad}  ")
            txt.insert("end", f"{k}:", "key")
            if isinstance(v, dict):
                txt.insert("end", "\n")
                self._render_dict(txt, v, indent + 1)
            elif isinstance(v, list):
                if not v:
                    txt.insert("end", "  []\n", "null")
                else:
                    txt.insert("end", "\n")
                    self._render_list(txt, v, indent + 1)
            elif v is None:
                txt.insert("end", "  null\n", "null")
            elif isinstance(v, bool):
                txt.insert("end", f"  {str(v).lower()}\n", "bool")
            elif isinstance(v, (int, float)):
                txt.insert("end", f"  {v}\n", "num")
            else:
                txt.insert("end", f"  {str(v)[:300]}\n", "str")

    def _render_list(self, txt: tk.Text, lst: list, indent: int = 0) -> None:
        pad = "  " * indent
        for i, item in enumerate(lst[:200]):
            if isinstance(item, dict):
                txt.insert("end", f"{pad}  [{i}]\n", "key")
                self._render_dict(txt, item, indent + 1)
            elif isinstance(item, list):
                self._render_list(txt, item, indent + 1)
            elif item is None:
                txt.insert("end", f"{pad}  null\n", "null")
            elif isinstance(item, bool):
                txt.insert("end", f"{pad}  {str(item).lower()}\n", "bool")
            elif isinstance(item, (int, float)):
                txt.insert("end", f"{pad}  {item}\n", "num")
            else:
                txt.insert("end", f"{pad}  {str(item)[:300]}\n", "str")
        if len(lst) > 200:
            txt.insert("end", f"  … {len(lst) - 200} more items\n", "null")

    # ── Correlations tab ──────────────────────────────────────────────────────

    def _render_threats(self) -> None:
        txt = self._txt_threats
        txt.config(state="normal")
        txt.delete("1.0", "end")

        for tag, fg, font in [
            ("h1",  ORANGE,   ("Consolas", 13, "bold")),
            ("sub", TEXT_DIM, ("Consolas", 9)),
            ("sep", BORDER,   ("Consolas", 8)),
        ]:
            txt.tag_configure(tag, foreground=fg, font=font,
                              spacing1=(10 if tag == "h1" else 4))

        compound = self._data.get("compound_threats", [])
        if not compound:
            txt.tag_configure("dim", foreground=TEXT_DIM, font=("Consolas", 9))
            txt.insert("end",
                       "\n  No compound threats detected.\n\n"
                       "  Run more modules — correlations emerge when "
                       "multiple findings combine.\n", "dim")
            txt.config(state="disabled")
            return

        txt.insert("end", "\n  ⚡  COMPOUND THREAT CORRELATIONS\n", "h1")
        txt.insert("end",
                   "  Cross-module risk chains detected by the correlation "
                   "engine.\n\n", "sub")
        txt.insert("end", "  " + "─" * 70 + "\n\n", "sep")

        for t in compound:
            sev = t.get("severity", "INFO")
            fg  = SEV_FG.get(sev, TEXT)
            txt.tag_configure(f"ct_{sev}", foreground=fg,
                              font=("Consolas", 10, "bold"), spacing1=8)
            txt.tag_configure(f"ct_{sev}_d", foreground=fg + "99",
                              font=("Segoe UI", 9), spacing3=8)
            txt.insert("end", f"  [{sev}]  {t.get('title', '')}\n",
                       f"ct_{sev}")
            txt.insert("end", f"  {t.get('detail', '')}\n\n",
                       f"ct_{sev}_d")
            txt.insert("end", "  " + "─" * 70 + "\n\n", "sep")

        txt.config(state="disabled")

    # ── Raw JSON tab ──────────────────────────────────────────────────────────

    def _render_raw(self) -> None:
        txt = self._txt_raw
        txt.config(state="normal")
        txt.delete("1.0", "end")
        for tag, fg in [("key", ACCENT), ("str", "#a8ff78"),
                        ("num", "#79c0ff"), ("bool", "#e3b341"),
                        ("null", TEXT_DIM), ("punct", TEXT_DIM)]:
            txt.tag_configure(tag, foreground=fg, font=("Consolas", 9))
        self._insert_json(txt, self._data)
        txt.config(state="disabled")

    def _insert_json(self, txt: tk.Text, obj: Any, indent: int = 0) -> None:
        pad = "  " * indent
        if isinstance(obj, dict):
            txt.insert("end", "{\n", "punct")
            items = list(obj.items())
            for i, (k, v) in enumerate(items):
                txt.insert("end", f'{pad}  "{k}"', "key")
                txt.insert("end", ": ", "punct")
                self._insert_json(txt, v, indent + 1)
                if i < len(items) - 1:
                    txt.insert("end", ",", "punct")
                txt.insert("end", "\n")
            txt.insert("end", f"{pad}}}", "punct")
        elif isinstance(obj, list):
            if not obj:
                txt.insert("end", "[]", "punct")
                return
            txt.insert("end", "[\n", "punct")
            for i, item in enumerate(obj[:300]):
                txt.insert("end", f"{pad}  ")
                self._insert_json(txt, item, indent + 1)
                if i < len(obj) - 1:
                    txt.insert("end", ",", "punct")
                txt.insert("end", "\n")
            if len(obj) > 300:
                txt.insert("end",
                           f"{pad}  … {len(obj) - 300} more\n", "null")
            txt.insert("end", f"{pad}]", "punct")
        elif obj is None:
            txt.insert("end", "null", "null")
        elif isinstance(obj, bool):
            txt.insert("end", str(obj).lower(), "bool")
        elif isinstance(obj, (int, float)):
            txt.insert("end", str(obj), "num")
        else:
            s = str(obj).replace("\\", "\\\\").replace('"', '\\"')
            txt.insert("end", f'"{s[:500]}"', "str")


    # ── Dashboard tab ─────────────────────────────────────────────────────────

    def _build_dashboard_tab(self) -> None:
        f, self._txt_dash = _scrolled_text(
            self._tab_dashboard, font=("Consolas", 10))
        f.pack(fill="both", expand=True)
        self._txt_dash.config(state="disabled")

    def _render_dashboard(self) -> None:
        d = self._data
        txt = self._txt_dash
        txt.config(state="normal")
        txt.delete("1.0", "end")

        for tag, cfg in {
            "title": dict(foreground=ORANGE,  font=("Consolas", 14, "bold"),
                          spacing1=8, spacing3=4),
            "h2":    dict(foreground=ACCENT,   font=("Consolas", 10, "bold"),
                          spacing1=10, spacing3=2),
            "dim":   dict(foreground=TEXT_DIM, font=("Consolas", 9)),
            "sep":   dict(foreground=BORDER,   font=("Consolas", 9)),
            "val":   dict(foreground=TEXT,     font=("Consolas", 10, "bold")),
            "green": dict(foreground=GREEN,    font=("Consolas", 10, "bold")),
            "orange":dict(foreground=ORANGE,   font=("Consolas", 10, "bold")),
        }.items():
            txt.tag_configure(tag, **cfg)
        for sev, fg in SEV_FG.items():
            txt.tag_configure(f"sev_{sev}",
                              foreground=fg, font=("Consolas", 10, "bold"))

        target = d.get("target", "—")
        txt.insert("end", f"  HARVESTX v2 DASHBOARD\n", "title")
        txt.insert("end", f"  Target: {target}\n", "dim")
        txt.insert("end", "  " + "─" * 70 + "\n\n", "sep")

        if not d.get("results") and not d.get("findings"):
            txt.insert("end",
                       "  No scan data yet.\n\n"
                       "  Select modules in the sidebar and press ▶ RUN SELECTED,\n"
                       "  or choose a SCAN PROFILE to start.\n", "dim")
            txt.config(state="disabled")
            return

        # ── Stat boxes ───────────────────────────────────────────────────────
        findings   = d.get("findings", [])
        modules    = d.get("results", {})
        compound   = d.get("compound_threats", [])
        dur        = _elapsed(d.get("started_at"), d.get("ended_at"))

        boxes = [
            ("FINDINGS",     str(len(findings)),     GREEN   if not findings else ORANGE),
            ("MODULES RAN",  str(len(modules)),       ACCENT),
            ("CORRELATIONS", str(len(compound)),      "#bc8cff"),
            ("DURATION",     dur,                     TEXT_DIM),
        ]
        for label, val, color in boxes:
            tag_name = f"box_{label}"
            txt.tag_configure(tag_name, foreground=color,
                              font=("Consolas", 12, "bold"))
            txt.insert("end", f"  {val:<8}", tag_name)
            txt.insert("end", f" {label}   ", "dim")
        txt.insert("end", "\n\n")

        # ── Severity breakdown bar chart ─────────────────────────────────────
        if findings:
            txt.insert("end", "  SEVERITY BREAKDOWN\n", "h2")
            counts: dict[str, int] = {}
            for f in findings:
                s = f.get("severity", "INFO")
                counts[s] = counts.get(s, 0) + 1
            max_n = max(counts.values(), default=1)
            for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
                n = counts.get(sev, 0)
                if not n:
                    continue
                bar_len = max(1, int((n / max_n) * 40))
                bar = "█" * bar_len
                tag = f"sev_{sev}"
                txt.insert("end", f"  {sev:<12}", tag)
                txt.insert("end", f"  {bar:<40}  {n}\n", tag)
            txt.insert("end", "\n")

        # ── Module coverage sparkline ─────────────────────────────────────────
        if modules:
            txt.insert("end", "  MODULE COVERAGE\n", "h2")
            mod_names = list(modules.keys())
            for i in range(0, len(mod_names), 5):
                chunk = mod_names[i:i + 5]
                row = "".join(f"  ✔ {m:<18}" for m in chunk)
                txt.insert("end", row + "\n", "green")
            txt.insert("end", "\n")

        # ── Top findings ──────────────────────────────────────────────────────
        if findings:
            txt.insert("end", "  TOP FINDINGS\n", "h2")
            sorted_f = sorted(findings,
                              key=lambda x: SEV_ORDER.get(x.get("severity", "INFO"), 5))
            for f in sorted_f[:10]:
                sev = f.get("severity", "INFO")
                tag = f"sev_{sev}"
                txt.insert("end", f"  [{sev:<8}]  ", tag)
                txt.insert("end", f"{f.get('title','')[:70]}\n", "val")
                detail = f.get("detail", "")
                if detail:
                    txt.insert("end",
                               f"              {detail[:80]}\n", "dim")
            txt.insert("end", "\n")

        # ── Compound threats ──────────────────────────────────────────────────
        if compound:
            txt.insert("end", "  COMPOUND THREAT CHAINS\n", "h2")
            for t in compound[:5]:
                sev = t.get("severity", "INFO")
                txt.insert("end", f"  ⚠ {t.get('title','')[:70]}\n",
                           f"sev_{sev}")

        txt.config(state="disabled")

    # ── Asset Network Map tab ─────────────────────────────────────────────────

    def _build_map_tab(self) -> None:
        hdr = tk.Frame(self._tab_map, bg=BG2, pady=6, padx=14)
        hdr.pack(fill="x")
        tk.Label(hdr, text="Asset Network Map", bg=BG2, fg=ACCENT,
                 font=("Consolas", 10, "bold")).pack(side="left")
        tk.Label(hdr, text="  click a node for details",
                 bg=BG2, fg=TEXT_DIM, font=("Consolas", 8)).pack(side="left")
        tk.Button(hdr, text="⟳ Refresh", bg=BG2, fg=TEXT_DIM,
                  relief="flat", bd=0, font=("Consolas", 8), cursor="hand2",
                  command=self._render_asset_map).pack(side="right")
        tk.Frame(self._tab_map, bg=BORDER, height=1).pack(fill="x")

        self._map_canvas = tk.Canvas(self._tab_map, bg=BG,
                                      highlightthickness=0)
        map_sb_y = tk.Scrollbar(self._tab_map, orient="vertical",
                                 command=self._map_canvas.yview)
        map_sb_x = tk.Scrollbar(self._tab_map, orient="horizontal",
                                 command=self._map_canvas.xview)
        self._map_canvas.configure(yscrollcommand=map_sb_y.set,
                                    xscrollcommand=map_sb_x.set)
        map_sb_y.pack(side="right", fill="y")
        map_sb_x.pack(side="bottom", fill="x")
        self._map_canvas.pack(fill="both", expand=True)

        self._map_info = tk.StringVar(value="")
        tk.Label(self._tab_map, textvariable=self._map_info,
                 bg=BG2, fg=TEXT_DIM, font=("Consolas", 9),
                 anchor="w").pack(fill="x", padx=10, pady=4)

    def _render_asset_map(self) -> None:
        c = self._map_canvas
        c.delete("all")
        d = self._data
        if not d.get("results"):
            c.create_text(400, 200, text="Run a scan to generate the asset map",
                          fill=TEXT_DIM, font=("Consolas", 11))
            return

        results = d.get("results", {})
        target  = d.get("target", "target")

        # Gather subdomains
        subs: list[str] = []
        for key in ("subdomains", "subs"):
            if key in results:
                v = results[key]
                if isinstance(v, list):
                    subs = [str(s) for s in v[:20]]
                elif isinstance(v, dict):
                    subs = [str(s) for s in v.get("found", [])[:20]]
                break

        # Gather IPs
        ips: list[str] = []
        for key in ("geo", "dns"):
            if key in results:
                v = results[key]
                if isinstance(v, dict):
                    ip = v.get("ip") or v.get("A", [None])[0] if isinstance(
                        v.get("A"), list) else None
                    if ip:
                        ips.append(str(ip))
                break

        # Gather ports
        open_ports: list[str] = []
        if "ports" in results:
            v = results["ports"]
            if isinstance(v, dict):
                open_ports = [str(p) for p in v.get("open", [])[:12]]
            elif isinstance(v, list):
                open_ports = [str(p) for p in v[:12]]

        # Layout
        cx, cy = 500, 300
        node_radius = 28

        def _oval(x, y, r, fill, outline, tag):
            c.create_oval(x - r, y - r, x + r, y + r,
                          fill=fill, outline=outline, width=2, tags=tag)

        def _node(x, y, label, fill, outline, size=10, tag="node"):
            _oval(x, y, node_radius, fill, outline, tag)
            c.create_text(x, y, text=label[:14], fill=TEXT,
                          font=("Consolas", size, "bold"), tags=tag)

        def _line(x1, y1, x2, y2, color=BORDER):
            c.create_line(x1, y1, x2, y2, fill=color, width=1,
                          dash=(4, 3))

        # Central target node
        _node(cx, cy, target, BG3, ORANGE, size=9, tag="root")

        # Subdomains in a circle
        sub_radius = 180
        for i, sub in enumerate(subs):
            angle = (2 * math.pi / max(len(subs), 1)) * i - math.pi / 2
            sx = cx + sub_radius * math.cos(angle)
            sy = cy + sub_radius * math.sin(angle)
            _line(cx, cy, sx, sy, ACCENT + "66")
            _node(sx, sy, sub.replace(f".{target}", "").replace(target, ""),
                  BG2, ACCENT, size=8, tag=f"sub_{i}")

        # IPs below
        for j, ip in enumerate(ips):
            ix = cx - 80 + j * 160
            iy = cy + 260
            _line(cx, cy, ix, iy, GREEN + "66")
            _node(ix, iy, ip, "#0d1e0d", GREEN, size=8, tag=f"ip_{j}")

            # Ports as tiny dots around IP node
            for k, port in enumerate(open_ports[:8]):
                pangle = (2 * math.pi / 8) * k
                px = ix + 52 * math.cos(pangle)
                py = iy + 52 * math.sin(pangle)
                r = 10
                c.create_oval(px - r, py - r, px + r, py + r,
                              fill="#2d1a1a", outline=RED, width=1,
                              tags=f"port_{k}")
                c.create_text(px, py, text=port, fill=RED,
                              font=("Consolas", 6), tags=f"port_{k}")

        # Legend
        legend_items = [
            (ORANGE, "Target domain"),
            (ACCENT,  "Subdomain"),
            (GREEN,   "IP address"),
            (RED,     "Open port"),
        ]
        for li, (color, label) in enumerate(legend_items):
            lx, ly = 20, 20 + li * 22
            c.create_oval(lx, ly, lx + 12, ly + 12,
                          fill=color, outline=color)
            c.create_text(lx + 20, ly + 6, text=label,
                          fill=TEXT_DIM, font=("Consolas", 8), anchor="w")

        # Update scroll region
        c.configure(scrollregion=(0, 0, 1000, 700))

        # Click handlers
        def _on_click(event):
            tags = c.gettags(c.find_closest(event.x, event.y))
            if "root" in tags:
                self._map_info.set(f"  Target: {target}")
            elif any(t.startswith("sub_") for t in tags):
                idx = int([t for t in tags if t.startswith("sub_")][0][4:])
                self._map_info.set(f"  Subdomain: {subs[idx]}")
            elif any(t.startswith("ip_") for t in tags):
                idx = int([t for t in tags if t.startswith("ip_")][0][3:])
                self._map_info.set(f"  IP: {ips[idx]}")
            elif any(t.startswith("port_") for t in tags):
                idx = int([t for t in tags if t.startswith("port_")][0][5:])
                self._map_info.set(f"  Port: {open_ports[idx]}")

        c.bind("<Button-1>", _on_click)

    # ── Scan History tab ──────────────────────────────────────────────────────

    def _build_history_tab(self) -> None:
        bar = tk.Frame(self._tab_history, bg=BG2, pady=6, padx=12)
        bar.pack(fill="x")
        tk.Label(bar, text="Scan History", bg=BG2, fg=ACCENT,
                 font=("Consolas", 10, "bold")).pack(side="left")
        tk.Button(bar, text="Load Selected", bg=GREEN, fg=BG,
                  relief="flat", bd=0, font=("Consolas", 8, "bold"),
                  padx=10, pady=3, cursor="hand2",
                  command=self._history_load_selected).pack(side="right", padx=4)
        tk.Button(bar, text="Delete Selected", bg=BG3, fg=RED,
                  relief="flat", bd=0, font=("Consolas", 8),
                  padx=8, pady=3, cursor="hand2",
                  command=self._history_delete_selected).pack(side="right", padx=4)
        tk.Button(bar, text="Clear All", bg=BG3, fg=TEXT_DIM,
                  relief="flat", bd=0, font=("Consolas", 8),
                  padx=8, pady=3, cursor="hand2",
                  command=self._history_clear_all).pack(side="right", padx=4)
        tk.Frame(self._tab_history, bg=BORDER, height=1).pack(fill="x")

        cols = ("id", "target", "scanned_at", "modules",
                "findings", "risk", "duration")
        self._hist_tree = ttk.Treeview(
            self._tab_history, columns=cols, show="headings",
            style="Treeview",
        )
        widths = {"id": 40, "target": 180, "scanned_at": 160,
                  "modules": 70, "findings": 70, "risk": 90, "duration": 80}
        heads  = {"id": "#", "target": "Target", "scanned_at": "Scanned At",
                  "modules": "Modules", "findings": "Findings",
                  "risk": "Risk", "duration": "Duration"}
        for col in cols:
            self._hist_tree.heading(col, text=heads[col])
            self._hist_tree.column(col, width=widths[col], minwidth=40,
                                    anchor="center" if col != "target" else "w")

        vsb = ttk.Scrollbar(self._tab_history, orient="vertical",
                             command=self._hist_tree.yview)
        self._hist_tree.configure(yscrollcommand=vsb.set)
        self._hist_tree.pack(side="left", fill="both", expand=True)
        vsb.pack(side="right", fill="y")

        # Colour rows by risk
        for sev, fg in SEV_FG.items():
            self._hist_tree.tag_configure(sev.lower(), foreground=fg)
        self._hist_tree.tag_configure("clear", foreground=GREEN)

        self._hist_tree.bind("<Double-1>", lambda e: self._history_load_selected())
        self._refresh_history_tab()

    def _refresh_history_tab(self) -> None:
        if not hasattr(self, "_hist_tree"):
            return
        for row in self._hist_tree.get_children():
            self._hist_tree.delete(row)
        for row in _db_all():
            rid, target, scanned_at, dur, modules, findings, risk = row
            dur_s = (f"{int(dur // 60)}m {int(dur % 60)}s"
                     if dur and dur >= 60
                     else f"{dur:.1f}s" if dur else "—")
            tag = (risk or "INFO").lower()
            self._hist_tree.insert("", "end", iid=str(rid),
                                    values=(rid, target, scanned_at[:19],
                                            modules, findings, risk, dur_s),
                                    tags=(tag,))

    def _history_load_selected(self) -> None:
        sel = self._hist_tree.selection()
        if not sel:
            return
        rid = int(sel[0])
        data = _db_load(rid)
        if data:
            self._data = data
            t = data.get("target", "unknown")
            self._target_var.set(t)
            self.title(f"HARVESTX v2 — {t}")
            self._status_var.set(f"Loaded from history: {t}")
            self._render_all()
            self._nb.select(self._tab_dashboard)

    def _history_delete_selected(self) -> None:
        sel = self._hist_tree.selection()
        if not sel:
            return
        if messagebox.askyesno("Delete", f"Delete {len(sel)} scan(s)?"):
            for iid in sel:
                _db_delete(int(iid))
            self._refresh_history_tab()
            self._update_tab_badges()

    def _history_clear_all(self) -> None:
        if messagebox.askyesno("Clear All",
                                "Delete ALL scan history permanently?"):
            _db_delete_all()
            self._refresh_history_tab()
            self._update_tab_badges()

    # ── Scan Templates ────────────────────────────────────────────────────────

    def _refresh_templates_ui(self) -> None:
        for w in self._template_frame.winfo_children():
            w.destroy()
        if not self._templates:
            tk.Label(self._template_frame, text="  No templates saved",
                     bg=BG2, fg=BORDER, font=("Consolas", 7)).pack(anchor="w")
            return
        for name, keys in self._templates.items():
            row = tk.Frame(self._template_frame, bg=BG2)
            row.pack(fill="x", pady=1)
            tk.Button(
                row, text=name[:22], bg=BG3, fg=ACCENT,
                activebackground=ACCENT, activeforeground=BG,
                relief="flat", bd=0, font=("Consolas", 8),
                padx=6, pady=2, cursor="hand2",
                command=lambda n=name: self._apply_template(n),
            ).pack(side="left", fill="x", expand=True)
            tk.Button(
                row, text="✕", bg=BG3, fg=BORDER,
                activebackground=BG3, activeforeground=RED,
                relief="flat", bd=0, font=("Consolas", 7),
                cursor="hand2",
                command=lambda n=name: self._delete_template(n),
            ).pack(side="right", padx=2)

    def _save_template_dialog(self) -> None:
        selected = [k for k, v in self._checkboxes.items() if v.get()]
        if not selected:
            messagebox.showwarning("No Modules",
                                   "Check at least one module to save as template.")
            return
        name = simpledialog.askstring("Save Template",
                                       "Template name:", parent=self)
        if not name:
            return
        self._templates[name.strip()] = selected
        _save_templates_file(self._templates)
        self._refresh_templates_ui()
        self._log(_ts(), "ok", f"Template saved: {name}")

    def _apply_template(self, name: str) -> None:
        keys = self._templates.get(name, [])
        self._deselect_all()
        for k in keys:
            if k in self._checkboxes:
                self._checkboxes[k].set(True)
        self._log(_ts(), "ok", f"Template loaded: {name} ({len(keys)} modules)")

    def _delete_template(self, name: str) -> None:
        self._templates.pop(name, None)
        _save_templates_file(self._templates)
        self._refresh_templates_ui()

    def _manage_templates(self) -> None:
        """Open a simple management dialog listing all templates."""
        dlg = tk.Toplevel(self)
        dlg.title("Manage Templates")
        dlg.configure(bg=BG)
        dlg.geometry("380x300")
        dlg.resizable(False, False)
        tk.Label(dlg, text="Saved Templates", bg=BG, fg=ACCENT,
                 font=("Consolas", 11, "bold"), pady=10).pack()
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x")
        lf = tk.Frame(dlg, bg=BG)
        lf.pack(fill="both", expand=True, padx=10, pady=6)
        for name, keys in self._templates.items():
            row = tk.Frame(lf, bg=BG2, pady=4, padx=8)
            row.pack(fill="x", pady=2)
            tk.Label(row, text=name, bg=BG2, fg=TEXT,
                     font=("Consolas", 9, "bold")).pack(side="left")
            tk.Label(row, text=f" {len(keys)} modules", bg=BG2, fg=TEXT_DIM,
                     font=("Consolas", 8)).pack(side="left")
            tk.Button(row, text="Load", bg=BG3, fg=ACCENT,
                      relief="flat", bd=0, font=("Consolas", 8),
                      cursor="hand2",
                      command=lambda n=name: (self._apply_template(n),
                                              dlg.destroy())
                      ).pack(side="right", padx=4)
            tk.Button(row, text="✕", bg=BG3, fg=RED,
                      relief="flat", bd=0, font=("Consolas", 8),
                      cursor="hand2",
                      command=lambda n=name: (self._delete_template(n),
                                              dlg.destroy())
                      ).pack(side="right")
        tk.Button(dlg, text="Close", bg=BG2, fg=TEXT_DIM,
                  relief="flat", bd=0, font=("Consolas", 9),
                  pady=6, cursor="hand2", command=dlg.destroy).pack(pady=8)

    # ── Bulk Scan dialog ──────────────────────────────────────────────────────

    def _show_bulk_scan_dialog(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title("Bulk Scan")
        dlg.configure(bg=BG)
        dlg.geometry("520x460")
        dlg.resizable(True, True)

        tk.Label(dlg, text="Bulk Scan", bg=BG, fg=ORANGE,
                 font=("Consolas", 13, "bold"), pady=10).pack()
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x")

        tk.Label(dlg, text="  Enter one target domain per line:",
                 bg=BG, fg=TEXT_DIM, font=("Consolas", 9),
                 anchor="w").pack(fill="x", padx=12, pady=(8, 2))

        ta_frame = tk.Frame(dlg, bg=BG2, padx=2, pady=2)
        ta_frame.pack(fill="both", expand=True, padx=12)
        ta_sb = tk.Scrollbar(ta_frame)
        ta_sb.pack(side="right", fill="y")
        ta = tk.Text(ta_frame, bg=BG, fg=TEXT, insertbackground=ACCENT,
                     relief="flat", bd=0, font=("Consolas", 10),
                     yscrollcommand=ta_sb.set,
                     highlightthickness=1, highlightbackground=BORDER)
        ta.pack(fill="both", expand=True)
        ta_sb.config(command=ta.yview)

        # Load from file button
        def _load_file():
            path = filedialog.askopenfilename(
                parent=dlg,
                filetypes=[("Text files", "*.txt"), ("All files", "*.*")])
            if path:
                text = Path(path).read_text(encoding="utf-8", errors="ignore")
                ta.delete("1.0", "end")
                ta.insert("end", text)

        opts = tk.Frame(dlg, bg=BG, pady=6)
        opts.pack(fill="x", padx=12)
        tk.Button(opts, text="📂 Load from file", bg=BG2, fg=TEXT_DIM,
                  relief="flat", bd=0, font=("Segoe UI", 9), padx=8, pady=3,
                  cursor="hand2", command=_load_file).pack(side="left")

        # Module mode
        mode_var = tk.StringVar(value="current")
        tk.Label(opts, text="  Modules:", bg=BG, fg=TEXT_DIM,
                 font=("Consolas", 8)).pack(side="left", padx=(12, 4))
        for val, lbl in (("current", "Current selection"),
                          ("quick",   "⚡ Quick Scan"),
                          ("full",    "All modules")):
            tk.Radiobutton(opts, text=lbl, variable=mode_var, value=val,
                           bg=BG, fg=TEXT_DIM, selectcolor=BG3,
                           activebackground=BG, relief="flat",
                           font=("Consolas", 8)).pack(side="left", padx=4)

        # Progress label
        prog_var = tk.StringVar(value="")
        tk.Label(dlg, textvariable=prog_var, bg=BG, fg=ACCENT,
                 font=("Consolas", 9)).pack()

        def _run():
            raw = ta.get("1.0", "end").strip()
            targets = [t.strip() for t in raw.splitlines() if t.strip()]
            if not targets:
                messagebox.showwarning("No Targets",
                                       "Enter at least one target.", parent=dlg)
                return
            mode = mode_var.get()
            if mode == "quick":
                keys = list(PROFILE_MODULES["quick_scan"])
            elif mode == "full":
                keys = [k for _, _, items in MODULES
                        for k, _ in items
                        if k not in PROFILE_MODULES]
            else:
                keys = [k for k, v in self._checkboxes.items() if v.get()]
            if not keys:
                messagebox.showwarning("No Modules",
                                       "Select at least one module.", parent=dlg)
                return
            run_btn.config(state="disabled")
            dlg.protocol("WM_DELETE_WINDOW", lambda: None)

            def _bulk():
                from harvestx.utils import clean_domain, ensure_url
                from harvestx.reporter import ScanSession
                from harvestx.config import CONFIG
                for idx, tgt in enumerate(targets, 1):
                    if self._bulk_stop.is_set():
                        break
                    domain = clean_domain(tgt)
                    url    = ensure_url(domain)
                    prog_var.set(f"Scanning {idx}/{len(targets)}: {domain}")
                    sess = ScanSession(domain)
                    try:
                        runners = _build_runners(domain, url)
                    except Exception:
                        continue
                    for k in keys:
                        if k in runners:
                            try:
                                _, fn = runners[k]
                                data = fn()
                                sess.add(runners[k][0], data)
                                _auto_flag(sess, k, data)
                            except Exception:
                                pass
                    sess.finish()
                    from harvestx.reporter import _json_safe
                    compound = sess.correlate()
                    d = {
                        "target": domain,
                        "started_at": sess.started_at.isoformat(),
                        "ended_at": sess.ended_at.isoformat()
                        if sess.ended_at else None,
                        "findings": [{"severity": f.severity, "title": f.title,
                                       "detail": f.detail, "module": f.module}
                                      for f in sess.findings],
                        "compound_threats": [{"severity": f.severity,
                                               "title": f.title,
                                               "detail": f.detail}
                                              for f in compound],
                        "results": _json_safe(sess.results),
                    }
                    sevs = [f.get("severity","INFO") for f in d["findings"]]
                    risk = ("CRITICAL" if "CRITICAL" in sevs
                            else "HIGH" if "HIGH" in sevs
                            else "MEDIUM" if "MEDIUM" in sevs
                            else "LOW" if "LOW" in sevs
                            else "CLEAR")
                    elapsed = (sess.ended_at - sess.started_at).total_seconds() \
                        if sess.ended_at else 0
                    _db_insert(domain, sess.started_at.isoformat(), elapsed,
                               len(sess.results), len(sess.findings), risk, d)
                    try:
                        from harvestx.config import CONFIG
                        out_dir = Path(CONFIG.output_dir or ".")
                        out_dir.mkdir(parents=True, exist_ok=True)
                        ts_s = datetime.now().strftime("%Y%m%d_%H%M%S")
                        slug = re.sub(r"[^\w]", "_", domain)
                        (out_dir / f"harvestx_{slug}_{ts_s}.json").write_text(
                            json.dumps(d, indent=2, default=str),
                            encoding="utf-8")
                    except Exception:
                        pass
                self.after(0, lambda: prog_var.set(
                    f"Done — {len(targets)} targets scanned"))
                self.after(0, self._refresh_history_tab)
                self.after(0, self._update_tab_badges)

            self._bulk_stop.clear()
            threading.Thread(target=_bulk, daemon=True).start()

        btn_row = tk.Frame(dlg, bg=BG, pady=8)
        btn_row.pack()
        run_btn = tk.Button(
            btn_row, text="▶  Run Bulk Scan",
            bg=GREEN, fg=BG, activebackground="#2ea043",
            activeforeground=BG, relief="flat", bd=0,
            font=("Consolas", 9, "bold"), padx=14, pady=5,
            cursor="hand2", command=_run)
        run_btn.pack(side="left", padx=6)
        tk.Button(
            btn_row, text="■  Stop",
            bg=BG3, fg=TEXT_DIM, activebackground=RED, activeforeground=BG,
            relief="flat", bd=0, font=("Consolas", 9), padx=10, pady=5,
            cursor="hand2",
            command=lambda: self._bulk_stop.set()).pack(side="left", padx=4)
        tk.Button(
            btn_row, text="Close",
            bg=BG2, fg=TEXT_DIM, relief="flat", bd=0,
            font=("Consolas", 9), padx=10, pady=5, cursor="hand2",
            command=dlg.destroy).pack(side="left", padx=4)

    # ── Scan Settings dialog ──────────────────────────────────────────────────

    def _show_scan_settings(self) -> None:
        dlg = tk.Toplevel(self)
        dlg.title("Scan Settings")
        dlg.configure(bg=BG)
        dlg.geometry("400x320")
        dlg.resizable(False, False)

        tk.Label(dlg, text="⚙  Scan Settings", bg=BG, fg=ORANGE,
                 font=("Consolas", 12, "bold"), pady=10).pack()
        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x")

        form = tk.Frame(dlg, bg=BG, padx=20, pady=12)
        form.pack(fill="both", expand=True)

        sliders: dict[str, tk.IntVar] = {}

        settings_defs = [
            ("threads", "Threads", 1, 100,
             self._scan_settings.get("threads", 40),
             "Concurrent threads for parallel modules"),
            ("timeout", "Timeout (s)", 1, 30,
             self._scan_settings.get("timeout", 4),
             "Socket timeout per connection attempt"),
            ("depth",   "Crawl Depth", 1, 5,
             self._scan_settings.get("depth", 1),
             "Page-harvest crawl depth"),
        ]

        for key, label, lo, hi, default, hint in settings_defs:
            var = tk.IntVar(value=default)
            sliders[key] = var

            row = tk.Frame(form, bg=BG, pady=6)
            row.pack(fill="x")
            tk.Label(row, text=f"{label}:", bg=BG, fg=TEXT_DIM,
                     font=("Consolas", 9), width=14, anchor="w").pack(side="left")
            val_lbl = tk.Label(row, textvariable=var, bg=BG, fg=ACCENT,
                               font=("Consolas", 10, "bold"), width=4)
            val_lbl.pack(side="right")
            tk.Scale(row, from_=lo, to=hi, variable=var,
                     orient="horizontal", bg=BG, fg=TEXT_DIM,
                     troughcolor=BG3, activebackground=ORANGE,
                     highlightthickness=0, bd=0, showvalue=False,
                     length=220).pack(side="left", fill="x", expand=True)
            tk.Label(form, text=f"  {hint}", bg=BG, fg=BORDER,
                     font=("Consolas", 7)).pack(anchor="w")

        tk.Frame(dlg, bg=BORDER, height=1).pack(fill="x")

        def _apply():
            for k, v in sliders.items():
                self._scan_settings[k] = v.get()
            from harvestx.config import CONFIG
            CONFIG.threads = self._scan_settings["threads"]
            CONFIG.timeout = self._scan_settings["timeout"]
            CONFIG.depth   = self._scan_settings["depth"]
            self._log(_ts(), "ok",
                      f"Settings applied — threads:{CONFIG.threads} "
                      f"timeout:{CONFIG.timeout}s depth:{CONFIG.depth}")
            dlg.destroy()

        btn_row = tk.Frame(dlg, bg=BG, pady=10)
        btn_row.pack()
        tk.Button(btn_row, text="✔  Apply",
                  bg=GREEN, fg=BG, relief="flat", bd=0,
                  font=("Consolas", 9, "bold"), padx=14, pady=4,
                  cursor="hand2", command=_apply).pack(side="left", padx=6)
        tk.Button(btn_row, text="Cancel",
                  bg=BG2, fg=TEXT_DIM, relief="flat", bd=0,
                  font=("Consolas", 9), padx=10, pady=4,
                  cursor="hand2", command=dlg.destroy).pack(side="left")

    # ── CRITICAL alert banner ─────────────────────────────────────────────────

    def _show_critical_alert(self, title: str) -> None:
        """Slide-in red banner + system bell on any CRITICAL finding."""
        self.bell()
        # Deduplicate — don't show if same title already visible
        for w in self.winfo_children():
            if isinstance(w, tk.Frame) and getattr(w, "_alert_title", None) == title:
                return

        banner = tk.Frame(self, bg=SEV_FG["CRITICAL"], pady=5, padx=14)
        banner._alert_title = title  # type: ignore[attr-defined]
        banner.place(relx=0, rely=0, relwidth=1, y=0)

        tk.Label(banner,
                 text=f"⚠  CRITICAL  —  {title[:90]}",
                 bg=SEV_FG["CRITICAL"], fg="white",
                 font=("Consolas", 9, "bold")).pack(side="left")
        tk.Button(banner, text="✕  Dismiss",
                  bg=SEV_FG["CRITICAL"], fg="white",
                  activebackground="#cc2222", activeforeground="white",
                  relief="flat", bd=0, font=("Consolas", 8),
                  cursor="hand2",
                  command=banner.destroy).pack(side="right")

        # Auto-dismiss after 8 seconds
        self.after(8000, lambda: banner.destroy()
                   if banner.winfo_exists() else None)

# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────

def launch(report_path: str | None = None) -> None:
    """Open the GUI.  Pre-loads a JSON report if given.

    Args:
        report_path: Optional path to a .json report from ScanSession.export_json().
    """
    app = HarvestXGui(report_path=report_path)
    app.mainloop()


if __name__ == "__main__":
    _path = sys.argv[1] if len(sys.argv) > 1 else None
    launch(_path)
