"""
config.py — Runtime configuration, API keys, and user defaults.

Config file: ~/.harvestx/config.yml  (created automatically on first run)
Environment overrides (take priority over config file):
    HARVESTX_SHODAN_KEY     — Shodan API key
    HARVESTX_VT_KEY         — VirusTotal API key
    HARVESTX_ABUSEIPDB_KEY  — AbuseIPDB API key
    HARVESTX_HUNTER_KEY     — Hunter.io API key  (free: 25 searches/month)
    HARVESTX_OTX_KEY        — AlienVault OTX API key (free account)
    HARVESTX_GITHUB_TOKEN   — GitHub personal access token (increases rate limits)
    HARVESTX_GREYNOISE_KEY  — GreyNoise community API key (free)
    HARVESTX_URLSCAN_KEY    — URLScan.io API key (free)
    HARVESTX_CENSYS_ID      — Censys API ID
    HARVESTX_CENSYS_SECRET  — Censys API secret
    HARVESTX_THREADS        — default thread count
    HARVESTX_TIMEOUT        — default socket timeout (seconds)
    HARVESTX_OUTPUT_DIR     — default directory for saved reports
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from pathlib import Path

CONFIG_DIR = Path.home() / ".harvestx"
CONFIG_FILE = CONFIG_DIR / "config.yml"

_DEFAULT_CONFIG_YAML = """\
# HARVESTX Configuration
# Edit this file to set API keys and defaults.

# ── Network defaults ──────────────────────────────────────────────────────────
threads: 40           # default concurrent threads for parallel modules
timeout: 4            # socket timeout in seconds
depth:   1            # default crawl depth for page harvest

# ── Core API Keys ─────────────────────────────────────────────────────────────
# Get a free Shodan key at: https://account.shodan.io/
shodan_key: ""

# Get a free VirusTotal key at: https://www.virustotal.com/gui/join-us
virustotal_key: ""

# Get a free AbuseIPDB key at: https://www.abuseipdb.com/api
abuseipdb_key: ""

# ── OSINT API Keys (all have free tiers) ──────────────────────────────────────
# Hunter.io — email discovery (25 free searches/month)
# Get key at: https://hunter.io/api-keys
hunter_key: ""

# AlienVault OTX — threat intelligence (free account)
# Get key at: https://otx.alienvault.com/api
otx_key: ""

# GitHub personal access token — increases search rate limits (free)
# Create at: https://github.com/settings/tokens (no scopes needed for public search)
github_token: ""

# GreyNoise community API — IP classification (free)
# Get key at: https://www.greynoise.io/viz/signup
greynoise_key: ""

# URLScan.io — historical scan data (free)
# Get key at: https://urlscan.io/user/signup
urlscan_key: ""

# Censys — internet-wide scan data (free tier: 250 queries/month)
# Get credentials at: https://search.censys.io/account/api
censys_id: ""
censys_secret: ""

# ── Output ────────────────────────────────────────────────────────────────────
output_dir: "."       # directory for reports and saved results
report_format: "json" # default report format: json | markdown | html

# ── User-Agent ────────────────────────────────────────────────────────────────
user_agent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
"""


@dataclass
class HarvestXConfig:
    # Network
    threads: int = 40
    timeout: int = 4
    depth: int = 1
    user_agent: str = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )

    # Core API keys
    shodan_key: str = ""
    virustotal_key: str = ""
    abuseipdb_key: str = ""

    # OSINT API keys
    hunter_key: str = ""
    otx_key: str = ""
    github_token: str = ""
    greynoise_key: str = ""
    urlscan_key: str = ""
    censys_id: str = ""
    censys_secret: str = ""

    # Output
    output_dir: str = "."
    report_format: str = "json"

    @property
    def has_shodan(self) -> bool:
        return bool(self.shodan_key)

    @property
    def has_virustotal(self) -> bool:
        return bool(self.virustotal_key)

    @property
    def has_abuseipdb(self) -> bool:
        return bool(self.abuseipdb_key)

    @property
    def has_hunter(self) -> bool:
        return bool(self.hunter_key)

    @property
    def has_otx(self) -> bool:
        return bool(self.otx_key)

    @property
    def has_github(self) -> bool:
        return bool(self.github_token)

    @property
    def has_greynoise(self) -> bool:
        return bool(self.greynoise_key)

    @property
    def has_urlscan(self) -> bool:
        return bool(self.urlscan_key)

    @property
    def has_censys(self) -> bool:
        return bool(self.censys_id and self.censys_secret)


def _create_default_config() -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    if not CONFIG_FILE.exists():
        CONFIG_FILE.write_text(_DEFAULT_CONFIG_YAML, encoding="utf-8")


def load_config() -> HarvestXConfig:
    _create_default_config()
    cfg = HarvestXConfig()

    try:
        import yaml
        with open(CONFIG_FILE, encoding="utf-8") as fh:
            data = yaml.safe_load(fh) or {}

        cfg.threads = int(data.get("threads", cfg.threads))
        cfg.timeout = int(data.get("timeout", cfg.timeout))
        cfg.depth = int(data.get("depth", cfg.depth))
        cfg.user_agent = str(data.get("user_agent", cfg.user_agent))
        cfg.shodan_key = str(data.get("shodan_key", cfg.shodan_key))
        cfg.virustotal_key = str(data.get("virustotal_key", cfg.virustotal_key))
        cfg.abuseipdb_key = str(data.get("abuseipdb_key", cfg.abuseipdb_key))
        cfg.hunter_key = str(data.get("hunter_key", cfg.hunter_key))
        cfg.otx_key = str(data.get("otx_key", cfg.otx_key))
        cfg.github_token = str(data.get("github_token", cfg.github_token))
        cfg.greynoise_key = str(data.get("greynoise_key", cfg.greynoise_key))
        cfg.urlscan_key = str(data.get("urlscan_key", cfg.urlscan_key))
        cfg.censys_id = str(data.get("censys_id", cfg.censys_id))
        cfg.censys_secret = str(data.get("censys_secret", cfg.censys_secret))
        cfg.output_dir = str(data.get("output_dir", cfg.output_dir))
        cfg.report_format = str(data.get("report_format", cfg.report_format))

    except ImportError:
        pass
    except Exception:
        pass

    # Environment variable overrides — always take priority
    _env = {
        "HARVESTX_SHODAN_KEY": "shodan_key",
        "HARVESTX_VT_KEY": "virustotal_key",
        "HARVESTX_ABUSEIPDB_KEY": "abuseipdb_key",
        "HARVESTX_HUNTER_KEY": "hunter_key",
        "HARVESTX_OTX_KEY": "otx_key",
        "HARVESTX_GITHUB_TOKEN": "github_token",
        "HARVESTX_GREYNOISE_KEY": "greynoise_key",
        "HARVESTX_URLSCAN_KEY": "urlscan_key",
        "HARVESTX_CENSYS_ID": "censys_id",
        "HARVESTX_CENSYS_SECRET": "censys_secret",
        "HARVESTX_OUTPUT_DIR": "output_dir",
    }
    for env_var, attr in _env.items():
        if os.environ.get(env_var):
            setattr(cfg, attr, os.environ[env_var])

    if os.environ.get("HARVESTX_THREADS"):
        cfg.threads = int(os.environ["HARVESTX_THREADS"])
    if os.environ.get("HARVESTX_TIMEOUT"):
        cfg.timeout = int(os.environ["HARVESTX_TIMEOUT"])

    return cfg


CONFIG = load_config()


def show_config() -> None:
    from harvestx.utils import console, heading, ok, warn, Table, box

    heading("Current Configuration")

    t = Table(box=box.ROUNDED, show_header=False, padding=(0, 2), border_style="blue")
    t.add_column("Setting", style="bold blue", width=22)
    t.add_column("Value", style="white")
    t.add_column("Source", style="dim", width=12)

    def _mask(key: str) -> str:
        return f"{'*' * (len(key) - 4)}{key[-4:]}" if len(key) > 4 else "****" if key else "[dim](not set)[/dim]"

    def _status(has: bool, label: str = "") -> str:
        return f"[green]✔ {label or 'configured'}[/green]" if has else "[dim]not set[/dim]"

    defaults = HarvestXConfig()

    t.add_row("Threads", str(CONFIG.threads), "env" if os.environ.get("HARVESTX_THREADS") else "default")
    t.add_row("Timeout (s)", str(CONFIG.timeout), "env" if os.environ.get("HARVESTX_TIMEOUT") else "default")
    t.add_row("Crawl depth", str(CONFIG.depth), "default")
    t.add_row("Output dir", CONFIG.output_dir, "default")
    t.add_row("Report format", CONFIG.report_format, "default")
    t.add_row("Config file", str(CONFIG_FILE), "")
    console.print(t)

    # API keys table
    t2 = Table(box=box.ROUNDED, show_header=True, header_style="bold white",
               padding=(0, 2), border_style="cyan", title="[bold cyan]API Keys[/bold cyan]")
    t2.add_column("Service", style="bold blue", width=22)
    t2.add_column("Status", width=20)
    t2.add_column("Notes", style="dim")

    api_rows = [
        ("Shodan", CONFIG.has_shodan, "Full search, CVE data"),
        ("VirusTotal", CONFIG.has_virustotal, "Domain/URL reputation"),
        ("AbuseIPDB", CONFIG.has_abuseipdb, "IP abuse score"),
        ("Hunter.io", CONFIG.has_hunter, "Email discovery (25/mo free)"),
        ("AlienVault OTX", CONFIG.has_otx, "Threat intelligence (free)"),
        ("GitHub Token", CONFIG.has_github, "Higher search rate limits"),
        ("GreyNoise", CONFIG.has_greynoise, "IP classification (free)"),
        ("URLScan.io", CONFIG.has_urlscan, "Historical scans (free)"),
        ("Censys", CONFIG.has_censys, "Internet scan data (250/mo free)"),
    ]

    for name, has, notes in api_rows:
        t2.add_row(name, _status(has), notes)

    console.print(t2)

    missing = [name for name, has, _ in api_rows if not has]
    if missing:
        warn(f"Configure keys in [bold]{CONFIG_FILE}[/bold] to unlock full capability")
