"""
utils.py — Shared utilities: console singleton, optional-dep guards, helpers.

HOW TO EDIT THIS FILE
─────────────────────
• Optional dependencies: add a new try/except block at the top if you
  need a new library. Append its pip name to MISSING if import fails.
• Display helpers (heading / ok / warn / err / info): change the icon or
  colour by editing the console.print() call inside each function.
• Network helpers: add new HTTP/DNS utilities here so modules.py stays clean.
• The `console` singleton must be imported by every module that does output —
  never create a second Console() instance or Rich formatting will break.
"""

from __future__ import annotations

import re
import socket
import sys
from urllib.parse import urlparse

# ─────────────────────────────────────────────────────────────────────────────
# Optional dependency guards
#
# Each library is tried individually so the tool can give a useful error
# message listing every missing package at once instead of crashing on the
# first missing import.
#
# MISSING  — list of pip package names that failed to import
# HAS_*    — boolean flags consumed by modules that have optional behaviour
# ─────────────────────────────────────────────────────────────────────────────

MISSING: list[str] = []

try:
    import requests
    from requests.exceptions import RequestException
except ImportError:
    MISSING.append("requests")
    requests = None  # type: ignore
    RequestException = Exception  # type: ignore

try:
    from bs4 import BeautifulSoup, Comment
    # Comment is a bs4 type used with isinstance() to detect HTML comments.
    # It is NOT the string "<!--"; BeautifulSoup returns Comment objects, not raw strings.
except ImportError:
    MISSING.append("beautifulsoup4")
    BeautifulSoup = None  # type: ignore
    Comment = None  # type: ignore

try:
    import dns.resolver

    HAS_DNSPYTHON = True
except ImportError:
    HAS_DNSPYTHON = False  # DNS functions fall back to socket.gethostbyname

try:
    import whois as python_whois

    HAS_WHOIS = True
except ImportError:
    HAS_WHOIS = False  # WHOIS module shows a warning and skips

try:
    # Rich imports — all grouped here so modules only need to import from utils
    from rich.console import Console
    from rich.rule import Rule
    from rich.table import Table
    from rich.panel import Panel
    from rich.columns import Columns
    from rich.progress import (
        Progress, SpinnerColumn, TextColumn, BarColumn, TimeElapsedColumn,
    )
    from rich.prompt import Prompt, Confirm
    from rich.text import Text
    from rich.align import Align
    from rich import box
except ImportError:
    MISSING.append("rich")

# If anything is missing, print instructions and exit immediately.
# This prevents confusing AttributeError/NameError tracebacks later.
if MISSING:
    print(f"[!] Missing dependencies: {', '.join(MISSING)}")
    print(f"    pip install {' '.join(MISSING)}")
    sys.exit(1)

# ─────────────────────────────────────────────────────────────────────────────
# Console singleton
#
# Import this object into every module that produces terminal output.
# Using a single Console() instance ensures Rich's live-display and progress
# bars don't interfere with each other.
# ─────────────────────────────────────────────────────────────────────────────

console = Console()


# ─────────────────────────────────────────────────────────────────────────────
# Display helpers
#
# Thin wrappers around console.print() for consistent prefixes and colours.
# To change the icon or colour for a level, edit the f-string below.
#
#   heading(text)  — section divider rule (use at the start of each module)
#   ok(msg)        — success / found item   (green ✔)
#   warn(msg)      — caution / soft miss    (yellow ⚠)
#   err(msg)       — error / hard failure   (red ✘)
#   info(msg)      — neutral information    (blue ℹ)
# ─────────────────────────────────────────────────────────────────────────────

def heading(text: str, color: str = "cyan") -> None:
    """Print a full-width rule with a centred title.

    Args:
        text:  Title text shown in the centre of the rule.
        color: Rich colour name applied to the rule line and title.
    """
    console.print()
    console.print(Rule(
        title=f"[bold {color}]  {text}  [/bold {color}]",
        style=color,
        characters="─",
    ))


def ok(msg: str) -> None:
    """Print a green success indicator."""
    console.print(f"  [bold green]✔[/bold green]  {msg}")


def warn(msg: str) -> None:
    """Print a yellow caution indicator."""
    console.print(f"  [bold yellow]⚠[/bold yellow]  {msg}")


def err(msg: str) -> None:
    """Print a red error indicator."""
    console.print(f"  [bold red]✘[/bold red]  {msg}")


def info(msg: str) -> None:
    """Print a blue informational message."""
    console.print(f"  [bold blue]ℹ[/bold blue]  {msg}")


# ─────────────────────────────────────────────────────────────────────────────
# Network helpers
# ─────────────────────────────────────────────────────────────────────────────

def resolve_ip(target: str) -> str | None:
    """Resolve a hostname to its IPv4 address.

    Args:
        target: Hostname or bare IP string.

    Returns:
        Dotted-decimal IPv4 string, or None if resolution fails.
    """
    try:
        return socket.gethostbyname(target)
    except socket.gaierror:
        return None


def clean_domain(url_or_domain: str) -> str:
    """Strip scheme, path, port, and query string — return only the hostname.

    Examples:
        "https://example.com/path"  →  "example.com"
        "example.com"               →  "example.com"

    Args:
        url_or_domain: Raw user input that may or may not include a scheme.

    Returns:
        Bare hostname string.
    """
    s = url_or_domain.strip()
    if "://" not in s:
        # urlparse needs a scheme to correctly extract the hostname
        s = "http://" + s
    hostname = urlparse(s).hostname
    return hostname or url_or_domain.strip()


def ensure_url(target: str) -> str:
    """Prepend https:// if no scheme is present.

    Args:
        target: Domain or URL string.

    Returns:
        Full URL string starting with a scheme.
    """
    if "://" not in target:
        return "https://" + target
    return target


def make_session(retries: int = 3) -> "requests.Session":
    """Create a requests Session with a realistic browser User-Agent and retry logic.

    The session automatically retries failed requests up to `retries` times
    with exponential backoff for transient errors (5xx, 429, connection drops).
    Retries are only applied to idempotent methods (GET, HEAD, OPTIONS).

    Args:
        retries: Maximum number of retry attempts per request.

    Returns:
        Configured requests.Session with retry adapter mounted.
    """
    from urllib3.util.retry import Retry
    from requests.adapters import HTTPAdapter

    retry_strategy = Retry(
        total=retries,
        backoff_factor=0.5,  # waits: 0s, 0.5s, 1s, …
        status_forcelist=[429, 500, 502, 503, 504],
        allowed_methods=["GET", "HEAD", "OPTIONS"],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry_strategy)

    s = requests.Session()
    s.headers["User-Agent"] = (
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36"
    )
    # Mount the retry adapter for both http:// and https:// URLs
    s.mount("https://", adapter)
    s.mount("http://", adapter)
    return s


# ─────────────────────────────────────────────────────────────────────────────
# Data helpers
# ─────────────────────────────────────────────────────────────────────────────

def safe_join(value: object) -> str:
    """Safely convert a WHOIS field to a display string.

    WHOIS fields may be a list, a single string, or contain None items.
    This function handles all cases without crashing.

    Args:
        value: Raw value from a python-whois result attribute.

    Returns:
        Comma-separated string, or "" if the value is None/empty.
    """
    if isinstance(value, list):
        return ", ".join(str(v) for v in value if v is not None)
    return str(value) if value is not None else ""


def is_valid_phone(candidate: str) -> bool:
    """Filter out non-phone numbers that match the phone regex.

    The PHONE_RE pattern is intentionally broad and catches IP addresses,
    version strings (1.2.3.4), and other numeric noise. This function
    applies secondary rules to reject false positives.

    Args:
        candidate: Raw string that matched PHONE_RE.

    Returns:
        True if the candidate is likely a real phone number.
    """
    s = candidate.strip()
    digits = re.sub(r"\D", "", s)

    # Must be 7–15 digits (E.164 max is 15; local numbers are 7+)
    if len(digits) < 7 or len(digits) > 15:
        return False

    # Reject IPv4 addresses
    if re.match(r"^\d{1,3}(?:\.\d{1,3}){3}$", s):
        return False

    # Reject dates: YYYY-MM-DD or MM/DD/YYYY patterns
    if re.match(r"^\d{4}-\d{2}-\d{2}$", s) or re.match(r"^\d{2}/\d{2}/\d{4}$", s):
        return False

    # Reject pure numeric strings longer than 12 digits with no formatting
    # (tracking IDs, Facebook app IDs, timestamps, etc.)
    if re.match(r"^\d{13,}$", s):
        return False

    # Must contain at least one separator OR start with +/( to look like a phone
    has_formatting = bool(re.search(r"[\-\.\(\)\s]", s)) or s.startswith("+")
    if not has_formatting and len(digits) > 10:
        return False

    # Reject sequences of all the same digit (e.g. 0000000, 1111111)
    if len(set(digits)) == 1:
        return False

    # Reject version strings like 1.2.3, 10.0.0.1
    if re.match(r"^\d+\.\d+\.\d+", s):
        return False

    return True
