"""
modules.py — All recon, enumeration, and harvest functions.

HOW TO ADD A NEW MODULE
────────────────────────
1. Write a function here following the pattern:
       def run_mymodule(target: str, ...) -> dict | list:
           heading("My Module Name")
           ...
           return results

2. Import it in cli.py:
       from harvestx.modules import ..., run_mymodule

3. Add a menu entry in cli.py → MENU_SECTIONS

4. Add a dispatch branch in cli.py → interactive_mode()

5. (Optional) Add a CLI subcommand in cli.py → build_parser()

DEPENDENCY TREE
───────────────
constants.py  ←  modules.py  ←  cli.py
utils.py      ←  modules.py
"""

from __future__ import annotations

import concurrent.futures  # parallel port scanning / subdomain checks
import socket
import ssl  # stdlib TLS — no extra package needed
from datetime import datetime
from typing import TYPE_CHECKING
from urllib.parse import urljoin, urlparse

# ── Local imports ─────────────────────────────────────────────────────────────
from harvestx.constants import (
    COMMON_PATHS, COMMON_PORTS, COMMON_SUBDOMAINS, DORK_TEMPLATES,
    EMAIL_RE, ENDPOINT_RE, PHONE_RE, RECORD_TYPES, SECRET_RE,
    SECURITY_HEADERS, STATUS_COLORS, TECH_SIGNATURES,
    AWS_KEY_RE, JWT_RE, DKIM_SELECTORS,
)
from harvestx.utils import (
    Align, BarColumn, BeautifulSoup, Comment, Confirm, Console, HAS_DNSPYTHON,
    HAS_WHOIS, Panel, Progress, Prompt, RequestException, SpinnerColumn,
    Table, Text, TimeElapsedColumn, TextColumn, box,
    clean_domain, console, ensure_url, err, heading, info, is_valid_phone,
    make_session, ok, requests, resolve_ip, safe_join, warn,
)

# Only import dnspython / python-whois when available (guarded by HAS_* flags)
if HAS_DNSPYTHON:
    import dns.resolver
    import dns.exception

if HAS_WHOIS:
    import whois as python_whois


# ═════════════════════════════════════════════════════════════════════════════
# RECON MODULES
# Basic reconnaissance — passive or semi-passive data gathering.
# ═════════════════════════════════════════════════════════════════════════════

# ── WHOIS Lookup ──────────────────────────────────────────────────────────────
# Queries the WHOIS database for domain registration details.
# Requires python-whois (HAS_WHOIS flag). Falls back gracefully if missing.

def run_whois(domain: str) -> dict:
    """Query the WHOIS database and display registration details.

    Args:
        domain: Bare domain name (e.g. "example.com").

    Returns:
        Dict of field → value pairs that were successfully retrieved.
    """
    heading("WHOIS Lookup")
    results: dict = {}

    if not HAS_WHOIS:
        warn("python-whois not installed  (pip install python-whois)")
        return results

    try:
        w = python_whois.whois(domain)

        # Map human-readable labels to python-whois attribute names
        fields = {
            "Registrar": w.registrar,
            "Created": w.creation_date,
            "Expires": w.expiration_date,
            "Updated": w.updated_date,
            "Name Servers": w.name_servers,
            "Emails": w.emails,
            "Org": w.org,
            "Country": w.country,
            "Status": w.status,
        }

        t = Table(box=box.ROUNDED, show_header=False, padding=(0, 2),
                  border_style="blue")
        t.add_column("Field", style="bold blue", width=16)
        t.add_column("Value", style="white")

        for k, v in fields.items():
            if v:
                # safe_join handles lists, None items, and plain strings
                val = safe_join(v)
                if val:
                    t.add_row(k, val[:120])  # cap long strings at 120 chars
                    results[k] = val

        console.print(t)

    except Exception as e:
        err(f"WHOIS failed: {e}")

    return results


# ── DNS Enumeration ───────────────────────────────────────────────────────────
# Queries all record types in RECORD_TYPES against the target domain.
# Uses dnspython when available; falls back to socket.gethostbyname for A records.

def run_dns(domain: str) -> dict:
    """Enumerate DNS records for a domain across all standard record types.

    Args:
        domain: Bare domain name.

    Returns:
        Dict of record_type → list[record_value].
    """
    heading("DNS Enumeration")
    results: dict = {}

    if not HAS_DNSPYTHON:
        warn("dnspython not installed  (pip install dnspython)")
        ip = resolve_ip(domain)
        if ip:
            ok(f"A  {domain} → {ip}")
            results["A"] = [ip]
        return results

    # Configure a resolver with conservative timeouts
    resolver = dns.resolver.Resolver()
    resolver.timeout = 3  # seconds per individual query
    resolver.lifetime = 6  # total seconds before giving up on a type

    t = Table(box=box.ROUNDED, show_header=True, header_style="bold magenta",
              border_style="magenta")
    t.add_column("Type", width=8, style="bold yellow")
    t.add_column("Record", style="white")

    for rtype in RECORD_TYPES:
        try:
            for rdata in resolver.resolve(domain, rtype):
                val = rdata.to_text()
                t.add_row(rtype, val)
                results.setdefault(rtype, []).append(val)
        except (
                dns.resolver.NoAnswer,  # record type exists but no data
                dns.resolver.NXDOMAIN,  # domain doesn't exist
                dns.resolver.NoNameservers,  # all nameservers failed
                dns.exception.Timeout,  # query timed out
        ):
            pass  # silently skip — not every type will exist
        except Exception:
            pass

    if results:
        console.print(t)
        total = sum(len(v) for v in results.values())
        info(f"{total} records found across {len(results)} types")
    else:
        warn("No DNS records found.")

    return results


# ── SSL / TLS Certificate ─────────────────────────────────────────────────────
# Uses Python's stdlib ssl module — no extra packages needed.
# Connects on port 443 and inspects the peer certificate.

def run_ssl_info(domain: str) -> dict:
    """Fetch and display SSL/TLS certificate details for a domain.

    Extracts: subject, issuer, validity window, cipher suite, protocol version,
    and Subject Alternative Names (SANs).

    Args:
        domain: Hostname (scheme and path are stripped if present).

    Returns:
        Dict of field → value strings.
    """
    heading("SSL / TLS Certificate")
    results: dict = {}

    # Strip scheme/path if the caller passed a full URL
    host = urlparse(ensure_url(domain)).hostname or domain

    try:
        ctx = ssl.create_default_context()

        # Open a raw TCP connection then wrap it in TLS
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cert = ssock.getpeercert()  # parsed certificate dict
                cipher = ssock.cipher()  # (name, protocol, key_bits)
                proto = ssock.version()  # e.g. "TLSv1.3"

        # cert["subject"] is a tuple of tuples: (("commonName", "..."),)
        subject = dict(x[0] for x in cert.get("subject", []))
        issuer = dict(x[0] for x in cert.get("issuer", []))
        not_after = cert.get("notAfter", "")

        # Calculate days remaining and choose a colour
        expiry_str = "Unknown"
        days_left = None
        if not_after:
            expiry = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z")
            days_left = (expiry - datetime.now()).days
            color = "green" if days_left > 30 else "red"
            expiry_str = f"{not_after}  ([{color}]{days_left} days left[/{color}])"

        # SANs list — filter for DNS names only (ignore IP SANs)
        sans = [v for t, v in cert.get("subjectAltName", []) if t == "DNS"]

        t = Table(box=box.ROUNDED, show_header=False, padding=(0, 2), border_style="green")
        t.add_column("Field", style="bold green", width=18)
        t.add_column("Value", style="white")

        rows = [
            ("Common Name", subject.get("commonName", "N/A")),
            ("Organization", subject.get("organizationName", "N/A")),
            ("Issuer CA", issuer.get("organizationName", "N/A")),
            ("Issuer CN", issuer.get("commonName", "N/A")),
            ("Valid From", cert.get("notBefore", "")),
            ("Expires", expiry_str),
            ("Protocol", proto or "N/A"),
            ("Cipher Suite", f"{cipher[0]} ({cipher[2]} bits)" if cipher else "N/A"),
            ("SANs", ", ".join(sans[:10]) or "None"),
        ]
        for k, v in rows:
            t.add_row(k, v)
            # Store clean value (strip Rich markup) so report output is readable
            import re as _re
            results[k] = _re.sub(r"\[/?[a-zA-Z0-9_ :#,]+\]", "", str(v))
        if days_left is not None:
            results["Days Until Expiry"] = days_left
            if days_left <= 14:
                results["_cert_expiry_warning"] = True

        console.print(t)
        if len(sans) > 10:
            info(f"… and {len(sans) - 10} more SANs")

    except ssl.SSLCertVerificationError as e:
        warn(f"SSL verification failed (may be self-signed): {e}")
    except ConnectionRefusedError:
        err(f"Port 443 is closed on {host}")
    except Exception as e:
        err(f"SSL check failed: {e}")

    return results


# ── IP Geolocation ────────────────────────────────────────────────────────────
# Uses the free ip-api.com JSON API (no key required).
# The ?fields= bitmask selects exactly the fields we want.

def run_ip_geo(target: str) -> dict:
    """Geolocate an IP address and show ISP, ASN, proxy flags, and location.

    Args:
        target: Hostname or IP address.

    Returns:
        Dict of label → value strings for non-empty fields.
    """
    heading("IP Geolocation")

    ip = resolve_ip(target)
    if not ip:
        err(f"Cannot resolve: {target}")
        return {}
    ok(f"Resolved to: [bold cyan]{ip}[/bold cyan]")

    results: dict = {}
    try:
        # 66846719 is a bitmask selecting: status, country, region, city, zip,
        # lat, lon, timezone, isp, org, as, asname, reverse, mobile, proxy, hosting, query
        data = requests.get(
            f"http://ip-api.com/json/{ip}?fields=66846719", timeout=8
        ).json()

        if data.get("status") != "success":
            warn(f"Geolocation failed: {data.get('message', 'Unknown error')}")
            return {}

        fields = [
            ("IP Address", data.get("query", "")),
            ("Country", f"{data.get('country', '')} ({data.get('countryCode', '')})"),
            ("Region", data.get("regionName", "")),
            ("City", data.get("city", "")),
            ("ZIP", data.get("zip", "")),
            ("Coordinates", f"{data.get('lat', '')}°, {data.get('lon', '')}°"),
            ("Timezone", data.get("timezone", "")),
            ("ISP", data.get("isp", "")),
            ("Organization", data.get("org", "")),
            ("AS Number", data.get("as", "")),
            ("ASN", data.get("asname", "")),
            ("Reverse DNS", data.get("reverse", "")),
            ("Mobile", str(data.get("mobile", False))),
            ("Proxy/VPN", str(data.get("proxy", False))),
            ("Hosting", str(data.get("hosting", False))),
        ]

        t = Table(box=box.ROUNDED, show_header=False, padding=(0, 2),
                  border_style="magenta")
        t.add_column("Field", style="bold magenta", width=16)
        t.add_column("Value", style="white")

        for k, v in fields:
            # Skip empty strings and "False" flags to keep output clean
            if v and v not in ("False", ""):
                t.add_row(k, str(v))
                results[k] = str(v)

        console.print(t)

        # Surface important flags as warnings
        if data.get("proxy"):
            warn("This IP is flagged as a proxy / VPN / Tor exit node")
        if data.get("hosting"):
            warn("This IP belongs to a hosting / datacenter provider")

    except Exception as e:
        err(f"Geolocation failed: {e}")

    # ── AbuseIPDB (if key configured) ─────────────────────────────────────────
    try:
        from harvestx.config import CONFIG
        if CONFIG.has_abuseipdb and ip:
            heading("AbuseIPDB Reputation", "red")
            abuse_r = requests.get(
                f"https://api.abuseipdb.com/api/v2/check",
                params={"ipAddress": ip, "maxAgeInDays": 90},
                headers={"Key": CONFIG.abuseipdb_key, "Accept": "application/json"},
                timeout=8,
            )
            if abuse_r.status_code == 200:
                ad = abuse_r.json().get("data", {})
                score = ad.get("abuseConfidenceScore", 0)
                total_reports = ad.get("totalReports", 0)
                country = ad.get("countryCode", "")
                isp = ad.get("isp", "")
                color = "bold red" if score > 50 else "yellow" if score > 10 else "green"
                ok(f"Abuse score: [{color}]{score}%[/{color}]  ·  "
                   f"Reports: {total_reports}  ·  {country} / {isp}")
                results["abuse_score"] = score
                results["abuse_reports"] = total_reports
                if score > 25:
                    err(f"High abuse score ({score}%) — treat this IP with caution")
    except Exception:
        pass

    # ── Tor exit node check ───────────────────────────────────────────────────
    try:
        if ip:
            tor_r = requests.get(
                f"https://check.torproject.org/torbulkexitlist",
                timeout=8,
            )
            if tor_r.status_code == 200 and ip in tor_r.text:
                err("This IP is a [bold red]Tor exit node[/bold red]")
                results["tor_exit"] = True
    except Exception:
        pass

    return results


# ── Certificate Transparency Log Search ───────────────────────────────────────
# Queries crt.sh (a public CT log aggregator) via its JSON API.
# No API key needed. Returns subdomain names extracted from cert records.

def run_ct_logs(domain: str) -> list[str]:
    """Discover subdomains from crt.sh certificate transparency logs.

    CT logs record every TLS certificate ever issued. Because certificates
    often cover subdomains (e.g. *.api.example.com), this can reveal
    infrastructure not found by DNS brute-force.

    Args:
        domain: Bare domain (e.g. "example.com").

    Returns:
        Sorted list of unique subdomain strings found in CT logs.
    """
    heading("Certificate Transparency Log Search")
    session = make_session()
    discovered: set[str] = set()

    cert_meta: list[dict] = []

    # ── Source 1: crt.sh ─────────────────────────────────────────────────────
    try:
        info(f"crt.sh: querying *.{domain} …")
        r = session.get(
            f"https://crt.sh/?q=%.{domain}&output=json",
            timeout=20,
        )
        if r.status_code == 200:
            for entry in r.json():
                for name in entry.get("name_value", "").split("\n"):
                    name = name.strip().lstrip("*.")
                    if name.endswith(f".{domain}") or name == domain:
                        discovered.add(name.lower())
                cert_meta.append({
                    "ca": entry.get("issuer_name", ""),
                    "logged": entry.get("entry_timestamp", ""),
                    "names": entry.get("name_value", "").replace("\n", ", ")[:80],
                })
            ok(f"crt.sh → [bold cyan]{len(discovered)}[/bold cyan] names")
    except Exception as e:
        warn(f"crt.sh query failed: {e}")

    # ── Source 2: certspotter ────────────────────────────────────────────────
    try:
        info(f"certspotter: querying {domain} …")
        r = session.get(
            f"https://api.certspotter.com/v1/issuances?domain={domain}"
            f"&include_subdomains=true&expand=dns_names",
            timeout=15,
        )
        if r.status_code == 200:
            before = len(discovered)
            for entry in r.json():
                for n in entry.get("dns_names", []):
                    n = n.strip().lstrip("*.")
                    if n.endswith(f".{domain}") or n == domain:
                        discovered.add(n.lower())
            ok(f"certspotter → [bold cyan]+{len(discovered) - before}[/bold cyan] additional names")
    except Exception:
        pass

    # ── Source 3: Facebook CT API ─────────────────────────────────────────────
    try:
        r = session.get(
            f"https://graph.facebook.com/certificates?query={domain}&fields=domains&limit=500",
            timeout=12,
        )
        if r.status_code == 200:
            before = len(discovered)
            data = r.json()
            for entry in data.get("data", []):
                for n in entry.get("domains", []):
                    n = n.strip().lstrip("*.")
                    if n.endswith(f".{domain}") or n == domain:
                        discovered.add(n.lower())
            if len(discovered) > before:
                ok(f"Facebook CT → [bold cyan]+{len(discovered) - before}[/bold cyan]")
    except Exception:
        pass

    if discovered:
        t = Table(
            box=box.ROUNDED,
            header_style="bold green",
            border_style="green",
            title=f"[bold green]{len(discovered)} names from Certificate Transparency[/bold green]",
        )
        t.add_column("#", style="dim", width=5)
        t.add_column("Subdomain / Domain", style="green")
        for i, name in enumerate(sorted(discovered), 1):
            t.add_row(str(i), name)
        console.print(t)

        # Show recent CA issuances
        if cert_meta:
            heading("Recent Issuances (crt.sh sample)", "blue")
            mt = Table(box=box.ROUNDED, border_style="blue", header_style="bold blue")
            mt.add_column("CA", style="dim", width=30)
            mt.add_column("Logged", style="dim", width=22)
            mt.add_column("Names", style="cyan")
            for entry in cert_meta[:8]:
                mt.add_row(
                    entry["ca"][:30] if entry["ca"] else "",
                    entry["logged"][:19] if entry["logged"] else "",
                    entry["names"],
                )
            console.print(mt)

        ok(f"[bold green]{len(discovered)}[/bold green] unique names from CT logs")
    else:
        warn("No subdomains found in CT logs.")

    return sorted(discovered)


# ── Email Security Audit ──────────────────────────────────────────────────────
# Checks SPF, DMARC, DKIM, and MTA-STS via DNS queries.
# All four are DNS-based standards — no HTTP requests needed.

# Imported from constants — much larger list
_DKIM_SELECTORS = DKIM_SELECTORS


def run_email_security(domain: str) -> dict:
    """Audit email security posture: SPF, DMARC, DKIM, and MTA-STS.

    This helps assess whether the domain can be spoofed for phishing.
    A domain with no SPF/DMARC is trivially spoofable.

    Args:
        domain: Bare domain (e.g. "example.com").

    Returns:
        Dict with keys "SPF", "DMARC", "MTA-STS", "DKIM" where found.
    """
    heading("Email Security Analysis")
    results: dict = {}

    if not HAS_DNSPYTHON:
        warn("dnspython not installed — (pip install dnspython)")
        return results

    resolver = dns.resolver.Resolver()
    resolver.timeout = 3
    resolver.lifetime = 5

    def query_txt(name: str) -> list[str]:
        """Return all TXT record values for a DNS name, or [] on failure."""
        try:
            return [r.to_text().strip('"') for r in resolver.resolve(name, "TXT")]
        except Exception:
            return []

    # ── SPF ───────────────────────────────────────────────────────────────────
    # SPF lives in a TXT record on the root domain.
    # The "-all" / "~all" / "?all" / "+all" suffix controls enforcement.
    heading("SPF Record", "cyan")
    spf_records = [t for t in query_txt(domain) if t.startswith("v=spf1")]
    if spf_records:
        for spf in spf_records:
            ok(spf)
            results["SPF"] = spf
        spf = spf_records[0]
        if "-all" in spf:
            ok("Policy: [bold green]-all[/bold green]  (hard fail — strict)")
        elif "~all" in spf:
            warn("Policy: [yellow]~all[/yellow]  (soft fail — lenient, spoofing possible)")
        elif "?all" in spf:
            warn("Policy: [yellow]?all[/yellow]  (neutral — no enforcement)")
        elif "+all" in spf:
            err("Policy: [bold red]+all[/bold red]  (pass all — completely open!)")
    else:
        err("No SPF record found — domain is spoofable")

    # ── DMARC ─────────────────────────────────────────────────────────────────
    # DMARC lives in a TXT record at _dmarc.<domain>.
    # The p= tag controls what receivers do with failing mail.
    heading("DMARC Record", "cyan")
    dmarc = [t for t in query_txt(f"_dmarc.{domain}") if t.startswith("v=DMARC1")]
    if dmarc:
        ok(dmarc[0])
        results["DMARC"] = dmarc[0]
        for tag in dmarc[0].split(";"):
            tag = tag.strip()
            if tag.startswith("p="):
                policy = tag[2:]
                color = "green" if policy == "reject" else "yellow"
                msg = {
                    "reject": "reject — spoofed mail is blocked",
                    "quarantine": "quarantine — spoofed mail goes to spam",
                    "none": "none — monitoring only, no enforcement",
                }.get(policy, policy)
                (ok if policy == "reject" else warn)(
                    f"Policy: [{color}]{msg}[/{color}]"
                )
    else:
        err("No DMARC record found — phishing emails will not be flagged")

    # ── MTA-STS ───────────────────────────────────────────────────────────────
    # MTA-STS enforces TLS on inbound SMTP connections.
    # Queried at _mta-sts.<domain>.
    mta_sts = query_txt(f"_mta-sts.{domain}")
    if mta_sts:
        ok(f"MTA-STS: {mta_sts[0]}")
        results["MTA-STS"] = mta_sts[0]
    else:
        warn("MTA-STS not configured (SMTP transport security not enforced)")

    # ── DKIM ─────────────────────────────────────────────────────────────────
    # DKIM records live at <selector>._domainkey.<domain>.
    # We probe a list of common selector names because there is no standard way
    # to discover what selectors a domain uses without sending a signed email.
    heading("DKIM Selectors", "cyan")
    found_dkim: list[tuple[str, str]] = []
    for sel in _DKIM_SELECTORS:
        recs = query_txt(f"{sel}._domainkey.{domain}")
        for rec in recs:
            if "v=DKIM1" in rec or "p=" in rec:
                found_dkim.append((sel, rec[:120]))
                break  # one match per selector is enough

    if found_dkim:
        t = Table(box=box.ROUNDED, border_style="green", header_style="bold green")
        t.add_column("Selector", style="bold green", width=14)
        t.add_column("Record", style="dim")
        for sel, rec in found_dkim:
            t.add_row(sel, rec)
        console.print(t)
        results["DKIM"] = {s: r for s, r in found_dkim}
        ok(f"{len(found_dkim)} DKIM selectors found")
    else:
        warn(f"No DKIM selectors found (probed {len(_DKIM_SELECTORS)} common selectors)")

    # ── BIMI ─────────────────────────────────────────────────────────────────
    # Brand Indicators for Message Identification — brand logo in email clients
    bimi = query_txt(f"default._bimi.{domain}")
    if bimi:
        bimi_record = [r for r in bimi if "v=BIMI1" in r]
        if bimi_record:
            ok(f"BIMI: {bimi_record[0][:100]}")
            results["BIMI"] = bimi_record[0]
        else:
            info(f"BIMI TXT found but not valid: {bimi[0][:80]}")
    else:
        info("BIMI not configured (optional — brand logo in email clients)")

    # ── Summary scoring ────────────────────────────────────────────────────────
    score = sum([
        bool(results.get("SPF")),
        "reject" in results.get("DMARC", ""),
        bool(results.get("DKIM")),
        bool(results.get("MTA-STS")),
    ])
    colors = {4: "bold green", 3: "green", 2: "yellow", 1: "red", 0: "bold red"}
    color = colors.get(score, "white")
    console.print()
    info(f"Email security score: [{color}]{score}/4[/{color}]  "
         f"(SPF {'✔' if results.get('SPF') else '✘'}  "
         f"DMARC {'✔' if results.get('DMARC') else '✘'}  "
         f"DKIM {'✔' if results.get('DKIM') else '✘'}  "
         f"MTA-STS {'✔' if results.get('MTA-STS') else '✘'})")

    return results


# ── Reverse IP Lookup ─────────────────────────────────────────────────────────
# Uses the HackerTarget.com free API (no key needed, rate-limited to ~10/day).
# Returns other domains hosted on the same IP — useful for finding shared hosting.

def run_reverse_ip(target: str) -> list[str]:
    """Find other domains sharing the same server IP.

    Uses the HackerTarget free reverse-IP API. Results indicate shared hosting
    or virtual hosting, which may expose related targets.

    Args:
        target: Hostname or IP address.

    Returns:
        List of domain names found on the same IP.
    """
    heading("Reverse IP Lookup")

    ip = resolve_ip(target)
    if not ip:
        err(f"Cannot resolve: {target}")
        return []
    ok(f"Target IP: [bold cyan]{ip}[/bold cyan]")

    domains: list[str] = []
    try:
        r = make_session().get(
            f"https://api.hackertarget.com/reverseiplookup/?q={ip}",
            timeout=15,
        )
        lines = [ln.strip() for ln in r.text.strip().splitlines() if ln.strip()]

        # The API returns "error ..." or "API count exceeded" on failure
        if not lines or "error" in lines[0].lower() or "API count" in lines[0]:
            warn(f"API response: {lines[0] if lines else 'empty'}")
            return []

        domains = [ln for ln in lines if "." in ln]

        t = Table(
            box=box.ROUNDED,
            header_style="bold yellow",
            border_style="yellow",
            title=f"[bold yellow]{len(domains)} domains on {ip}[/bold yellow]",
        )
        t.add_column("#", style="dim", width=5)
        t.add_column("Domain", style="yellow")
        for i, d in enumerate(domains, 1):
            t.add_row(str(i), d)

        console.print(t)
        ok(f"[bold]{len(domains)}[/bold] co-hosted domains found")

    except Exception as e:
        err(f"Reverse IP lookup failed: {e}")

    return domains


# ── WAF / CDN / Server Detection ──────────────────────────────────────────────
# Matches HTTP response headers and cookies against known WAF fingerprints.
# No special requests — a normal GET is sufficient to trigger most signatures.

# Each WAF entry maps to dicts of "headers", "cookies", and "server" patterns.
# A match on any one evidence item flags that product as detected.
# To add a new WAF/CDN:
#   1. Add an entry to _WAF_SIGNATURES below
#   2. Populate "headers", "cookies", and/or "server" lists
_WAF_SIGNATURES: dict[str, dict] = {
    "Cloudflare": {
        "headers": ["cf-ray", "cf-cache-status", "cf-worker", "cf-connecting-ip"],
        "cookies": ["__cfduid", "__cf_bm", "cf_clearance"],
        "server": ["cloudflare"],
    },
    "Sucuri": {
        "headers": ["x-sucuri-id", "x-sucuri-cache"],
        "server": ["sucuri"],
    },
    "Incapsula / Imperva": {
        "headers": ["x-iinfo", "x-cdn"],
        "cookies": ["incap_ses_", "visid_incap_", "nlbi_"],
        "server": ["incapsula", "imperva"],
    },
    "Akamai": {
        "headers": ["x-akamai-transformed", "akamai-origin-hop",
                    "x-check-cacheable", "x-akamai-request-id"],
        "server": ["akamai"],
    },
    "AWS WAF / CloudFront": {
        "headers": ["x-amzn-requestid", "x-amz-cf-id", "x-amzn-trace-id"],
        "server": ["awselb", "amazons3", "cloudfront"],
    },
    "Fastly": {
        "headers": ["x-served-by", "x-cache-hits", "x-fastly-request-id",
                    "fastly-restarts"],
        "server": ["varnish", "fastly"],
    },
    "F5 BIG-IP": {
        "headers": ["x-wa-info", "x-f5-request-id"],
        "cookies": ["bigipserver", "f5_cspm"],
    },
    "Barracuda": {
        "cookies": ["barra_counter_session", "BNI__BARRACUDA_LB_COOKIE"],
    },
    "DDoS-Guard": {
        "headers": ["x-ddg-cacheability"],
        "server": ["ddos-guard"],
    },
    "Nginx": {
        "server": ["nginx"],
    },
    "Apache": {
        "server": ["apache"],
    },
    "Microsoft IIS": {
        "server": ["microsoft-iis", "iis"],
    },
}


def run_waf_detect(target: str) -> dict:
    """Identify WAF, CDN, and server technology from HTTP response fingerprints.

    Compares response headers, Server header, and cookie names against
    _WAF_SIGNATURES. A single matching evidence item is enough to flag a product.

    Args:
        target: Full URL or domain.

    Returns:
        Dict of product_name → list[evidence_strings].
    """
    heading("WAF & Infrastructure Detection")
    url = ensure_url(target)
    session = make_session()
    detected: dict[str, list[str]] = {}

    try:
        r = session.get(url, timeout=10, allow_redirects=True)

        # Normalise headers and cookies to lowercase for case-insensitive matching
        headers = {k.lower(): v.lower() for k, v in r.headers.items()}
        cookies = {c.name.lower() for c in r.cookies}
        server = headers.get("server", "")

        for name, sigs in _WAF_SIGNATURES.items():
            evidence: list[str] = []

            for h in sigs.get("headers", []):
                if h in headers:
                    evidence.append(f"Header: {h}")

            for s in sigs.get("server", []):
                if s in server:
                    evidence.append(f"Server: {r.headers.get('Server', '')}")

            # Cookie prefixes — some WAFs use dynamic suffix (e.g. incap_ses_123)
            for c in sigs.get("cookies", []):
                for cookie in cookies:
                    if cookie.startswith(c):
                        evidence.append(f"Cookie: {cookie}")

            if evidence:
                detected[name] = evidence

        if detected:
            t = Table(
                box=box.ROUNDED,
                header_style="bold red",
                border_style="red",
                title="[bold red]Detected WAF / CDN / Infrastructure[/bold red]",
            )
            t.add_column("Product", style="bold red", width=22)
            t.add_column("Evidence", style="yellow")
            for product, evidence in detected.items():
                # Merge all evidence rows under the same product name
                for i, ev in enumerate(evidence):
                    t.add_row(product if i == 0 else "", ev)
            console.print(t)
            ok(f"{len(detected)} product(s) fingerprinted")
        else:
            info("No known WAF/CDN signatures matched")
            if "server" in headers:
                info(f"Server: [cyan]{r.headers.get('Server')}[/cyan]")

        xpb = r.headers.get("X-Powered-By", "")
        if xpb:
            info(f"X-Powered-By: [cyan]{xpb}[/cyan]")

    except RequestException as e:
        err(f"Request failed: {e}")

    return detected


# ── ASN & IP Range Lookup ─────────────────────────────────────────────────────
# Uses the free bgpview.io API (no key needed).
# Two calls: /ip/<ip> for ASN info, /asn/<num>/prefixes for IP ranges.

def run_asn_lookup(target: str) -> dict:
    """Resolve ASN, announced prefixes, and IP ranges for a target.

    Useful for mapping what IP space an organisation controls, which can
    reveal additional hosts to investigate.

    Args:
        target: Hostname or IP address.

    Returns:
        Dict of label → value strings.
    """
    heading("ASN & IP Range Lookup")

    ip = resolve_ip(target)
    if not ip:
        err(f"Cannot resolve: {target}")
        return {}
    ok(f"Resolved: [bold cyan]{ip}[/bold cyan]")

    results: dict = {}
    try:
        # First call: get ASN/prefix data for this specific IP
        data = make_session().get(
            f"https://api.bgpview.io/ip/{ip}", timeout=12,
        ).json()

        if data.get("status") != "ok":
            warn("bgpview API returned an error.")
            return {}

        payload = data.get("data", {})
        pfx = payload.get("prefixes", [{}])[0] if payload.get("prefixes") else {}
        asns = pfx.get("asns", [{}]) if pfx else []

        rows: list[tuple[str, str]] = [
            ("IP Address", ip),
            ("RIR", payload.get("rir_allocation", {}).get("rir_name", "N/A")),
            ("Prefix", pfx.get("prefix", "N/A")),
            ("Prefix Name", pfx.get("name", "N/A")),
            ("Country", pfx.get("country_code", "N/A")),
        ]
        for asn_info in asns:
            rows.append(("ASN", f"AS{asn_info.get('asn', '?')}"))
            rows.append(("AS Name", asn_info.get("name", "N/A")))
            rows.append(("Description", asn_info.get("description", "N/A")))

        # Second call: list all IPv4 prefixes announced by this ASN
        if asns:
            asn_num = asns[0].get("asn")
            if asn_num:
                try:
                    asn_data = make_session().get(
                        f"https://api.bgpview.io/asn/{asn_num}/prefixes",
                        timeout=10,
                    ).json()
                    ipv4 = asn_data.get("data", {}).get("ipv4_prefixes", [])
                    if ipv4:
                        rows.append(("IPv4 Prefixes", str(len(ipv4))))
                        for p in ipv4[:8]:  # show first 8 to keep output short
                            rows.append(("", p.get("prefix", "")))
                        if len(ipv4) > 8:
                            rows.append(("", f"… and {len(ipv4) - 8} more"))
                except Exception:
                    pass  # prefix list is bonus info — don't fail if it errors

        t = Table(box=box.ROUNDED, show_header=False, padding=(0, 2),
                  border_style="blue")
        t.add_column("Field", style="bold blue", width=18)
        t.add_column("Value", style="white")
        for k, v in rows:
            if v and v != "N/A":
                t.add_row(k, str(v))
                if k:
                    results[k] = str(v)
        console.print(t)

    except Exception as e:
        err(f"ASN lookup failed: {e}")

    return results


# ═════════════════════════════════════════════════════════════════════════════
# ENUMERATION MODULES
# Active discovery — sends traffic to enumerate infrastructure.
# ═════════════════════════════════════════════════════════════════════════════

# ── Subdomain Enumeration ─────────────────────────────────────────────────────
# DNS-based brute-force: prepend each word to the domain, then resolve.
# Uses ThreadPoolExecutor for parallel resolution — much faster than sequential.

def _passive_subdomain_sources(domain: str) -> set[str]:
    """Query multiple passive OSINT sources for subdomains without DNS brute-force.

    Sources (all free, no key required):
        - crt.sh (Certificate Transparency)
        - certspotter.com (CT logs)
        - AlienVault OTX passive DNS
        - HackerTarget
        - BufferOver (RapidDNS)
        - AnubisDB

    Args:
        domain: Bare domain name.

    Returns:
        Set of discovered subdomain strings.
    """
    discovered: set[str] = set()
    session = make_session()

    def _clean(name: str) -> str | None:
        name = name.strip().lstrip("*.").lower()
        if name.endswith(f".{domain}") or name == domain:
            return name
        return None

    # ── crt.sh ───────────────────────────────────────────────────────────────
    try:
        r = session.get(f"https://crt.sh/?q=%.{domain}&output=json", timeout=20)
        if r.status_code == 200:
            for entry in r.json():
                for n in entry.get("name_value", "").split("\n"):
                    c = _clean(n)
                    if c:
                        discovered.add(c)
            info(f"crt.sh → [cyan]{len(discovered)}[/cyan] subdomains")
    except Exception:
        pass

    # ── certspotter ──────────────────────────────────────────────────────────
    try:
        r = session.get(
            f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names",
            timeout=15,
        )
        if r.status_code == 200:
            before = len(discovered)
            for entry in r.json():
                for n in entry.get("dns_names", []):
                    c = _clean(n)
                    if c:
                        discovered.add(c)
            info(f"certspotter → [cyan]+{len(discovered) - before}[/cyan]")
    except Exception:
        pass

    # ── AlienVault OTX passive DNS ────────────────────────────────────────────
    try:
        r = session.get(
            f"https://otx.alienvault.com/api/v1/indicators/domain/{domain}/passive_dns",
            timeout=12,
        )
        if r.status_code == 200:
            before = len(discovered)
            for entry in r.json().get("passive_dns", []):
                c = _clean(entry.get("hostname", ""))
                if c:
                    discovered.add(c)
            info(f"AlienVault OTX → [cyan]+{len(discovered) - before}[/cyan]")
    except Exception:
        pass

    # ── HackerTarget ─────────────────────────────────────────────────────────
    try:
        r = session.get(
            f"https://api.hackertarget.com/hostsearch/?q={domain}",
            timeout=12,
        )
        if r.status_code == 200 and "error" not in r.text.lower()[:30]:
            before = len(discovered)
            for line in r.text.strip().splitlines():
                parts = line.split(",")
                if parts:
                    c = _clean(parts[0])
                    if c:
                        discovered.add(c)
            info(f"HackerTarget → [cyan]+{len(discovered) - before}[/cyan]")
    except Exception:
        pass

    # ── RapidDNS ─────────────────────────────────────────────────────────────
    try:
        r = session.get(
            f"https://rapiddns.io/subdomain/{domain}?full=1#result",
            timeout=12,
        )
        if r.status_code == 200:
            before = len(discovered)
            import re as _re
            for match in _re.findall(r'<td>([\w\-\.]+\.' + _re.escape(domain) + r')</td>', r.text):
                c = _clean(match)
                if c:
                    discovered.add(c)
            info(f"RapidDNS → [cyan]+{len(discovered) - before}[/cyan]")
    except Exception:
        pass

    # ── AnubisDB ─────────────────────────────────────────────────────────────
    try:
        r = session.get(
            f"https://jonlu.ca/anubis/subdomains/{domain}",
            timeout=12,
        )
        if r.status_code == 200:
            before = len(discovered)
            for n in r.json():
                c = _clean(n)
                if c:
                    discovered.add(c)
            info(f"AnubisDB → [cyan]+{len(discovered) - before}[/cyan]")
    except Exception:
        pass

    return discovered


def run_subdomain_enum(domain: str, wordlist: str | None = None,
                       threads: int = 40) -> list[str]:
    """Enumerate subdomains using multi-source passive OSINT then DNS brute-force.

    Phase 1 — Passive (no active scanning):
        crt.sh, certspotter, AlienVault OTX, HackerTarget, RapidDNS, AnubisDB

    Phase 2 — Active DNS brute-force:
        Resolves each entry in the wordlist against the target domain.

    Args:
        domain:   Base domain to enumerate against.
        wordlist: Path to a custom wordlist file. If None, uses COMMON_SUBDOMAINS.
        threads:  Number of concurrent DNS resolver threads.

    Returns:
        Sorted list of discovered FQDN strings.
    """
    heading("Subdomain Enumeration  (Passive + Active)")

    # ── Phase 1: Passive multi-source ────────────────────────────────────────
    heading("Phase 1 — Passive OSINT Sources", "blue")
    passive = _passive_subdomain_sources(domain)
    ok(f"Passive discovery: [bold cyan]{len(passive)}[/bold cyan] unique subdomains")

    # ── Phase 2: DNS brute-force ─────────────────────────────────────────────
    heading("Phase 2 — DNS Brute-Force", "blue")
    subs = COMMON_SUBDOMAINS[:]
    if wordlist:
        try:
            with open(wordlist) as f:
                subs = [ln.strip() for ln in f if ln.strip() and not ln.startswith("#")]
            ok(f"Loaded {len(subs)} words from {wordlist}")
        except FileNotFoundError:
            warn(f"Wordlist not found: {wordlist} — using built-in list ({len(subs)} words)")

    found: list[tuple[str, str]] = []
    # Seed found list with passive results that resolve
    all_fqdns: set[str] = set(passive)

    def check(sub: str) -> tuple[str, str] | None:
        fqdn = f"{sub}.{domain}"
        if fqdn in all_fqdns:
            return None  # already have it from passive phase, just resolve for IP
        ip = resolve_ip(fqdn)
        if ip:
            all_fqdns.add(fqdn)
            return (fqdn, ip)
        return None

    with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TextColumn("[cyan]{task.completed}[/cyan]/[white]{task.total}[/white]"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
    ) as progress:
        task = progress.add_task(f"[yellow]Probing {len(subs)} wordlist entries…", total=len(subs))
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(check, s): s for s in subs}
            for fut in concurrent.futures.as_completed(futures):
                progress.advance(task)
                result = fut.result()
                if result:
                    found.append(result)

    # Resolve passive-found subdomains for IPs
    def resolve_passive(fqdn: str) -> tuple[str, str] | None:
        ip = resolve_ip(fqdn)
        return (fqdn, ip) if ip else (fqdn, "unresolved")

    passive_resolved: list[tuple[str, str]] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        for result in ex.map(resolve_passive, sorted(passive)):
            passive_resolved.append(result)

    # Merge: passive (resolved) + brute-force finds
    all_found: dict[str, str] = {fqdn: ip for fqdn, ip in passive_resolved}
    for fqdn, ip in found:
        all_found[fqdn] = ip

    if all_found:
        t = Table(
            box=box.ROUNDED, header_style="bold green", border_style="green",
            title=f"[bold green]{len(all_found)} subdomains discovered[/bold green]",
        )
        t.add_column("#", style="dim", width=4)
        t.add_column("Subdomain", style="green")
        t.add_column("IP Address", style="cyan")
        t.add_column("Source", style="dim", width=10)
        for i, (fqdn, ip) in enumerate(sorted(all_found.items()), 1):
            source = "passive" if fqdn in passive else "brute"
            t.add_row(str(i), fqdn, ip, source)
        console.print(t)
        ok(f"[bold green]{len(all_found)}[/bold green] total subdomains  "
           f"([cyan]{len(passive)}[/cyan] passive  +  "
           f"[yellow]{len(found)}[/yellow] new from brute-force)")
    else:
        warn("No subdomains discovered.")

    return sorted(all_found.keys())


# ── Port Scan ─────────────────────────────────────────────────────────────────
# TCP connect scan — tries socket.connect_ex() for each port.
# No raw sockets needed, but connect() is slower than SYN scan.

def _grab_banner(ip: str, port: int, timeout: float) -> str:
    """Attempt to read a service banner from an open port.

    Sends an HTTP HEAD request for well-known web ports; raw recv() for others.
    Silently returns "" on any failure.

    Args:
        ip:      Target IPv4 address string.
        port:    TCP port number.
        timeout: Socket timeout in seconds.

    Returns:
        First line of the banner (up to 100 chars), or "".
    """
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if port in (80, 8080, 8000, 8008):
                s.sendall(b"HEAD / HTTP/1.0\r\nHost: " + ip.encode() + b"\r\n\r\n")
            banner = s.recv(512).decode("utf-8", errors="replace").strip()
            return banner.splitlines()[0][:100] if banner else ""
    except Exception:
        return ""


def run_port_scan(target: str, ports: list[int] | None = None,
                  threads: int = 50, timeout: float = 1.0,
                  grab_banners: bool = True) -> dict:
    """TCP connect scan against a list of ports.

    Args:
        target:       Hostname or IP to scan.
        ports:        List of port numbers. Defaults to COMMON_PORTS.
        threads:      Concurrent scanner threads.
        timeout:      Socket connect timeout in seconds (lower = faster but more misses).
        grab_banners: Whether to attempt banner grabbing on open ports.

    Returns:
        Dict of str(port) → {"service": str, "banner": str}.
    """
    heading("Port Scan")

    ip = resolve_ip(target)
    if not ip:
        err(f"Cannot resolve: {target}")
        return {}
    ok(f"Target IP: [bold cyan]{ip}[/bold cyan]")

    ports = ports or COMMON_PORTS
    info(f"Scanning {len(ports)} ports  ·  {threads} threads  ·  timeout {timeout}s")

    open_ports: dict[int, dict] = {}

    def check_port(port: int) -> tuple[int, str] | None:
        """Try to connect to a port. Returns (port, service_name) or None."""
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex((ip, port)) == 0:  # 0 = connection succeeded
                try:
                    service = socket.getservbyport(port)  # /etc/services lookup
                except OSError:
                    service = "unknown"
                return port, service
            return None
        except Exception:
            return None
        finally:
            sock.close()  # always release the socket, even on exception

    with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TextColumn("[cyan]{task.completed}[/cyan]/[white]{task.total}[/white]"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
    ) as progress:
        task = progress.add_task("[yellow]Scanning ports…", total=len(ports))
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(check_port, p): p for p in ports}
            for fut in concurrent.futures.as_completed(futures):
                progress.advance(task)
                result = fut.result()
                if result:
                    port, service = result
                    open_ports[port] = {"service": service, "banner": ""}

    # Banner grabbing runs sequentially after scanning — it's cheap since
    # we only probe ports that are already confirmed open.
    if grab_banners and open_ports:
        info("Grabbing banners…")
        for port in sorted(open_ports):
            banner = _grab_banner(ip, port, timeout=2.0)
            if banner:
                open_ports[port]["banner"] = banner

    if open_ports:
        t = Table(box=box.ROUNDED, header_style="bold yellow", border_style="yellow")
        t.add_column("Port", style="bold yellow", width=8)
        t.add_column("State", width=8)
        t.add_column("Service", style="cyan", width=14)
        t.add_column("Banner", style="dim")
        for port in sorted(open_ports):
            d = open_ports[port]
            t.add_row(str(port), "[bold green]OPEN[/bold green]", d["service"], d["banner"])
        console.print(t)
        ok(f"[bold]{len(open_ports)}[/bold] open ports found")
    else:
        warn("No open ports found in scanned range.")

    return {str(p): v for p, v in open_ports.items()}


# ── HTTP Security Headers ─────────────────────────────────────────────────────
# Fetches response headers and audits them against SECURITY_HEADERS.
# Falls back from HEAD to GET if the server returns 405/501.

def run_http_headers(target: str) -> dict:
    """Fetch HTTP response headers and audit security-critical ones.

    Attempts HEAD first (minimal data transfer), falls back to GET if refused.

    Args:
        target: Full URL or domain.

    Returns:
        Dict of header_name → value for all response headers.
    """
    heading("HTTP Headers & Security Audit")
    url = ensure_url(target)
    results: dict = {}
    session = make_session()

    try:
        # Try HEAD first to avoid downloading the body
        try:
            r = session.head(url, timeout=8, allow_redirects=True)
            if r.status_code in (405, 501) or len(r.headers) < 2:
                raise RequestException("HEAD refused")
        except RequestException:
            # Fall back to streaming GET (close before reading body)
            r = session.get(url, timeout=10, allow_redirects=True, stream=True)
            r.close()

        sc = r.status_code
        sc_color = "green" if sc < 400 else "red"
        ok(f"Status: [{sc_color}]{sc}[/{sc_color}]  ·  Final URL: [cyan]{r.url}[/cyan]")

        # All headers table
        t = Table(box=box.ROUNDED, header_style="bold blue", border_style="blue")
        t.add_column("Header", style="bold blue", width=34)
        t.add_column("Value", style="white")
        for k, v in sorted(r.headers.items()):
            t.add_row(k, v)
            results[k] = v
        console.print(t)

        # Security audit — check presence/absence of each header in SECURITY_HEADERS
        heading("Security Header Audit", "yellow")
        lower = {k.lower(): v for k, v in r.headers.items()}  # normalise for case-insensitive lookup
        audit = Table(box=box.ROUNDED, header_style="bold white", border_style="yellow")
        audit.add_column("Header", style="bold", width=30)
        audit.add_column("Status", width=12)
        audit.add_column("Value", style="dim")
        missing_headers: list[str] = []
        for hdr, name in SECURITY_HEADERS.items():
            val = lower.get(hdr.lower(), "")
            if val:
                audit.add_row(name, "[bold green]✓  Present[/bold green]", val[:60])
            else:
                audit.add_row(name, "[bold red]✗  Missing[/bold red]", "")
                missing_headers.append(hdr)
        console.print(audit)
        results["_missing_headers"] = missing_headers

    except RequestException as e:
        err(f"Request failed: {e}")

    return results


# ── Technology Fingerprinting ─────────────────────────────────────────────────
# Matches response headers, HTML/JS body, and cookies against TECH_SIGNATURES.

def run_tech_fingerprint(target: str) -> dict:
    """Detect CMS, frameworks, CDNs, and libraries from page fingerprints.

    Args:
        target: Full URL or domain.

    Returns:
        Dict of category → list[detected_tech].
    """
    heading("Technology Fingerprinting")
    import re as _re

    url = ensure_url(target)
    detected: dict[str, list[str]] = {}
    session = make_session()

    try:
        r = session.get(url, timeout=10, allow_redirects=True)
        body = r.text

        # Header-based detection — each header maps to a lambda that extracts
        # the display value from the header's value string
        for hdr, fn in TECH_SIGNATURES["headers"].items():
            val = r.headers.get(hdr, "")
            if val:
                detected.setdefault("Headers", []).append(f"{hdr}: {fn(val)}")

        # HTML/JS body detection — regex patterns against the full page source
        for tech, patterns in TECH_SIGNATURES["html"].items():
            for pat in patterns:
                if _re.search(pat, body, _re.IGNORECASE):
                    detected.setdefault("HTML/JS", []).append(tech)
                    break  # one matching pattern is enough to flag the tech

        # Cookie-based detection — check for known session cookie names
        for cookie in r.cookies:
            n = cookie.name.lower()
            if "wordpress" in n:
                detected.setdefault("Cookies", []).append("WordPress")
            elif "laravel" in n:
                detected.setdefault("Cookies", []).append("Laravel")
            elif "phpsessid" in n:
                detected.setdefault("Cookies", []).append("PHP")
            elif "jsessionid" in n:
                detected.setdefault("Cookies", []).append("Java/Tomcat")
            elif "rack.session" in n:
                detected.setdefault("Cookies", []).append("Ruby/Rack")

        # Deduplicate within each category
        for cat in detected:
            detected[cat] = list(dict.fromkeys(detected[cat]))

        if detected:
            t = Table(box=box.ROUNDED, header_style="bold cyan", border_style="cyan")
            t.add_column("Category", style="bold cyan", width=14)
            t.add_column("Detected", style="white")
            for cat, techs in detected.items():
                for i, tech in enumerate(techs):
                    t.add_row(cat if i == 0 else "", tech)
            console.print(t)
        else:
            warn("No technology signatures detected.")

    except RequestException as e:
        err(f"Request failed: {e}")

    return detected


# ── Directory Brute-force ─────────────────────────────────────────────────────
# Concurrent HTTP GET for each path in COMMON_PATHS.
# Flags anything that isn't a hard 404/400/410.

def run_dir_bruteforce(target: str, threads: int = 20,
                       extra_paths: list[str] | None = None) -> dict:
    """Discover hidden paths and files by brute-forcing common URL patterns.

    Args:
        target:      Base URL (scheme required).
        threads:     Concurrent HTTP request threads.
        extra_paths: Additional paths to check beyond COMMON_PATHS.

    Returns:
        Dict with key "found" → list of result dicts (path, url, status, size).
    """
    heading("Directory & File Brute-force")

    base_url = ensure_url(target)
    paths = COMMON_PATHS + (extra_paths or [])
    found: list[dict] = []
    session = make_session()

    def check_path(path: str) -> dict | None:
        """GET a single path; return result dict if status is interesting."""
        url = base_url.rstrip("/") + path
        try:
            r = session.get(url, timeout=6, allow_redirects=False)
            if r.status_code not in (404, 400, 410):
                return {"path": path, "url": url,
                        "status": r.status_code, "size": len(r.content)}
        except RequestException:
            pass
        return None

    with Progress(
            SpinnerColumn(),
            TextColumn("[progress.description]{task.description}"),
            BarColumn(bar_width=30),
            TextColumn("[cyan]{task.completed}[/cyan]/[white]{task.total}[/white]"),
            TimeElapsedColumn(),
            console=console,
            transient=True,
    ) as progress:
        task = progress.add_task(f"[yellow]Checking {len(paths)} paths…", total=len(paths))
        with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
            futures = {ex.submit(check_path, p): p for p in paths}
            for fut in concurrent.futures.as_completed(futures):
                progress.advance(task)
                result = fut.result()
                if result:
                    found.append(result)

    if found:
        t = Table(box=box.ROUNDED, header_style="bold green", border_style="green")
        t.add_column("Status", width=8)
        t.add_column("Size", width=9, style="dim")
        t.add_column("Path", style="white")
        # Sort by status code so 200s appear before 301s / 403s
        for item in sorted(found, key=lambda x: x["status"]):
            color = STATUS_COLORS.get(item["status"], "white")
            t.add_row(
                f"[{color}]{item['status']}[/{color}]",
                f"{item['size']:,}b",
                item["path"],
            )
        console.print(t)
        ok(f"[bold]{len(found)}[/bold] interesting paths found")
    else:
        warn("No interesting paths found.")

    return {"found": found}


# ═════════════════════════════════════════════════════════════════════════════
# HARVEST MODULES
# Extract intelligence from page content and source code.
# ═════════════════════════════════════════════════════════════════════════════

# ── JavaScript Analysis ───────────────────────────────────────────────────────
# Fetches same-origin JS files linked from the target page.
# Scans each file for API endpoints and credential patterns.

def run_js_analysis(target: str) -> dict:
    """Find API endpoints and potential secrets in JavaScript files.

    Only analyses JS files hosted on the same domain (skips CDN scripts).
    Looks for endpoint paths using ENDPOINT_RE and credential patterns
    using SECRET_RE.

    Args:
        target: Full URL or domain.

    Returns:
        Dict with keys "js_files", "endpoints", "secrets".
    """
    heading("JavaScript File Analysis")
    url = ensure_url(target)
    session = make_session()
    results: dict = {"endpoints": [], "secrets": [], "js_files": []}

    def _scan_js_body(body: str, source_name: str) -> None:
        """Scan a JS body string for endpoints, secrets, AWS keys, JWTs."""
        results["endpoints"].extend(ENDPOINT_RE.findall(body))

        # Pattern-based secrets
        for m in SECRET_RE.finditer(body):
            results["secrets"].append({
                "type": m.group(1),
                "value": m.group(2),
                "file": source_name,
            })

        # AWS access keys (AKIA...)
        for m in AWS_KEY_RE.finditer(body):
            results["secrets"].append({
                "type": "AWS Access Key",
                "value": m.group(1),
                "file": source_name,
            })

        # JWT tokens
        for m in JWT_RE.finditer(body):
            token = m.group(0)
            if len(token) > 40:  # filter out short false positives
                results["secrets"].append({
                    "type": "JWT Token",
                    "value": token[:60] + "…",
                    "file": source_name,
                })

    try:
        r = session.get(url, timeout=10)
        soup = BeautifulSoup(r.text, "html.parser")
        base_netloc = urlparse(url).netloc

        # ── Scan inline scripts ────────────────────────────────────────────────
        inline_count = 0
        for tag in soup.find_all("script", src=False):
            body = tag.string or ""
            if body.strip() and len(body) > 20:
                _scan_js_body(body, "inline")
                inline_count += 1
        if inline_count:
            info(f"Scanned {inline_count} inline <script> block(s)")

        # ── Collect external JS files ──────────────────────────────────────────
        js_files: list[str] = []
        ext_js: list[str] = []
        for tag in soup.find_all("script", src=True):
            src = str(tag["src"]).strip()
            if src.startswith("//"):
                src = "https:" + src
            full = urljoin(url, src)
            parsed = urlparse(full)
            if parsed.netloc == base_netloc:
                js_files.append(full)
            else:
                ext_js.append(full)

        results["js_files"] = js_files
        info(f"Found {len(js_files)} same-origin JS files  +  {len(ext_js)} external")

        # ── Scan same-origin JS files ──────────────────────────────────────────
        def fetch_and_scan(js_url: str) -> None:
            try:
                body = session.get(js_url, timeout=8).text
                _scan_js_body(body, js_url.split("/")[-1].split("?")[0])
            except RequestException:
                pass

        with concurrent.futures.ThreadPoolExecutor(max_workers=10) as ex:
            list(ex.map(fetch_and_scan, js_files[:30]))

        # Deduplicate endpoints and secrets
        results["endpoints"] = sorted(set(results["endpoints"]))
        seen: set = set()
        deduped = []
        for s in results["secrets"]:
            key = (s["type"], s["value"][:20])
            if key not in seen:
                seen.add(key)
                deduped.append(s)
        results["secrets"] = deduped

        if results["endpoints"]:
            t = Table(
                box=box.ROUNDED,
                header_style="bold cyan",
                border_style="cyan",
                title=f"[bold cyan]API Endpoints ({len(results['endpoints'])})[/bold cyan]",
            )
            t.add_column("Endpoint", style="cyan")
            for ep in results["endpoints"][:60]:
                t.add_row(ep)
            console.print(t)

        if results["secrets"]:
            t = Table(
                box=box.ROUNDED,
                header_style="bold red",
                border_style="red",
                title=f"[bold red]{len(results['secrets'])} Potential Secret(s) Found[/bold red]",
            )
            t.add_column("Type", style="bold red", width=22)
            t.add_column("Value", style="yellow", width=44)
            t.add_column("Source", style="dim")
            for s in results["secrets"]:
                t.add_row(s["type"], s["value"][:44], s["file"])
            console.print(t)
        else:
            ok("No obvious secrets found in JS files / inline scripts")

        if not results["endpoints"] and not results["secrets"]:
            warn("Nothing extracted from JavaScript analysis.")

    except RequestException as e:
        err(f"Request failed: {e}")

    return results


# ── Web Page Harvesting ───────────────────────────────────────────────────────
# Crawls the target up to `depth` levels deep, staying on the same domain.
# Extracts emails, phones, meta tags, internal/external links, HTML comments.

def harvest_page(url: str, depth: int = 1) -> dict:
    """Crawl a site and harvest emails, phone numbers, links, and metadata.

    BFS crawler that stays on the same domain. Each depth level processes
    all pages found at the previous level (up to 50 per level to avoid
    infinite crawling on large sites).

    Args:
        url:   Starting URL (scheme required).
        depth: How many levels deep to crawl (1 = only the starting page).

    Returns:
        Dict with keys: emails, phones, meta, links, ext_links, comments, crawled.
    """
    heading("Web Harvesting")
    if "://" not in url:
        url = "https://" + url
    base = urlparse(url)

    visited: set[str] = set()
    queue: list[str] = [url]
    emails: set[str] = set()
    phones: set[str] = set()
    links: set[str] = set()
    ext_links: set[str] = set()
    meta_info: dict[str, str] = {}
    comments: list[str] = []

    session = make_session()

    # Peek at robots.txt to show any Disallow rules (we respect nothing here —
    # this is just informational display for the operator)
    try:
        rb = session.get(f"{base.scheme}://{base.netloc}/robots.txt", timeout=6)
        if rb.status_code == 200 and "disallow" in rb.text.lower():
            heading("robots.txt", "yellow")
            for line in rb.text.splitlines()[:25]:
                if line.strip():
                    console.print(f"  [dim]{line}[/dim]")
    except RequestException:
        pass

    info(f"Crawling {url}  (depth={depth})")

    # BFS: for each depth level, process all URLs in the current queue
    for _ in range(depth):
        next_queue: list[str] = []
        for page_url in queue:
            if page_url in visited:
                continue
            visited.add(page_url)

            try:
                r = session.get(page_url, timeout=10)
                r.raise_for_status()
            except RequestException:
                continue

            # Skip non-HTML responses (PDFs, images, etc.)
            if "html" not in r.headers.get("Content-Type", "").lower():
                continue

            text = r.text
            soup = BeautifulSoup(text, "html.parser")

            # --- Extract emails and phones from raw text ---
            for m in EMAIL_RE.findall(text):
                emails.add(m.lower())
            for m in PHONE_RE.findall(text):
                if is_valid_phone(m):
                    phones.add(m.strip())

            # --- HTML comments: isinstance(s, Comment) is the correct bs4 way ---
            # The string "<!--" never appears after parsing; bs4 wraps comments
            # in a Comment NavigableString subclass.
            for c in soup.find_all(string=lambda s: isinstance(s, Comment)):
                stripped = str(c).strip()
                if stripped:
                    comments.append(stripped[:200])

            # --- Meta tags ---
            for tag in soup.find_all("meta"):
                name = tag.get("name") or tag.get("property") or ""
                content = tag.get("content", "")
                if name and content:
                    meta_info[str(name)] = str(content)

            # --- Links: separate internal (same domain) from external ---
            for a in soup.find_all("a", href=True):
                href = str(a["href"]).strip()
                if not href or href.startswith(("#", "mailto:", "tel:", "javascript:")):
                    continue
                full = urljoin(page_url, href)
                parsed = urlparse(full)
                if parsed.netloc == base.netloc:
                    if full not in visited:
                        links.add(full)
                        next_queue.append(full)
                elif parsed.scheme in ("http", "https") and parsed.netloc:
                    ext_links.add(full)

        # Cap next level at 50 pages to avoid runaway crawls
        queue = next_queue[:50]

    # ── Display results ──────────────────────────────────────────────────────
    from rich.columns import Columns as _Cols

    if emails:
        heading("Emails Found", "green")
        console.print(_Cols(
            [Panel(f"[green]{e}[/green]", expand=False) for e in sorted(emails)],
            equal=False,
        ))
    else:
        warn("No email addresses found.")

    if phones:
        heading("Phone Numbers Found", "green")
        for p in sorted(phones):
            ok(p)

    if meta_info:
        t = Table(box=box.ROUNDED, header_style="bold magenta",
                  border_style="magenta", title="Meta Tags")
        t.add_column("Name", style="blue", width=30)
        t.add_column("Content", style="white")
        for k, v in list(meta_info.items())[:30]:
            t.add_row(k, v[:120])
        console.print(t)

    # Summary stats
    console.print()
    stats = Table(box=box.SIMPLE, show_header=False)
    stats.add_column("Metric", style="bold")
    stats.add_column("Value", style="cyan")
    for label, val in [
        ("Pages crawled", len(visited)),
        ("Internal links", len(links)),
        ("External links", len(ext_links)),
        ("Emails found", len(emails)),
        ("Phones found", len(phones)),
        ("HTML comments", len(comments)),
    ]:
        stats.add_row(label, str(val))
    console.print(stats)

    if comments:
        heading("HTML Comments (may contain sensitive info)", "yellow")
        for c in comments[:15]:
            console.print(f"  [dim italic]{c}[/dim italic]")

    return {
        "emails": sorted(emails),
        "phones": sorted(phones),
        "meta": meta_info,
        "links": sorted(links),
        "ext_links": sorted(ext_links),
        "comments": comments,
        "crawled": len(visited),
    }


# ═════════════════════════════════════════════════════════════════════════════
# OSINT / GENERATOR MODULES
# ═════════════════════════════════════════════════════════════════════════════

# ── Google Dork Generator ─────────────────────────────────────────────────────
# Pure display — generates search queries for the operator to run manually.
# No network calls are made.

def run_dork_generator(domain: str) -> dict:
    """Generate pre-built search dork queries for Google, Shodan, paste sites, and more.

    Does not perform any searches — output is intended to be copied into a
    search engine by the operator.

    Args:
        domain: Bare domain name.

    Returns:
        Dict of dork_name → dork_query.
    """
    heading("Dork Generator  (Google · Shodan · SOCINT · Code · Paste)")
    results: dict = {}

    # Group dorks by engine
    by_engine: dict[str, list[tuple[str, str]]] = {}
    for engine, name, template in DORK_TEMPLATES:
        dork = template.format(domain=domain)
        by_engine.setdefault(engine, []).append((name, dork))
        results[f"{engine}:{name}"] = dork

    engine_colors = {
        "Google": "bold cyan",
        "Shodan": "bold red",
        "Censys": "bold magenta",
        "Paste": "bold yellow",
        "SOCINT": "bold green",
        "Code": "bold blue",
    }

    for engine, dorks in by_engine.items():
        color = engine_colors.get(engine, "bold white")
        t = Table(
            box=box.ROUNDED,
            header_style="bold white",
            border_style=color.replace("bold ", ""),
            title=f"[{color}]{engine} Dorks[/{color}]",
        )
        t.add_column("#", style="dim", width=3)
        t.add_column("Label", style=color, width=24)
        t.add_column("Query", style="yellow")
        for i, (name, dork) in enumerate(dorks, 1):
            t.add_row(str(i), name, dork)
        console.print(t)

    total = sum(len(v) for v in by_engine.values())
    info(f"[bold]{total}[/bold] dork queries generated across {len(by_engine)} engines")
    info("Copy queries into the appropriate search engine or Shodan CLI")
    return results


# ── Email Permutator ──────────────────────────────────────────────────────────
# Generates likely email addresses from a person's name and domain.
# Useful for targeted phishing simulation or account enumeration.

def run_email_permutator(first: str, last: str, domain: str) -> dict:
    """Generate common email address formats for a given name and domain.

    Args:
        first:  First name (will be lowercased).
        last:   Last name (will be lowercased).
        domain: Company domain (e.g. "example.com").

    Returns:
        Dict with key "permutations" → list of email strings.
    """
    heading("Email Permutator")

    f = first.lower().strip()
    l = last.lower().strip()
    fi = f[0] if f else ""  # first initial
    li = l[0] if l else ""  # last initial

    # Common real-world email naming conventions
    patterns = [
        f"{f}@{domain}",  # john@
        f"{l}@{domain}",  # doe@
        f"{f}.{l}@{domain}",  # john.doe@
        f"{l}.{f}@{domain}",  # doe.john@
        f"{fi}{l}@{domain}",  # jdoe@
        f"{f}{li}@{domain}",  # johnd@
        f"{fi}.{l}@{domain}",  # j.doe@
        f"{f}.{li}@{domain}",  # john.d@
        f"{f}_{l}@{domain}",  # john_doe@
        f"{l}_{f}@{domain}",  # doe_john@
        f"{f}-{l}@{domain}",  # john-doe@
        f"{fi}{li}@{domain}",  # jd@
        f"{f}{l}@{domain}",  # johndoe@
        f"{l}{f}@{domain}",  # doejohn@
        # Generic role addresses that often exist at any organisation
        f"contact@{domain}",
        f"info@{domain}",
        f"admin@{domain}",
        f"hr@{domain}",
        f"security@{domain}",
        f"abuse@{domain}",
    ]

    t = Table(box=box.ROUNDED, header_style="bold green", border_style="green")
    t.add_column("#", style="dim", width=4)
    t.add_column("Email", style="green")
    for i, email in enumerate(patterns, 1):
        t.add_row(str(i), email)
    console.print(t)
    ok(f"Generated {len(patterns)} email permutations")

    return {"permutations": patterns}


# ═════════════════════════════════════════════════════════════════════════════
# FULL RECON PIPELINE
# Runs all modules in sequence against a single target.
# ═════════════════════════════════════════════════════════════════════════════

def run_full_recon(target: str, args: object) -> dict:
    """Run all enabled modules against a target in a logical sequence.

    Accepts either an argparse.Namespace (CLI mode) or a ReconArgs dataclass
    (interactive mode) for the *args* parameter — both work because we use
    getattr() to access attributes.

    To skip a module from CLI: argparse subcommand flags are not yet wired up
    here, but you can add --skip-whois etc. as args and check g("skip_whois").

    Args:
        target: Bare domain name.
        args:   Any object with optional boolean skip_* attributes.

    Returns:
        Dict aggregating results from all modules.
    """
    results: dict = {"target": target, "timestamp": datetime.now().isoformat()}

    ip = resolve_ip(target)
    if ip:
        ok(f"Resolved [bold]{target}[/bold] → [green]{ip}[/green]")
    else:
        warn(f"Could not resolve {target}")

    # g() is a shorthand for getattr with a default — keeps the dispatch below
    # clean and works with both argparse.Namespace and dataclass objects.
    def g(attr: str, default=False):
        return getattr(args, attr, default)

    # Run modules in a sensible order: passive first, then active
    if not g("skip_whois"):
        results["whois"] = run_whois(target)
    if not g("skip_dns"):
        results["dns"] = run_dns(target)
    if not g("skip_ssl"):
        results["ssl"] = run_ssl_info(target)
    if not g("skip_subs"):
        results["subs"] = run_subdomain_enum(
            target, wordlist=g("wordlist", None), threads=g("threads", 40))
    if not g("skip_ports"):
        raw = g("ports", None)
        port_list = (
            [int(p.strip()) for p in raw.split(",") if p.strip().isdigit()]
            if raw else None
        )
        results["ports"] = run_port_scan(
            target, ports=port_list,
            threads=g("threads", 50),
            timeout=g("timeout", 1.0),
        )
    if not g("skip_headers"):
        results["headers"] = run_http_headers(target)
    if not g("skip_tech"):
        results["tech"] = run_tech_fingerprint(target)
    if not g("skip_harvest"):
        results["harvest"] = harvest_page(
            f"https://{target}", depth=g("depth", 1))

    return results
