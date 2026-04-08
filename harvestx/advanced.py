"""
advanced.py — Extended recon modules: security checks, cloud, and deep OSINT.

MODULES IN THIS FILE
─────────────────────
  Security / Enumeration:
    run_cors_check        — CORS misconfiguration detection
    run_tls_audit         — Deprecated TLS versions & weak cipher detection
    run_open_redirect     — Open redirect parameter fuzzing
    run_s3_buckets        — Cloud storage bucket exposure check
    run_http2_check       — HTTP/2 and HTTP/3 protocol support detection

  Harvest / Content:
    run_robots_sitemap    — Deep parse of robots.txt + sitemap.xml
    run_favicon_hash      — Favicon MurmurHash for Shodan fingerprinting
    run_dnssec_check      — DNSSEC chain validation
    run_internetdb        — Shodan InternetDB lookup (free, shows CVEs)
    run_urlhaus_check     — URLhaus malware database lookup

  Deep OSINT (new — menu 31-40):
    run_wayback_urls      — Wayback Machine CDX API: all historical URLs
    run_urlscan_lookup    — URLScan.io historical scan data & technologies
    run_github_osint      — GitHub code search + org/repo discovery
    run_otx_lookup        — AlienVault OTX threat intelligence
    run_zone_transfer     — DNS AXFR zone transfer attempt
    run_breach_check      — HaveIBeenPwned domain breach lookup
    run_hunter_emails     — Hunter.io email discovery
    run_social_discovery  — Social media profile mapping
    run_greynoise_check   — GreyNoise IP classification
    run_deep_osint        — Full OSINT pipeline (runs 31-39 in sequence)
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import re
import socket
import ssl
import struct
import requests
from requests.exceptions import RequestException
from urllib.parse import urljoin, urlparse

from harvestx.utils import (
    BeautifulSoup, RequestException, Table, Panel,
    box, console, ensure_url, err, heading, info, make_session, ok,
    requests, resolve_ip, warn,
)
from harvestx.config import CONFIG
from harvestx.constants import SOCIAL_PLATFORMS
REQUEST_TIMWOUT = 6
# ═════════════════════════════════════════════════════════════════════════════
# ENUMERATION — Security checks
# ═════════════════════════════════════════════════════════════════════════════

# ── CORS Misconfiguration ──────────────────────────────────────────────────────
# Sends requests with controlled Origin headers and inspects what the server
# reflects in Access-Control-Allow-Origin.
# A wildcard (*) or echo-of-any-origin is a critical misconfiguration.

# Origins used to probe CORS policy.  The tool checks whether the server
# reflects each back in Access-Control-Allow-Origin.
_CORS_PROBE_ORIGINS = [
    "https://evil.com",
    "https://attacker.com",
    "null",  # null origin — sandboxed iframe bypass
    "https://example.com.evil.com",  # suffix-match bypass attempt
]


def run_cors_check(target: str) -> dict:
    """Test for CORS misconfiguration by probing with attacker-controlled Origins.

    A misconfigured CORS policy allows any origin to read authenticated
    responses, enabling cross-site data exfiltration.

    Args:
        target: Full URL or domain.

    Returns:
        Dict of {"vulnerable": bool, "issues": [str], "responses": {origin: headers}}.
    """
    heading("CORS Misconfiguration Check")
    url = ensure_url(target)
    session = make_session()
    results = {"vulnerable": False, "issues": [], "responses": {}}

    # Test endpoints — the root and common API paths
    test_endpoints = [url, url.rstrip("/") + "/api", url.rstrip("/") + "/api/v1"]

    for endpoint in test_endpoints:
        for origin in _CORS_PROBE_ORIGINS:
            try:
                r = session.get(
                    endpoint,
                    timeout=8,
                    headers={"Origin": origin},
                    allow_redirects=True,
                )
                acao = r.headers.get("Access-Control-Allow-Origin", "")
                acac = r.headers.get("Access-Control-Allow-Credentials", "")

                if not acao:
                    continue  # no CORS response — not misconfigured

                issue = None
                if acao == "*":
                    issue = f"Wildcard origin (*) at {endpoint}"
                elif acao == origin and origin != "null":
                    issue = f"Reflects origin [{origin}] at {endpoint}"
                    results["vulnerable"] = True
                elif acao == "null":
                    issue = f"Accepts null origin at {endpoint}"
                    results["vulnerable"] = True

                if issue:
                    results["issues"].append(issue)
                    cred_flag = (
                        " + [bold red]credentials allowed![/bold red]"
                        if acac.lower() == "true" else ""
                    )
                    err(f"CORS: {issue}{cred_flag}")
                    results["responses"][f"{endpoint}|{origin}"] = {
                        "ACAO": acao, "ACAC": acac,
                    }

            except RequestException:
                pass

    if not results["issues"]:
        ok("No CORS misconfigurations detected")
    elif results["vulnerable"]:
        err("Domain is [bold red]VULNERABLE[/bold red] to CORS-based data exfiltration")

    return results


# ── TLS / SSL Cipher Audit ────────────────────────────────────────────────────
# Tests which TLS protocol versions the server supports and checks the
# negotiated cipher suite for known-weak algorithms.

# Ciphers flagged as weak
_WEAK_CIPHERS = {
    "RC4", "RC2", "DES", "3DES", "EXPORT", "NULL", "ANON",
    "MD5", "ADH", "AECDH",
}

# Protocols considered deprecated (below TLS 1.2)
_DEPRECATED_PROTOCOLS = {"SSLv2", "SSLv3", "TLSv1", "TLSv1.1"}


def run_tls_audit(target: str) -> dict:
    """Audit TLS configuration for deprecated protocols and weak ciphers.

    Args:
        target: Domain (port 443).

    Returns:
        Dict with "protocol", "cipher", "weak_cipher", "issues" list.
    """
    heading("TLS / SSL Cipher Audit")
    host = urlparse(ensure_url(target)).hostname or target
    results = {"issues": [], "protocol": "", "cipher": "", "weak_cipher": False}

    # ── Current negotiated cipher ─────────────────────────────────────────────
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                cipher = ssock.cipher()  # (name, protocol, bits)
                proto = ssock.version()
                cert = ssock.getpeercert()

        results["protocol"] = proto or "Unknown"
        results["cipher"] = cipher[0] if cipher else "Unknown"
        bits = cipher[2] if cipher else 0

        ok(f"Protocol: [bold green]{proto}[/bold green]")
        ok(f"Cipher:   [bold cyan]{cipher[0]}[/bold cyan]  ({bits} bits)")

        # Check for weak cipher components
        cipher_upper = (cipher[0] or "").upper()
        for weak in _WEAK_CIPHERS:
            if weak in cipher_upper:
                results["weak_cipher"] = True
                results["issues"].append(f"Weak cipher in use: {cipher[0]}")
                err(f"Weak cipher: [bold red]{cipher[0]}[/bold red]")
                break
        else:
            ok(f"Cipher strength: [green]OK[/green]")

        # Flag short key lengths
        if bits and bits < 128:
            results["issues"].append(f"Short cipher key: {bits} bits")
            err(f"Short key length: [red]{bits} bits[/red]")

        # Check certificate signature algorithm for MD5/SHA1
        sig_alg = cert.get("signatureAlgorithm", "")
        if "md5" in sig_alg.lower():
            results["issues"].append("Certificate signed with MD5")
            err("Certificate uses MD5 signature — cryptographically broken")
        elif "sha1" in sig_alg.lower():
            results["issues"].append("Certificate signed with SHA1")
            warn("Certificate uses SHA1 — deprecated, consider upgrading")
        else:
            ok("Certificate signature algorithm: [green]OK[/green]")

    except ssl.SSLError as e:
        warn(f"SSL handshake error: {e}")
    except Exception as e:
        err(f"TLS audit failed: {e}")
        return results

    # ── Test for deprecated TLS 1.0 / 1.1 ────────────────────────────────────
    # Python 3.10+ raises ssl.SSLError if we request a version below TLS 1.2
    # because OpenSSL disables it by default.  We catch both outcomes.
    for ver_name, ver_const in [
        ("TLS 1.0", ssl.TLSVersion.TLSv1),
        ("TLS 1.1", ssl.TLSVersion.TLSv1_1),
    ]:
        try:
            ctx_old = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx_old.check_hostname = False
            ctx_old.verify_mode = ssl.CERT_NONE
            ctx_old.maximum_version = ver_const  # type: ignore[attr-defined]
            ctx_old.minimum_version = ver_const  # type: ignore[attr-defined]
            with socket.create_connection((host, 443), timeout=5) as s:
                with ctx_old.wrap_socket(s, server_hostname=host):
                    results["issues"].append(f"Deprecated {ver_name} accepted")
                    warn(f"Server accepts deprecated [yellow]{ver_name}[/yellow]")
        except (ssl.SSLError, AttributeError, OSError):
            ok(f"{ver_name}: [green]not accepted[/green]")

    if not results["issues"]:
        ok("[bold green]TLS configuration looks solid[/bold green]")

    return results


# ── Open Redirect Test ────────────────────────────────────────────────────────
# Fuzzes common redirect parameters with an attacker-controlled URL.
# An open redirect can be chained with phishing or OAuth token theft.

# Common parameter names used for redirects
_REDIRECT_PARAMS = [
    "url", "redirect", "redirect_url", "redirecturl", "return",
    "returnurl", "return_url", "next", "goto", "destination",
    "dest", "forward", "location", "target", "redir", "ref",
    "continue", "callback", "back", "successUrl", "cancelUrl",
]

_CANARY = "https://evil.harvestx.test"  # will never resolve — safe sentinel


def run_open_redirect(target: str) -> dict:
    """Fuzz common redirect parameters for open redirect vulnerabilities.

    Checks whether the server follows or reflects the canary URL in
    Location headers or response bodies.

    Args:
        target: Full URL or domain.

    Returns:
        Dict with "vulnerable" bool and "issues" list.
    """
    heading("Open Redirect Test")
    base = ensure_url(target)
    session = make_session()
    results = {"vulnerable": False, "issues": []}

    info(f"Testing {len(_REDIRECT_PARAMS)} redirect parameters…")

    vulnerable_params: list[str] = []

    for param in _REDIRECT_PARAMS:
        probe_url = f"{base}?{param}={_CANARY}"
        try:
            r = session.get(
                probe_url,
                timeout=REQUEST_TIMWOUT,
                allow_redirects=False,
                stream=True
            )

            loc = r.headers.get("Location", "")
            if _CANARY in loc or "evil.harvestx" in loc:
                vulnerable_params.append(param)
                results["vulnerable"] = True
                results["issues"].append(f"Open redirect via ?{param}=")
                err(f"Open redirect: [bold red]?{param}=[/bold red] → {loc[:80]}")
            elif _CANARY in r.text[:2000]:
                vulnerable_params.append(param)
                results["issues"].append(f"Canary reflected in body via ?{param}=")
                warn(f"Possible redirect: [yellow]?{param}=[/yellow] (reflected in body)")
        except RequestException:
            pass

    if results["vulnerable"]:
        err(f"[bold red]{len(vulnerable_params)}[/bold red] open redirect parameter(s) found")
    else:
        ok("No open redirect vulnerabilities detected")

    return results


# ── S3 / Cloud Storage Bucket Discovery ──────────────────────────────────────
# Generates common bucket names from the target domain and checks if they
# exist and are publicly accessible (unauthenticated GET / PUT).

def run_s3_buckets(target: str) -> dict:
    """Enumerate commonly named S3 and cloud storage buckets for a target.

    Generates candidate bucket names based on the domain and checks each
    for public read / write access.

    Args:
        target: Domain name (e.g. "example.com").

    Returns:
        Dict with "found" list of accessible bucket URLs.
    """
    heading("Cloud Storage Bucket Discovery")
    session = make_session()

    # Extract company name from domain (strip TLD and subdomains)
    parts = target.replace("www.", "").split(".")
    company = parts[0]  # e.g. "example" from "example.com"

    # Generate candidate bucket names
    suffixes = [
        "", "-backup", "-backups", "-assets", "-static", "-files",
        "-media", "-images", "-uploads", "-data", "-dev", "-staging",
        "-prod", "-logs", "-archive", "-public", "-private", "-web",
        "-app", "-api", "-cdn", "-store", "-storage",
    ]
    candidates = [f"{company}{s}" for s in suffixes] + [
        f"backup.{target}", f"static.{target}", f"assets.{target}",
        f"files.{target}", f"media.{target}", f"cdn.{target}",
    ]

    # Check both AWS S3 and GCS
    bucket_templates = [
        ("AWS S3", "https://{bucket}.s3.amazonaws.com/"),
        ("AWS S3", "https://s3.amazonaws.com/{bucket}/"),
        ("GCS", "https://storage.googleapis.com/{bucket}/"),
    ]

    found: list[dict] = []
    info(f"Probing {len(candidates)} candidate bucket names…")

    for bucket in candidates:
        for provider, tmpl in bucket_templates:
            url = tmpl.format(bucket=bucket)
            try:
                r = session.get(url, timeout=6, allow_redirects=False)
                if r.status_code == 200:
                    found.append({"bucket": bucket, "url": url,
                                  "provider": provider, "status": "PUBLIC READ"})
                    err(f"PUBLIC READ: [bold red]{url}[/bold red]")
                elif r.status_code == 403:
                    # Exists but access denied — still useful info
                    found.append({"bucket": bucket, "url": url,
                                  "provider": provider, "status": "EXISTS (403)"})
                    warn(f"Exists (403): [yellow]{url}[/yellow]")
                # 301/302 = bucket exists in different region — track it
                elif r.status_code in (301, 302):
                    loc = r.headers.get("Location", "")
                    found.append({"bucket": bucket, "url": loc or url,
                                  "provider": provider, "status": "REDIRECTED"})
                    info(f"Redirect: {url} → {loc[:60]}")
            except RequestException:
                pass

    if found:
        t = Table(box=box.ROUNDED, header_style="bold red", border_style="red",
                  title=f"[bold red]{len(found)} bucket(s) discovered[/bold red]")
        t.add_column("Provider", style="bold", width=12)
        t.add_column("Status", style="yellow", width=16)
        t.add_column("URL", style="white")
        for b in found:
            t.add_row(b["provider"], b["status"], b["url"])
        console.print(t)
    else:
        ok("No publicly accessible cloud storage buckets found")

    return {"found": found}


# ── HTTP/2 and Protocol Detection ─────────────────────────────────────────────
# Uses ALPN negotiation to detect HTTP/2 (h2) support.
# Also checks for HTTP/3 via Alt-Svc header.

def run_http2_check(target: str) -> dict:
    """Detect HTTP/2 and HTTP/3 support.

    HTTP/2 uses ALPN extension during TLS to negotiate "h2".
    HTTP/3 is advertised in the Alt-Svc response header.

    Args:
        target: Domain or URL.

    Returns:
        Dict with "http2", "http3", "alt_svc" booleans/values.
    """
    heading("HTTP/2 & Protocol Detection")
    host = urlparse(ensure_url(target)).hostname or target
    results = {"http2": False, "http3": False, "alt_svc": ""}

    # ── Test HTTP/2 via ALPN ──────────────────────────────────────────────────
    try:
        ctx = ssl.create_default_context()
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        with socket.create_connection((host, 443), timeout=8) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ssock:
                negotiated = ssock.selected_alpn_protocol()
                if negotiated == "h2":
                    results["http2"] = True
                    ok("HTTP/2 (h2): [bold green]SUPPORTED[/bold green]")
                else:
                    warn(f"HTTP/2 (h2): not negotiated (got {negotiated})")
    except Exception as e:
        warn(f"HTTP/2 ALPN check failed: {e}")

    # ── Test HTTP/3 via Alt-Svc header ────────────────────────────────────────
    try:
        r = make_session().get(ensure_url(target), timeout=8)
        alt_svc = r.headers.get("Alt-Svc", "")
        results["alt_svc"] = alt_svc
        if "h3" in alt_svc.lower():
            results["http3"] = True
            ok(f"HTTP/3: [bold green]ADVERTISED[/bold green] via Alt-Svc: {alt_svc[:80]}")
        else:
            info("HTTP/3: not advertised in Alt-Svc")

        # Also surface Upgrade header (HTTP/1→2 cleartext upgrade)
        upgrade = r.headers.get("Upgrade", "")
        if upgrade:
            info(f"Upgrade header: {upgrade}")

    except RequestException as e:
        warn(f"HTTP/3 check failed: {e}")

    return results


# ═════════════════════════════════════════════════════════════════════════════
# HARVEST — Content and OSINT modules
# ═════════════════════════════════════════════════════════════════════════════

# ── Robots.txt & Sitemap Parser ───────────────────────────────────────────────
# Fetches robots.txt and recursively fetches any sitemap.xml files found there.
# Disallow entries reveal paths the site owner doesn't want indexed.

def run_robots_sitemap(target: str) -> dict:
    """Deeply parse robots.txt and all referenced sitemap.xml files.

    Robots.txt Disallow entries often reveal admin panels, API paths, and
    internal pages that are intentionally hidden from search engines.

    Args:
        target: Full URL or domain.

    Returns:
        Dict with "disallowed", "allowed", "sitemaps", "urls" lists.
    """
    heading("Robots.txt & Sitemap Analysis")
    base = ensure_url(target)
    session = make_session()
    results = {"disallowed": [], "allowed": [], "sitemaps": [], "urls": []}

    # ── robots.txt ────────────────────────────────────────────────────────────
    try:
        r = session.get(base.rstrip("/") + "/robots.txt", timeout=8)
        if r.status_code == 200:
            ok(f"robots.txt found ({len(r.text)} bytes)")
            for line in r.text.splitlines():
                line = line.strip()
                lower = line.lower()
                if lower.startswith("disallow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        results["disallowed"].append(path)
                elif lower.startswith("allow:"):
                    path = line.split(":", 1)[1].strip()
                    if path:
                        results["allowed"].append(path)
                elif lower.startswith("sitemap:"):
                    sm = line.split(":", 1)[1].strip()
                    # Preserve the full URL (may start with https://)
                    if sm:
                        results["sitemaps"].append(sm)
        else:
            warn(f"robots.txt not found (HTTP {r.status_code})")
    except RequestException as e:
        warn(f"robots.txt fetch failed: {e}")

    # Also try the default sitemap location if none found in robots.txt
    if not results["sitemaps"]:
        results["sitemaps"].append(base.rstrip("/") + "/sitemap.xml")
        results["sitemaps"].append(base.rstrip("/") + "/sitemap_index.xml")

    # Display Disallow entries
    if results["disallowed"]:
        heading("Disallowed Paths (robots.txt)", "yellow")
        t = Table(box=box.ROUNDED, border_style="yellow")
        t.add_column("#", style="dim", width=4)
        t.add_column("Path", style="yellow")
        for i, path in enumerate(results["disallowed"][:60], 1):
            t.add_row(str(i), path)
        console.print(t)
        info(f"Total disallowed paths: {len(results['disallowed'])}")

    # ── Sitemaps ──────────────────────────────────────────────────────────────
    all_urls: list[str] = []
    heading("Sitemap Analysis", "cyan")

    for sm_url in results["sitemaps"][:5]:  # cap at 5 sitemaps
        # If the sitemap URL is relative, resolve it
        if not sm_url.startswith("http"):
            sm_url = base.rstrip("/") + "/" + sm_url.lstrip("/")
        try:
            r = session.get(sm_url, timeout=10)
            if r.status_code != 200:
                continue
            soup = BeautifulSoup(r.text, "xml") if "xml" in r.headers.get(
                "Content-Type", "") else BeautifulSoup(r.text, "html.parser")
            locs = [tag.get_text() for tag in soup.find_all("loc")]
            all_urls.extend(locs)
            ok(f"{sm_url} → {len(locs)} URLs")
        except Exception:
            pass

    results["urls"] = all_urls
    if all_urls:
        info(f"Total URLs in sitemaps: [bold]{len(all_urls)}[/bold]")
        # Show unique extensions found
        exts = {}
        for u in all_urls:
            ext = urlparse(u).path.rsplit(".", 1)[-1].lower()[:8]
            if ext and len(ext) < 6:
                exts[ext] = exts.get(ext, 0) + 1
        if exts:
            info("Extensions: " + "  ".join(
                f"[cyan].{e}[/cyan] ({n})" for e, n in
                sorted(exts.items(), key=lambda x: -x[1])[:10]
            ))

    return results


# ── Favicon Hash ──────────────────────────────────────────────────────────────
# Computes the MurmurHash3 of the favicon — the same hash Shodan uses to
# fingerprint web servers. Searching for this hash on Shodan reveals other
# servers running the same software stack.

def _murmur3_32(data: bytes, seed: int = 0) -> int:
    """Pure-Python MurmurHash3 (32-bit) implementation.

    The hash is computed over base64-encoded favicon bytes with a trailing
    newline, matching Shodan's exact computation method.

    Args:
        data: Raw bytes to hash.
        seed: Hash seed (Shodan uses 0).

    Returns:
        Signed 32-bit integer hash value.
    """
    c1, c2 = 0xcc9e2d51, 0x1b873593
    length = len(data)
    h1 = seed

    # Process 4-byte blocks
    for i in range(0, length - 3, 4):
        k1 = struct.unpack_from("<I", data, i)[0]
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = ((h1 * 5) + 0xe6546b64) & 0xFFFFFFFF

    # Tail bytes
    tail = length & 3
    if tail:
        k1 = 0
        rem = data[length - tail:]
        for i, byte in enumerate(rem):
            k1 ^= byte << (i * 8)
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1

    # Finalise
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xFFFFFFFF
    h1 ^= h1 >> 16

    # Return as signed 32-bit
    return h1 - 0x100000000 if h1 > 0x7FFFFFFF else h1


def run_favicon_hash(target: str) -> dict:
    """Fetch the favicon and compute its Shodan-compatible MurmurHash3.

    The hash can be used in Shodan searches:
        http.favicon.hash:<hash>
    to find other servers running the same software.

    Args:
        target: Domain or URL.

    Returns:
        Dict with "hash", "shodan_query", "favicon_url".
    """
    heading("Favicon Hash (Shodan Fingerprint)")
    import base64

    base = ensure_url(target)
    session = make_session()
    results = {"hash": None, "shodan_query": "", "favicon_url": ""}

    # Try common favicon locations
    favicon_paths = ["/favicon.ico", "/favicon.png", "/apple-touch-icon.png"]

    for path in favicon_paths:
        fav_url = base.rstrip("/") + path
        try:
            r = session.get(fav_url, timeout=8)
            if r.status_code == 200 and r.content:
                # Shodan's hash uses base64 with newline appended
                b64 = base64.encodebytes(r.content)  # includes newlines
                fhash = _murmur3_32(b64)
                results["hash"] = fhash
                results["favicon_url"] = fav_url
                results["shodan_query"] = f'http.favicon.hash:{fhash}'

                ok(f"Favicon: [bold]{fav_url}[/bold]  ({len(r.content):,} bytes)")
                ok(f"MurmurHash3: [bold cyan]{fhash}[/bold cyan]")
                console.print()
                info(f"Shodan search: [bold yellow]http.favicon.hash:{fhash}[/bold yellow]")
                info("Copy the query above into https://www.shodan.io/search to find")
                info("other hosts running the same server/application.")
                return results
        except RequestException:
            pass

    # Fallback: check if the main page links to a favicon
    try:
        r = session.get(base, timeout=8)
        soup = BeautifulSoup(r.text, "html.parser")
        for link in soup.find_all("link"):
            rel = " ".join(link.get("rel", []))
            if "icon" in rel.lower():
                href = link.get("href", "")
                fav_url = urljoin(base, href)
                r2 = session.get(fav_url, timeout=8)
                if r2.status_code == 200 and r2.content:
                    import base64 as _b64
                    b64 = _b64.encodebytes(r2.content)
                    fhash = _murmur3_32(b64)
                    results.update({"hash": fhash, "favicon_url": fav_url,
                                    "shodan_query": f"http.favicon.hash:{fhash}"})
                    ok(f"Favicon (from <link>): {fav_url}")
                    ok(f"MurmurHash3: [bold cyan]{fhash}[/bold cyan]")
                    info(f"Shodan: [yellow]http.favicon.hash:{fhash}[/yellow]")
                    return results
    except Exception:
        pass

    warn("No favicon found at common paths")
    return results


# ── DNSSEC Validation ─────────────────────────────────────────────────────────
# Queries for RRSIG, DNSKEY, and DS records to assess DNSSEC deployment.

def run_dnssec_check(target: str) -> dict:
    """Check DNSSEC deployment and validate the chain of trust.

    Looks for RRSIG records (indicating signing), DNSKEY (zone keys),
    and DS (delegation signer) records. A zone with RRSIG but no DS record
    may have broken DNSSEC.

    Args:
        target: Domain name.

    Returns:
        Dict with "signed", "has_dnskey", "has_ds", "issues" list.
    """
    heading("DNSSEC Validation")
    results = {"signed": False, "has_dnskey": False, "has_ds": False, "issues": []}

    try:
        from harvestx.utils import HAS_DNSPYTHON
        if not HAS_DNSPYTHON:
            warn("dnspython required for DNSSEC check (pip install dnspython)")
            return results

        import dns.resolver
        import dns.exception

        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 8

        def has_records(name: str, rtype: str) -> bool:
            try:
                resolver.resolve(name, rtype)
                return True
            except Exception:
                return False

        # RRSIG: cryptographic signature on DNS records — present if signed
        results["signed"] = has_records(target, "RRSIG")
        # DNSKEY: the zone's public signing keys
        results["has_dnskey"] = has_records(target, "DNSKEY")

        # DS: delegation signer record at the parent zone
        parts = target.split(".")
        if len(parts) >= 2:
            parent = ".".join(parts[1:])
            try:
                resolver.resolve(target, "DS")
                results["has_ds"] = True
            except Exception:
                results["has_ds"] = False

        # Display summary
        if results["signed"]:
            ok("RRSIG records found — zone [bold green]is signed[/bold green]")
        else:
            warn("No RRSIG records — zone is [bold yellow]NOT signed[/bold yellow]")
            results["issues"].append("DNSSEC not deployed")

        if results["has_dnskey"]:
            ok("DNSKEY records present")
        else:
            if results["signed"]:
                results["issues"].append("RRSIG found but no DNSKEY — possible config error")
                err("RRSIG present but no DNSKEY — broken configuration")

        if results["has_ds"]:
            ok("DS record found — chain of trust [bold green]intact[/bold green]")
        else:
            if results["signed"]:
                results["issues"].append("No DS record — chain of trust broken")
                err("Signed zone but no DS record — chain of trust is BROKEN")

        if not results["issues"]:
            ok("DNSSEC configuration [bold green]looks healthy[/bold green]")

    except Exception as e:
        err(f"DNSSEC check failed: {e}")

    return results


# ── Shodan InternetDB Lookup ──────────────────────────────────────────────────
# Uses Shodan's free InternetDB API — no key needed.
# Returns open ports, hostnames, CPEs, tags, and CVEs.

def run_internetdb(target: str) -> dict:
    """Query Shodan InternetDB for open ports, CVEs, and tags (no API key needed).

    InternetDB is Shodan's free tier — it provides a snapshot of what Shodan
    knows about an IP: open ports, exposed services, and known CVEs.

    Args:
        target: Hostname or IP.

    Returns:
        Dict with "ports", "cpes", "vulns", "tags", "hostnames".
    """
    heading("Shodan InternetDB Lookup")
    ip = resolve_ip(target)
    if not ip:
        err(f"Cannot resolve: {target}")
        return {}
    ok(f"Querying InternetDB for [bold cyan]{ip}[/bold cyan]")

    results: dict = {}
    try:
        r = make_session().get(
            f"https://internetdb.shodan.io/{ip}", timeout=10
        )
        if r.status_code == 404:
            warn("No InternetDB data for this IP")
            return {}
        r.raise_for_status()
        data = r.json()

        ports = data.get("ports", [])
        cpes = data.get("cpes", [])
        vulns = data.get("vulns", [])
        tags = data.get("tags", [])
        hostnames = data.get("hostnames", [])

        results = {"ports": ports, "cpes": cpes,
                   "vulns": vulns, "tags": tags, "hostnames": hostnames}

        # ── Ports ─────────────────────────────────────────────────────────────
        if ports:
            ok(f"Open ports: [bold cyan]{', '.join(str(p) for p in sorted(ports))}[/bold cyan]")

        # ── Tags ──────────────────────────────────────────────────────────────
        if tags:
            info(f"Shodan tags: {', '.join(tags)}")

        # ── CPEs (software fingerprints) ──────────────────────────────────────
        if cpes:
            t = Table(box=box.ROUNDED, border_style="cyan")
            t.add_column("CPE", style="cyan")
            for cpe in cpes:
                t.add_row(cpe)
            console.print(t)

        # ── CVEs (known vulnerabilities) ──────────────────────────────────────
        if vulns:
            heading("Known CVEs (from Shodan)", "red")
            t = Table(box=box.ROUNDED, border_style="red",
                      title=f"[bold red]{len(vulns)} CVEs found[/bold red]")
            t.add_column("CVE ID", style="bold red")
            for cve in sorted(vulns):
                t.add_row(cve)
            console.print(t)
            err(f"[bold red]{len(vulns)}[/bold red] known CVE(s) associated with this IP!")
        else:
            ok("No CVEs listed for this IP in InternetDB")

        # ── Hostnames ─────────────────────────────────────────────────────────
        if hostnames:
            info(f"Hostnames: {', '.join(hostnames[:10])}")

    except Exception as e:
        err(f"InternetDB lookup failed: {e}")

    return results


# ── URLhaus Malware Check ─────────────────────────────────────────────────────
# Queries the abuse.ch URLhaus database to check if the domain appears in any
# known malware distribution campaigns.

def run_urlhaus_check(target: str) -> dict:
    """Check URLhaus (abuse.ch) for known malware URLs on this domain.

    URLhaus is a free, no-key-required database of URLs used to distribute
    malware. A positive result means this domain has been used in campaigns.

    Args:
        target: Domain name.

    Returns:
        Dict with "status", "urls_found" list, "tags".
    """
    heading("URLhaus Malware Database Check")
    domain = target.lstrip("www.")
    results = {"status": "unknown", "urls_found": [], "tags": []}
    session = make_session()

    try:
        r = session.post(
            "https://urlhaus-api.abuse.ch/v1/host/",
            data={"host": domain},
            timeout=12,
        )
        data = r.json()
        query_status = data.get("query_status", "")

        if query_status == "no_results":
            results["status"] = "clean"
            ok(f"[bold green]{domain}[/bold green] — not found in URLhaus database")
            return results

        if query_status == "is_host":
            urls = data.get("urls", [])
            results["status"] = "flagged"
            results["urls_found"] = [u.get("url", "") for u in urls]
            results["tags"] = list({
                tag for u in urls for tag in u.get("tags", []) if tag
            })

            err(f"[bold red]{domain}[/bold red] appears in URLhaus — "
                f"{len(urls)} malware URL(s) found!")

            t = Table(box=box.ROUNDED, border_style="red",
                      title=f"[bold red]URLhaus Results for {domain}[/bold red]")
            t.add_column("Status", width=12)
            t.add_column("Threat", width=18)
            t.add_column("URL", style="dim")
            for entry in urls[:20]:
                status = entry.get("url_status", "unknown")
                threat = entry.get("threat", "")
                url = entry.get("url", "")
                color = "red" if status == "online" else "yellow"
                t.add_row(f"[{color}]{status}[/{color}]", threat, url[:80])
            console.print(t)

            if results["tags"]:
                info(f"Malware tags: [bold red]{', '.join(results['tags'])}[/bold red]")
        else:
            warn(f"URLhaus returned unexpected status: {query_status}")

    except Exception as e:
        err(f"URLhaus check failed: {e}")

    return results


# ═════════════════════════════════════════════════════════════════════════════
# DEEP OSINT MODULES  (menu 31 – 40)
# Passive internet-wide intelligence gathering using free/freemium APIs.
# ═════════════════════════════════════════════════════════════════════════════

# ── 31: Wayback Machine URL Discovery ────────────────────────────────────────
# Uses the Wayback CDX API — completely free, no key needed.
# Returns every URL the Internet Archive has crawled for the target domain,
# which often includes deleted pages, hidden parameters, and old API versions.

def run_wayback_urls(domain: str, limit: int = 500) -> dict:
    """Discover URLs from the Wayback Machine CDX API (no key required).

    The CDX API returns all known historical URLs for a domain, collapsed by
    URL key to avoid duplicates. This is a gold mine for:
    - Hidden/removed pages and endpoints
    - Parameter names used by the application
    - Old API versions no longer in the sitemap
    - Leaked files that were later removed

    Args:
        domain: Bare domain name.
        limit:  Maximum URLs to retrieve (default 500).

    Returns:
        Dict with "urls", "params", "extensions", "interesting" lists.
    """
    heading("Wayback Machine — URL Discovery")
    session = make_session()
    results: dict = {"urls": [], "params": set(), "extensions": {}, "interesting": []}

    info(f"Querying Wayback CDX API for [bold]*.{domain}[/bold] (limit {limit}) …")

    try:
        r = session.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"*.{domain}/*",
                "output": "json",
                "fl": "original,statuscode,timestamp",
                "collapse": "urlkey",
                "limit": str(limit),
                "filter": "statuscode:200",
            },
            timeout=30,
        )
        r.raise_for_status()
        rows = r.json()

        if not rows or len(rows) < 2:
            warn("No Wayback Machine data found for this domain.")
            return results

        # First row is the header
        header, *data = rows

        urls: list[str] = []
        for row in data:
            entry = dict(zip(header, row))
            url = entry.get("original", "")
            if url:
                urls.append(url)
                # Extract URL parameters
                if "?" in url:
                    qs = url.split("?", 1)[1]
                    for param in qs.split("&"):
                        p = param.split("=")[0].strip()
                        if p and len(p) < 30:
                            results["params"].add(p)
                # Track file extensions
                path = urlparse(url).path
                if "." in path.split("/")[-1]:
                    ext = path.rsplit(".", 1)[-1].lower()[:8]
                    if ext and len(ext) < 7:
                        results["extensions"][ext] = results["extensions"].get(ext, 0) + 1

        results["urls"] = urls

        # Flag interesting URLs
        interesting_patterns = [
            r'\.env', r'\.git', r'backup', r'admin', r'config', r'secret',
            r'password', r'credentials', r'\.sql', r'dump', r'\.bak',
            r'debug', r'test', r'staging', r'api/v\d', r'swagger', r'graphql',
            r'\.xml', r'sitemap', r'upload', r'\.json', r'\.yaml', r'\.yml',
        ]
        for url in urls:
            for pat in interesting_patterns:
                if re.search(pat, url, re.IGNORECASE):
                    results["interesting"].append(url)
                    break

        # ── Display ───────────────────────────────────────────────────────────
        ok(f"Retrieved [bold cyan]{len(urls)}[/bold cyan] unique URLs from Wayback Machine")

        if results["params"]:
            heading("Discovered URL Parameters", "blue")
            params_sorted = sorted(results["params"])
            t = Table(box=box.ROUNDED, border_style="blue", header_style="bold blue")
            t.add_column("#", style="dim", width=4)
            t.add_column("Parameter", style="cyan")
            for i, p in enumerate(params_sorted[:60], 1):
                t.add_row(str(i), p)
            console.print(t)
            if len(results["params"]) > 60:
                info(f"… and {len(results['params']) - 60} more parameters")

        if results["extensions"]:
            heading("File Extensions Found", "blue")
            ext_t = Table(box=box.ROUNDED, border_style="blue", show_header=False)
            ext_t.add_column("Ext", style="bold cyan", width=10)
            ext_t.add_column("Count", style="dim")
            for ext, count in sorted(results["extensions"].items(), key=lambda x: -x[1])[:20]:
                ext_t.add_row(f".{ext}", str(count))
            console.print(ext_t)

        if results["interesting"]:
            heading(f"Interesting URLs ({len(results['interesting'])} found)", "yellow")
            it = Table(box=box.ROUNDED, border_style="yellow", header_style="bold yellow")
            it.add_column("#", style="dim", width=4)
            it.add_column("URL", style="yellow")
            for i, url in enumerate(results["interesting"][:40], 1):
                it.add_row(str(i), url)
            console.print(it)

        results["params"] = sorted(results["params"])

    except Exception as e:
        err(f"Wayback Machine query failed: {e}")

    return results


# ── 32: URLScan.io Lookup ─────────────────────────────────────────────────────
# URLScan.io scans URLs and stores screenshots, DOM, technologies, IPs, etc.
# Their search API allows querying historical scans by domain.

def run_urlscan_lookup(domain: str) -> dict:
    """Search URLScan.io for historical scans of the target domain.

    URLScan records: page technologies, linked domains, IPs, resources,
    certificates, and cookies at scan time. Useful for:
    - Discovering third-party services used by the target
    - Finding historical IPs before CDN changes
    - Identifying tracking pixels and analytics

    API key (urlscan_key) increases rate limits but is optional.

    Args:
        domain: Bare domain name.

    Returns:
        Dict with "scans", "ips", "countries", "technologies" lists.
    """
    heading("URLScan.io — Historical Scan Data")
    session = make_session()
    results: dict = {"scans": [], "ips": set(), "countries": set(),
                     "technologies": set(), "domains": set()}

    headers = {}
    if CONFIG.has_urlscan:
        headers["API-Key"] = CONFIG.urlscan_key

    try:
        r = session.get(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": 50},
            headers=headers,
            timeout=15,
        )
        if r.status_code == 429:
            warn("URLScan.io rate limit hit — add urlscan_key in config for higher limits")
            return results
        r.raise_for_status()
        data = r.json()
        hits = data.get("results", [])

        if not hits:
            warn(f"No URLScan.io results for {domain}")
            return results

        ok(f"Found [bold cyan]{len(hits)}[/bold cyan] historical scans")

        for hit in hits:
            page = hit.get("page", {})
            task = hit.get("task", {})
            stats = hit.get("stats", {})

            scan_entry = {
                "url": page.get("url", ""),
                "ip": page.get("ip", ""),
                "country": page.get("country", ""),
                "server": page.get("server", ""),
                "title": page.get("title", ""),
                "date": task.get("time", "")[:19],
                "screenshot": hit.get("screenshot", ""),
            }
            results["scans"].append(scan_entry)

            if page.get("ip"):
                results["ips"].add(page["ip"])
            if page.get("country"):
                results["countries"].add(page["country"])

            # Technologies from verdicts
            for tech in hit.get("verdicts", {}).get("overall", {}).get("categories", []):
                results["technologies"].add(tech)

        # ── Display ───────────────────────────────────────────────────────────
        t = Table(
            box=box.ROUNDED, header_style="bold magenta", border_style="magenta",
            title=f"[bold magenta]URLScan.io Results for {domain}[/bold magenta]",
        )
        t.add_column("Date", style="dim", width=12)
        t.add_column("IP", style="cyan", width=16)
        t.add_column("Country", style="dim", width=5)
        t.add_column("Server", style="dim", width=18)
        t.add_column("Title", style="white")

        for scan in results["scans"][:15]:
            t.add_row(
                scan["date"][:10],
                scan["ip"],
                scan["country"],
                (scan["server"] or "")[:18],
                (scan["title"] or "")[:40],
            )
        console.print(t)

        if results["ips"]:
            info(f"Historical IPs: [bold cyan]{', '.join(sorted(results['ips']))}[/bold cyan]")
        if results["countries"]:
            info(f"Countries: {', '.join(sorted(results['countries']))}")
        if results["technologies"]:
            info(f"Technologies: {', '.join(sorted(results['technologies']))}")

        # Convert sets to sorted lists for JSON serialization
        results["ips"] = sorted(results["ips"])
        results["countries"] = sorted(results["countries"])
        results["technologies"] = sorted(results["technologies"])
        results["domains"] = sorted(results["domains"])

    except Exception as e:
        err(f"URLScan.io lookup failed: {e}")

    return results


# ── 33: GitHub OSINT ──────────────────────────────────────────────────────────
# Searches GitHub's code search API for domain mentions in public repositories.
# Also looks for organization accounts and public repositories.

def run_github_osint(domain: str) -> dict:
    """Search GitHub for domain mentions, leaked secrets, and org presence.

    Searches:
    - Code containing the domain string (may find API keys, config files)
    - Organization matching the company name
    - Public repositories with domain in description

    github_token in config increases rate limits from 10 to 30 searches/min.

    Args:
        domain: Bare domain name (e.g. "example.com").

    Returns:
        Dict with "code_results", "orgs", "repos", "leaks".
    """
    heading("GitHub OSINT")
    session = make_session()
    results: dict = {"code_results": [], "orgs": [], "repos": [], "leaks": []}

    headers = {"Accept": "application/vnd.github+json"}
    if CONFIG.has_github:
        headers["Authorization"] = f"Bearer {CONFIG.github_token}"
        ok("Using GitHub token — higher rate limits active")
    else:
        warn("No GitHub token — rate limited to 10 searches/min. Add github_token in config.")

    company = domain.split(".")[0]  # e.g. "example" from "example.com"

    # ── Code search for domain string ─────────────────────────────────────────
    try:
        info(f"Searching GitHub code for [bold]{domain}[/bold] …")
        r = session.get(
            "https://api.github.com/search/code",
            params={"q": f'"{domain}" NOT user:{company}', "per_page": 20},
            headers=headers,
            timeout=15,
        )
        if r.status_code == 403:
            warn("GitHub rate limit exceeded — try again later or add github_token")
        elif r.status_code == 200:
            items = r.json().get("items", [])
            ok(f"Code search: [bold cyan]{r.json().get('total_count', 0)}[/bold cyan] results")

            leak_patterns = re.compile(
                r'(?i)(api[_\-]?key|secret|password|token|credential|private[_\-]?key)',
                re.IGNORECASE,
            )
            for item in items[:20]:
                entry = {
                    "repo": item.get("repository", {}).get("full_name", ""),
                    "file": item.get("name", ""),
                    "path": item.get("path", ""),
                    "url": item.get("html_url", ""),
                }
                results["code_results"].append(entry)
                # Flag files that likely contain credentials
                if leak_patterns.search(item.get("name", "") + item.get("path", "")):
                    results["leaks"].append(entry)
    except Exception as e:
        warn(f"GitHub code search failed: {e}")

    # ── Organization lookup ───────────────────────────────────────────────────
    try:
        info(f"Looking up GitHub org: [bold]{company}[/bold] …")
        r = session.get(
            f"https://api.github.com/orgs/{company}",
            headers=headers,
            timeout=10,
        )
        if r.status_code == 200:
            org = r.json()
            results["orgs"].append({
                "login": org.get("login"),
                "name": org.get("name"),
                "public_repos": org.get("public_repos"),
                "followers": org.get("followers"),
                "blog": org.get("blog"),
                "location": org.get("location"),
                "email": org.get("email"),
                "description": org.get("description"),
            })
            ok(f"GitHub org found: [bold green]{org.get('login')}[/bold green]  "
               f"({org.get('public_repos', 0)} public repos)")

            # Get public repos
            r2 = session.get(
                f"https://api.github.com/orgs/{company}/repos",
                params={"per_page": 30, "sort": "updated"},
                headers=headers,
                timeout=10,
            )
            if r2.status_code == 200:
                for repo in r2.json():
                    results["repos"].append({
                        "name": repo.get("name"),
                        "description": repo.get("description", "")[:60],
                        "stars": repo.get("stargazers_count", 0),
                        "language": repo.get("language", ""),
                        "url": repo.get("html_url", ""),
                        "updated": repo.get("updated_at", "")[:10],
                    })
        elif r.status_code == 404:
            info(f"No GitHub organization found for '{company}'")
    except Exception as e:
        warn(f"GitHub org lookup failed: {e}")

    # ── Display ───────────────────────────────────────────────────────────────
    if results["orgs"]:
        org = results["orgs"][0]
        t = Table(box=box.ROUNDED, show_header=False, border_style="green", padding=(0, 2))
        t.add_column("Field", style="bold green", width=18)
        t.add_column("Value", style="white")
        for k, v in org.items():
            if v:
                t.add_row(k.replace("_", " ").title(), str(v))
        console.print(t)

    if results["repos"]:
        heading(f"Public Repositories ({len(results['repos'])})", "blue")
        rt = Table(box=box.ROUNDED, border_style="blue", header_style="bold blue")
        rt.add_column("Repository", style="cyan", width=30)
        rt.add_column("Lang", style="dim", width=12)
        rt.add_column("⭐", style="yellow", width=6)
        rt.add_column("Updated", style="dim", width=11)
        rt.add_column("Description", style="white")
        for repo in results["repos"][:15]:
            rt.add_row(
                repo["name"], repo["language"] or "",
                str(repo["stars"]), repo["updated"],
                (repo["description"] or "")[:50],
            )
        console.print(rt)

    if results["code_results"]:
        heading(f"Code Results ({len(results['code_results'])})", "yellow")
        ct = Table(box=box.ROUNDED, border_style="yellow", header_style="bold yellow")
        ct.add_column("Repository", style="cyan", width=32)
        ct.add_column("File", style="yellow", width=28)
        ct.add_column("Path", style="dim")
        for item in results["code_results"][:15]:
            ct.add_row(item["repo"], item["file"], item["path"][:50])
        console.print(ct)

    if results["leaks"]:
        heading(f"Potential Credential Leaks ({len(results['leaks'])})", "red")
        for leak in results["leaks"]:
            err(f"[bold red]{leak['repo']}[/bold red] — {leak['file']} — {leak['url']}")

    if not any([results["orgs"], results["code_results"]]):
        info("No GitHub results found for this domain/company")

    return results


# ── 34: AlienVault OTX Lookup ─────────────────────────────────────────────────
# Open Threat Exchange — free community threat intelligence.
# Returns pulses (threat reports), passive DNS, URLs, and malware hashes.

def run_otx_lookup(domain: str) -> dict:
    """Query AlienVault OTX for threat intelligence on a domain.

    Returns:
    - Threat pulses (active reports mentioning this domain)
    - Passive DNS history (historical IP resolutions)
    - Malicious URLs reported for this domain
    - General reputation and risk score

    otx_key in config provides full access (free account at otx.alienvault.com).

    Args:
        domain: Bare domain name.

    Returns:
        Dict with "pulses", "passive_dns", "urls", "reputation".
    """
    heading("AlienVault OTX — Threat Intelligence")
    session = make_session()
    results: dict = {"pulses": [], "passive_dns": [], "urls": [], "reputation": {}}

    headers = {}
    if CONFIG.has_otx:
        headers["X-OTX-API-KEY"] = CONFIG.otx_key
        ok("OTX API key active")
    else:
        warn("No OTX API key — using unauthenticated access (limited). Add otx_key in config.")

    base = "https://otx.alienvault.com/api/v1/indicators/domain"

    # ── General info & pulses ─────────────────────────────────────────────────
    try:
        r = session.get(f"{base}/{domain}/general", headers=headers, timeout=15)
        if r.status_code == 200:
            data = r.json()
            pulse_info = data.get("pulse_info", {})
            pulses = pulse_info.get("pulses", [])
            results["reputation"] = {
                "pulse_count": pulse_info.get("count", 0),
                "validation": data.get("validation", []),
                "base_indicator": data.get("base_indicator", {}),
            }

            ok(f"OTX pulses: [bold {'red' if pulses else 'green'}]"
               f"{len(pulses)}[/bold {'red' if pulses else 'green'}] "
               f"{'threat report(s) found!' if pulses else '(none — clean)'}")

            for pulse in pulses[:10]:
                results["pulses"].append({
                    "name": pulse.get("name", ""),
                    "description": pulse.get("description", "")[:100],
                    "created": pulse.get("created", "")[:10],
                    "author": pulse.get("author_name", ""),
                    "tags": pulse.get("tags", []),
                })
    except Exception as e:
        warn(f"OTX general lookup failed: {e}")

    # ── Passive DNS ───────────────────────────────────────────────────────────
    try:
        r = session.get(f"{base}/{domain}/passive_dns", headers=headers, timeout=12)
        if r.status_code == 200:
            for entry in r.json().get("passive_dns", [])[:20]:
                results["passive_dns"].append({
                    "address": entry.get("address", ""),
                    "hostname": entry.get("hostname", ""),
                    "first": entry.get("first", "")[:10],
                    "last": entry.get("last", "")[:10],
                    "record_type": entry.get("record_type", ""),
                })
    except Exception:
        pass

    # ── Malicious URLs ────────────────────────────────────────────────────────
    try:
        r = session.get(f"{base}/{domain}/url_list", headers=headers, timeout=12)
        if r.status_code == 200:
            for entry in r.json().get("url_list", [])[:15]:
                if entry.get("result", {}).get("safebrowsing", {}).get("threat"):
                    results["urls"].append({
                        "url": entry.get("url", ""),
                        "threat": entry.get("result", {}).get("safebrowsing", {}).get("threat", ""),
                        "date": entry.get("date", "")[:10],
                    })
    except Exception:
        pass

    # ── Display ───────────────────────────────────────────────────────────────
    if results["pulses"]:
        heading(f"Threat Pulses ({len(results['pulses'])})", "red")
        pt = Table(box=box.ROUNDED, border_style="red", header_style="bold red")
        pt.add_column("Date", style="dim", width=11)
        pt.add_column("Author", style="dim", width=16)
        pt.add_column("Pulse Name", style="bold red")
        for pulse in results["pulses"]:
            pt.add_row(pulse["created"], pulse["author"], pulse["name"])
        console.print(pt)

    if results["passive_dns"]:
        heading(f"Passive DNS History ({len(results['passive_dns'])} records)", "cyan")
        dt = Table(box=box.ROUNDED, border_style="cyan", header_style="bold cyan")
        dt.add_column("IP Address", style="cyan", width=18)
        dt.add_column("Type", style="dim", width=8)
        dt.add_column("First Seen", style="dim", width=12)
        dt.add_column("Last Seen", style="dim", width=12)
        for entry in results["passive_dns"]:
            dt.add_row(entry["address"], entry["record_type"],
                       entry["first"], entry["last"])
        console.print(dt)

    if results["urls"]:
        heading(f"Flagged URLs ({len(results['urls'])})", "red")
        for u in results["urls"]:
            err(f"{u['threat']}: {u['url']}")

    if not results["pulses"] and not results["urls"]:
        ok(f"[bold green]{domain}[/bold green] — no active threat pulses in OTX")

    return results


# ── 35: DNS Zone Transfer Attempt ────────────────────────────────────────────
# Attempts AXFR (zone transfer) against all nameservers for the domain.
# A successful zone transfer is a critical misconfiguration — it leaks the
# entire DNS zone including internal hostnames and IP addresses.

def run_zone_transfer(domain: str) -> dict:
    """Attempt DNS zone transfer (AXFR) against all domain nameservers.

    A misconfigured nameserver that allows zone transfers reveals ALL DNS
    records for the domain — internal hostnames, IPs, mail servers, etc.
    This is rarely misconfigured on public nameservers but is critical when found.

    Args:
        domain: Bare domain name.

    Returns:
        Dict with "vulnerable" bool, "nameservers" list, "records" list.
    """
    heading("DNS Zone Transfer (AXFR)")
    results: dict = {"vulnerable": False, "nameservers": [], "records": []}

    try:
        from harvestx.utils import HAS_DNSPYTHON
        if not HAS_DNSPYTHON:
            warn("dnspython required  (pip install dnspython)")
            return results

        import dns.resolver
        import dns.zone
        import dns.query
        import dns.exception

        resolver = dns.resolver.Resolver()
        resolver.timeout = 5
        resolver.lifetime = 8

        # ── Get nameservers ───────────────────────────────────────────────────
        try:
            ns_records = resolver.resolve(domain, "NS")
            nameservers = [str(r.target).rstrip(".") for r in ns_records]
        except Exception:
            err(f"Could not resolve NS records for {domain}")
            return results

        results["nameservers"] = nameservers
        info(f"Attempting AXFR against {len(nameservers)} nameserver(s): "
             f"{', '.join(nameservers)}")

        for ns in nameservers:
            ns_ip = None
            try:
                ns_ip = socket.gethostbyname(ns)
            except Exception:
                warn(f"Cannot resolve nameserver: {ns}")
                continue

            info(f"Trying AXFR against [bold]{ns}[/bold] ({ns_ip}) …")
            try:
                z = dns.zone.from_xfr(dns.query.xfr(ns_ip, domain, timeout=10))
                # If we get here, the zone transfer succeeded
                results["vulnerable"] = True
                records = []
                for name, node in z.nodes.items():
                    for rdataset in node.rdatasets:
                        for rdata in rdataset:
                            records.append({
                                "name": str(name),
                                "ttl": rdataset.ttl,
                                "type": dns.rdatatype.to_text(rdataset.rdtype),
                                "value": str(rdata),
                            })
                results["records"].extend(records)

                err(f"[bold red]ZONE TRANSFER SUCCEEDED[/bold red] via {ns} — "
                    f"{len(records)} records leaked!")

                t = Table(
                    box=box.ROUNDED, border_style="red", header_style="bold red",
                    title=f"[bold red]AXFR Zone Data — {domain}[/bold red]",
                )
                t.add_column("Name", style="yellow", width=30)
                t.add_column("Type", style="bold red", width=8)
                t.add_column("Value", style="white")
                for rec in records[:60]:
                    t.add_row(rec["name"], rec["type"], rec["value"])
                console.print(t)
                if len(records) > 60:
                    warn(f"… {len(records) - 60} more records (save to file for full output)")

            except dns.exception.FormError:
                ok(f"{ns}: zone transfer [bold green]refused[/bold green]")
            except Exception:
                ok(f"{ns}: zone transfer [bold green]refused/failed[/bold green]")

        if not results["vulnerable"]:
            ok("Zone transfer not permitted on any nameserver — correctly configured")

    except ImportError:
        warn("DNS zone transfer requires dns.zone and dns.query (pip install dnspython)")
    except Exception as e:
        err(f"Zone transfer attempt failed: {e}")

    return results


# ── 36: Breach Check (HaveIBeenPwned) ────────────────────────────────────────
# Checks if the domain appears in any known data breaches.
# The domain breach endpoint is free (no key required for domain search).

def run_breach_check(domain: str) -> dict:
    """Check HaveIBeenPwned for data breaches associated with the domain.

    The HIBP breach API allows querying breaches by domain — this reveals
    whether corporate email accounts from this domain have appeared in
    publicly known data breaches.

    Args:
        domain: Bare domain name.

    Returns:
        Dict with "breaches" list, "breach_count", "pwned_accounts".
    """
    heading("HaveIBeenPwned — Domain Breach Check")
    session = make_session()
    results: dict = {"breaches": [], "breach_count": 0, "pwned_accounts": 0}

    try:
        info(f"Checking HIBP for breaches affecting [bold]{domain}[/bold] …")
        # Domain-level breach search — no API key required
        r = session.get(
            f"https://haveibeenpwned.com/api/v3/breaches",
            params={"domain": domain},
            headers={"User-Agent": "HARVESTX-OSINT"},
            timeout=15,
        )

        if r.status_code == 200:
            breaches = r.json()
            results["breach_count"] = len(breaches)

            if not breaches:
                ok(f"[bold green]{domain}[/bold green] — no domain-specific breaches in HIBP")
            else:
                err(f"[bold red]{len(breaches)}[/bold red] breach(es) found for {domain}!")

                t = Table(
                    box=box.ROUNDED, border_style="red", header_style="bold red",
                    title=f"[bold red]HIBP Breaches for {domain}[/bold red]",
                )
                t.add_column("Breach", style="bold red", width=22)
                t.add_column("Date", style="dim", width=12)
                t.add_column("Accounts", style="yellow", width=12)
                t.add_column("Data Types", style="white")

                total_accounts = 0
                for breach in breaches:
                    count = breach.get("PwnCount", 0)
                    total_accounts += count
                    data_types = ", ".join(breach.get("DataClasses", [])[:5])
                    t.add_row(
                        breach.get("Name", ""),
                        breach.get("BreachDate", ""),
                        f"{count:,}",
                        data_types[:60],
                    )
                    results["breaches"].append({
                        "name": breach.get("Name"),
                        "date": breach.get("BreachDate"),
                        "count": count,
                        "data_classes": breach.get("DataClasses", []),
                        "description": breach.get("Description", "")[:200],
                    })

                results["pwned_accounts"] = total_accounts
                console.print(t)
                err(f"Total accounts in breaches: [bold red]{total_accounts:,}[/bold red]")

        elif r.status_code == 404:
            ok(f"[bold green]{domain}[/bold green] — no domain-level breaches found")
        else:
            warn(f"HIBP returned HTTP {r.status_code}")

    except Exception as e:
        err(f"Breach check failed: {e}")

    return results


# ── 37: Hunter.io Email Discovery ────────────────────────────────────────────
# Queries Hunter.io for email addresses associated with the target domain.
# Free tier: 25 searches/month. Returns names, job titles, and email formats.

def run_hunter_emails(domain: str) -> dict:
    """Discover employee emails using Hunter.io's domain search API.

    Returns verified and unverified email addresses found for the domain,
    along with discovered email format patterns (e.g. {first}.{last}@domain).

    hunter_key required (free: 25 searches/month at hunter.io/api-keys).

    Args:
        domain: Bare domain name.

    Returns:
        Dict with "emails", "pattern", "total", "organization".
    """
    heading("Hunter.io — Email Discovery")
    session = make_session()
    results: dict = {"emails": [], "pattern": "", "total": 0, "organization": ""}

    if not CONFIG.has_hunter:
        warn("No Hunter.io API key configured. Add hunter_key in ~/.harvestx/config.yml")
        info("Free tier: 25 searches/month — sign up at https://hunter.io/api-keys")
        return results

    try:
        r = session.get(
            "https://api.hunter.io/v2/domain-search",
            params={
                "domain": domain,
                "api_key": CONFIG.hunter_key,
                "limit": 100,
            },
            timeout=15,
        )

        if r.status_code == 401:
            err("Invalid Hunter.io API key")
            return results
        if r.status_code == 429:
            warn("Hunter.io rate limit — free tier exhausted for this month")
            return results

        r.raise_for_status()
        data = r.json().get("data", {})

        results["total"] = data.get("total", 0)
        results["pattern"] = data.get("pattern", "")
        results["organization"] = data.get("organization", "")

        ok(f"Hunter.io: [bold cyan]{results['total']}[/bold cyan] emails found for {domain}")
        if results["pattern"]:
            info(f"Email format: [bold]{results['pattern']}@{domain}[/bold]")
        if results["organization"]:
            info(f"Organization: [bold]{results['organization']}[/bold]")

        emails = data.get("emails", [])
        for email in emails:
            results["emails"].append({
                "email": email.get("value", ""),
                "first_name": email.get("first_name", ""),
                "last_name": email.get("last_name", ""),
                "position": email.get("position", ""),
                "department": email.get("department", ""),
                "confidence": email.get("confidence", 0),
                "verified": email.get("verification", {}).get("status", "unknown"),
            })

        if results["emails"]:
            t = Table(
                box=box.ROUNDED, border_style="green", header_style="bold green",
                title=f"[bold green]Emails found via Hunter.io[/bold green]",
            )
            t.add_column("Email", style="green", width=36)
            t.add_column("Name", style="white", width=22)
            t.add_column("Position", style="dim", width=24)
            t.add_column("Dept", style="dim", width=12)
            t.add_column("%", style="cyan", width=5)
            for e in results["emails"]:
                t.add_row(
                    e["email"],
                    f"{e['first_name']} {e['last_name']}".strip(),
                    (e["position"] or "")[:24],
                    (e["department"] or "")[:12],
                    str(e["confidence"]),
                )
            console.print(t)

    except Exception as e:
        err(f"Hunter.io lookup failed: {e}")

    return results


# ── 38: Social Media Profile Discovery ───────────────────────────────────────
# Checks whether the company has profiles on major social platforms.
# Derives candidate handles from the domain name and probes each platform.

def run_social_discovery(domain: str) -> dict:
    """Map the target's social media presence across major platforms.

    Generates handle candidates from the domain name and checks each
    platform URL for a valid profile (HTTP 200 response).

    Does not require any API keys.

    Args:
        domain: Bare domain name.

    Returns:
        Dict with "found" list of {platform, url, status} entries.
    """
    heading("Social Media Profile Discovery")
    session = make_session()
    results: dict = {"found": [], "checked": []}

    # Generate handle candidates from the domain
    parts = domain.replace("-", "").replace("_", "").split(".")
    company = parts[0]
    candidates = list({
        company,
        company.lower(),
        company.replace("-", ""),
        company.replace("_", ""),
        ".".join(parts[:-1]),  # full name without TLD
    })

    info(f"Checking [bold]{len(SOCIAL_PLATFORMS)}[/bold] platforms × "
         f"[bold]{len(candidates)}[/bold] handle candidates …")

    found: list[dict] = []
    checked: list[dict] = []

    def probe(platform: str, template: str, handle: str) -> dict | None:
        url = template.format(name=handle)
        try:
            r = session.head(url, timeout=8, allow_redirects=True)
            status = r.status_code
            # 200 = exists, 404 = not found, 302 = redirect (may still exist)
            if status == 200:
                return {"platform": platform, "handle": handle, "url": url,
                        "status": "FOUND", "http": status}
            elif status in (301, 302):
                # Follow redirect and re-check
                final_url = r.url
                if domain.split(".")[0].lower() in final_url.lower() or handle in final_url.lower():
                    return {"platform": platform, "handle": handle, "url": final_url,
                            "status": "FOUND (redirect)", "http": status}
        except Exception:
            pass
        return None

    tasks = []
    for platform, template in SOCIAL_PLATFORMS.items():
        for handle in candidates:
            tasks.append((platform, template, handle))

    with concurrent.futures.ThreadPoolExecutor(max_workers=15) as ex:
        futures = {ex.submit(probe, p, t, h): (p, h) for p, t, h in tasks}
        for fut in concurrent.futures.as_completed(futures):
            result = fut.result()
            if result:
                # Deduplicate — only keep first found per platform
                if not any(f["platform"] == result["platform"] for f in found):
                    found.append(result)

    results["found"] = sorted(found, key=lambda x: x["platform"])

    if results["found"]:
        t = Table(
            box=box.ROUNDED, border_style="cyan", header_style="bold cyan",
            title=f"[bold cyan]{len(results['found'])} Social Profiles Found[/bold cyan]",
        )
        t.add_column("Platform", style="bold cyan", width=22)
        t.add_column("Handle", style="green", width=20)
        t.add_column("URL", style="white")
        for entry in results["found"]:
            t.add_row(entry["platform"], entry["handle"], entry["url"])
        console.print(t)
    else:
        warn("No social media profiles found for the derived handles")
        info(f"Tried handles: {', '.join(candidates)}")

    return results


# ── 39: GreyNoise IP Classification ──────────────────────────────────────────
# GreyNoise classifies internet-scanning IPs as benign, malicious, or unknown.
# The community API is free (no key needed for basic lookup).

def run_greynoise_check(target: str) -> dict:
    """Classify the target IP using GreyNoise community data.

    GreyNoise distinguishes between:
    - Benign scanners (e.g. Shodan, security researchers)
    - Malicious actors (known bad IPs, botnets, exploit scanners)
    - Unknown (not seen in recent internet scans)

    greynoise_key (free) unlocks full context. Community API works without key.

    Args:
        target: Domain or IP address.

    Returns:
        Dict with "ip", "classification", "name", "tags", "noise", "riot".
    """
    heading("GreyNoise — IP Classification")
    session = make_session()
    results: dict = {"ip": "", "classification": "", "name": "", "tags": [],
                     "noise": False, "riot": False}

    ip = resolve_ip(target)
    if not ip:
        err(f"Cannot resolve: {target}")
        return results

    results["ip"] = ip
    ok(f"Querying GreyNoise for [bold cyan]{ip}[/bold cyan]")

    # ── Community API (free, no key needed) ───────────────────────────────────
    try:
        headers = {}
        if CONFIG.has_greynoise:
            headers["key"] = CONFIG.greynoise_key

        r = session.get(
            f"https://api.greynoise.io/v3/community/{ip}",
            headers=headers,
            timeout=12,
        )

        if r.status_code == 200:
            data = r.json()
            results.update({
                "classification": data.get("classification", "unknown"),
                "name": data.get("name", ""),
                "noise": data.get("noise", False),
                "riot": data.get("riot", False),
                "link": data.get("link", ""),
                "message": data.get("message", ""),
            })

            cls = results["classification"]
            cls_color = {
                "malicious": "bold red",
                "benign": "bold green",
                "unknown": "dim",
            }.get(cls, "white")

            ok(f"Classification: [{cls_color}]{cls.upper()}[/{cls_color}]")

            if results["name"]:
                info(f"Identified as: [bold]{results['name']}[/bold]")
            if results["noise"]:
                info("This IP is actively scanning the internet ([bold]noise[/bold])")
            if results["riot"]:
                ok("RIOT: This IP belongs to a [bold green]trusted[/bold green] "
                   "service (CDN, cloud provider, etc.)")

            if cls == "malicious":
                err("GreyNoise has flagged this IP as [bold red]MALICIOUS[/bold red]")

        elif r.status_code == 404:
            info(f"{ip} — not seen by GreyNoise scanners recently")
            results["classification"] = "not_seen"
        elif r.status_code == 429:
            warn("GreyNoise rate limit — add greynoise_key in config for higher limits")
        else:
            warn(f"GreyNoise returned HTTP {r.status_code}")

    except Exception as e:
        err(f"GreyNoise lookup failed: {e}")

    # ── Full API (if key available) ────────────────────────────────────────────
    if CONFIG.has_greynoise and results.get("classification") not in ("", "not_seen"):
        try:
            r2 = session.get(
                f"https://api.greynoise.io/v2/noise/context/{ip}",
                headers={"key": CONFIG.greynoise_key},
                timeout=12,
            )
            if r2.status_code == 200:
                ctx = r2.json()
                results["tags"] = ctx.get("tags", [])
                results["cve"] = ctx.get("cve", [])
                results["vpn"] = ctx.get("vpn", False)
                results["tor"] = ctx.get("tor", False)
                results["bot"] = ctx.get("bot", False)

                if results["tags"]:
                    info(f"GreyNoise tags: [bold]{', '.join(results['tags'][:8])}[/bold]")
                if results.get("cve"):
                    err(f"Associated CVEs: [bold red]{', '.join(results['cve'][:5])}[/bold red]")
                if results.get("tor"):
                    err("This IP is a [bold red]Tor node[/bold red]")
                if results.get("vpn"):
                    warn("This IP is a [yellow]VPN exit node[/yellow]")
        except Exception:
            pass

    return results


# ── 40: Deep OSINT Pipeline ───────────────────────────────────────────────────
# Orchestrates all new OSINT modules in a logical sequence.
# Produces a comprehensive intelligence picture of the target.

def run_deep_osint(domain: str) -> dict:
    """Run the full OSINT intelligence pipeline against a target.

    Executes all deep OSINT modules in sequence:
    31. Wayback URLs       — historical URL discovery
    32. URLScan.io         — historical scan data
    33. GitHub OSINT       — code and org search
    34. AlienVault OTX     — threat intelligence
    35. Zone Transfer      — DNS AXFR attempt
    36. Breach Check       — HIBP domain breach lookup
    37. Hunter Emails      — email discovery
    38. Social Discovery   — social media presence
    39. GreyNoise          — IP classification

    Args:
        domain: Bare domain name.

    Returns:
        Dict aggregating results from all OSINT modules.
    """
    heading(f"Deep OSINT Pipeline — {domain}", "color(196)")
    results: dict = {"target": domain}

    modules = [
        ("wayback", "Wayback Machine", run_wayback_urls, [domain]),
        ("urlscan", "URLScan.io", run_urlscan_lookup, [domain]),
        ("github", "GitHub OSINT", run_github_osint, [domain]),
        ("otx", "AlienVault OTX", run_otx_lookup, [domain]),
        ("zone_transfer", "Zone Transfer", run_zone_transfer, [domain]),
        ("breach", "Breach Check", run_breach_check, [domain]),
        ("hunter", "Hunter.io Emails", run_hunter_emails, [domain]),
        ("social", "Social Discovery", run_social_discovery, [domain]),
        ("greynoise", "GreyNoise", run_greynoise_check, [domain]),
    ]

    for key, name, fn, args in modules:
        try:
            results[key] = fn(*args)
        except Exception as e:
            warn(f"{name} failed: {e}")
            results[key] = {}

    # ── Intelligence Summary ───────────────────────────────────────────────────
    heading("Deep OSINT Intelligence Summary", "color(226)")

    t = Table(box=box.ROUNDED, border_style="cyan", header_style="bold white",
              title="[bold white]OSINT Results Summary[/bold white]")
    t.add_column("Module", style="bold cyan", width=22)
    t.add_column("Findings", style="white")
    t.add_column("Risk", style="dim", width=12)

    def _risk_color(level: str) -> str:
        return {"CRITICAL": "bold red", "HIGH": "red",
                "MEDIUM": "yellow", "LOW": "cyan", "INFO": "dim"}.get(level, "white")

    summary_rows = [
        ("Wayback Machine", f"{len(results.get('wayback', {}).get('urls', []))} URLs  |  "
         f"{len(results.get('wayback', {}).get('interesting', []))} interesting", "INFO"),
        ("URLScan.io", f"{len(results.get('urlscan', {}).get('scans', []))} scans  |  "
         f"{len(results.get('urlscan', {}).get('ips', []))} historical IPs", "INFO"),
        ("GitHub", f"{len(results.get('github', {}).get('repos', []))} repos  |  "
         f"{len(results.get('github', {}).get('leaks', []))} potential leaks",
         "HIGH" if results.get("github", {}).get("leaks") else "INFO"),
        ("OTX", f"{results.get('otx', {}).get('reputation', {}).get('pulse_count', 0)} threat pulses",
         "HIGH" if results.get("otx", {}).get("pulses") else "INFO"),
        ("Zone Transfer", "VULNERABLE!" if results.get("zone_transfer", {}).get("vulnerable") else "Secure",
         "CRITICAL" if results.get("zone_transfer", {}).get("vulnerable") else "INFO"),
        ("Breaches (HIBP)", f"{results.get('breach', {}).get('breach_count', 0)} breaches  |  "
         f"{results.get('breach', {}).get('pwned_accounts', 0):,} accounts",
         "HIGH" if results.get("breach", {}).get("breach_count") else "INFO"),
        ("Hunter.io Emails", f"{results.get('hunter', {}).get('total', 0)} emails found",
         "MEDIUM" if results.get("hunter", {}).get("total") else "INFO"),
        ("Social Discovery", f"{len(results.get('social', {}).get('found', []))} profiles found",
         "INFO"),
        ("GreyNoise", results.get("greynoise", {}).get("classification", "unknown").upper(),
         "HIGH" if results.get("greynoise", {}).get("classification") == "malicious" else "INFO"),
    ]

    for module, finding, risk in summary_rows:
        color = _risk_color(risk)
        t.add_row(module, finding, f"[{color}]{risk}[/{color}]")

    console.print(t)
    return results


# ═════════════════════════════════════════════════════════════════════════════
# SCAN PROFILES
#
# Each profile runs a cluster of thematically related modules in parallel,
# then cross-correlates their results to produce insights that no single
# module could surface on its own.
#
# Profile functions follow this convention:
#   run_<profile>(domain, [url]) -> dict
#     "target"      — the scanned domain
#     "modules_run" — list of sub-module keys that completed
#     "insights"    — list of cross-module insight strings
#     "score"       — overall risk label: CRITICAL / HIGH / MEDIUM / LOW / CLEAR
#     "<module>"    — raw result from each sub-module
# ═════════════════════════════════════════════════════════════════════════════

def _parallel_run(tasks: list[tuple[str, callable, list]]) -> dict:
    """Run (key, fn, args) tasks in parallel; return {key: result}.

    Silent failures return {} for that key so the profile keeps running.
    """
    results: dict = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futures = {ex.submit(fn, *args): key for key, fn, args in tasks}
        for fut in concurrent.futures.as_completed(futures):
            key = futures[fut]
            try:
                results[key] = fut.result()
            except Exception as exc:
                warn(f"[{key}] failed: {exc}")
                results[key] = {}
    return results


def _score_from_findings(findings: list[dict]) -> str:
    """Derive an overall risk score from a list of finding dicts."""
    sevs = {f.get("severity") for f in findings}
    for label in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
        if label in sevs:
            return label
    return "CLEAR"


def _profile_summary(title: str, rows: list[tuple[str, str, str]]) -> None:
    """Print a compact coloured summary table for a profile."""
    _risk_color = lambda s: {
        "CRITICAL": "bold red", "HIGH": "red",
        "MEDIUM": "yellow", "LOW": "cyan",
    }.get(s, "dim")

    t = Table(box=box.ROUNDED, border_style="dim",
              header_style="bold white",
              title=f"[bold white]{title}[/bold white]")
    t.add_column("Module", style="bold cyan", width=24)
    t.add_column("Result", style="white")
    t.add_column("Risk", width=10)
    for module, result, risk in rows:
        t.add_row(module, result, f"[{_risk_color(risk)}]{risk}[/{_risk_color(risk)}]")
    console.print(t)


# ─────────────────────────────────────────────────────────────────────────────
# 1. Quick Scan  — fast 6-module surface overview
# ─────────────────────────────────────────────────────────────────────────────

def run_quick_scan(domain: str, url: str = "") -> dict:
    """Fast surface-level overview: WHOIS · DNS · SSL · IP Geo · WAF · HTTP Headers.

    Runs all six modules in parallel (~15 seconds end-to-end).  Produces an
    overall risk label and a list of actionable insights.

    Args:
        domain: Bare domain name (e.g. "example.com").
        url:    Full URL; auto-constructed if omitted.

    Returns:
        Aggregated result dict with an "insights" and "score" key.
    """
    from harvestx.modules import (
        run_whois, run_dns, run_ssl_info, run_ip_geo,
        run_waf_detect, run_http_headers,
    )
    if not url:
        url = ensure_url(domain)

    heading(f"Quick Scan — {domain}", "bold green")

    r = _parallel_run([
        ("whois",   run_whois,       [domain]),
        ("dns",     run_dns,         [domain]),
        ("ssl",     run_ssl_info,    [domain]),
        ("geo",     run_ip_geo,      [domain]),
        ("waf",     run_waf_detect,  [url]),
        ("headers", run_http_headers,[url]),
    ])

    insights: list[str] = []
    findings: list[dict] = []

    # ── WHOIS insights ────────────────────────────────────────────────────────
    whois = r.get("whois", {})
    if whois.get("Expires"):
        insights.append(f"Domain expires: {whois['Expires']}")
    if whois.get("Registrar"):
        insights.append(f"Registrar: {whois['Registrar']}")

    # ── DNS insights ──────────────────────────────────────────────────────────
    dns = r.get("dns", {})
    a_records = dns.get("A", [])
    if len(a_records) > 2:
        insights.append(f"Load-balanced: {len(a_records)} A records")
    if not dns.get("MX"):
        insights.append("No MX records — domain may not send/receive mail")
    if not dns.get("TXT"):
        insights.append("No TXT records — SPF/DMARC likely missing")

    # ── SSL insights ──────────────────────────────────────────────────────────
    ssl_r = r.get("ssl", {})
    if ssl_r.get("days_left") is not None and int(ssl_r.get("days_left", 999)) < 30:
        insights.append(f"SSL cert expires in {ssl_r['days_left']} days — renew soon")
        findings.append({"severity": "HIGH", "title": "SSL expiry imminent"})
    if ssl_r.get("self_signed"):
        insights.append("Self-signed certificate detected")
        findings.append({"severity": "MEDIUM", "title": "Self-signed cert"})

    # ── Security headers insights ─────────────────────────────────────────────
    headers = r.get("headers", {})
    missing = [h for h in ("Strict-Transport-Security", "Content-Security-Policy",
                            "X-Frame-Options", "X-Content-Type-Options")
               if h not in headers]
    if missing:
        insights.append(f"Missing security headers: {', '.join(missing)}")
        findings.append({"severity": "MEDIUM",
                          "title": f"{len(missing)} security headers absent"})

    # ── WAF insights ──────────────────────────────────────────────────────────
    waf = r.get("waf", {})
    if not waf:
        insights.append("No WAF / CDN detected — origin exposed directly")
        findings.append({"severity": "LOW", "title": "No WAF detected"})
    else:
        waf_name = list(waf.keys())[0] if waf else "unknown"
        insights.append(f"WAF/CDN detected: {waf_name}")

    # ── Geo insights ──────────────────────────────────────────────────────────
    geo = r.get("geo", {})
    if geo.get("proxy"):
        insights.append("IP flagged as proxy / VPN / hosting")
    if geo.get("country"):
        insights.append(f"Hosted in: {geo.get('city', '')} {geo.get('country', '')}")

    score = _score_from_findings(findings)
    r.update({"target": domain, "insights": insights, "score": score,
               "modules_run": list(r.keys())})

    _profile_summary("Quick Scan Summary", [
        ("WHOIS",   whois.get("Registrar", "—"),
         "INFO"),
        ("DNS",     f"{len(dns.get('A',[]))} A  ·  {len(dns.get('MX',[]))} MX  ·  {len(dns.get('NS',[]))} NS",
         "INFO"),
        ("SSL",     ssl_r.get("issuer", {}).get("O", "—"),
         "HIGH" if ssl_r.get("days_left", 999) < 30 else "INFO"),
        ("IP / Geo",f"{geo.get('ip','—')}  {geo.get('country','')}",
         "LOW" if geo.get("proxy") else "INFO"),
        ("WAF",     list(waf.keys())[0] if waf else "None detected",
         "LOW" if not waf else "INFO"),
        ("Headers", f"{len(missing)} missing",
         "MEDIUM" if missing else "INFO"),
    ])
    if insights:
        heading("Insights", "bold green")
        for i in insights:
            info(i)

    return r


# ─────────────────────────────────────────────────────────────────────────────
# 2. DNS Deep Dive  — complete DNS posture
# ─────────────────────────────────────────────────────────────────────────────

def run_dns_deep(domain: str) -> dict:
    """Complete DNS analysis: Records · DNSSEC · Zone Transfer · CT Logs · PTR.

    Runs all DNS-related checks in parallel, then cross-references results to
    surface zone leakage, DNSSEC gaps, CDN usage, and subdomain exposure.

    Args:
        domain: Bare domain name.

    Returns:
        Aggregated DNS result dict with "insights" and "score".
    """
    from harvestx.modules import run_dns, run_ct_logs, run_ip_geo
    heading(f"DNS Deep Dive — {domain}", "bold cyan")

    r = _parallel_run([
        ("records",       run_dns,           [domain]),
        ("dnssec",        run_dnssec_check,  [domain]),
        ("zone_transfer", run_zone_transfer, [domain]),
        ("ct_logs",       run_ct_logs,       [domain]),
    ])

    insights: list[str] = []
    findings: list[dict] = []
    records = r.get("records", {})

    # A / AAAA
    a = records.get("A", [])
    aaaa = records.get("AAAA", [])
    if len(a) > 1:
        insights.append(f"{len(a)} A records — likely load-balanced or multi-CDN")
    if not aaaa:
        insights.append("No AAAA records — IPv6 not configured")

    # CDN detection via CNAME
    cdn_keywords = ["cloudfront", "akamai", "fastly", "cloudflare",
                    "cdn", "edgekey", "akadns", "amazonaws"]
    for cname in records.get("CNAME", []):
        for kw in cdn_keywords:
            if kw in str(cname).lower():
                insights.append(f"CDN identified via CNAME: {cname} ({kw})")
                break

    # MX — mail server exposure
    mx = records.get("MX", [])
    if mx:
        insights.append(f"{len(mx)} mail server(s): {', '.join(str(m) for m in mx[:3])}")
    else:
        insights.append("No MX records — domain does not receive email")

    # TXT / SPF quick check
    txt_records = records.get("TXT", [])
    spf_found = any("v=spf1" in str(t) for t in txt_records)
    dmarc_found = any("v=DMARC1" in str(t) for t in txt_records)
    if not spf_found:
        insights.append("No SPF record in TXT — email spoofing possible")
        findings.append({"severity": "HIGH", "title": "No SPF"})
    if not dmarc_found:
        insights.append("No DMARC in TXT — domain unprotected against spoofing")
        findings.append({"severity": "HIGH", "title": "No DMARC"})

    # TTL anomalies
    # (low TTL signals DDoS protection or frequent DNS changes)
    soa = records.get("SOA", [])
    if soa:
        insights.append(f"SOA: {str(soa[0])[:80]}")

    # DNSSEC
    dnssec = r.get("dnssec", {})
    if not dnssec.get("signed"):
        insights.append("DNSSEC unsigned — DNS responses can be forged (cache poisoning)")
        findings.append({"severity": "MEDIUM", "title": "DNSSEC not configured"})
    else:
        insights.append(f"DNSSEC signed — algorithm: {dnssec.get('algorithm','unknown')}")

    # Zone transfer
    zt = r.get("zone_transfer", {})
    if zt.get("vulnerable"):
        n = len(zt.get("records", []))
        insights.append(f"CRITICAL: Zone transfer allowed — {n} DNS records leaked via AXFR")
        findings.append({"severity": "CRITICAL", "title": "Zone transfer allowed"})
    else:
        insights.append("Zone transfer refused on all nameservers")

    # CT logs — subdomain exposure
    ct = r.get("ct_logs", [])
    if ct:
        insights.append(f"{len(ct)} subdomains discovered via certificate transparency logs")
        # Flag wildcard certs
        wildcards = [s for s in ct if s.startswith("*.")]
        if wildcards:
            insights.append(f"{len(wildcards)} wildcard cert entries in CT logs")

    ns = records.get("NS", [])
    if ns:
        insights.append(f"Authoritative nameservers: {', '.join(str(n) for n in ns[:4])}")

    score = _score_from_findings(findings)
    r.update({"target": domain, "insights": insights, "score": score,
               "modules_run": list(r.keys())})

    _profile_summary("DNS Deep Dive Summary", [
        ("DNS Records",    f"A:{len(a)}  MX:{len(mx)}  NS:{len(ns)}  TXT:{len(txt_records)}",
         "INFO"),
        ("DNSSEC",         "Signed" if dnssec.get("signed") else "Unsigned",
         "INFO" if dnssec.get("signed") else "MEDIUM"),
        ("Zone Transfer",  "VULNERABLE" if zt.get("vulnerable") else "Secure",
         "CRITICAL" if zt.get("vulnerable") else "INFO"),
        ("CT Log Subs",    str(len(ct)),
         "MEDIUM" if len(ct) > 20 else "INFO"),
        ("SPF",            "Present" if spf_found else "Missing",
         "INFO" if spf_found else "HIGH"),
        ("DMARC",          "Present" if dmarc_found else "Missing",
         "INFO" if dmarc_found else "HIGH"),
    ])
    if insights:
        heading("DNS Insights", "bold cyan")
        for i in insights:
            info(i)

    return r


# ─────────────────────────────────────────────────────────────────────────────
# 3. Email Audit  — complete email security posture
# ─────────────────────────────────────────────────────────────────────────────

def run_email_audit(domain: str) -> dict:
    """Full email security audit: SPF · DMARC · DKIM · Breach · Hunter · MX.

    Grades the domain's email security posture (A–F) and surfaces exposed
    employee contacts correlated with known breach data.

    Args:
        domain: Bare domain name.

    Returns:
        Aggregated dict with "grade", "insights", and sub-module results.
    """
    from harvestx.modules import run_email_security, run_dns
    heading(f"Email Security Audit — {domain}", "bold magenta")

    r = _parallel_run([
        ("email_security", run_email_security, [domain]),
        ("breach",         run_breach_check,   [domain]),
        ("hunter",         run_hunter_emails,  [domain]),
        ("dns",            run_dns,            [domain]),
    ])

    insights: list[str] = []
    findings: list[dict] = []
    em = r.get("email_security", {})
    breach = r.get("breach", {})
    hunter = r.get("hunter", {})
    dns = r.get("dns", {})

    # ── SPF analysis ──────────────────────────────────────────────────────────
    spf = em.get("SPF", "")
    score_spf = 0
    if spf:
        score_spf = 25
        if "+all" in spf:
            insights.append("SPF uses +all — anyone can send as this domain (broken policy)")
            findings.append({"severity": "CRITICAL", "title": "SPF +all (open relay)"})
            score_spf = 0
        elif "~all" in spf:
            insights.append("SPF uses ~all (softfail) — failing mail still delivered")
            score_spf = 15
        elif "-all" in spf:
            insights.append("SPF uses -all (hard fail) — correct strict policy")
    else:
        insights.append("No SPF record — anyone can send email as this domain")
        findings.append({"severity": "HIGH", "title": "No SPF record"})

    # ── DMARC analysis ────────────────────────────────────────────────────────
    dmarc = em.get("DMARC", "")
    score_dmarc = 0
    if dmarc:
        score_dmarc = 35
        if "p=none" in dmarc:
            insights.append("DMARC policy=none — monitoring only, no enforcement")
            findings.append({"severity": "MEDIUM", "title": "DMARC policy=none"})
            score_dmarc = 15
        elif "p=quarantine" in dmarc:
            insights.append("DMARC policy=quarantine — failing mail goes to spam")
            score_dmarc = 25
        elif "p=reject" in dmarc:
            insights.append("DMARC policy=reject — strongest protection, failing mail dropped")
        if "rua=" in dmarc:
            insights.append("DMARC reporting (rua) configured — aggregate reports active")
    else:
        insights.append("No DMARC record — phishing from this domain won't be blocked")
        findings.append({"severity": "HIGH", "title": "No DMARC"})

    # ── DKIM analysis ─────────────────────────────────────────────────────────
    dkim_found = em.get("DKIM", {})
    score_dkim = 0
    if dkim_found:
        selectors = [k for k, v in dkim_found.items() if v]
        score_dkim = 20
        insights.append(f"DKIM found on selectors: {', '.join(selectors[:5])}")
    else:
        insights.append("No DKIM selectors found — email signing not confirmed")
        findings.append({"severity": "MEDIUM", "title": "DKIM not detected"})

    # ── MTA-STS / BIMI ────────────────────────────────────────────────────────
    score_mta = 20 if em.get("MTA-STS") else 0
    if em.get("MTA-STS"):
        insights.append("MTA-STS configured — TLS enforced for inbound mail")
    else:
        insights.append("No MTA-STS — inbound mail TLS not enforced")

    # ── Grade calculation ─────────────────────────────────────────────────────
    total_score = score_spf + score_dmarc + score_dkim + score_mta
    grade = ("A" if total_score >= 90 else "B" if total_score >= 75 else
             "C" if total_score >= 55 else "D" if total_score >= 35 else "F")

    # ── Breach correlation ────────────────────────────────────────────────────
    if breach.get("breach_count"):
        n = breach["breach_count"]
        accts = breach.get("pwned_accounts", 0)
        insights.append(f"{n} known breach(es) — {accts:,} accounts compromised")
        findings.append({"severity": "HIGH", "title": f"{n} domain breach(es)"})

    # ── Employee email exposure ───────────────────────────────────────────────
    hunter_emails = hunter.get("emails", [])
    if hunter_emails:
        pattern = hunter.get("pattern", "unknown")
        insights.append(f"{len(hunter_emails)} employee email(s) discovered (pattern: {pattern}@{domain})")
        if breach.get("breach_count"):
            insights.append("Cross-risk: harvested emails likely present in known breaches")
            findings.append({"severity": "HIGH",
                              "title": "Harvested emails + breach exposure"})

    # ── MX servers ────────────────────────────────────────────────────────────
    mx = dns.get("MX", [])
    if mx:
        insights.append(f"Mail servers: {', '.join(str(m) for m in mx[:3])}")
        # Provider detection
        mx_str = " ".join(str(m) for m in mx).lower()
        for provider, kw in [("Google Workspace", "google"), ("Microsoft 365", "outlook"),
                               ("Proofpoint", "proofpoint"), ("Mimecast", "mimecast")]:
            if kw in mx_str:
                insights.append(f"Mail provider detected: {provider}")
                break

    score = _score_from_findings(findings)
    r.update({"target": domain, "grade": grade, "score_breakdown": {
        "spf": score_spf, "dmarc": score_dmarc, "dkim": score_dkim,
        "mta_sts": score_mta, "total": total_score,
    }, "insights": insights, "score": score, "modules_run": list(r.keys())})

    _profile_summary("Email Security Audit Summary", [
        ("SPF",      spf[:60] if spf else "Missing",
         "INFO" if (spf and "+all" not in spf) else "HIGH"),
        ("DMARC",    dmarc[:60] if dmarc else "Missing",
         "INFO" if "p=reject" in dmarc else ("MEDIUM" if dmarc else "HIGH")),
        ("DKIM",     f"{len(dkim_found)} selector(s)" if dkim_found else "Not detected",
         "INFO" if dkim_found else "MEDIUM"),
        ("Breaches", f"{breach.get('breach_count', 0)} ({breach.get('pwned_accounts',0):,} accounts)",
         "HIGH" if breach.get("breach_count") else "INFO"),
        ("Emails",   f"{len(hunter_emails)} found",
         "MEDIUM" if hunter_emails else "INFO"),
        ("Grade",    f"{grade}  ({total_score}/100)",
         "INFO" if grade in ("A","B") else ("MEDIUM" if grade == "C" else "HIGH")),
    ])
    ok(f"Email Security Grade: [bold]{grade}[/bold]  ({total_score}/100)")

    return r


# ─────────────────────────────────────────────────────────────────────────────
# 4. Web Security Audit  — full HTTP security posture
# ─────────────────────────────────────────────────────────────────────────────

def run_web_security_audit(url: str, domain: str = "") -> dict:
    """Complete web security audit: Headers · CORS · TLS · Redirect · HTTP/2 · Tech.

    Runs all six web-layer checks in parallel and grades overall HTTP security
    posture (A–F).  Surfaces dangerous header+CORS and redirect+CORS chains.

    Args:
        url:    Full URL (https://example.com).
        domain: Bare domain; derived from url if omitted.

    Returns:
        Aggregated dict with "grade", "attack_chains", "insights".
    """
    from harvestx.modules import run_http_headers, run_tech_fingerprint
    if not domain:
        from harvestx.utils import clean_domain
        domain = clean_domain(url)

    heading(f"Web Security Audit — {domain}", "bold yellow")

    r = _parallel_run([
        ("headers",  run_http_headers,     [url]),
        ("cors",     run_cors_check,       [url]),
        ("tls",      run_tls_audit,        [domain]),
        ("redirect", run_open_redirect,    [url]),
        ("http2",    run_http2_check,      [url]),
        ("tech",     run_tech_fingerprint, [url]),
    ])

    insights: list[str] = []
    findings: list[dict] = []
    attack_chains: list[str] = []

    headers = r.get("headers", {})
    cors    = r.get("cors", {})
    tls     = r.get("tls", {})
    redir   = r.get("redirect", {})
    http2   = r.get("http2", {})
    tech    = r.get("tech", {})

    # ── Security header grading ───────────────────────────────────────────────
    critical_headers = {
        "Strict-Transport-Security": 20,
        "Content-Security-Policy":   20,
        "X-Frame-Options":           10,
        "X-Content-Type-Options":    10,
        "Referrer-Policy":           10,
        "Permissions-Policy":        10,
    }
    header_score = sum(pts for h, pts in critical_headers.items() if h in headers)
    missing_headers = [h for h in critical_headers if h not in headers]
    if missing_headers:
        insights.append(f"Missing headers: {', '.join(missing_headers)}")
        if "Strict-Transport-Security" in missing_headers:
            findings.append({"severity": "HIGH", "title": "No HSTS"})
        if "Content-Security-Policy" in missing_headers:
            findings.append({"severity": "MEDIUM", "title": "No CSP"})

    # Server / X-Powered-By leakage
    for leak_header in ("Server", "X-Powered-By", "X-Generator", "X-AspNet-Version"):
        if leak_header in headers:
            insights.append(f"Version disclosure: {leak_header}: {headers[leak_header]}")
            findings.append({"severity": "LOW", "title": f"{leak_header} exposed"})

    # ── CORS ──────────────────────────────────────────────────────────────────
    if cors.get("vulnerable"):
        for issue in cors.get("issues", []):
            insights.append(f"CORS: {issue}")
        findings.append({"severity": "HIGH", "title": "CORS misconfiguration"})

    # ── TLS ───────────────────────────────────────────────────────────────────
    tls_score = 20
    for issue in tls.get("issues", []):
        insights.append(f"TLS: {issue}")
        tls_score -= 7
        findings.append({"severity": "MEDIUM", "title": issue})
    if tls.get("protocol"):
        insights.append(f"TLS protocol: {tls['protocol']}  cipher: {tls.get('cipher','?')}")

    # ── Open redirect ─────────────────────────────────────────────────────────
    if redir.get("vulnerable"):
        for issue in redir.get("issues", []):
            insights.append(f"Open redirect: {issue}")
        findings.append({"severity": "MEDIUM", "title": "Open redirect"})

    # ── Attack chain detection ────────────────────────────────────────────────
    has_csp = "Content-Security-Policy" in headers
    if cors.get("vulnerable") and not has_csp:
        chain = "CORS misconfiguration + No CSP → XSS can exfiltrate cross-origin data"
        attack_chains.append(chain)
        insights.append(f"Attack chain: {chain}")
        findings.append({"severity": "CRITICAL", "title": "XSS→CORS exfiltration chain"})

    if cors.get("vulnerable") and redir.get("vulnerable"):
        chain = "Open redirect + CORS → OAuth token theft possible"
        attack_chains.append(chain)
        insights.append(f"Attack chain: {chain}")
        findings.append({"severity": "HIGH", "title": "OAuth token theft chain"})

    # ── HTTP/2 ────────────────────────────────────────────────────────────────
    if http2.get("http2"):
        insights.append(f"HTTP/2 supported — protocol: {http2.get('protocol','?')}")
    else:
        insights.append("HTTP/2 not supported")

    # ── Tech fingerprint ──────────────────────────────────────────────────────
    techs = list(tech.keys()) if isinstance(tech, dict) else []
    if techs:
        insights.append(f"Technologies: {', '.join(techs[:8])}")
        # Flag outdated CMSes
        for cms in ("WordPress", "Joomla", "Drupal", "Magento"):
            if cms in tech:
                insights.append(f"{cms} detected — check for known CVEs")

    # ── Overall grade ─────────────────────────────────────────────────────────
    total = max(0, header_score + max(0, tls_score))
    grade = ("A" if total >= 85 else "B" if total >= 65 else
             "C" if total >= 45 else "D" if total >= 25 else "F")

    score = _score_from_findings(findings)
    r.update({"target": domain, "grade": grade, "attack_chains": attack_chains,
               "missing_headers": missing_headers, "insights": insights,
               "score": score, "modules_run": list(r.keys())})

    _profile_summary("Web Security Audit Summary", [
        ("Security Headers", f"{6 - len(missing_headers)}/6 present  ({header_score}/80)",
         "INFO" if header_score >= 60 else ("MEDIUM" if header_score >= 30 else "HIGH")),
        ("CORS",    "Vulnerable" if cors.get("vulnerable") else "OK",
         "HIGH" if cors.get("vulnerable") else "INFO"),
        ("TLS",     f"{tls.get('protocol','?')}  {tls.get('cipher','?')}",
         "MEDIUM" if tls.get("issues") else "INFO"),
        ("Redirect","Vulnerable" if redir.get("vulnerable") else "OK",
         "MEDIUM" if redir.get("vulnerable") else "INFO"),
        ("HTTP/2",  "Yes" if http2.get("http2") else "No",
         "INFO"),
        ("Grade",   f"{grade}",
         "INFO" if grade in ("A","B") else ("MEDIUM" if grade == "C" else "HIGH")),
    ])
    if attack_chains:
        heading("Attack Chains Detected", "bold red")
        for chain in attack_chains:
            warn(chain)
    ok(f"Web Security Grade: [bold]{grade}[/bold]  ({total}/100)")

    return r


# ─────────────────────────────────────────────────────────────────────────────
# 5. Infrastructure Map  — attack surface enumeration
# ─────────────────────────────────────────────────────────────────────────────

def run_infra_map(domain: str) -> dict:
    """Map the full attack surface: Subdomains · Ports · Reverse IP · ASN · WAF · S3.

    Runs all discovery modules in parallel, then categorises subdomains by
    function (admin, API, mail, dev/staging) and flags dangerous open ports.

    Args:
        domain: Bare domain name.

    Returns:
        Aggregated dict with "attack_surface", "insights", "score".
    """
    from harvestx.modules import (
        run_subdomain_enum, run_port_scan, run_reverse_ip,
        run_asn_lookup, run_waf_detect,
    )
    url = ensure_url(domain)
    heading(f"Infrastructure Map — {domain}", "bold color(208)")

    r = _parallel_run([
        ("subdomains", run_subdomain_enum, [domain]),
        ("ports",      run_port_scan,      [domain]),
        ("reverse_ip", run_reverse_ip,     [domain]),
        ("asn",        run_asn_lookup,     [domain]),
        ("waf",        run_waf_detect,     [url]),
        ("s3",         run_s3_buckets,     [domain]),
    ])

    insights: list[str] = []
    findings: list[dict] = []

    # ── Subdomains ────────────────────────────────────────────────────────────
    subs = r.get("subdomains", [])
    if isinstance(subs, list) and subs:
        insights.append(f"{len(subs)} subdomains discovered")
        # Categorise
        cats = {
            "admin/panel": ["admin", "panel", "dashboard", "cpanel", "manage"],
            "dev/staging": ["dev", "stage", "staging", "test", "qa", "uat", "sandbox"],
            "API":         ["api", "rest", "graphql", "v1", "v2"],
            "mail":        ["mail", "smtp", "webmail", "mx"],
            "auth/SSO":    ["login", "auth", "sso", "id", "oauth"],
        }
        for cat, keywords in cats.items():
            matched = [s for s in subs
                       if any(k in s.split(".")[0] for k in keywords)]
            if matched:
                insights.append(f"{cat} subdomains: {', '.join(matched[:4])}")
                if cat in ("admin/panel", "dev/staging"):
                    findings.append({"severity": "MEDIUM",
                                      "title": f"{cat} subdomain exposed"})

    # ── Open ports ────────────────────────────────────────────────────────────
    ports = r.get("ports", {})
    open_ports = ports.get("open", []) if isinstance(ports, dict) else []
    if open_ports:
        insights.append(f"{len(open_ports)} open port(s): {', '.join(str(p) for p in open_ports[:12])}")
        # Dangerous ports
        dangerous = {
            21: "FTP — cleartext file transfer",
            23: "Telnet — cleartext remote access",
            3389: "RDP — remote desktop exposed",
            5432: "PostgreSQL — database exposed",
            3306: "MySQL — database exposed",
            6379: "Redis — cache/DB exposed (often unauth)",
            27017: "MongoDB — database exposed (often unauth)",
            9200: "Elasticsearch — search engine exposed",
            2375: "Docker API — container engine exposed",
        }
        for port in open_ports:
            if port in dangerous:
                insights.append(f"Dangerous port {port}: {dangerous[port]}")
                findings.append({"severity": "HIGH",
                                  "title": f"Port {port} exposed: {dangerous[port]}"})

    # ── Reverse IP — co-hosted domains ────────────────────────────────────────
    rev = r.get("reverse_ip", [])
    if isinstance(rev, list) and rev:
        insights.append(f"{len(rev)} co-hosted domain(s) on same IP — shared hosting")
        if len(rev) > 50:
            insights.append("Mass-hosting environment — cross-tenant attack surface")

    # ── ASN ───────────────────────────────────────────────────────────────────
    asn = r.get("asn", {})
    if asn:
        insights.append(f"ASN: {asn.get('asn','?')}  {asn.get('name','?')}  "
                         f"({asn.get('prefixes', []).__len__()} prefix(es))")

    # ── WAF ───────────────────────────────────────────────────────────────────
    waf = r.get("waf", {})
    if not waf:
        insights.append("No WAF/CDN — origin IP directly reachable")
        findings.append({"severity": "LOW", "title": "No WAF detected"})

    # ── S3 buckets ────────────────────────────────────────────────────────────
    s3 = r.get("s3", {})
    public_buckets = [b for b in s3.get("found", [])
                      if "PUBLIC" in b.get("status", "")]
    if public_buckets:
        insights.append(f"{len(public_buckets)} public S3 bucket(s) exposed")
        findings.append({"severity": "CRITICAL",
                          "title": f"{len(public_buckets)} public S3 bucket(s)"})
    found_buckets = s3.get("found", [])
    if found_buckets:
        insights.append(f"{len(found_buckets)} S3 bucket(s) found total")

    score = _score_from_findings(findings)
    r.update({"target": domain, "insights": insights, "score": score,
               "modules_run": list(r.keys())})

    _profile_summary("Infrastructure Map Summary", [
        ("Subdomains",   str(len(subs)) if isinstance(subs, list) else "—",
         "MEDIUM" if len(subs) > 10 else "INFO"),
        ("Open Ports",   f"{len(open_ports)} open",
         "HIGH" if any(p in open_ports for p in dangerous) else
         ("MEDIUM" if open_ports else "INFO")),
        ("Co-hosted",    f"{len(rev)} domain(s)" if isinstance(rev, list) else "—",
         "LOW" if rev else "INFO"),
        ("ASN",          f"{asn.get('asn','?')} {asn.get('name','?')[:24]}",
         "INFO"),
        ("WAF",          list(waf.keys())[0] if waf else "None detected",
         "LOW" if not waf else "INFO"),
        ("S3 Buckets",   f"{len(public_buckets)} public / {len(found_buckets)} total",
         "CRITICAL" if public_buckets else "INFO"),
    ])

    return r


# ─────────────────────────────────────────────────────────────────────────────
# 6. Threat Intelligence  — aggregated threat posture
# ─────────────────────────────────────────────────────────────────────────────

def run_threat_intel(domain: str) -> dict:
    """Aggregate threat intelligence: OTX · GreyNoise · URLhaus · InternetDB · Breach.

    Runs all five threat-intel sources in parallel, correlates findings, and
    produces an overall threat level and recommended actions.

    Args:
        domain: Bare domain name or IP.

    Returns:
        Aggregated dict with "threat_level", "actions", "insights".
    """
    heading(f"Threat Intelligence — {domain}", "bold red")

    r = _parallel_run([
        ("otx",       run_otx_lookup,    [domain]),
        ("greynoise", run_greynoise_check,[domain]),
        ("urlhaus",   run_urlhaus_check,  [domain]),
        ("internetdb",run_internetdb,     [domain]),
        ("breach",    run_breach_check,   [domain]),
    ])

    insights: list[str] = []
    findings: list[dict] = []
    actions:  list[str] = []

    # ── OTX ───────────────────────────────────────────────────────────────────
    otx = r.get("otx", {})
    pulses = otx.get("pulses", [])
    if pulses:
        insights.append(f"{len(pulses)} OTX threat pulse(s) reference this domain")
        for p in pulses[:3]:
            insights.append(f"  Pulse: {p.get('name','?')} — TLP: {p.get('tlp','?')}")
        findings.append({"severity": "HIGH",
                          "title": f"{len(pulses)} OTX threat pulse(s)"})
        actions.append("Review OTX pulses for IOC context and block listed IPs")
    passive_dns = otx.get("passive_dns", [])
    if passive_dns:
        insights.append(f"{len(passive_dns)} passive DNS record(s) from OTX")

    # ── GreyNoise ─────────────────────────────────────────────────────────────
    gn = r.get("greynoise", {})
    gn_class = gn.get("classification", "unknown")
    if gn_class == "malicious":
        insights.append(f"GreyNoise: IP classified MALICIOUS — actively scanning/attacking")
        findings.append({"severity": "HIGH", "title": "GreyNoise: MALICIOUS IP"})
        actions.append("Block this IP at the network perimeter immediately")
    elif gn_class == "benign":
        insights.append("GreyNoise: IP is a known benign scanner (e.g. security researcher)")
    else:
        insights.append(f"GreyNoise: classification={gn_class}")
    if gn.get("tags"):
        insights.append(f"GreyNoise tags: {', '.join(gn['tags'][:6])}")

    # ── URLhaus ───────────────────────────────────────────────────────────────
    uh = r.get("urlhaus", {})
    if uh.get("status") == "flagged":
        n = len(uh.get("urls_found", []))
        insights.append(f"URLhaus: {n} malware URL(s) associated with this domain")
        findings.append({"severity": "HIGH", "title": "Domain in URLhaus malware DB"})
        actions.append("Isolate affected systems — domain is distributing malware")

    # ── InternetDB (CVEs) ────────────────────────────────────────────────────
    idb = r.get("internetdb", {})
    vulns = idb.get("vulns", [])
    if vulns:
        insights.append(f"{len(vulns)} CVE(s) on this host: {', '.join(vulns[:5])}")
        findings.append({"severity": "HIGH", "title": f"{len(vulns)} unpatched CVE(s)"})
        actions.append(f"Patch or mitigate CVEs: {', '.join(vulns[:3])}")
    open_ports = idb.get("ports", [])
    if open_ports:
        insights.append(f"InternetDB open ports: {', '.join(str(p) for p in open_ports[:10])}")

    # ── Breach ────────────────────────────────────────────────────────────────
    breach = r.get("breach", {})
    if breach.get("breach_count"):
        n = breach["breach_count"]
        accts = breach.get("pwned_accounts", 0)
        insights.append(f"{n} breach(es) in HIBP — {accts:,} accounts compromised")
        findings.append({"severity": "HIGH", "title": f"{n} domain breach(es) in HIBP"})
        actions.append("Force password resets for all accounts on this domain")

    # ── Cross-correlation ─────────────────────────────────────────────────────
    if gn_class == "malicious" and vulns:
        insights.append("CRITICAL correlation: actively malicious IP + unpatched CVEs")
        findings.append({"severity": "CRITICAL",
                          "title": "Active threat + exploitable CVEs"})
        actions.insert(0, "IMMEDIATE: Host is actively targeted and has known exploits")

    if pulses and uh.get("status") == "flagged":
        insights.append("Correlation: OTX threat pulses + URLhaus malware = confirmed C2/malware host")
        findings.append({"severity": "CRITICAL",
                          "title": "OTX pulses + URLhaus = likely C2 host"})

    # ── Threat level ──────────────────────────────────────────────────────────
    score = _score_from_findings(findings)

    r.update({"target": domain, "threat_level": score, "actions": actions,
               "insights": insights, "score": score,
               "modules_run": list(r.keys())})

    _profile_summary("Threat Intelligence Summary", [
        ("OTX Pulses",   str(len(pulses)),
         "HIGH" if pulses else "INFO"),
        ("GreyNoise",    gn_class.upper(),
         "HIGH" if gn_class == "malicious" else "INFO"),
        ("URLhaus",      "FLAGGED" if uh.get("status") == "flagged" else "Clean",
         "HIGH" if uh.get("status") == "flagged" else "INFO"),
        ("CVEs (IDB)",   str(len(vulns)),
         "HIGH" if vulns else "INFO"),
        ("HIBP Breaches",str(breach.get("breach_count", 0)),
         "HIGH" if breach.get("breach_count") else "INFO"),
        ("Threat Level", score,
         score if score != "CLEAR" else "INFO"),
    ])

    if actions:
        heading("Recommended Actions", "bold red")
        for action in actions:
            warn(action)

    return r


# ─────────────────────────────────────────────────────────────────────────────
# 7. OSINT Sweep  — open-source intelligence collection
# ─────────────────────────────────────────────────────────────────────────────

def run_osint_sweep(domain: str) -> dict:
    """Broad OSINT sweep: Wayback · URLScan · GitHub · Social · Hunter · Dorks.

    Collects all open-source data about the target in parallel, then
    summarises total exposure: emails, URLs, social profiles, code leaks.

    Args:
        domain: Bare domain name.

    Returns:
        Aggregated dict with "exposure_summary", "insights", "score".
    """
    from harvestx.modules import run_dork_generator
    heading(f"OSINT Sweep — {domain}", "bold color(208)")

    r = _parallel_run([
        ("wayback", run_wayback_urls,    [domain]),
        ("urlscan", run_urlscan_lookup,  [domain]),
        ("github",  run_github_osint,    [domain]),
        ("social",  run_social_discovery,[domain]),
        ("hunter",  run_hunter_emails,   [domain]),
        ("dorks",   run_dork_generator,  [domain]),
    ])

    insights: list[str] = []
    findings: list[dict] = []

    # ── Wayback ───────────────────────────────────────────────────────────────
    wb = r.get("wayback", {})
    all_urls = wb.get("urls", [])
    interesting = wb.get("interesting", [])
    if all_urls:
        insights.append(f"Wayback: {len(all_urls)} historical URLs archived")
        # Categorise interesting URLs
        admin_paths = [u for u in interesting
                       if any(k in u for k in ("admin", "login", "panel", ".env",
                                                ".git", "backup", "config"))]
        if admin_paths:
            insights.append(f"{len(admin_paths)} historically sensitive paths found")
            findings.append({"severity": "MEDIUM",
                              "title": "Historical sensitive URLs in Wayback"})
    if interesting:
        insights.append(f"{len(interesting)} interesting Wayback URLs (params, admin paths, etc.)")

    # ── URLScan ───────────────────────────────────────────────────────────────
    us = r.get("urlscan", {})
    scans = us.get("scans", [])
    hist_ips = us.get("ips", [])
    if scans:
        insights.append(f"URLScan: {len(scans)} historical scan(s)")
        if hist_ips:
            insights.append(f"Previously hosted on: {', '.join(hist_ips[:5])}")
            if len(hist_ips) > 3:
                insights.append("Frequent IP changes — possible fast-flux or CDN rotation")
    techs_seen = us.get("technologies", [])
    if techs_seen:
        insights.append(f"Technologies seen in URLScan history: {', '.join(techs_seen[:6])}")

    # ── GitHub ────────────────────────────────────────────────────────────────
    gh = r.get("github", {})
    repos = gh.get("repos", [])
    leaks = gh.get("leaks", [])
    code_hits = gh.get("code_results", [])
    if repos:
        insights.append(f"{len(repos)} GitHub repo(s) associated with this domain")
    if leaks:
        insights.append(f"{len(leaks)} potential credential leak(s) in GitHub code")
        findings.append({"severity": "CRITICAL",
                          "title": f"{len(leaks)} GitHub credential leak(s)"})
    if code_hits:
        insights.append(f"{len(code_hits)} code result(s) referencing this domain")

    # ── Social ────────────────────────────────────────────────────────────────
    social = r.get("social", {})
    found_profiles = social.get("found", [])
    if found_profiles:
        platforms = [p["platform"] for p in found_profiles]
        insights.append(f"Social presence: {', '.join(platforms)}")

    # ── Hunter emails ─────────────────────────────────────────────────────────
    hunter = r.get("hunter", {})
    emails = hunter.get("emails", [])
    if emails:
        pattern = hunter.get("pattern", "?")
        insights.append(f"{len(emails)} employee email(s) (format: {pattern}@{domain})")
        # Roles
        roles = list({e.get("position", "") for e in emails if e.get("position")})
        if roles:
            insights.append(f"Roles exposed: {', '.join(roles[:6])}")
        findings.append({"severity": "MEDIUM",
                          "title": f"{len(emails)} employee email(s) discovered"})

    # ── Exposure summary ──────────────────────────────────────────────────────
    exposure = {
        "historical_urls":   len(all_urls),
        "interesting_paths": len(interesting),
        "urlscan_scans":     len(scans),
        "github_repos":      len(repos),
        "github_leaks":      len(leaks),
        "social_profiles":   len(found_profiles),
        "emails_found":      len(emails),
    }
    total_exposure = sum(exposure.values())
    if total_exposure > 100:
        insights.append(f"High OSINT exposure — {total_exposure} total data points found")

    score = _score_from_findings(findings)
    r.update({"target": domain, "exposure_summary": exposure,
               "insights": insights, "score": score,
               "modules_run": list(r.keys())})

    _profile_summary("OSINT Sweep Summary", [
        ("Wayback URLs",  str(len(all_urls)),
         "MEDIUM" if interesting else "INFO"),
        ("URLScan",       f"{len(scans)} scan(s)",
         "INFO"),
        ("GitHub",        f"{len(repos)} repo(s)  ·  {len(leaks)} leak(s)",
         "CRITICAL" if leaks else ("INFO" if not repos else "LOW")),
        ("Social",        f"{len(found_profiles)} profile(s)",
         "INFO"),
        ("Emails",        str(len(emails)),
         "MEDIUM" if emails else "INFO"),
        ("Total Exposure",str(total_exposure) + " data points",
         "HIGH" if total_exposure > 100 else
         ("MEDIUM" if total_exposure > 30 else "INFO")),
    ])

    return r
