"""Passive-only Threat Intelligence enrichment using VirusTotal v3 and AbuseIPDB v2.

IMPORTANT LICENSING NOTE:
VirusTotal's free Public API (4 requests/minute, 500 requests/day) is restricted
to personal and non-commercial use. Production workplace SOC workflows require an
approved VirusTotal Enterprise / commercial API key.

Design safeguards:
- Passive GET requests ONLY (never uploads files or POSTs URLs to scan).
- Never sends private/internal IPs externally (marked "Internal Only").
- Session in-memory caching prevents duplicate API calls across re-runs.
- Prioritizes VT lookups in order: hashes -> public_ips -> domains -> urls.
- Enforces a configurable per-run VT lookup cap (default: 4) and keeps VT URL
  lookups opt-in (disabled by default).
- Executes selected API calls concurrently with connection pooling and a 5s timeout.
- Gracefully handles missing API keys, HTTP 404, HTTP 429, and timeouts.
"""

from __future__ import annotations

import base64
import concurrent.futures
import os
from typing import Any

import requests

from ioc_engine import classify_hash, defang_ioc

VT_BASE_URL = "https://www.virustotal.com/api/v3"
ABUSEIPDB_CHECK_URL = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT_SECONDS = 5


def _vt_url_id(url: str) -> str:
    """Encode a URL into VirusTotal v3's unpadded base64url identifier."""
    encoded = base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii")
    return encoded.rstrip("=")


def _parse_vt_stats(payload: dict[str, Any]) -> tuple[str, str]:
    """Extract malicious/suspicious counts from a VirusTotal v3 object payload."""
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    undetected = int(stats.get("undetected", 0))
    total = malicious + suspicious + harmless + undetected

    if malicious > 0:
        verdict = f"Malicious ({malicious}/{total})"
    elif suspicious > 0:
        verdict = f"Suspicious ({suspicious}/{total})"
    elif total > 0:
        verdict = f"Clean (0/{total})"
    else:
        verdict = "No Detections"

    extra_parts: list[str] = []
    if attrs.get("reputation") is not None:
        extra_parts.append(f"rep={attrs['reputation']}")
    if attrs.get("country"):
        extra_parts.append(f"country={attrs['country']}")
    if attrs.get("as_owner"):
        extra_parts.append(f"asn={attrs['as_owner']}")

    return verdict, ", ".join(extra_parts)


def _vt_passive_get(
    session: requests.Session,
    endpoint: str,
    vt_api_key: str,
) -> tuple[str, str, bool]:
    """Perform a single passive GET request against VirusTotal v3.

    Returns `(verdict, notes, hit_rate_limit)`.
    """
    headers = {"x-apikey": vt_api_key, "Accept": "application/json"}
    try:
        resp = session.get(
            f"{VT_BASE_URL}/{endpoint}",
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.Timeout:
        return "Lookup Error (Timeout)", "VirusTotal request timed out", False
    except requests.RequestException as exc:
        return "Lookup Error", f"VirusTotal network error: {type(exc).__name__}", False

    if resp.status_code == 200:
        try:
            verdict, notes = _parse_vt_stats(resp.json())
            return verdict, notes, False
        except ValueError:
            return "Lookup Error", "Invalid JSON returned by VirusTotal", False
    if resp.status_code == 404:
        return "Not Found", "No existing VirusTotal record (passive GET only)", False
    if resp.status_code == 429:
        return (
            "Rate Limited (429)",
            "VirusTotal rate limit reached; remaining lookups skipped",
            True,
        )
    if resp.status_code in (401, 403):
        return "Auth Error", f"VirusTotal HTTP {resp.status_code} (check VT_API_KEY)", False
    return f"HTTP {resp.status_code}", "Unexpected VirusTotal response", False


def _abuseipdb_get(
    session: requests.Session,
    ip_address: str,
    abuseipdb_api_key: str,
) -> tuple[str, str, bool]:
    """Query AbuseIPDB v2 `/api/v2/check` for a public IPv4 address.

    Returns `(score_display, notes, hit_rate_limit)`.
    """
    headers = {"Key": abuseipdb_api_key, "Accept": "application/json"}
    params = {"ipAddress": ip_address, "maxAgeInDays": 90}
    try:
        resp = session.get(
            ABUSEIPDB_CHECK_URL,
            headers=headers,
            params=params,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.Timeout:
        return "Timeout", "AbuseIPDB request timed out", False
    except requests.RequestException as exc:
        return "Error", f"AbuseIPDB network error: {type(exc).__name__}", False

    if resp.status_code == 200:
        try:
            data = resp.json().get("data", {})
            score = int(data.get("abuseConfidenceScore", 0))
            reports = int(data.get("totalReports", 0))
            country = data.get("countryCode") or "Unknown"
            isp = data.get("isp") or ""
            notes = f"{reports} reports, {country}" + (f", {isp}" if isp else "")
            return f"{score}%", notes, False
        except (ValueError, TypeError):
            return "Error", "Invalid JSON returned by AbuseIPDB", False
    if resp.status_code == 429:
        return "Rate Limited (429)", "AbuseIPDB rate limit reached", True
    if resp.status_code in (401, 403):
        return "Auth Error", f"AbuseIPDB HTTP {resp.status_code}", False
    return f"HTTP {resp.status_code}", "Unexpected AbuseIPDB response", False


def enrich_iocs(
    iocs: dict[str, list[str]],
    cache: dict[str, dict[str, str]] | None = None,
    max_vt_lookups: int = 4,
    enable_vt_urls: bool = False,
    vt_api_key: str | None = None,
    abuseipdb_api_key: str | None = None,
    offline_mode: bool = False,
) -> tuple[list[dict[str, str]], dict[str, dict[str, str]], dict[str, int]]:
    """Enrich extracted IOCs concurrently using passive Threat Intelligence APIs."""
    session_cache: dict[str, dict[str, str]] = cache if cache is not None else {}
    resolved_vt_key = (vt_api_key if vt_api_key is not None else os.getenv("VT_API_KEY", "")).strip()
    resolved_abuse_key = (
        abuseipdb_api_key if abuseipdb_api_key is not None else os.getenv("ABUSEIPDB_API_KEY", "")
    ).strip()

    vt_outcomes: dict[str, tuple[str, str]] = {}
    abuse_outcomes: dict[str, tuple[str, str]] = {}
    vt_jobs: list[tuple[str, str]] = []  # (cache_key, endpoint)
    abuse_jobs: list[tuple[str, str]] = []  # (cache_key, ip_value)

    vt_planned = 0
    vt_cache_hits = 0

    def _plan_vt(ioc_type: str, value: str, endpoint: str) -> str:
        nonlocal vt_planned, vt_cache_hits
        cache_key = f"vt:{ioc_type}:{value}"
        if offline_mode:
            vt_outcomes[cache_key] = ("Skipped (Offline Mode)", "External lookups disabled")
            return cache_key
        if ioc_type == "URL" and not enable_vt_urls:
            vt_outcomes[cache_key] = (
                "Skipped (URL Opt-In Off)",
                "Enable VT URL lookups in sidebar to check",
            )
            return cache_key
        if not resolved_vt_key:
            vt_outcomes[cache_key] = ("Skipped (No VT_API_KEY)", "Configure VT_API_KEY in .env")
            return cache_key
        if cache_key in session_cache:
            vt_cache_hits += 1
            cached = session_cache[cache_key]
            vt_outcomes[cache_key] = (
                cached["verdict"],
                f"{cached['notes']} (cached)".strip(),
            )
            return cache_key
        if vt_planned >= max_vt_lookups:
            vt_outcomes[cache_key] = (
                f"Skipped (Cap {max_vt_lookups} Reached)",
                "Protected free-tier VT rate limit",
            )
            return cache_key

        vt_planned += 1
        vt_jobs.append((cache_key, endpoint))
        return cache_key

    def _plan_abuse(ip_value: str) -> str:
        cache_key = f"abuseipdb:ip:{ip_value}"
        if offline_mode:
            abuse_outcomes[cache_key] = ("Skipped (Offline Mode)", "")
            return cache_key
        if not resolved_abuse_key:
            abuse_outcomes[cache_key] = ("Skipped (No ABUSEIPDB_API_KEY)", "")
            return cache_key
        if cache_key in session_cache:
            cached = session_cache[cache_key]
            abuse_outcomes[cache_key] = (
                cached["verdict"],
                f"{cached['notes']} (cached)".strip(),
            )
            return cache_key

        abuse_jobs.append((cache_key, ip_value))
        return cache_key

    # Plan all jobs upfront in priority order: hashes -> public_ips -> domains -> urls
    hash_plans = [(h, _plan_vt("Hash", h, f"files/{h}")) for h in iocs.get("hashes", [])]
    ip_plans = [
        (ip, _plan_vt("IP", ip, f"ip_addresses/{ip}"), _plan_abuse(ip))
        for ip in iocs.get("public_ips", [])
    ]
    domain_plans = [
        (d, _plan_vt("Domain", d, f"domains/{d}")) for d in iocs.get("domains", [])
    ]
    url_plans = [
        (u, _plan_vt("URL", u, f"urls/{_vt_url_id(u)}")) for u in iocs.get("urls", [])
    ]

    vt_requests_made = 0
    abuse_requests_made = 0

    if vt_jobs or abuse_jobs:
        session = requests.Session()
        total_workers = min(8, max(1, len(vt_jobs) + len(abuse_jobs)))
        try:
            with concurrent.futures.ThreadPoolExecutor(max_workers=total_workers) as executor:
                vt_futures = {
                    executor.submit(_vt_passive_get, session, endpoint, resolved_vt_key): cache_key
                    for cache_key, endpoint in vt_jobs
                }
                abuse_futures = {
                    executor.submit(_abuseipdb_get, session, ip_val, resolved_abuse_key): cache_key
                    for cache_key, ip_val in abuse_jobs
                }

                for future in concurrent.futures.as_completed(vt_futures):
                    cache_key = vt_futures[future]
                    verdict, notes, hit_429 = future.result()
                    vt_requests_made += 1
                    vt_outcomes[cache_key] = (verdict, notes)
                    if not hit_429:
                        session_cache[cache_key] = {"verdict": verdict, "notes": notes}

                for future in concurrent.futures.as_completed(abuse_futures):
                    cache_key = abuse_futures[future]
                    score, notes, hit_429 = future.result()
                    abuse_requests_made += 1
                    abuse_outcomes[cache_key] = (score, notes)
                    if not hit_429:
                        session_cache[cache_key] = {"verdict": score, "notes": notes}
        finally:
            session.close()

    results: list[dict[str, str]] = []

    for h, vt_key in hash_plans:
        vt_verdict, vt_notes = vt_outcomes[vt_key]
        results.append(
            {
                "Type": classify_hash(h),
                "Defanged IOC": defang_ioc(h),
                "Scope": "Public",
                "VirusTotal": vt_verdict,
                "AbuseIPDB": "N/A",
                "Notes": vt_notes,
            }
        )

    for ip, vt_key, abuse_key in ip_plans:
        vt_verdict, vt_notes = vt_outcomes[vt_key]
        abuse_score, abuse_notes = abuse_outcomes[abuse_key]
        combined_notes = " | ".join(part for part in (vt_notes, abuse_notes) if part)
        results.append(
            {
                "Type": "IPv4 (Public)",
                "Defanged IOC": defang_ioc(ip),
                "Scope": "Public",
                "VirusTotal": vt_verdict,
                "AbuseIPDB": abuse_score,
                "Notes": combined_notes,
            }
        )

    for domain, vt_key in domain_plans:
        vt_verdict, vt_notes = vt_outcomes[vt_key]
        results.append(
            {
                "Type": "Domain",
                "Defanged IOC": defang_ioc(domain),
                "Scope": "Public",
                "VirusTotal": vt_verdict,
                "AbuseIPDB": "N/A",
                "Notes": vt_notes,
            }
        )

    for url, vt_key in url_plans:
        vt_verdict, vt_notes = vt_outcomes[vt_key]
        results.append(
            {
                "Type": "URL",
                "Defanged IOC": defang_ioc(url),
                "Scope": "Public",
                "VirusTotal": vt_verdict,
                "AbuseIPDB": "N/A",
                "Notes": vt_notes,
            }
        )

    # Local-only Private / Internal IPv4 addresses (NEVER sent externally)
    for priv_ip in iocs.get("private_ips", []):
        results.append(
            {
                "Type": "IPv4 (Private)",
                "Defanged IOC": defang_ioc(priv_ip),
                "Scope": "Internal Only",
                "VirusTotal": "Internal Only",
                "AbuseIPDB": "Internal Only",
                "Notes": "Private/RFC1918/reserved IP excluded from external APIs",
            }
        )

    stats = {
        "vt_requests_made": vt_requests_made,
        "vt_cache_hits": vt_cache_hits,
        "abuse_requests_made": abuse_requests_made,
    }
    return results, session_cache, stats
