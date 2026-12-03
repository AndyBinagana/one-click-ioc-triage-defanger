"""Deterministic IOC extraction, refanging, classification, and defanging engine.

All indicator parsing in this module uses Python regular expressions and the
standard-library `ipaddress` module—never an LLM—so extraction and defanging
remain 100% predictable and auditable.
"""

from __future__ import annotations

import ipaddress
import json
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import urlparse

# Common file extensions excluded from domain matching to prevent false positives
# on filenames (e.g., svchost.exe, invoice.pdf, alert.log) in SOC logs.
EXCLUDED_FILE_EXTENSIONS: frozenset[str] = frozenset(
    {
        "7z",
        "apk",
        "asp",
        "aspx",
        "bak",
        "bash",
        "bat",
        "bin",
        "bmp",
        "bz2",
        "cab",
        "cer",
        "cfg",
        "cmd",
        "conf",
        "crt",
        "css",
        "csv",
        "dat",
        "db",
        "deb",
        "dll",
        "dmp",
        "doc",
        "docx",
        "drv",
        "dylib",
        "elf",
        "eml",
        "evtx",
        "exe",
        "gif",
        "gz",
        "hta",
        "htm",
        "html",
        "ico",
        "img",
        "inf",
        "ini",
        "ipa",
        "iso",
        "jar",
        "jpeg",
        "jpg",
        "js",
        "json",
        "jsp",
        "jsx",
        "key",
        "lnk",
        "log",
        "md",
        "mp3",
        "mp4",
        "msg",
        "msi",
        "msp",
        "ost",
        "p12",
        "pcap",
        "pcapng",
        "pdf",
        "pem",
        "pfx",
        "php",
        "png",
        "ppt",
        "pptx",
        "ps1",
        "psd1",
        "psm1",
        "pst",
        "py",
        "pyc",
        "rar",
        "rpm",
        "rst",
        "scr",
        "sh",
        "so",
        "sql",
        "sqlite",
        "svg",
        "sys",
        "tar",
        "tmp",
        "ts",
        "tsx",
        "txt",
        "vbe",
        "vbs",
        "vhd",
        "vhdx",
        "war",
        "webp",
        "xls",
        "xlsx",
        "xlsm",
        "xml",
        "xz",
        "yaml",
        "yml",
        "zip",
    }
)

# Pre-compiled regular expressions for deterministic IOC extraction.
_IPV4_RE = re.compile(r"(?<![\d.])((?:\d{1,3}\.){3}\d{1,3})(?![\d.])")
_URL_RE = re.compile(r"https?://[^\s<>\"'`\])]+", re.IGNORECASE)
_DOMAIN_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])"
    r"((?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24})"
    r"(?![A-Za-z0-9_.-])"
)
_HASH_RE = re.compile(
    r"(?<![A-Fa-f0-9])([A-Fa-f0-9]{64}|[A-Fa-f0-9]{40}|[A-Fa-f0-9]{32})(?![A-Fa-f0-9])"
)
_EMAIL_IN_TEXT_RE = re.compile(r"([A-Za-z0-9._%+-]+)@([A-Za-z0-9.-]+\.[A-Za-z]{2,24})")


def load_allowlist(filepath: str | Path = "allowlist.json") -> dict[str, set[str]]:
    """Load optional internal asset allowlist rules from a JSON file.

    Expected JSON schema:
        {"domains": ["corp.internal"], "ips": ["203.0.113.10"]}

    Returns empty sets if the file is missing or malformed so triage never fails.
    """
    path = Path(filepath)
    if not path.exists():
        return {"domains": set(), "ips": set()}

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            return {"domains": set(), "ips": set()}

        raw_domains = data.get("domains", [])
        raw_ips = data.get("ips", [])

        domains = {
            str(d).strip().lower().lstrip(".")
            for d in raw_domains
            if isinstance(d, str) and d.strip()
        }
        ips = {
            str(ip).strip()
            for ip in raw_ips
            if isinstance(ip, str) and ip.strip()
        }
        return {"domains": domains, "ips": ips}
    except (OSError, ValueError, TypeError):
        return {"domains": set(), "ips": set()}


def refang_text(text: str) -> str:
    """Normalize common defanged IOC formats back to active syntax for parsing.

    Handles hxxp/hxxps, [:], [.], (.), {.}, [@], and (@).
    """
    if not text:
        return ""

    normalized = text
    # Convert obfuscated schemes first (including hxxps[:]// or https[:]//).
    normalized = re.sub(r"\bhxxps(?=\s*(?:\[:\]|:)//)", "https", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"\bhxxp(?=\s*(?:\[:\]|:)//)", "http", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"hxxps://", "https://", normalized, flags=re.IGNORECASE)
    normalized = re.sub(r"hxxp://", "http://", normalized, flags=re.IGNORECASE)

    # Restore bracketed colons, dots, and at-signs.
    normalized = normalized.replace("[:]//", "://")
    normalized = normalized.replace("[:]", ":")
    normalized = normalized.replace("[.]", ".").replace("(.)", ".").replace("{.}", ".")
    normalized = normalized.replace("[@]", "@").replace("(@)", "@").replace("{@}", "@")
    return normalized


def defang_ioc(ioc: str) -> str:
    """Safely defang an individual IOC for display, AI prompts, and exports.

    Normalizes first so already-defanged indicators are never double-bracketed.
    """
    if not ioc:
        return ""

    clean = refang_text(ioc.strip())
    clean = re.sub(r"^https://", "hxxps://", clean, flags=re.IGNORECASE)
    clean = re.sub(r"^http://", "hxxp://", clean, flags=re.IGNORECASE)
    clean = clean.replace("@", "[@]").replace(".", "[.]")
    return clean


def _dedupe_preserve_order(items: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    result: list[str] = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def _is_allowlisted_domain(domain: str, allowlisted_domains: set[str]) -> bool:
    if not allowlisted_domains:
        return False
    lowered = domain.lower()
    return any(
        lowered == allowed or lowered.endswith(f".{allowed}")
        for allowed in allowlisted_domains
    )


def _is_private_or_internal_ip(ip_obj: ipaddress.IPv4Address) -> bool:
    """Return True for RFC1918, loopback, link-local, reserved, and non-global IPs."""
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_reserved
        or ip_obj.is_multicast
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def _strip_url_trailing_punctuation(url: str) -> str:
    return url.rstrip(".,;:!?\"'")


def extract_iocs(
    raw_text: str,
    allowlist: dict[str, set[str]] | None = None,
) -> dict[str, list[str]]:
    """Extract and classify refanged IOCs deterministically from raw alert/log text.

    Returns a dictionary with keys:
      - public_ips
      - private_ips
      - domains
      - urls
      - hashes (MD5, SHA-1, SHA-256)
    """
    if not raw_text:
        return {
            "public_ips": [],
            "private_ips": [],
            "domains": [],
            "urls": [],
            "hashes": [],
        }

    active_allowlist = allowlist if allowlist is not None else load_allowlist()
    allowed_domains = active_allowlist.get("domains", set())
    allowed_ips = active_allowlist.get("ips", set())

    normalized = refang_text(raw_text)

    public_ips: list[str] = []
    private_ips: list[str] = []
    for match in _IPV4_RE.finditer(normalized):
        candidate = match.group(1)
        try:
            ip_obj = ipaddress.ip_address(candidate)
        except ValueError:
            continue
        if not isinstance(ip_obj, ipaddress.IPv4Address):
            continue
        ip_str = str(ip_obj)
        if ip_str in allowed_ips:
            continue
        if _is_private_or_internal_ip(ip_obj):
            private_ips.append(ip_str)
        else:
            public_ips.append(ip_str)

    urls: list[str] = []
    for match in _URL_RE.finditer(normalized):
        clean_url = _strip_url_trailing_punctuation(match.group(0))
        if not clean_url:
            continue
        parsed = urlparse(clean_url)
        host = (parsed.hostname or "").lower()
        if host and (host in allowed_ips or _is_allowlisted_domain(host, allowed_domains)):
            continue
        urls.append(clean_url)

    domains: list[str] = []
    for match in _DOMAIN_RE.finditer(normalized):
        candidate = match.group(1).lower()
        # Skip valid IPv4 addresses if matched accidentally.
        try:
            ipaddress.ip_address(candidate)
            continue
        except ValueError:
            pass

        tld = candidate.rsplit(".", 1)[-1]
        if tld in EXCLUDED_FILE_EXTENSIONS:
            continue
        if _is_allowlisted_domain(candidate, allowed_domains):
            continue
        domains.append(candidate)

    hashes: list[str] = []
    for match in _HASH_RE.finditer(normalized):
        h = match.group(1).lower()
        # Filter trivial placeholder runs such as 32/40/64 identical hex digits.
        if len(set(h)) <= 1:
            continue
        hashes.append(h)

    return {
        "public_ips": _dedupe_preserve_order(public_ips),
        "private_ips": _dedupe_preserve_order(private_ips),
        "domains": _dedupe_preserve_order(domains),
        "urls": _dedupe_preserve_order(urls),
        "hashes": _dedupe_preserve_order(hashes),
    }


def classify_hash(hash_value: str) -> str:
    """Return human-readable hash algorithm name based on hex digest length."""
    length = len(hash_value.strip())
    if length == 32:
        return "MD5"
    if length == 40:
        return "SHA-1"
    if length == 64:
        return "SHA-256"
    return "Hash"


def defang_full_text(
    text: str,
    allowlist: dict[str, set[str]] | None = None,
) -> str:
    """Defang all URLs, domains, IPv4 addresses, and email signs inside full log text.

    Used before passing sanitized text to Gemini or exporting Markdown reports so
    no clickable links or active indicators appear in outputs.
    """
    if not text:
        return ""

    # Normalize first so mixed refanged/defanged logs are handled consistently.
    working = refang_text(text)

    # Extract all indicators (ignoring allowlist so even internal IPs/domains are safe).
    all_iocs = extract_iocs(working, allowlist={"domains": set(), "ips": set()})

    # 1. Defang full URLs longest-first.
    for url in sorted(all_iocs["urls"], key=len, reverse=True):
        working = working.replace(url, defang_ioc(url))

    # 2. Defang remaining email '@' signs (in case email redaction was unchecked).
    working = _EMAIL_IN_TEXT_RE.sub(
        lambda m: f"{m.group(1)}[@]{m.group(2).replace('.', '[.]')}",
        working,
    )

    # 3. Defang standalone domains longest-first (skip already defanged segments).
    for domain in sorted(all_iocs["domains"], key=len, reverse=True):
        pattern = re.compile(
            rf"(?<![A-Za-z0-9_.\[])({re.escape(domain)})(?![A-Za-z0-9_.\]])",
            re.IGNORECASE,
        )
        working = pattern.sub(lambda m: defang_ioc(m.group(1)), working)

    # 4. Defang all IPv4 addresses (public and private) longest-first.
    all_ips = sorted(
        set(all_iocs["public_ips"] + all_iocs["private_ips"]),
        key=len,
        reverse=True,
    )
    for ip in all_ips:
        pattern = re.compile(rf"(?<![\d.\[])({re.escape(ip)})(?![\d.\]])")
        working = pattern.sub(defang_ioc(ip), working)

    # 5. Catch any bare scheme tokens left over.
    working = re.sub(r"https://", "hxxps://", working, flags=re.IGNORECASE)
    working = re.sub(r"http://", "hxxp://", working, flags=re.IGNORECASE)
    return working
