"""One-Click IOC Triage & Defanger — Beginner-Friendly Hybrid SOC Workbench.

Processes ONLY real log, email, or alert data supplied by the analyst at runtime.
Combines deterministic Python IOC parsing/defanging, OPSEC log sanitization,
passive VirusTotal v3 / AbuseIPDB v2 lookups, and Gemini AI triage reporting.
"""

from __future__ import annotations

import json
import os
from datetime import datetime, timezone

import streamlit as st
from dotenv import load_dotenv

from ai_triage import run_ai_triage
from ioc_engine import (
    defang_full_text,
    defang_ioc,
    extract_iocs,
    load_allowlist,
)
from sanitizer import sanitize_for_ai
from threat_intel import enrich_iocs

# Load environment variables from .env when running locally.
load_dotenv()

st.set_page_config(
    page_title="One-Click IOC Triage & Defanger",
    page_icon="🛡️",
    layout="wide",
)


def _format_defanged_ioc_block(defanged_iocs: dict[str, list[str]]) -> str:
    """Format grouped defanged IOCs into a clean copyable text block."""
    sections = [
        ("Public IPs", defanged_iocs.get("public_ips", [])),
        ("Private / Internal IPs (Internal Only)", defanged_iocs.get("private_ips", [])),
        ("Domains", defanged_iocs.get("domains", [])),
        ("URLs", defanged_iocs.get("urls", [])),
        ("File Hashes (MD5 / SHA-1 / SHA-256)", defanged_iocs.get("hashes", [])),
    ]
    lines: list[str] = []
    for title, items in sections:
        if items:
            lines.append(f"[{title}]")
            lines.extend(items)
            lines.append("")
    return "\n".join(lines).strip() or "No IOCs detected in the provided input."


def _build_markdown_table(ti_results: list[dict[str, str]]) -> str:
    """Build a standard Markdown table without external dependencies like `tabulate`."""
    if not ti_results:
        return "_No IOCs available for enrichment._"

    headers = ["Type", "Defanged IOC", "Scope", "VirusTotal", "AbuseIPDB", "Notes"]
    lines = [
        "| " + " | ".join(headers) + " |",
        "| " + " | ".join(["---"] * len(headers)) + " |",
    ]
    for row in ti_results:
        cells = [
            str(row.get(col, "")).replace("|", "\\|").replace("\n", " ")
            for col in headers
        ]
        lines.append("| " + " | ".join(cells) + " |")
    return "\n".join(lines)


def _build_markdown_report(
    timestamp_utc: str,
    offline_mode: bool,
    defanged_iocs: dict[str, list[str]],
    ti_results: list[dict[str, str]],
    ai_report: str,
) -> str:
    """Assemble a complete Markdown triage report for download."""
    total_iocs = sum(len(v) for v in defanged_iocs.values())
    mode_label = "Offline / Local-Only Mode" if offline_mode else "Live Enrichment Mode"

    parts = [
        "# One-Click IOC Triage & Defanger Report",
        "",
        f"- **Generated (UTC):** {timestamp_utc}",
        f"- **Execution Mode:** {mode_label}",
        f"- **Total Unique IOCs:** {total_iocs}",
        "",
        "## Metrics Summary",
        f"- Public IPs: {len(defanged_iocs.get('public_ips', []))}",
        f"- Private / Internal IPs: {len(defanged_iocs.get('private_ips', []))}",
        f"- Domains: {len(defanged_iocs.get('domains', []))}",
        f"- URLs: {len(defanged_iocs.get('urls', []))}",
        f"- Hashes: {len(defanged_iocs.get('hashes', []))}",
        "",
        "## Defanged IOCs",
        "```text",
        _format_defanged_ioc_block(defanged_iocs),
        "```",
        "",
        "## Threat Intelligence Enrichment",
        _build_markdown_table(ti_results),
        "",
        "## AI Triage Report",
        ai_report,
        "",
    ]
    return "\n".join(parts)


# Initialize session-state cache and in-memory triage history (last 5 runs).
if "ti_cache" not in st.session_state:
    st.session_state["ti_cache"] = {}
if "last_result" not in st.session_state:
    st.session_state["last_result"] = None
if "triage_history" not in st.session_state:
    st.session_state["triage_history"] = []
if "active_history_id" not in st.session_state:
    st.session_state["active_history_id"] = None

# ---------------------------------------------------------------------------
# Sidebar: OPSEC & Rate-Limit Controls
# ---------------------------------------------------------------------------
with st.sidebar:
    st.header("OPSEC & API Controls")

    offline_mode = st.toggle(
        "Offline / Local-Only Mode",
        value=False,
        help=(
            "Disables ALL external API calls (VirusTotal, AbuseIPDB, and Gemini). "
            "Recommended for strictly confidential workplace alerts."
        ),
    )

    redact_emails = st.checkbox(
        "Redact email addresses before sending to AI",
        value=True,
        help="Masks email addresses as [REDACTED_EMAIL] prior to Gemini analysis.",
    )

    st.divider()
    st.subheader("Threat Intel Rate-Limit Guard")

    enable_vt_urls = st.checkbox(
        "Enable VirusTotal URL lookups (opt-in)",
        value=False,
        disabled=offline_mode,
        help=(
            "Disabled by default so URLs containing query tokens are not checked "
            "externally by accident. Uses passive GET /urls/{id} only."
        ),
    )

    max_vt_lookups = st.slider(
        "Max VirusTotal lookups per run",
        min_value=1,
        max_value=20,
        value=4,
        disabled=offline_mode,
        help="Protects VirusTotal free Public API quota (4 req/min, 500/day). Priority: Hashes -> Public IPs -> Domains -> URLs.",
    )

    if st.button("Clear Session TI Cache", use_container_width=True):
        st.session_state["ti_cache"] = {}
        st.success("Session Threat Intel cache cleared.")

    st.divider()
    st.subheader(f"Triage History ({len(st.session_state['triage_history'])}/5)")
    st.caption("Stored strictly in session memory so you can switch between recent alerts.")

    history_entries = st.session_state["triage_history"]
    if history_entries:
        for idx, entry in enumerate(history_entries):
            is_active = entry["id"] == st.session_state.get("active_history_id")
            prefix = "▶ " if is_active else ""
            btn_label = (
                f"{prefix}{entry['label']} "
                f"({entry['total_iocs']} IOCs · {entry['mode_short']} · {entry['time_short']})"
            )
            if st.button(
                btn_label,
                key=f"history_btn_{entry['id']}_{idx}",
                use_container_width=True,
                type="primary" if is_active else "secondary",
            ):
                st.session_state["last_result"] = entry["result"]
                st.session_state["active_history_id"] = entry["id"]
                st.rerun()

        if st.button("Clear Triage History", use_container_width=True):
            st.session_state["triage_history"] = []
            st.session_state["active_history_id"] = None
            st.rerun()
    else:
        st.caption("No triage runs recorded in this session yet.")

    st.divider()
    st.subheader("Environment Keys (.env)")
    st.caption(
        f"- `GEMINI_API_KEY`: {'Configured' if os.getenv('GEMINI_API_KEY') else 'Not Set'}\n"
        f"- `VT_API_KEY`: {'Configured' if os.getenv('VT_API_KEY') else 'Not Set'}\n"
        f"- `ABUSEIPDB_API_KEY`: {'Configured' if os.getenv('ABUSEIPDB_API_KEY') else 'Not Set'}"
    )
    st.info(
        "VirusTotal's free Public API is for personal/non-commercial use only "
        "(4 req/min, 500/day). Workplace production workflows require an approved "
        "VirusTotal Enterprise API key."
    )

# ---------------------------------------------------------------------------
# Main Workspace: Real Log Input & One-Click Triage
# ---------------------------------------------------------------------------
st.title("One-Click IOC Triage & Defanger")
st.caption(
    "Deterministic Python extracts, refangs, classifies, and defangs IOCs locally. "
    "Secrets are redacted before optional VirusTotal, AbuseIPDB, and Gemini enrichment."
)

uploaded_file = st.file_uploader(
    "Upload a real alert, log, or email file (.log, .txt, .eml)",
    type=["log", "txt", "eml"],
    help="Only real runtime alert data is supported.",
)

uploaded_text = ""
if uploaded_file is not None:
    uploaded_text = uploaded_file.getvalue().decode("utf-8", errors="replace")

pasted_text = st.text_area(
    "Or paste raw log, alert, or email text below",
    value=uploaded_text,
    height=220,
    placeholder="Paste real firewall logs, SIEM alert JSON, phishing email headers, or EDR telemetry here...",
)

run_clicked = st.button(
    "One-Click Triage & Defang",
    type="primary",
    use_container_width=False,
)

if run_clicked:
    raw_input = pasted_text.strip()
    if not raw_input:
        st.warning("Please paste real log/alert text or upload a `.log`/`.txt`/`.eml` file first.")
    else:
        with st.spinner("Extracting IOCs, sanitizing secrets, and running triage..."):
            allowlist = load_allowlist("allowlist.json")
            raw_iocs = extract_iocs(raw_input, allowlist=allowlist)

            defanged_iocs: dict[str, list[str]] = {
                category: [defang_ioc(item) for item in items]
                for category, items in raw_iocs.items()
            }

            # Sanitize secrets first, then defang every remaining IOC in the text sent to AI.
            sanitized_text, redaction_counts = sanitize_for_ai(
                raw_input,
                redact_emails=redact_emails,
            )
            sanitized_defanged_text = defang_full_text(sanitized_text, allowlist=allowlist)

            ti_results, updated_cache, ti_stats = enrich_iocs(
                raw_iocs,
                cache=st.session_state["ti_cache"],
                max_vt_lookups=max_vt_lookups,
                enable_vt_urls=enable_vt_urls,
                offline_mode=offline_mode,
            )
            st.session_state["ti_cache"] = updated_cache

            if offline_mode:
                ai_report = (
                    "### Offline / Local-Only Mode Active\n\n"
                    "Gemini AI analysis was skipped because **Offline / Local-Only Mode** is enabled. "
                    "No alert text or IOCs left this machine."
                )
            else:
                ai_report = run_ai_triage(
                    sanitized_defanged_log=sanitized_defanged_text,
                    defanged_iocs=defanged_iocs,
                    ti_results=ti_results,
                )

            now_utc = datetime.now(timezone.utc)
            timestamp_utc = now_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
            run_result = {
                "timestamp_utc": timestamp_utc,
                "offline_mode": offline_mode,
                "defanged_iocs": defanged_iocs,
                "sanitized_defanged_text": sanitized_defanged_text,
                "redaction_counts": redaction_counts,
                "ti_results": ti_results,
                "ti_stats": ti_stats,
                "ai_report": ai_report,
                "allowlist_loaded": {
                    "domains": len(allowlist["domains"]),
                    "ips": len(allowlist["ips"]),
                },
            }
            st.session_state["last_result"] = run_result

            # Build a safe, sanitized label and prepend to in-memory history (max 5 runs).
            first_line = next(
                (line.strip() for line in sanitized_defanged_text.splitlines() if line.strip()),
                "Alert Investigation",
            )
            label = uploaded_file.name if uploaded_file is not None else first_line[:36]
            if len(label) > 36:
                label = label[:33] + "..."
            history_id = now_utc.strftime("%Y%m%d%H%M%S%f")
            history_entry = {
                "id": history_id,
                "label": label,
                "time_short": now_utc.strftime("%H:%M:%S UTC"),
                "mode_short": "Offline" if offline_mode else "Live",
                "total_iocs": sum(len(v) for v in defanged_iocs.values()),
                "result": run_result,
            }
            st.session_state["triage_history"] = [
                history_entry,
                *st.session_state["triage_history"],
            ][:5]
            st.session_state["active_history_id"] = history_id

# ---------------------------------------------------------------------------
# Results Display
# ---------------------------------------------------------------------------
result = st.session_state.get("last_result")
if result:
    defanged_iocs = result["defanged_iocs"]
    ti_results = result["ti_results"]

    total_count = sum(len(v) for v in defanged_iocs.values())
    m1, m2, m3, m4, m5 = st.columns(5)
    m1.metric("Total IOCs", total_count)
    m2.metric("Public IPs", len(defanged_iocs["public_ips"]))
    m3.metric("Private IPs", len(defanged_iocs["private_ips"]))
    m4.metric("Domains & URLs", len(defanged_iocs["domains"]) + len(defanged_iocs["urls"]))
    m5.metric("File Hashes", len(defanged_iocs["hashes"]))

    st.subheader("Copyable Defanged IOCs")
    st.code(_format_defanged_ioc_block(defanged_iocs), language="text")

    st.subheader("Threat Intelligence Enrichment")
    ti_stats = result["ti_stats"]
    st.caption(
        f"VT Requests This Run: {ti_stats['vt_requests_made']} | "
        f"VT Cache Hits: {ti_stats['vt_cache_hits']} | "
        f"AbuseIPDB Requests: {ti_stats['abuse_requests_made']}"
    )
    if ti_results:
        st.dataframe(ti_results, use_container_width=True, hide_index=True)
    else:
        st.info("No public or private IOCs were extracted from the input.")

    with st.expander("Preview Exact Sanitized Text Sent to AI (OPSEC Verification)"):
        st.caption(f"Redaction summary: `{json.dumps(result['redaction_counts'])}`")
        st.code(result["sanitized_defanged_text"], language="text")

    st.subheader("AI SOC Triage Report")
    st.markdown(result["ai_report"])

    markdown_export = _build_markdown_report(
        timestamp_utc=result["timestamp_utc"],
        offline_mode=result["offline_mode"],
        defanged_iocs=defanged_iocs,
        ti_results=ti_results,
        ai_report=result["ai_report"],
    )
    st.download_button(
        label="Download Triage Report (.md)",
        data=markdown_export,
        file_name=f"ioc_triage_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}.md",
        mime="text/markdown",
    )
