"""Gemini AI SOC triage report generator grounded strictly in real evidence.

Uses the official `google-genai` Python SDK with `gemini-3.8-flash` at low
temperature (0.2) and strict grounding instructions so the model never invents
detections or outputs clickable (refanged) IOCs.
"""

from __future__ import annotations

import json
import os

from google import genai
from google.genai import types

MODEL_NAME = "gemini-3.8-flash"

SYSTEM_INSTRUCTION = """You are a senior SOC analyst mentoring a junior L1/L2 analyst.
You will be given:
1. Sanitized and defanged log/alert text.
2. Deterministically extracted and defanged IOCs.
3. Real Threat Intelligence API lookup results (VirusTotal v3 and AbuseIPDB v2).

STRICT RULES (NON-NEGOTIABLE):
- Keep ALL IOCs defanged (use hxxp://, hxxps://, [.], [@]). NEVER output live clickable URLs, raw IPs, or raw domains.
- Ground severity and findings STRICTLY in the provided log evidence and the provided Threat Intelligence results.
- NEVER invent, assume, or hallucinate malicious detections, malware families, or threat actor attributions when an IOC's result is "Clean", "Not Found", "Internal Only", or "Skipped". State clearly when external Threat Intel was skipped or returned no detections.
- Respect redaction placeholders like [REDACTED_TOKEN], [REDACTED_SECRET], [REDACTED_EMAIL], [REDACTED_JWT]; do not speculate about redacted values.

Output MUST use clean Markdown with exactly these 5 sections:
## 1. Alert Summary
## 2. Estimated Severity
## 3. Key Findings
## 4. Recommended Next Steps
(Provide 3 to 5 concrete, beginner-friendly L1/L2 verification/containment actions.)
## 5. Ready-to-Paste Ticket Note
(Provide a concise, copy-ready incident ticket summary with defanged IOCs.)
"""


def run_ai_triage(
    sanitized_defanged_log: str,
    defanged_iocs: dict[str, list[str]],
    ti_results: list[dict[str, str]],
    api_key: str | None = None,
    model: str = MODEL_NAME,
) -> str:
    """Generate a structured 5-section SOC triage report via Gemini.

    Args:
        sanitized_defanged_log: Log text after `sanitize_for_ai()` and `defang_full_text()`.
        defanged_iocs: Dictionary of defanged IOC lists by category.
        ti_results: Enrichment rows returned by `threat_intel.enrich_iocs()`.
        api_key: Optional explicit Gemini API key (defaults to `GEMINI_API_KEY` env var).
        model: Gemini model identifier (defaults to `gemini-3.8-flash`).

    Returns:
        Markdown triage report string, or a clear diagnostic message on configuration/API error.
    """
    resolved_key = (api_key if api_key is not None else os.getenv("GEMINI_API_KEY", "")).strip()
    if not resolved_key:
        return (
            "### AI Triage Unavailable\n\n"
            "`GEMINI_API_KEY` is not configured in your environment or `.env` file. "
            "Deterministic IOC extraction, defanging, and Threat Intel enrichment still completed above."
        )

    prompt = (
        "Analyze the following sanitized alert data and Threat Intelligence results.\n\n"
        "### Extracted Defanged IOCs\n"
        f"```json\n{json.dumps(defanged_iocs, indent=2)}\n```\n\n"
        "### Real Threat Intelligence Results\n"
        f"```json\n{json.dumps(ti_results, indent=2)}\n```\n\n"
        "### Sanitized & Defanged Alert/Log Text\n"
        f"```text\n{sanitized_defanged_log[:15000]}\n```\n"
    )

    try:
        client = genai.Client(api_key=resolved_key)
        response = client.models.generate_content(
            model=model,
            contents=prompt,
            config=types.GenerateContentConfig(
                system_instruction=SYSTEM_INSTRUCTION,
                temperature=0.2,
            ),
        )
        report_text = (response.text or "").strip()
        if not report_text:
            return "### AI Triage Notice\n\nGemini returned an empty response. Please review the Threat Intel table above."
        return report_text
    except Exception as exc:  # noqa: BLE001 - surface clean error in Streamlit UI without crashing
        return (
            "### AI Triage Error\n\n"
            f"Unable to generate Gemini triage report (`{type(exc).__name__}: {exc}`). "
            "Check your `GEMINI_API_KEY` and network access, or switch to Offline Mode."
        )
