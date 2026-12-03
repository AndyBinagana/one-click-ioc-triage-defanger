"""OPSEC log sanitizer that redacts credentials, tokens, secrets, and optional emails.

Runs deterministically before any sanitized log text is sent to the Gemini API
so sensitive workplace secrets are stripped locally on the analyst's machine.
"""

from __future__ import annotations

import re

# Bearer tokens (e.g., Authorization: Bearer eyJhbGci...)
_BEARER_RE = re.compile(
    r"\b(Bearer)\s+[A-Za-z0-9\-._~+/]+=*",
    re.IGNORECASE,
)

# JSON Web Tokens (header.payload.signature)
_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)

# PEM private key blocks
_PRIVATE_KEY_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
    re.IGNORECASE,
)

# Well-known cloud / SaaS / API token prefixes
_KNOWN_TOKEN_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED_AWS_KEY]", "aws_keys"),
    (re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b"), "[REDACTED_API_KEY]", "api_keys"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"), "[REDACTED_GITHUB_TOKEN]", "tokens"),
    (re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"), "[REDACTED_SLACK_TOKEN]", "tokens"),
]

# Key-value credential assignments (e.g., password=..., api_key: "...", secret=...)
_KV_SECRET_RE = re.compile(
    r"\b(password|passwd|pwd|secret|client_secret|api_key|apikey|access_token|"
    r"auth_token|refresh_token|id_token|session_id|sessionid|private_key|"
    r"authorization|x-api-key)\b(\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)",
    re.IGNORECASE,
)

# URL query parameters that commonly carry credentials or session tokens
_URL_SECRET_PARAM_RE = re.compile(
    r"([?&](?:token|key|api_key|apikey|access_token|auth|secret|password|pwd|sig|signature|session)=)"
    r"([^&\s\"'<>]+)",
    re.IGNORECASE,
)

# Email addresses (standard or already defanged with [@] / [.])
_EMAIL_RE = re.compile(
    r"\b[A-Za-z0-9._%+-]+(?:@|\[@\]|\(@\))[A-Za-z0-9.-]+(?:\.|\[\.\]|\(\.\))[A-Za-z]{2,24}\b"
)


def sanitize_for_ai(
    text: str,
    redact_emails: bool = True,
) -> tuple[str, dict[str, int]]:
    """Strip sensitive secrets, tokens, passwords, and optional emails from log text.

    Args:
        text: Raw log, alert, or email text supplied by the analyst.
        redact_emails: When True (default), masks email addresses with [REDACTED_EMAIL].

    Returns:
        A tuple of `(sanitized_text, redaction_counts)` where `redaction_counts`
        summarizes how many items of each category were redacted.
    """
    counts: dict[str, int] = {
        "private_keys": 0,
        "jwts": 0,
        "bearer_tokens": 0,
        "secrets_and_passwords": 0,
        "url_secret_params": 0,
        "emails": 0,
    }

    if not text:
        return "", counts

    sanitized = text

    # 1. PEM private keys
    sanitized, n = _PRIVATE_KEY_RE.subn("[REDACTED_PRIVATE_KEY]", sanitized)
    counts["private_keys"] += n

    # 2. Bearer tokens (run before JWT so 'Bearer <jwt>' doesn't leak header)
    sanitized, n = _BEARER_RE.subn(r"\1 [REDACTED_TOKEN]", sanitized)
    counts["bearer_tokens"] += n

    # 3. Standalone JWTs
    sanitized, n = _JWT_RE.subn("[REDACTED_JWT]", sanitized)
    counts["jwts"] += n

    # 4. Known token formats (AWS, Google API, GitHub, Slack)
    for pattern, replacement, _label in _KNOWN_TOKEN_PATTERNS:
        sanitized, n = pattern.subn(replacement, sanitized)
        counts["secrets_and_passwords"] += n

    # 5. Sensitive URL query parameters (e.g. ?token=xyz)
    sanitized, n = _URL_SECRET_PARAM_RE.subn(r"\1[REDACTED_PARAM]", sanitized)
    counts["url_secret_params"] += n

    # 6. Key=value passwords, secrets, and API keys
    def _replace_kv(match: re.Match[str]) -> str:
        key_name = match.group(1)
        separator = match.group(2)
        value = match.group(3)
        # Skip if already replaced above
        if "[REDACTED" in value:
            return match.group(0)
        return f"{key_name}{separator}[REDACTED_SECRET]"

    sanitized, n = _KV_SECRET_RE.subn(_replace_kv, sanitized)
    counts["secrets_and_passwords"] += n

    # 7. Optional email redaction (enabled by default for workplace OPSEC)
    if redact_emails:
        sanitized, n = _EMAIL_RE.subn("[REDACTED_EMAIL]", sanitized)
        counts["emails"] += n

    return sanitized, counts
