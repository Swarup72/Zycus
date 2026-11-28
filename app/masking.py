from __future__ import annotations

import re
from dataclasses import dataclass, field

from app import load_categories_config

REDACTED = "[REDACTED]"


@dataclass
class MaskResult:
    masked_text: str
    redaction_types: list[str] = field(default_factory=list)
    captured_secrets: list[str] = field(default_factory=list)

    @property
    def had_secrets(self) -> bool:
        return len(self.redaction_types) > 0


def _strip_trailing_punct(token: str) -> tuple[str, str]:
    trailing = ""
    core = token
    while core and core[-1] in ".,;:!?)]}":
        trailing = core[-1] + trailing
        core = core[:-1]
    return core, trailing


def mask_secrets(raw_text: str) -> MaskResult:
    """Redact passwords, OTPs, and tokens/API keys BEFORE any LLM, DB, or log call."""
    cfg = load_categories_config().get("masking_patterns", {})
    stopwords = {w.lower() for w in cfg.get("password_stopwords", [])}

    text = raw_text
    redaction_types: list[str] = []
    captured: list[str] = []

    def record(kind: str, secret_val: str) -> None:
        if kind not in redaction_types:
            redaction_types.append(kind)
        if secret_val and len(secret_val) >= 3 and secret_val != REDACTED:
            captured.append(secret_val)

    # 1. Password patterns (preserve label prefix, redact secret token only)
    for pattern in cfg.get("password", []):
        regex = re.compile(pattern)

        def _replace_pwd(match: re.Match[str]) -> str:
            prefix = match.group(1)
            quote = match.group(2)
            raw_val = match.group(3)
            core, trailing = _strip_trailing_punct(raw_val)
            if not core or core == REDACTED or core.lower() in stopwords:
                return match.group(0)
            record("password", core)
            return f"{prefix}{quote}{REDACTED}{quote}{trailing}"

        text = regex.sub(_replace_pwd, text)

    # 2. OTP / numeric verification codes
    otp_patterns = cfg.get("otp", [])
    if len(otp_patterns) >= 1:
        regex_fwd = re.compile(otp_patterns[0])

        def _replace_otp_fwd(match: re.Match[str]) -> str:
            prefix, code = match.group(1), match.group(2)
            record("otp", code)
            return f"{prefix}{REDACTED}"

        text = regex_fwd.sub(_replace_otp_fwd, text)

    if len(otp_patterns) >= 2:
        regex_rev = re.compile(otp_patterns[1])

        def _replace_otp_rev(match: re.Match[str]) -> str:
            code, suffix = match.group(1), match.group(2)
            record("otp", code)
            return f"{REDACTED}{suffix}"

        text = regex_rev.sub(_replace_otp_rev, text)

    # 3. Tokens, Bearer headers, API keys, long hex strings
    for pattern in cfg.get("token", []):
        regex = re.compile(pattern)

        def _replace_token(match: re.Match[str]) -> str:
            groups = match.groups()
            if len(groups) == 3:
                prefix, quote, secret_val = groups
                core, trailing = _strip_trailing_punct(secret_val)
                if core == REDACTED:
                    return match.group(0)
                record("token", core)
                return f"{prefix}{quote}{REDACTED}{quote}{trailing}"
            if len(groups) == 2:
                prefix, secret_val = groups
                core, trailing = _strip_trailing_punct(secret_val)
                if core == REDACTED:
                    return match.group(0)
                record("token", core)
                return f"{prefix}{REDACTED}{trailing}"
            secret_val = groups[0]
            core, trailing = _strip_trailing_punct(secret_val)
            if core == REDACTED:
                return match.group(0)
            record("token", core)
            return f"{REDACTED}{trailing}"

        text = regex.sub(_replace_token, text)

    return MaskResult(
        masked_text=text,
        redaction_types=redaction_types,
        captured_secrets=captured,
    )


def ensure_no_secret_echo(response_text: str, captured_secrets: list[str]) -> str:
    """Final output safety net: guarantee no captured secret is ever echoed back."""
    safe = response_text
    for secret in captured_secrets:
        if secret and secret in safe:
            safe = safe.replace(secret, REDACTED)
    return safe
