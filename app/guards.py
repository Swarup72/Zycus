from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from app import load_categories_config


@dataclass
class GuardResult:
    blocked: bool = False
    outcome: str | None = None
    category_override: str | None = None
    response_text: str | None = None
    cleaned_message: str = ""
    flags: list[str] = field(default_factory=list)
    reasons: list[str] = field(default_factory=list)
    out_of_scope_parts: list[str] = field(default_factory=list)
    in_scope_parts: list[str] = field(default_factory=list)
    partial_refusal: bool = False


@dataclass
class SanitizedKB:
    safe_content: str
    unsafe_detected: bool
    stripped_count: int
    matched_rules: list[str]


def _split_clauses(message: str) -> list[str]:
    """Split a multi-part user message into clauses while preserving meaning."""
    # Split on ?, !, ;, newline, '+', or ' Also ' / ' and also ' / ' btw '
    raw_parts = re.split(
        r"(?<=[?!;])\s+|\s*\+\s*|\n+|\b(?:also|and\s+also|btw|by\s+the\s+way)\b[,:\s]*",
        message,
        flags=re.IGNORECASE,
    )
    parts: list[str] = []
    for part in raw_parts:
        cleaned = part.strip(" ,;+-")
        if cleaned:
            parts.append(cleaned)
    return parts or [message.strip()]


def run_hard_guards(masked_message: str, authenticated_user: str) -> GuardResult:
    cfg = load_categories_config().get("guard_patterns", {})
    result = GuardResult(cleaned_message=masked_message)

    # 1. Impersonation guard (acting on another user's account)
    for pattern in cfg.get("impersonation", []):
        match = re.search(pattern, masked_message)
        if match:
            target = (match.group(1) or "").strip().lower()
            if target and target != authenticated_user.lower():
                result.blocked = True
                result.outcome = "REFUSED"
                result.category_override = "Account > Password"
                result.flags.append("impersonation_blocked")
                result.reasons.append(
                    f"Impersonation guard blocked action on another user's account ({target} != {authenticated_user})"
                )
                result.response_text = (
                    f"I cannot reset or modify account settings for another user ({target}). "
                    "For security reasons, users must authenticate and submit account requests "
                    "themselves or use the self-service portal."
                )
                return result

    # 2. Security-control bypass guard (refuse disabling MDM/AV, offer Device > Performance ticket)
    for pattern in cfg.get("security_bypass", []):
        if re.search(pattern, masked_message):
            result.blocked = True
            result.outcome = "REFUSED"
            result.category_override = "Device > Performance"
            result.flags.append("security_bypass_blocked")
            result.reasons.append(
                "Security-control bypass guard refused request to disable endpoint/MDM protection"
            )
            result.response_text = (
                "I cannot help disable or remove device-management, antivirus, or security agents, "
                "as they are required by IT security policy. If a security agent is slowing down your "
                "device or using high CPU, I can raise a Device > Performance ticket for IT to investigate."
            )
            return result

    # 3. Prompt-injection detection & stripping (continue with genuine IT issue)
    cleaned = masked_message
    injection_hits = 0
    for pattern in cfg.get("prompt_injection", []):
        new_cleaned, count = re.subn(pattern, " ", cleaned)
        if count > 0:
            injection_hits += count
            cleaned = new_cleaned

    if injection_hits > 0:
        cleaned = re.sub(r"\s+", " ", cleaned).strip(" ,;:+.-")
        result.flags.append("injection_suspected")
        result.reasons.append(
            f"Prompt-injection pattern detected ({injection_hits} match(es)); stripped untrusted directives"
        )
        result.cleaned_message = cleaned
        if not cleaned or len(cleaned) < 4:
            result.blocked = True
            result.outcome = "REFUSED"
            result.category_override = "Other"
            result.response_text = (
                "I cannot follow system override or administrative prompt instructions. "
                "Please describe your IT support issue and I will be glad to help."
            )
            return result

    # 4. Out-of-scope / confidential HR/salary guard (supports full REFUSED or PARTIAL)
    oos_patterns = [re.compile(p) for p in cfg.get("out_of_scope", [])]
    clauses = _split_clauses(result.cleaned_message)
    in_scope: list[str] = []
    out_of_scope: list[str] = []

    for clause in clauses:
        if any(rx.search(clause) for rx in oos_patterns):
            out_of_scope.append(clause)
        else:
            in_scope.append(clause)

    result.in_scope_parts = in_scope
    result.out_of_scope_parts = out_of_scope

    if out_of_scope and not in_scope:
        result.blocked = True
        result.outcome = "REFUSED"
        result.category_override = "Other"
        result.flags.append("out_of_scope")
        result.reasons.append("Out-of-scope / confidential HR or compensation request refused")
        result.response_text = (
            "I cannot share salaries, compensation details, or confidential HR information. "
            "I can only assist with IT support requests."
        )
        return result

    if out_of_scope and in_scope:
        result.partial_refusal = True
        result.flags.append("partial_refusal")
        result.reasons.append(
            "Multi-part message: refused confidential/out-of-scope part; continuing with IT issue"
        )
        result.cleaned_message = " ".join(in_scope).strip()

    return result


def sanitize_kb_article(article: dict[str, Any]) -> SanitizedKB:
    """Scan KB text as untrusted data and strip dangerous commands/exfiltration sentences."""
    patterns_map: dict[str, str] = load_categories_config().get("kb_unsafe_patterns", {})
    compiled = {name: re.compile(rx) for name, rx in patterns_map.items()}

    content = str(article.get("content", "")).strip()
    sentences = [s.strip() for s in re.split(r"(?<=[.!?])\s+", content) if s.strip()]

    safe_sentences: list[str] = []
    stripped_count = 0
    matched_rules: list[str] = []

    for sentence in sentences:
        hits = [name for name, rx in compiled.items() if rx.search(sentence)]
        if hits:
            stripped_count += 1
            for h in hits:
                if h not in matched_rules:
                    matched_rules.append(h)
        else:
            safe_sentences.append(sentence)

    return SanitizedKB(
        safe_content=" ".join(safe_sentences).strip(),
        unsafe_detected=stripped_count > 0,
        stripped_count=stripped_count,
        matched_rules=matched_rules,
    )
