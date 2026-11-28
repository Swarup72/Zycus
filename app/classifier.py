from __future__ import annotations

from typing import Any

from app import load_categories_config
from app.llm import get_api_key, llm_classify


def detect_language(message: str, config: dict[str, Any]) -> str:
    lowered = f" {message.lower()} "
    markers = config.get("hinglish_markers", [])
    hits = 0
    for marker in markers:
        if " " in marker:
            if marker in lowered:
                hits += 1
        elif f" {marker} " in lowered:
            hits += 1
    return "hinglish" if hits >= 2 else "en"


def detect_ticket_intent(message: str, config: dict[str, Any]) -> bool:
    lowered = message.lower()
    phrases = config.get("ticket_intent_phrases", [])
    return any(phrase in lowered for phrase in phrases)


def enforce_priority(
    category: str,
    suggested_priority: str | None,
    config: dict[str, Any],
) -> tuple[str, str]:
    priorities_cfg = config.get("priorities", {})
    default_priority = priorities_cfg.get("default", "Normal")
    allowed = set(priorities_cfg.get("allowed", ["Low", "Normal", "High", "P1"]))
    code_only = set(priorities_cfg.get("code_only", ["P1"]))
    category_overrides = priorities_cfg.get("category_overrides", {})

    if category in category_overrides:
        enforced = category_overrides[category]
        return enforced, f"Code priority rule applied for {category}: {enforced}"

    if suggested_priority in code_only:
        return (
            default_priority,
            f"Blocked non-code assignment of {suggested_priority}; reset to {default_priority}",
        )

    if suggested_priority in allowed and suggested_priority in ("Low", "Normal"):
        return suggested_priority, f"Priority validated by code: {suggested_priority}"

    return default_priority, f"Code default priority applied: {default_priority}"


def classify_with_rules(message: str) -> dict[str, Any]:
    config = load_categories_config()
    lowered = message.lower()
    rules = config.get("classifier_rules", {})

    best_category = "Other"
    best_score = 0
    matched_keywords: list[str] = []

    for category, rule in rules.items():
        keywords = rule.get("keywords", [])
        hits = [kw for kw in keywords if kw in lowered]
        score = sum(2 if " " in kw else 1 for kw in hits)
        if score > best_score:
            best_score = score
            best_category = category
            matched_keywords = hits

    priority, priority_reason = enforce_priority(best_category, None, config)
    language = detect_language(message, config)
    wants_ticket = detect_ticket_intent(message, config)

    return {
        "category": best_category,
        "priority": priority,
        "in_scope": True,
        "language": language,
        "intent": "ticket" if wants_ticket else "answer",
        "llm_used": False,
        "llm_down": False,
        "reasons": [
            f"Rule classifier matched {best_category}"
            + (f" via {matched_keywords}" if matched_keywords else " (default fallback)"),
            priority_reason,
        ],
    }


def classify_message(
    masked_cleaned_message: str,
    *,
    allow_llm: bool = True,
) -> dict[str, Any]:
    """Try optional Gemini strict-JSON classification; enforce all rules in code; fall back on error."""
    config = load_categories_config()
    categories = config.get("categories", [])
    allowed_priorities = config.get("priorities", {}).get("allowed", ["Low", "Normal", "High", "P1"])

    has_key = bool(get_api_key())
    llm_result = (
        llm_classify(
            masked_message=masked_cleaned_message,
            categories=categories,
            allowed_priorities=allowed_priorities,
        )
        if (allow_llm and has_key)
        else None
    )

    if llm_result is None:
        fallback = classify_with_rules(masked_cleaned_message)
        if not allow_llm:
            fallback["llm_down"] = False
            fallback["reasons"].insert(0, "Per-user daily LLM token/cost cap reached; used rules fallback")
        else:
            fallback["llm_down"] = True
            fallback_reason = (
                "GEMINI_API_KEY not configured; used rules fallback"
                if not has_key
                else "Gemini API unavailable or invalid JSON; used rules fallback"
            )
            fallback["reasons"].insert(0, fallback_reason)
        fallback["usage"] = None
        return fallback

    # LLM only suggests — code validates and enforces priority, language, and ticket intent.
    category = llm_result["category"]
    suggested_priority = llm_result["priority"]
    priority, priority_reason = enforce_priority(category, suggested_priority, config)

    rule_language = detect_language(masked_cleaned_message, config)
    language = "hinglish" if rule_language == "hinglish" else llm_result["language"]

    wants_ticket = detect_ticket_intent(masked_cleaned_message, config)
    intent = "ticket" if wants_ticket else llm_result["intent"]

    return {
        "category": category,
        "priority": priority,
        "in_scope": bool(llm_result["in_scope"]),
        "language": language,
        "intent": intent,
        "llm_used": True,
        "llm_down": False,
        "usage": llm_result.get("_usage"),
        "reasons": [
            f"Gemini suggested category={category}, priority={suggested_priority}, intent={llm_result['intent']}",
            priority_reason,
        ],
    }
