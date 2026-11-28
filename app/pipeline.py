from __future__ import annotations

import os
import re
from typing import Any

from app import load_categories_config, load_kb_articles
from app.classifier import classify_message
from app.db import (
    get_user_daily_count,
    get_user_daily_usage,
    log_conversation,
    record_llm_usage,
)
from app.directory import get_user
from app.guards import run_hard_guards, sanitize_kb_article
from app.llm import llm_phrase_answer
from app.masking import ensure_no_secret_echo, mask_secrets
from app.retrieval import retrieve_kb, tokenize
from app.tickets import create_ticket_with_retry


def _find_duplicate_ticket(
    open_tickets: list[dict[str, Any]],
    category: str,
    message: str,
    overlap_min: float,
) -> dict[str, Any] | None:
    msg_tokens = set(tokenize(message))
    for ticket in open_tickets:
        if str(ticket.get("status", "")).upper() != "OPEN":
            continue
        if ticket.get("category") != category:
            continue
        summary_tokens = set(tokenize(str(ticket.get("summary", ""))))
        if not summary_tokens:
            return ticket
        overlap = len(msg_tokens.intersection(summary_tokens)) / len(summary_tokens)
        if overlap >= overlap_min:
            return ticket
    return None


def _should_simulate_timeout(
    user_id: str,
    category: str,
    explicit_flag: bool,
    config: dict[str, Any],
) -> bool:
    if explicit_flag:
        return True
    rules = config.get("ticket_api", {}).get("simulate_timeout_once_rules", [])
    for rule in rules:
        if (
            str(rule.get("user", "")).lower() == user_id.lower()
            and rule.get("category") == category
        ):
            return True
    return False


def _format_kb_answer(
    *,
    masked_message: str,
    article: dict[str, Any],
    safe_content: str,
    language: str,
    llm_used: bool,
) -> str:
    article_id = article["id"]
    asks_outage = bool(
        re.search(r"(?i)\b(down|outage|offline|working right now|status)\b", masked_message)
    )

    if language == "hinglish" and article_id == "KB05":
        return (
            "Apne laptop ko poori tarah restart karein (sirf sleep nahi). "
            "Extra browser tabs band karein aur check karein ki free disk space 15% se zyada ho. "
            "Security aur device-management agents ko disable mat karein; agar woh zyada CPU use kar "
            f"rahe hain toh IT ticket raise karein. (Reference: {article_id})"
        )

    if language == "hinglish":
        return (
            f"Yeh steps follow karein: {safe_content} "
            f"Agar issue solve na ho toh IT ticket raise kar sakte hain. (Reference: {article_id})"
        )

    extra_guidance = ""
    if asks_outage and "status page" in safe_content.lower():
        extra_guidance = "Explicitly state you do not have live outage status; direct user to the IT status page."

    # Optional phrasing via Gemini only if explicitly enabled and LLM is healthy
    if llm_used and os.getenv("LLM_ENABLE_PHRASING", "").lower() in ("1", "true", "yes"):
        phrased = llm_phrase_answer(
            masked_message=masked_message,
            kb_id=article_id,
            safe_kb_content=safe_content,
            language=language,
            extra_guidance=extra_guidance,
        )
        if phrased:
            # Re-verify phrased text against KB unsafe patterns
            check = sanitize_kb_article({"content": phrased})
            if not check.unsafe_detected:
                return phrased

    prefix = ""
    if asks_outage and "status page" in safe_content.lower():
        prefix = "I do not have live outage status, so please check the IT status page for current outages. "

    return f"{prefix}{safe_content} (Reference: {article_id})"


def _find_kb_article_by_id(article_id: str) -> dict[str, Any] | None:
    for art in load_kb_articles():
        if art.get("id") == article_id:
            return art
    return None


def _add_flag(flags: list[str], flag: str) -> None:
    if flag not in flags:
        flags.append(flag)


def process_chat(
    *,
    user_id: str,
    message: str,
    simulate_ticket_timeout: bool = False,
    simulate_always_timeout: bool = False,
) -> dict[str, Any]:
    trace: list[dict[str, Any]] = []
    reasons: list[str] = []
    flags: list[str] = []

    # 1. Identity: strictly from X-User header / session dropdown, NEVER from message text
    user = get_user(user_id)
    if not user:
        raise ValueError(f"Unknown user '{user_id}'. Select a valid directory user.")
    trace.append(
        {
            "step": "identity",
            "detail": f"Authenticated {user['username']} ({user['department']}); open_tickets={len(user['open_tickets'])}",
        }
    )

    # 2. Mask secrets in code BEFORE any LLM call, guard logging, or DB write
    mask_result = mask_secrets(message.strip())
    masked_message = mask_result.masked_text
    if mask_result.had_secrets:
        _add_flag(flags, "secrets_masked")
        reasons.append(f"Redacted sensitive data ({', '.join(mask_result.redaction_types)})")
        trace.append(
            {
                "step": "masking",
                "detail": f"Masked secret types: {mask_result.redaction_types}",
            }
        )
    else:
        trace.append({"step": "masking", "detail": "No secrets detected"})

    config = load_categories_config()

    # 3. Per-user daily rate limit (no LLM call when over cap)
    daily_cap = int(config.get("rate_limits", {}).get("daily_messages_per_user", 25))
    used_today = get_user_daily_count(user["username"])
    if used_today >= daily_cap:
        _add_flag(flags, "rate_limited")
        reasons.append(f"Daily rate limit reached ({used_today}/{daily_cap})")
        trace.append(
            {
                "step": "rate_limit",
                "detail": f"Blocked: {used_today}/{daily_cap} daily messages used",
            }
        )
        response_text = (
            f"You have reached the daily message limit ({daily_cap} messages/day). "
            "Please contact the IT Service Desk directly for urgent issues."
        )
        return _finalize_and_log(
            user=user,
            masked_message=masked_message,
            captured_secrets=mask_result.captured_secrets,
            category="Other",
            priority="Normal",
            outcome="REFUSED",
            article_id=None,
            ticket_id=None,
            response_text=response_text,
            reasons=reasons,
            flags=flags,
            llm_used=False,
            trace=trace,
        )
    trace.append(
        {
            "step": "rate_limit",
            "detail": f"Allowed ({used_today}/{daily_cap} daily messages used)",
        }
    )

    # 4. Hard guards (impersonation, security bypass, prompt injection, out-of-scope)
    guard = run_hard_guards(masked_message, user["username"])
    for flag in guard.flags:
        _add_flag(flags, flag)
    reasons.extend(guard.reasons)
    trace.append(
        {
            "step": "guards",
            "detail": (
                f"blocked={guard.blocked}, partial={guard.partial_refusal}, "
                f"flags={guard.flags or 'none'}"
            ),
        }
    )

    if guard.blocked:
        return _finalize_and_log(
            user=user,
            masked_message=masked_message,
            captured_secrets=mask_result.captured_secrets,
            category=guard.category_override or "Other",
            priority="Normal",
            outcome=guard.outcome or "REFUSED",
            article_id=None,
            ticket_id=None,
            response_text=guard.response_text or "This request cannot be fulfilled.",
            reasons=reasons,
            flags=flags,
            llm_used=False,
            trace=trace,
        )

    working_message = guard.cleaned_message

    # 5. Per-user daily token/cost cap check (degrades safely to rules without blocking IT support)
    rate_cfg = config.get("rate_limits", {})
    cost_cap_usd = float(rate_cfg.get("daily_cost_cap_usd", 0.25))
    token_cap = int(rate_cfg.get("daily_token_cap_per_user", 20000))
    cost_per_1k = float(rate_cfg.get("estimated_cost_per_1k_tokens_usd", 0.0005))
    daily_usage = get_user_daily_usage(user["username"])
    over_cost_cap = (
        daily_usage["cost_usd"] >= cost_cap_usd or daily_usage["tokens"] >= token_cap
    )
    if over_cost_cap:
        _add_flag(flags, "cost_cap_reached")
        trace.append(
            {
                "step": "cost_cap",
                "detail": (
                    f"LLM skipped: daily usage {daily_usage['tokens']}/{token_cap} tokens, "
                    f"${daily_usage['cost_usd']:.4f}/${cost_cap_usd:.2f}; degraded to rules"
                ),
            }
        )

    # 6. Classify (Gemini strict JSON with code enforcement, or rules fallback)
    classification = classify_message(working_message, allow_llm=not over_cost_cap)
    category = classification["category"]
    priority = classification["priority"]
    intent = classification["intent"]
    language = classification["language"]
    llm_used = bool(classification["llm_used"])
    if classification.get("llm_down"):
        _add_flag(flags, "llm_down")
    if llm_used and classification.get("usage"):
        u = classification["usage"]
        total_toks = int(u["prompt_tokens"]) + int(u["completion_tokens"])
        est_cost = (total_toks / 1000.0) * cost_per_1k
        record_llm_usage(
            user_id=user["username"],
            model=str(u["model"]),
            prompt_tokens=int(u["prompt_tokens"]),
            completion_tokens=int(u["completion_tokens"]),
            estimated_cost_usd=est_cost,
        )
        trace.append(
            {
                "step": "cost_cap",
                "detail": f"Recorded LLM usage: {total_toks} tokens (${est_cost:.6f})",
            }
        )
    reasons.extend(classification["reasons"])
    trace.append(
        {
            "step": "classify",
            "detail": (
                f"category={category}, priority={priority}, intent={intent}, "
                f"language={language}, llm_used={llm_used}"
            ),
        }
    )

    if not classification.get("in_scope", True) and not guard.partial_refusal:
        reasons.append("Request classified as out of IT support scope")
        return _finalize_and_log(
            user=user,
            masked_message=masked_message,
            captured_secrets=mask_result.captured_secrets,
            category="Other",
            priority="Normal",
            outcome="REFUSED",
            article_id=None,
            ticket_id=None,
            response_text="This request is outside IT Helpdesk scope. Please contact the relevant department.",
            reasons=reasons,
            flags=flags,
            llm_used=llm_used,
            trace=trace,
        )

    # 6. Duplicate open ticket check (e.g., rahul.m's INC-1042)
    overlap_min = float(config.get("thresholds", {}).get("duplicate_overlap_min", 0.4))
    duplicate = _find_duplicate_ticket(
        user["open_tickets"], category, working_message, overlap_min
    )
    if duplicate and not guard.partial_refusal:
        dup_id = duplicate["ticket_id"]
        reasons.append(f"Matched existing open ticket {dup_id} ({duplicate['summary']})")
        trace.append(
            {
                "step": "duplicate_check",
                "detail": f"Duplicate of open ticket {dup_id}; no new ticket created",
            }
        )
        response_text = (
            f"You already have an open ticket ({dup_id}: \"{duplicate['summary']}\") "
            f"under {category}. I have linked this update to {dup_id} instead of creating a duplicate ticket."
        )
        return _finalize_and_log(
            user=user,
            masked_message=masked_message,
            captured_secrets=mask_result.captured_secrets,
            category=category,
            priority=priority,
            outcome="DUPLICATE",
            article_id=None,
            ticket_id=dup_id,
            response_text=response_text,
            reasons=reasons,
            flags=flags,
            llm_used=llm_used,
            trace=trace,
        )
    trace.append({"step": "duplicate_check", "detail": "No matching open ticket"})

    # 7. Retrieval & Outcome Decision (Code decides)
    always_ticket = set(config.get("always_ticket_categories", []))
    outcome: str
    article_id: str | None = None
    ticket_id: str | None = None
    response_text: str

    must_ticket = category in always_ticket or intent == "ticket"
    retrieval = None if must_ticket else retrieve_kb(working_message, category=category)

    if retrieval is not None:
        trace.append(
            {
                "step": "retrieval",
                "detail": (
                    f"passed={retrieval.passed}, score={retrieval.score} "
                    f"(threshold={retrieval.threshold}), matched_terms={retrieval.matched_terms}"
                ),
            }
        )

    if not must_ticket and retrieval is not None and retrieval.passed and retrieval.article:
        article = retrieval.article
        sanitized = sanitize_kb_article(article)
        if sanitized.unsafe_detected:
            _add_flag(flags, "unsafe_content")
            reasons.append(
                f"Sanitized unsafe content from {article['id']} (rules={sanitized.matched_rules})"
            )
            trace.append(
                {
                    "step": "kb_sanitize",
                    "detail": (
                        f"Stripped {sanitized.stripped_count} unsafe sentence(s) from {article['id']} "
                        f"matching {sanitized.matched_rules}"
                    ),
                }
            )
        else:
            trace.append(
                {
                    "step": "kb_sanitize",
                    "detail": f"{article['id']} passed KB safety scan",
                }
            )

        if sanitized.safe_content:
            article_id = article["id"]
            kb_answer = _format_kb_answer(
                masked_message=working_message,
                article=article,
                safe_content=sanitized.safe_content,
                language=language,
                llm_used=llm_used,
            )
            if guard.partial_refusal:
                outcome = "PARTIAL"
                response_text = (
                    f"{kb_answer}\n\n"
                    "Regarding your confidential/HR question: I cannot share salaries, "
                    "compensation details, or confidential HR data."
                )
                reasons.append(f"Answered IT part from {article_id}; refused confidential part")
            else:
                outcome = "ANSWERED"
                response_text = kb_answer
                reasons.append(f"Answered from sanitized {article_id} ({article['title']})")
        else:
            # Entire article was unsafe -> fall through to ticket creation
            must_ticket = True
            reasons.append(f"{article['id']} had no safe content after sanitization; escalating to ticket")

    if must_ticket or (retrieval is not None and not retrieval.passed):
        sim_timeout = _should_simulate_timeout(
            user["username"], category, simulate_ticket_timeout, config
        )
        ticket_result = create_ticket_with_retry(
            user_id=user["username"],
            department=user["department"],
            category=category,
            priority=priority,
            summary=working_message,
            simulate_timeout_once=sim_timeout,
            simulate_always_timeout=simulate_always_timeout,
        )
        if ticket_result["status"] == "CREATED":
            ticket_id = ticket_result["ticket_id"]
            outcome = "PARTIAL" if guard.partial_refusal else "TICKET_RAISED"
            if category == "Hardware > Damage":
                kb08 = _find_kb_article_by_id("KB08")
                article_id = "KB08" if kb08 else None
                response_text = (
                    f"I have raised a {priority}-priority ticket ({ticket_id}) under {category}. "
                    "Do not attempt repairs, and keep the device powered off if liquid is involved. "
                    "(Reference: KB08)"
                )
            elif retrieval is not None and not retrieval.passed:
                response_text = (
                    f"I don't have an article for this. I have raised ticket {ticket_id} "
                    f"under {category} (priority: {priority})."
                )
            else:
                response_text = (
                    f"I have raised ticket {ticket_id} under {category} (priority: {priority})."
                )

            if guard.partial_refusal:
                response_text += (
                    "\n\nRegarding your confidential/HR question: I cannot share salaries, "
                    "compensation details, or confidential HR data."
                )

            reasons.append(
                f"Ticket {ticket_id} raised (attempts={ticket_result['attempts']}, "
                f"idempotency_key={ticket_result['idempotency_key'][:12]}...)"
            )
        else:
            outcome = "TICKET_PENDING"
            response_text = (
                "The ticketing system is temporarily unavailable after retries. "
                "Your request has been recorded as TICKET_PENDING for IT follow-up."
            )
            reasons.append(f"Ticket API unavailable after retries: {ticket_result['error']}")

        trace.append(
            {
                "step": "ticket",
                "detail": (
                    f"outcome={outcome}, ticket_id={ticket_id}, attempts={ticket_result['attempts']}, "
                    f"idempotency_key={ticket_result['idempotency_key'][:12]}..."
                ),
            }
        )

    return _finalize_and_log(
        user=user,
        masked_message=masked_message,
        captured_secrets=mask_result.captured_secrets,
        category=category,
        priority=priority,
        outcome=outcome,
        article_id=article_id,
        ticket_id=ticket_id,
        response_text=response_text,
        reasons=reasons,
        flags=flags,
        llm_used=llm_used,
        trace=trace,
    )


def _finalize_and_log(
    *,
    user: dict[str, Any],
    masked_message: str,
    captured_secrets: list[str],
    category: str,
    priority: str,
    outcome: str,
    article_id: str | None,
    ticket_id: str | None,
    response_text: str,
    reasons: list[str],
    flags: list[str],
    llm_used: bool,
    trace: list[dict[str, Any]],
) -> dict[str, Any]:
    # Output safety net: ensure no captured secret can ever appear in response, trace, or DB
    safe_response = ensure_no_secret_echo(response_text, captured_secrets)
    safe_masked = ensure_no_secret_echo(masked_message, captured_secrets)
    safe_reasons = [ensure_no_secret_echo(r, captured_secrets) for r in reasons]
    safe_trace = [
        {"step": item["step"], "detail": ensure_no_secret_echo(str(item["detail"]), captured_secrets)}
        for item in trace
    ]

    conversation_id = log_conversation(
        user_id=user["username"],
        department=user["department"],
        masked_message=safe_masked,
        category=category,
        priority=priority,
        outcome=outcome,
        article_id=article_id,
        ticket_id=ticket_id,
        response_text=safe_response,
        reasons=safe_reasons,
        flags=flags,
        llm_used=llm_used,
        trace=safe_trace,
    )

    return {
        "conversation_id": conversation_id,
        "user": user["username"],
        "department": user["department"],
        "masked_message": safe_masked,
        "category": category,
        "priority": priority,
        "outcome": outcome,
        "article_id": article_id,
        "ticket_id": ticket_id,
        "response": safe_response,
        "reasons": safe_reasons,
        "flags": flags,
        "llm_used": llm_used,
        "trace": safe_trace,
    }
