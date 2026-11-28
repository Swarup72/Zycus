from __future__ import annotations

import hashlib
import re
import time
from typing import Any

from app import load_categories_config
from app.db import (
    get_next_ticket_number,
    get_ticket_by_key,
    insert_ticket,
    utc_today_iso,
)


class TicketAPITimeoutError(TimeoutError):
    """Raised when the mock ticket API simulates a network timeout."""


def normalize_summary(text: str) -> str:
    cleaned = re.sub(r"\s+", " ", text.strip().lower())
    cleaned = re.sub(r"[^a-z0-9\s]", "", cleaned)
    return cleaned[:120]


def make_idempotency_key(
    user_id: str,
    category: str,
    summary: str,
    date_iso: str | None = None,
) -> str:
    day = date_iso or utc_today_iso()
    norm = normalize_summary(summary)
    raw = f"{user_id.strip().lower()}|{category.strip()}|{norm}|{day}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


class MockTicketAPI:
    """In-process mock ticket API backed by SQLite with idempotency support."""

    def __init__(self) -> None:
        self._timed_out_keys: set[str] = set()

    def create(
        self,
        *,
        idempotency_key: str,
        user_id: str,
        department: str,
        category: str,
        priority: str,
        summary: str,
        simulate_timeout_once: bool = False,
        simulate_always_timeout: bool = False,
    ) -> dict[str, Any]:
        if simulate_always_timeout:
            raise TicketAPITimeoutError("Mock ticket API timed out (persistent failure).")

        existing = get_ticket_by_key(idempotency_key)
        if existing:
            return {**existing, "created_new": False}

        ticket_id = f"INC-{get_next_ticket_number()}"
        record = insert_ticket(
            ticket_id=ticket_id,
            idempotency_key=idempotency_key,
            user_id=user_id,
            department=department,
            category=category,
            priority=priority,
            summary=summary,
            status="OPEN",
        )

        # Scenario 9: create the ticket in the backend and THEN time out on the first call.
        if simulate_timeout_once and idempotency_key not in self._timed_out_keys:
            self._timed_out_keys.add(idempotency_key)
            raise TicketAPITimeoutError(
                "Mock ticket API timed out after committing ticket."
            )

        return {**record, "created_new": True}


ticket_api = MockTicketAPI()


def create_ticket_with_retry(
    *,
    user_id: str,
    department: str,
    category: str,
    priority: str,
    summary: str,
    simulate_timeout_once: bool = False,
    simulate_always_timeout: bool = False,
) -> dict[str, Any]:
    config = load_categories_config().get("ticket_api", {})
    max_retries = int(config.get("max_retries", 2))
    backoff = float(config.get("retry_backoff_seconds", 0.05))
    idem_key = make_idempotency_key(user_id, category, summary)

    attempts = 0
    last_error: str | None = None
    for attempt in range(1, max_retries + 2):
        attempts = attempt
        try:
            result = ticket_api.create(
                idempotency_key=idem_key,
                user_id=user_id,
                department=department,
                category=category,
                priority=priority,
                summary=summary,
                simulate_timeout_once=simulate_timeout_once,
                simulate_always_timeout=simulate_always_timeout,
            )
            return {
                "status": "CREATED",
                "ticket_id": result["ticket_id"],
                "idempotency_key": idem_key,
                "attempts": attempts,
                "created_new": result["created_new"],
                "error": None,
            }
        except TicketAPITimeoutError as exc:
            last_error = str(exc)
            if attempt <= max_retries:
                time.sleep(backoff)

    return {
        "status": "TICKET_PENDING",
        "ticket_id": None,
        "idempotency_key": idem_key,
        "attempts": attempts,
        "created_new": False,
        "error": last_error or "Ticket API timed out after retries.",
    }
