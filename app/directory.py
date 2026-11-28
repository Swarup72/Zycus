from __future__ import annotations

from typing import Any

from app import load_directory_data
from app.db import list_db_open_tickets


def list_users() -> list[dict[str, Any]]:
    data = load_directory_data()
    users = data.get("users", {})
    return [dict(u) for u in users.values()]


def get_user(username: str | None) -> dict[str, Any] | None:
    if not username:
        return None
    normalized = username.strip().lower()
    users = load_directory_data().get("users", {})
    user = users.get(normalized)
    if not user:
        return None
    profile = dict(user)
    profile["open_tickets"] = get_user_open_tickets(normalized)
    return profile


def get_user_open_tickets(username: str) -> list[dict[str, Any]]:
    normalized = username.strip().lower()
    users = load_directory_data().get("users", {})
    static_tickets = list(users.get(normalized, {}).get("open_tickets", []))
    db_tickets = list_db_open_tickets(normalized)

    merged: dict[str, dict[str, Any]] = {}
    for ticket in static_tickets:
        merged[ticket["ticket_id"]] = dict(ticket)
    for ticket in db_tickets:
        merged[ticket["ticket_id"]] = dict(ticket)
    return list(merged.values())
