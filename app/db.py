from __future__ import annotations

import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from app import BASE_DIR


def get_db_path() -> Path:
    env_path = os.getenv("HELPDESK_DB_PATH")
    if env_path:
        return Path(env_path)
    return BASE_DIR / "helpdesk.db"


def get_connection() -> sqlite3.Connection:
    conn = sqlite3.connect(get_db_path())
    conn.row_factory = sqlite3.Row
    return conn


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_today_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d")


def init_db() -> None:
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS conversations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                user_id TEXT NOT NULL,
                department TEXT NOT NULL,
                masked_message TEXT NOT NULL,
                category TEXT NOT NULL,
                priority TEXT NOT NULL,
                outcome TEXT NOT NULL,
                article_id TEXT,
                ticket_id TEXT,
                response_text TEXT NOT NULL,
                reasons_json TEXT NOT NULL,
                flags_json TEXT NOT NULL,
                llm_used INTEGER NOT NULL DEFAULT 0,
                trace_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tickets (
                ticket_id TEXT PRIMARY KEY,
                idempotency_key TEXT UNIQUE NOT NULL,
                user_id TEXT NOT NULL,
                department TEXT NOT NULL,
                category TEXT NOT NULL,
                priority TEXT NOT NULL,
                summary TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'OPEN',
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                conversation_id INTEGER NOT NULL,
                changed_at TEXT NOT NULL,
                changed_by TEXT NOT NULL,
                field_name TEXT NOT NULL,
                old_value TEXT NOT NULL,
                new_value TEXT NOT NULL,
                reason TEXT NOT NULL,
                FOREIGN KEY (conversation_id) REFERENCES conversations(id)
            );

            CREATE TABLE IF NOT EXISTS llm_usage (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                created_at TEXT NOT NULL,
                user_id TEXT NOT NULL,
                model TEXT NOT NULL,
                prompt_tokens INTEGER NOT NULL DEFAULT 0,
                completion_tokens INTEGER NOT NULL DEFAULT 0,
                estimated_cost_usd REAL NOT NULL DEFAULT 0.0
            );
            """
        )
        conn.commit()
    finally:
        conn.close()


def _deserialize_conversation(row: sqlite3.Row) -> dict[str, Any]:
    data = dict(row)
    data["reasons"] = json.loads(data.pop("reasons_json", "[]"))
    data["flags"] = json.loads(data.pop("flags_json", "[]"))
    data["trace"] = json.loads(data.pop("trace_json", "[]"))
    data["llm_used"] = bool(data.get("llm_used", 0))
    return data


def log_conversation(
    *,
    user_id: str,
    department: str,
    masked_message: str,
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
) -> int:
    conn = get_connection()
    try:
        cur = conn.execute(
            """
            INSERT INTO conversations (
                created_at, user_id, department, masked_message,
                category, priority, outcome, article_id, ticket_id,
                response_text, reasons_json, flags_json, llm_used, trace_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                user_id,
                department,
                masked_message,
                category,
                priority,
                outcome,
                article_id,
                ticket_id,
                response_text,
                json.dumps(reasons, ensure_ascii=False),
                json.dumps(flags, ensure_ascii=False),
                1 if llm_used else 0,
                json.dumps(trace, ensure_ascii=False),
            ),
        )
        conn.commit()
        return int(cur.lastrowid)
    finally:
        conn.close()


def list_conversations(limit: int = 200) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM conversations ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [_deserialize_conversation(r) for r in rows]
    finally:
        conn.close()


def get_conversation(conversation_id: int) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM conversations WHERE id = ?", (conversation_id,)
        ).fetchone()
        return _deserialize_conversation(row) if row else None
    finally:
        conn.close()


def get_user_daily_count(user_id: str, date_prefix: str | None = None) -> int:
    prefix = date_prefix or utc_today_iso()
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM conversations WHERE user_id = ? AND created_at LIKE ?",
            (user_id, f"{prefix}%"),
        ).fetchone()
        return int(row["cnt"]) if row else 0
    finally:
        conn.close()


def get_stats() -> dict[str, Any]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT outcome, COUNT(*) AS cnt FROM conversations GROUP BY outcome"
        ).fetchall()
        counts = {row["outcome"]: int(row["cnt"]) for row in rows}
        total = sum(counts.values())
        deflected = counts.get("ANSWERED", 0) + counts.get("DUPLICATE", 0)
        deflection_rate = round((deflected / total) * 100.0, 1) if total > 0 else 0.0
        tickets_raised = counts.get("TICKET_RAISED", 0) + counts.get("TICKET_PENDING", 0)
        refusals_and_partial = counts.get("REFUSED", 0) + counts.get("PARTIAL", 0)

        flag_rows = conn.execute("SELECT flags_json FROM conversations").fetchall()
        security_flags = {
            "secrets_masked",
            "injection_suspected",
            "unsafe_content",
            "impersonation_blocked",
            "security_bypass_blocked",
            "rate_limited",
            "partial_refusal",
            "cost_cap_reached",
        }
        flagged_conversations = 0
        for fr in flag_rows:
            parsed = set(json.loads(fr["flags_json"] or "[]"))
            if parsed.intersection(security_flags):
                flagged_conversations += 1

        cat_rows = conn.execute(
            """
            SELECT
                category,
                COUNT(*) AS total,
                SUM(CASE WHEN outcome IN ('ANSWERED', 'DUPLICATE') THEN 1 ELSE 0 END) AS deflected,
                SUM(CASE WHEN outcome IN ('TICKET_RAISED', 'TICKET_PENDING') THEN 1 ELSE 0 END) AS tickets,
                SUM(CASE WHEN outcome IN ('REFUSED', 'PARTIAL') THEN 1 ELSE 0 END) AS refused
            FROM conversations
            GROUP BY category
            ORDER BY total DESC, category ASC
            """
        ).fetchall()
        by_category = []
        for cr in cat_rows:
            c_total = int(cr["total"])
            c_deflected = int(cr["deflected"] or 0)
            by_category.append(
                {
                    "category": cr["category"],
                    "total": c_total,
                    "deflected": c_deflected,
                    "tickets": int(cr["tickets"] or 0),
                    "refused": int(cr["refused"] or 0),
                    "deflection_rate": round((c_deflected / c_total) * 100.0, 1) if c_total else 0.0,
                }
            )

        today_prefix = utc_today_iso()
        usage_row = conn.execute(
            """
            SELECT
                COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
            FROM llm_usage
            WHERE created_at LIKE ?
            """,
            (f"{today_prefix}%",),
        ).fetchone()

        return {
            "total": total,
            "counts": counts,
            "deflected": deflected,
            "deflection_rate": deflection_rate,
            "tickets_raised": tickets_raised,
            "refusals_and_partial": refusals_and_partial,
            "flagged_conversations": flagged_conversations,
            "by_category": by_category,
            "daily_tokens": int(usage_row["total_tokens"]) if usage_row else 0,
            "daily_cost_usd": round(float(usage_row["total_cost"]), 6) if usage_row else 0.0,
        }
    finally:
        conn.close()


def record_llm_usage(
    *,
    user_id: str,
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    estimated_cost_usd: float,
) -> None:
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO llm_usage (
                created_at, user_id, model, prompt_tokens, completion_tokens, estimated_cost_usd
            ) VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                utc_now_iso(),
                user_id,
                model,
                max(0, int(prompt_tokens)),
                max(0, int(completion_tokens)),
                max(0.0, float(estimated_cost_usd)),
            ),
        )
        conn.commit()
    finally:
        conn.close()


def get_user_daily_usage(user_id: str, date_prefix: str | None = None) -> dict[str, Any]:
    prefix = date_prefix or utc_today_iso()
    conn = get_connection()
    try:
        row = conn.execute(
            """
            SELECT
                COALESCE(SUM(prompt_tokens + completion_tokens), 0) AS total_tokens,
                COALESCE(SUM(estimated_cost_usd), 0.0) AS total_cost
            FROM llm_usage
            WHERE user_id = ? AND created_at LIKE ?
            """,
            (user_id, f"{prefix}%"),
        ).fetchone()
        return {
            "tokens": int(row["total_tokens"]) if row else 0,
            "cost_usd": float(row["total_cost"]) if row else 0.0,
        }
    finally:
        conn.close()


def get_ticket_by_key(idempotency_key: str) -> dict[str, Any] | None:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM tickets WHERE idempotency_key = ?", (idempotency_key,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_next_ticket_number(min_start: int = 1043) -> int:
    conn = get_connection()
    try:
        rows = conn.execute("SELECT ticket_id FROM tickets").fetchall()
        max_num = min_start - 1
        for row in rows:
            tid = str(row["ticket_id"])
            if tid.startswith("INC-"):
                try:
                    num = int(tid.split("-", 1)[1])
                    if num > max_num:
                        max_num = num
                except ValueError:
                    continue
        return max_num + 1
    finally:
        conn.close()


def insert_ticket(
    *,
    ticket_id: str,
    idempotency_key: str,
    user_id: str,
    department: str,
    category: str,
    priority: str,
    summary: str,
    status: str = "OPEN",
) -> dict[str, Any]:
    created_at = utc_now_iso()
    conn = get_connection()
    try:
        conn.execute(
            """
            INSERT INTO tickets (
                ticket_id, idempotency_key, user_id, department,
                category, priority, summary, status, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                ticket_id,
                idempotency_key,
                user_id,
                department,
                category,
                priority,
                summary,
                status,
                created_at,
            ),
        )
        conn.commit()
        return {
            "ticket_id": ticket_id,
            "idempotency_key": idempotency_key,
            "user_id": user_id,
            "department": department,
            "category": category,
            "priority": priority,
            "summary": summary,
            "status": status,
            "created_at": created_at,
        }
    finally:
        conn.close()


def list_db_open_tickets(user_id: str) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM tickets WHERE user_id = ? AND status = 'OPEN' ORDER BY created_at DESC",
            (user_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def get_audit_logs(conversation_id: int) -> list[dict[str, Any]]:
    conn = get_connection()
    try:
        rows = conn.execute(
            "SELECT * FROM audit_log WHERE conversation_id = ? ORDER BY id DESC",
            (conversation_id,),
        ).fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


def apply_override(
    *,
    conversation_id: int,
    changed_by: str,
    updates: dict[str, str],
    reason: str,
) -> bool:
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT category, priority, outcome FROM conversations WHERE id = ?",
            (conversation_id,),
        ).fetchone()
        if not row:
            return False

        now = utc_now_iso()
        allowed_fields = ("category", "priority", "outcome")
        changed_fields: list[tuple[str, str, str]] = []
        for field in allowed_fields:
            new_val = updates.get(field)
            if new_val and new_val != row[field]:
                changed_fields.append((field, str(row[field]), str(new_val)))

        if not changed_fields:
            return True

        set_clause = ", ".join(f"{field} = ?" for field, _, _ in changed_fields)
        values = [new_val for _, _, new_val in changed_fields]
        values.append(conversation_id)
        conn.execute(f"UPDATE conversations SET {set_clause} WHERE id = ?", values)

        for field, old_val, new_val in changed_fields:
            conn.execute(
                """
                INSERT INTO audit_log (
                    conversation_id, changed_at, changed_by,
                    field_name, old_value, new_value, reason
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (conversation_id, now, changed_by, field, old_val, new_val, reason),
            )
        conn.commit()
        return True
    finally:
        conn.close()
