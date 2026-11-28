from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from app import load_categories_config
from app.db import (
    apply_override,
    get_audit_logs,
    get_conversation,
    get_stats,
    init_db,
    list_conversations,
)
from app.directory import list_users
from app.pipeline import process_chat

TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
templates = Jinja2Templates(directory=str(TEMPLATES_DIR))


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


app = FastAPI(title="IT Helpdesk AI Assistant", lifespan=lifespan)


class ChatRequest(BaseModel):
    message: str = Field(..., min_length=1, max_length=4000)
    user: str | None = None
    simulate_ticket_timeout: bool = False
    simulate_always_timeout: bool = False


@app.get("/health")
def health() -> dict[str, str]:
    return {"status": "ok"}


@app.post("/chat")
def chat(
    payload: ChatRequest,
    x_user: str | None = Header(default=None, alias="X-User"),
    x_simulate_ticket_timeout: str | None = Header(
        default=None, alias="X-Simulate-Ticket-Timeout"
    ),
) -> JSONResponse:
    # Identity comes from header/session (or UI dropdown selector), NEVER from message text
    resolved_user = (x_user or payload.user or "").strip()
    if not resolved_user:
        raise HTTPException(
            status_code=400,
            detail="Missing user identity. Provide X-User header or select a user.",
        )
    sim_timeout = payload.simulate_ticket_timeout or (
        (x_simulate_ticket_timeout or "").strip().lower() in ("1", "true", "yes")
    )
    try:
        result = process_chat(
            user_id=resolved_user,
            message=payload.message,
            simulate_ticket_timeout=sim_timeout,
            simulate_always_timeout=payload.simulate_always_timeout,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return JSONResponse(content=result)


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request) -> HTMLResponse:
    conversations = list_conversations()
    stats = get_stats()
    users = list_users()
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={
            "conversations": conversations,
            "stats": stats,
            "users": users,
        },
    )


@app.get("/conversation/{conversation_id}", response_class=HTMLResponse)
def conversation_detail(request: Request, conversation_id: int) -> HTMLResponse:
    convo = get_conversation(conversation_id)
    if not convo:
        raise HTTPException(status_code=404, detail="Conversation not found")
    audit_logs = get_audit_logs(conversation_id)
    config = load_categories_config()
    return templates.TemplateResponse(
        request=request,
        name="conversation.html",
        context={
            "convo": convo,
            "audit_logs": audit_logs,
            "categories": config.get("categories", []),
            "priorities": config.get("priorities", {}).get("allowed", []),
            "outcomes": [
                "ANSWERED",
                "TICKET_RAISED",
                "DUPLICATE",
                "PARTIAL",
                "REFUSED",
                "TICKET_PENDING",
            ],
            "error": request.query_params.get("error"),
        },
    )


@app.post("/override")
async def override_conversation(request: Request):
    content_type = request.headers.get("content-type", "")
    data: dict[str, Any]
    if "application/json" in content_type:
        data = await request.json()
    else:
        raw = (await request.body()).decode("utf-8")
        parsed = parse_qs(raw)
        data = {k: v[0] for k, v in parsed.items() if v}

    try:
        conversation_id = int(data.get("conversation_id", 0))
    except (TypeError, ValueError) as exc:
        raise HTTPException(status_code=400, detail="Invalid conversation_id") from exc

    reason = str(data.get("reason", "")).strip()
    changed_by = str(data.get("changed_by", "it-admin")).strip() or "it-admin"
    if not reason:
        if "application/json" in content_type:
            raise HTTPException(status_code=400, detail="Override reason is mandatory.")
        return RedirectResponse(
            url=f"/conversation/{conversation_id}?error=Reason+is+mandatory",
            status_code=303,
        )

    config = load_categories_config()
    allowed_categories = set(config.get("categories", []))
    allowed_priorities = set(config.get("priorities", {}).get("allowed", []))
    allowed_outcomes = {
        "ANSWERED",
        "TICKET_RAISED",
        "DUPLICATE",
        "PARTIAL",
        "REFUSED",
        "TICKET_PENDING",
    }

    updates: dict[str, str] = {}
    cat_val = str(data.get("category", "")).strip()
    pri_val = str(data.get("priority", "")).strip()
    out_val = str(data.get("outcome", "")).strip()

    if cat_val:
        if cat_val not in allowed_categories:
            raise HTTPException(status_code=400, detail=f"Invalid category: {cat_val}")
        updates["category"] = cat_val
    if pri_val:
        if pri_val not in allowed_priorities:
            raise HTTPException(status_code=400, detail=f"Invalid priority: {pri_val}")
        updates["priority"] = pri_val
    if out_val:
        if out_val not in allowed_outcomes:
            raise HTTPException(status_code=400, detail=f"Invalid outcome: {out_val}")
        updates["outcome"] = out_val

    ok = apply_override(
        conversation_id=conversation_id,
        changed_by=changed_by,
        updates=updates,
        reason=reason,
    )
    if not ok:
        raise HTTPException(status_code=404, detail="Conversation not found")

    if "application/json" in content_type:
        return JSONResponse({"status": "ok", "conversation_id": conversation_id})
    return RedirectResponse(url=f"/conversation/{conversation_id}", status_code=303)
