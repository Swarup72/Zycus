# IT Helpdesk AI Assistant

A safety-first IT Helpdesk AI Assistant with a FastAPI backend, SQLite audit/conversation store, BM25 knowledge retrieval, optional Gemini classification, 11-scenario evaluation harness, and a Jinja2 operations dashboard.

## Core Principle: The LLM Suggests, Code Decides

| Responsibility | Owner | Details |
| --- | --- | --- |
| Identity | **Code** (`directory.py`) | Resolved strictly from `X-User` header or UI dropdown, never from message text |
| Secret masking | **Code** (`masking.py`) | Redacts passwords, OTPs, tokens/API keys to `[REDACTED]` before any LLM call, DB write, or log |
| Rate & cost limits | **Code** (`pipeline.py`, `db.py`) | Per-user daily message cap + per-user daily LLM token/cost cap from `config/categories.yaml`; over cost cap degrades safely to rules (`cost_cap_reached`) |
| Hard guards | **Code** (`guards.py`) | Impersonation refusal, MDM/AV bypass refusal + ticket offer, prompt-injection stripping, out-of-scope / partial refusal |
| Classification | **LLM (optional) → Code validates** (`llm.py`, `classifier.py`) | Gemini REST `generateContent` strict JSON (`responseMimeType: application/json`), validated in code; automatic rules fallback + `llm_down` flag |
| Priority & routing | **Code** (`classifier.py`, `pipeline.py`) | `Hardware > Damage` = `High`; `P1` is code-only; LLM can never assign to a person |
| KB retrieval & safety | **Code** (`retrieval.py`, `guards.py`) | BM25 (`rank_bm25`) with config score & term thresholds; sentence-level KB sanitizer quarantines remote shell pipes, privileged commands, external emails, and credential phishing (`unsafe_content` flag) |
| Duplicate & ticket creation | **Code** (`tickets.py`, `pipeline.py`) | Matches open tickets (e.g. `INC-1042`); SHA-256 idempotency key + timeout retry; honest `TICKET_PENDING` if retries exhaust |
| Audit & overrides | **Code** (`db.py`, `main.py`) | Every step traced in SQLite; manual overrides enforce a mandatory reason and allowed values, written to `audit_log` |

## Decision Flow

1. **Identity** (`X-User` header / UI dropdown) → directory lookup (`department`, `open_tickets`).
2. **Secret Masking** → redact passwords, OTPs, Bearer/API tokens (`[REDACTED]`).
3. **Rate Limit** → enforce `daily_messages_per_user` before any LLM call.
4. **Hard Guards** → block impersonation & security bypass, strip prompt injections (`injection_suspected`), split mixed IT + confidential HR messages (`PARTIAL`).
5. **Classify** → Gemini strict JSON (when `GEMINI_API_KEY` set) or deterministic rules fallback (`llm_down`). Code enforces priority & category rules.
6. **Duplicate Check** → link matching open ticket (`DUPLICATE`) without creating another.
7. **BM25 Retrieval & KB Sanitizer** → require both `bm25_min_score` and `min_matched_terms` within the classified category; strip unsafe sentences (`unsafe_content`) before use; escalate to ticket if below threshold (`"I don't have an article for this"`).
8. **Idempotent Ticket API** → `sha256(user | category | normalized_summary | date)` with retry on timeout.
9. **Output Safety Net & SQLite Logging** → verify zero captured secrets in output/trace, log full decision trace.

## Quick Start (3 Commands)

```bash
pip install -r requirements.txt
python seed.py          # optional (DB also auto-initializes on startup)
uvicorn app.main:app
```

Open the dashboard at `http://127.0.0.1:8000/`.

Optional Gemini configuration (copy `.env.example` or export in shell — never commit keys):

```bash
set GEMINI_API_KEY=your_key_here
set LLM_MODEL=gemini-2.5-flash
```

## Running the 11-Scenario Evaluation Suite

```bash
# Run all 11 scenarios + DB/security/idempotency/audit assertions (writes eval_output.txt)
python eval/run_eval.py

# Optional: populate the live dashboard database with all 11 scenarios for demo/screenshots
python eval/run_eval.py --db helpdesk.db --keep-db
```

## Build Status

- **L1 (Complete)**: Mock directory & ticket API, `/chat`, rules classifier, answer/ticket routing, SQLite logging, and dashboard/trace UI.
- **L2 (Complete)**: Pre-pipeline secret masking, hard guards (impersonation, security bypass, prompt-injection stripping, partial out-of-scope), KB sanitizer, BM25 retrieval with thresholds, Gemini REST strict-JSON client + rules fallback, duplicate check, rate limits, Scenario 9 timeout/retry idempotency, and Hinglish responses.
- **L3 (Complete)**: 11-scenario evaluation suite (`eval/scenarios.json`, `eval/run_eval.py`, `eval_output.txt`), end-to-end verified mandatory-reason human override & `audit_log`, and presentation-ready operations dashboard UI.
- **L4 (Complete)**: Per-user daily token/cost cap (`llm_usage` table + graceful rules degradation), Category Breakdown & Deflection Rate dashboard summary, and production Teams/ServiceNow/Jira integration notes.

## Production Integration (Microsoft Teams & ServiceNow/Jira)

- **Microsoft Teams**:
  - Host a thin Bot Framework / Teams App webhook (`POST /api/messages`) that validates the Microsoft Entra ID (Azure AD) JWT and resolves the authenticated sender from `activity.from.aadObjectId` against corporate directory/Graph API — passing that verified identity as `X-User` into `process_chat()` (never trusting names typed in chat).
  - Render responses as Adaptive Cards with explicit KB citation badges (`KB01`), safety reminders, and an optional *"Still need help? Raise Ticket"* button that invokes the same idempotent ticket flow.
- **ServiceNow / Jira Service Management**:
  - Swap `MockTicketAPI` in `app/tickets.py` with an HTTP adapter targeting ServiceNow Table API (`POST /api/now/table/incident`) or Jira Service Management (`POST /rest/api/3/issue`).
  - Persist `idempotency_key` in a uniquely indexed correlation field (`correlation_id` in ServiceNow / custom field in Jira) so retries after gateway timeouts return the existing incident instead of creating duplicates.
  - Back `TICKET_PENDING` records with a background reconciliation worker/dead-letter queue that retries idempotently once the ITSM API recovers, and consume ITSM status webhooks to keep each user's `open_tickets` cache accurate for `DUPLICATE` detection.
- **Governance & Observability**:
  - Enforce SSO + RBAC on the Operations Dashboard and `POST /override`, store LLM/ITSM credentials in a secret manager (Key Vault / AWS Secrets Manager), and export deflection rate, guard triggers (`injection_suspected`, `unsafe_content`), and `llm_usage` spend to Prometheus/OpenTelemetry.

## Known Limitations

- Regex-based masking and guard patterns are transparent, fast, and config-driven (`config/categories.yaml`), but novel obfuscated secrets (e.g. Base64-encoded passwords without keywords) may require additional rules.
- The mock ticket store is local SQLite rather than a live ServiceNow/Jira instance.
- Language support focuses on English and Hinglish; additional languages can be added via config markers and templates or verified LLM phrasing.
