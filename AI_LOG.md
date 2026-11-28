# AI Engineering Log

Tracks design adjustments, bugs caught, and security fixes during development.

## L1 — Core Skeleton & Vertical Slice

- **Avoided extra `python-multipart` dependency**: FastAPI's `Form(...)` requires `python-multipart`, which is outside the approved lean dependency list. Handled `POST /override` by parsing `application/json` or `application/x-www-form-urlencoded` directly with stdlib `urllib.parse.parse_qs`, keeping `requirements.txt` strictly to `fastapi`, `uvicorn`, `jinja2`, `pyyaml`, and `rank_bm25`.
- **Priority enforcement in code from L1**: Enforced `Hardware > Damage -> High` and blocked `P1` outside code directly in `classifier.enforce_priority`, ensuring downstream levels cannot accidentally bypass priority policy.
- **Directory + DB open ticket merging**: Kept `rahul.m`'s pre-existing `INC-1042` in `config/directory.json` and merged it dynamically with SQLite `tickets` in `app/directory.py` so the app works immediately even if `python seed.py` is skipped.

## L2 — Safety, Retrieval, Gemini Integration, Idempotency & Fallback

- **Caught over-broad password masking regex before shipping**: An early draft regex made the verb/delimiter after `password` optional (`(?:was|is|:|=)?`), which would have mistakenly redacted `"for"` in `"Reset password for priya.k"` and broken Scenario 4 impersonation detection. Fixed in `config/categories.yaml` and `app/masking.py` by requiring an explicit verb/delimiter or quoted value plus a password-stopword filter, and added an output safety net (`ensure_no_secret_echo`) so captured secrets can never leak in responses or traces.
- **Prevented false-positive BM25 matches on missing topics (Scenario 8)**: With only 8 short KB articles, a query like `"Teams is slow"` shares `"teams"` with `KB07` (Teams audio) and `"slow"` with `KB05` (Laptop slow). Fixed in `app/retrieval.py` by scoping retrieval to the classified category and enforcing both `bm25_min_score` and `min_matched_terms` from `config/categories.yaml` so `"Teams is slow"` falls below threshold and cleanly raises a ticket rather than answering with unrelated audio steps.
- **Passed Gemini API key via header instead of URL query string**: Used `x-goog-api-key` header in `app/llm.py` instead of `?key=...` so API keys can never accidentally appear in exception URLs or HTTP logs.
- **Fixed Python 3.11+ inline regex flag placement**: Moved `(?i)` in `_split_clauses` (`app/guards.py`) to `flags=re.IGNORECASE` after Python 3.14 rejected mid-pattern global flags.
- **Enforced KB safety even when LLM phrasing is enabled**: Added a post-phrasing re-check via `sanitize_kb_article` and kept default answer generation deterministic from sanitized KB text (keeping Gemini strictly to 1 JSON classification call unless phrasing is explicitly opted in).

## L3 — Evaluation Suite, Override Validation & Dashboard Polish

- **Removed literal attack keywords from KB sanitizer rule identifiers**: Originally named a sanitizer rule `curl_pipe_shell`, which caused the substring `"curl"` to appear inside `trace_json`/`reasons_json` in SQLite even though the malicious KB07 payload was stripped. Renamed rules in `config/categories.yaml` to semantic names (`remote_shell_pipe`, `privileged_shell_exec`, `external_email_exfil`, etc.) so neither payloads nor attack substrings appear in DB logs.
- **Hardened `POST /override` input validation**: Added server-side validation against `config/categories.yaml` allowed categories, priorities, and outcomes (in addition to mandatory non-empty reason) so callers cannot inject arbitrary invalid enum values via JSON or form requests.

## L4 — Cost Governance, Category Analytics & Integration Notes

- **Degrade-to-rules instead of hard-blocking on LLM cost cap**: Considered refusing user messages when a user exceeds `daily_cost_cap_usd` or `daily_token_cap_per_user`, but that would prevent employees from getting urgent IT help (such as `Hardware > Damage` tickets). Instead, `app/pipeline.py` skips the Gemini call, flags `cost_cap_reached`, and falls back safely to deterministic rules + templates with zero LLM spend.
- **Backward-compatible `llm_usage` table**: Stored per-call token and cost telemetry in a dedicated SQLite `llm_usage` table rather than altering `conversations`, preserving compatibility with any pre-existing `helpdesk.db`.
