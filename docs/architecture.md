# Nichirin AI — Architecture

Nichirin AI uses a simple 3-tier architecture designed for clarity, security, and fast local setup:

```mermaid
flowchart LR
    UI["React 18 + TypeScript UI (5 Pages)"] <-->|"JWT Bearer / JSON"| API["FastAPI Backend (/api/v1)"]
    GH["GitHub REST API & Signed Webhooks"] <-->|"HMAC-SHA256 / REST"| API
    API <--> PG["PostgreSQL 16 (5 Tables)"]
    API -->|"Isolated Temp Dir"| BD["Bandit Static AST Scanner"]
    API -->|"Local REST (Fallback Safe)"| OL["Local Ollama Server"]
```

## Database Schema (PostgreSQL)

Managed by a single Alembic migration (`0001_initial_schema.py`):
1. `users` — Registered accounts (`PBKDF2-SHA256` password hashes).
2. `repositories` — Tracked GitHub repositories scoped per user.
3. `pull_requests` — Scanned PR metadata, `P0–P4` risk tier, `0–100` score, and optional published comment URL.
4. `security_findings` — Individual Bandit AST findings (`rule_id`, `severity`, `cwe_id`, `file_path`, `line_number`, `message`).
5. `ai_reviews` — Structured Ollama review summaries & recommendations (or deterministic static fallback).

## PR Scan Pipeline

1. Parse and validate the GitHub PR URL (`owner/repo/pull/<number>`) or verify `X-Hub-Signature-256` on incoming `pull_request` webhooks.
2. Fetch PR metadata and changed `.py` files pinned at `head_sha` via GitHub REST API.
3. Stage `.py` files into a temporary directory (blocking path traversal) and run `bandit -r <dir> -f json -q` (`shell=False`).
4. Send bounded source context and Bandit findings to local Ollama (`/api/chat`, `format: "json"`), falling back to a deterministic static summary if Ollama is offline.
5. Compute bounded risk score (`0–100` → `P0–P4`) and persist all results in PostgreSQL.
