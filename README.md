# Nichirin AI

**GitHub Pull Request Security Scanner & Local AI Code Review Platform**

- **Live Demo:** [https://nichirin17.vercel.app/](https://nichirin17.vercel.app/) *(includes 1-click Demo Account login)*

Nichirin AI combines **Bandit static AST security scanning** with **local Ollama LLM code review** (with a deterministic static fallback when Ollama is offline) to analyze Python pull requests, score risk (`P0–P4`), and optionally publish review summaries back to GitHub.

## Key Features

- **Direct PR URL Scanning & GitHub Webhooks:** Paste any GitHub PR URL to fetch changed `.py` files and scan immediately, or connect a signed `HMAC-SHA256` GitHub webhook (`POST /api/v1/webhooks/github`).
- **Static AST Security Scanning (Bandit):** Runs Bandit inside an isolated temporary directory (`shell=False`, path-traversal checks) to detect Python vulnerabilities with CWE references and line numbers.
- **Local AI Code Review (Ollama + Fallback):** Sends bounded context to a local Ollama model (`qwen2.5-coder:7b` by default) for structured JSON summaries and recommendations, falling back cleanly to static heuristics when Ollama is unavailable.
- **JWT Authentication & Demo Mode:** PBKDF2-SHA256 password hashing, HS256 JWT tokens, and a one-click Demo Account for instant local evaluation.
- **Streamlined 5-Page Dashboard:** React 18 + TypeScript + Tailwind CSS UI covering **Overview**, **Repositories**, **Pull Requests**, **Security Findings**, and **AI Reviews**.

## Architecture

- **Backend:** Python 3.11+, FastAPI, SQLAlchemy 2, Alembic (single PostgreSQL migration), Pydantic v2, `httpx`, `PyJWT`, `Bandit`
- **Database:** PostgreSQL 16 (strictly PostgreSQL—no SQLite fallback)
- **Frontend:** React 18, TypeScript, Vite 6, Tailwind CSS 4, React Router 7
- **Infrastructure:** 3-service Docker Compose (`postgres`, `backend`, `frontend`)

See [`docs/architecture.md`](docs/architecture.md) for the request and scan pipeline diagram.

## Quick Start (Docker Compose — 3 Services)

```bash
cd infrastructure
cp .env.example .env
docker compose up --build -d
```

- **Frontend:** `http://localhost:3000`
- **Backend API & Docs:** `http://localhost:8000/docs`

## Local Development (macOS / Linux)

### 1. Start PostgreSQL
```bash
cd infrastructure
cp .env.example .env
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d postgres
```

### 2. Backend Setup
```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
cp .env.example .env
alembic upgrade head
uvicorn app.main:create_app --factory --host 127.0.0.1 --port 8000 --reload
```

### 3. Frontend Setup
```bash
cd frontend
npm ci
cp .env.example .env.local
npm run dev
```

Open `http://localhost:5173` and click **Continue with Demo Account** (or register your own account).

## Optional Integrations

- **Local Ollama:** Run `ollama pull qwen2.5-coder:7b` and keep Ollama running on `http://127.0.0.1:11434`.
- **GitHub PAT (`GITHUB_TOKEN`):** Add a Personal Access Token in `backend/.env` to scan private repos, avoid GitHub's 60 req/hr unauthenticated limit, and enable the **Publish to GitHub** button.
- **GitHub Webhooks (`GITHUB_WEBHOOK_SECRET`):** Set a shared secret in `backend/.env` and point your repository webhook to `POST /api/v1/webhooks/github` (`pull_request` events).

## Running Tests & Checks

```bash
# Backend
cd backend
ruff check app tests migrations
pytest -q

# Frontend
cd frontend
npm run typecheck
npm test
npm run build
```
