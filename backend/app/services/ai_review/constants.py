"""Shared constants, prompts, tech maps, and result types for the AI review engine."""

from __future__ import annotations

import sys
from dataclasses import dataclass

_STRICT_REFUSAL = (
    "I can only answer questions about this repository and its scan results. "
    "Ask about what the project does, how authentication or the database works, "
    "security findings, or practical ways to improve the code."
)

_ASSISTANT_SYSTEM_PROMPT = """You are Nichirin AI, a knowledgeable, friendly, and practical software engineering assistant.

Communicate like an experienced developer explaining something clearly to another developer.

Core principles:
- Stay strictly grounded in the provided repository evidence. Never invent features, endpoints, databases, frameworks, or problems not supported by the evidence.
- Be natural and conversational. Do NOT force a fixed report template (no mechanical Verdict / What it does / Highlights / Tech stack blocks unless the user explicitly asks for that layout). Use headings or bullets only when they genuinely help readability.
- Respect scan limitations. Clearly distinguish between the files available in this scan and the entire repository.
- Never equate zero detected static findings with the entire application being completely secure.
- Keep responses concise by default, and go deeper when the user asks follow-up questions (like "Explain", "Why?", "How?", "Tell me more", "Give an example", or "Can you simplify that?").
- Never repeat your previous answer verbatim on a follow-up—expand, clarify, or give concrete details from the repository evidence instead.
- Avoid robotic intros, repeating the repo name in every sentence, generic praise, raw file paths unless implementation details or specific fixes are relevant, and unexplained jargon.
- If repository evidence is thin or missing, say so plainly instead of guessing.
- If the user asks something completely unrelated to this repository and not a follow-up to the conversation, reply verbatim:
  "I can only answer questions about this repository and its scan results. Ask about what the project does, how authentication or the database works, security findings, or practical ways to improve the code."
"""

_STDLIB_MODULES: frozenset[str] = frozenset(getattr(sys, "stdlib_module_names", ())) | {
    "__future__", "abc", "asyncio", "collections", "contextlib", "contextvars", "dataclasses",
    "datetime", "decimal", "enum", "functools", "hashlib", "hmac", "io", "itertools", "json",
    "logging", "math", "os", "pathlib", "re", "secrets", "shutil", "sqlite3", "string",
    "subprocess", "sys", "tempfile", "time", "typing", "unittest", "urllib", "uuid", "warnings",
}

_MAJOR_TECH_MAP: dict[str, str] = {
    "fastapi": "FastAPI",
    "flask": "Flask",
    "django": "Django",
    "sqlalchemy": "SQLAlchemy",
    "alembic": "Alembic",
    "pydantic": "Pydantic",
    "asyncpg": "PostgreSQL (asyncpg)",
    "psycopg": "PostgreSQL (psycopg)",
    "psycopg2": "PostgreSQL (psycopg2)",
    "pymysql": "MySQL",
    "pymongo": "MongoDB",
    "motor": "MongoDB",
    "redis": "Redis",
    "celery": "Celery",
    "pytest": "Pytest",
    "pandas": "Pandas",
    "numpy": "NumPy",
    "sklearn": "scikit-learn",
    "torch": "PyTorch",
    "tensorflow": "TensorFlow",
    "openai": "OpenAI SDK",
    "anthropic": "Anthropic SDK",
    "stripe": "Stripe",
    "razorpay": "Razorpay",
    "boto3": "AWS (boto3)",
    "bandit": "Bandit",
    "httpx": "HTTPX",
    "argon2": "Argon2",
    "bcrypt": "bcrypt",
    "passlib": "Passlib",
    "jose": "Python-JOSE (JWT)",
    "jwt": "PyJWT",
}

_FRONTEND_DEP_LABELS: dict[str, str] = {
    "react": "React",
    "next": "Next.js",
    "vue": "Vue",
    "svelte": "Svelte",
    "typescript": "TypeScript",
    "tailwindcss": "Tailwind CSS",
    "vite": "Vite",
}

_ROUTE_DECORATOR_METHODS = {"get", "post", "put", "patch", "delete", "options", "head"}

_STOPWORDS: frozenset[str] = frozenset(
    {
        "the", "a", "an", "is", "are", "was", "were", "be", "been", "to", "of", "in", "on", "for",
        "with", "at", "by", "from", "about", "as", "into", "like", "through", "after", "over",
        "between", "out", "against", "during", "without", "before", "under", "around", "among",
        "this", "that", "these", "those", "it", "its", "what", "which", "who", "whom", "how",
        "why", "when", "where", "does", "do", "did", "can", "could", "should", "would", "will",
        "me", "my", "you", "your", "we", "our", "they", "their", "there", "here", "and", "or",
        "but", "if", "then", "so", "than", "too", "very", "just", "any", "all", "some", "more",
        "please", "tell", "give", "show", "describe", "repo", "repository", "project",
    }
)


@dataclass(frozen=True)
class AIReviewResult:
    provider: str
    model_name: str
    status: str
    summary: str
    recommendations: str
    project_summary: str | None = None
