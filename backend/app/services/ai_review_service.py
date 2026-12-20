"""Backwards-compatible façade re-exporting the app.services.ai_review package."""

from app.services.ai_review import (
    _STRICT_REFUSAL,
    AIReviewResult,
    _call_ollama_chat,
    _deterministic_fallback,
    answer_repo_question,
    build_repo_context,
    generate_ai_review,
    summarize_scanned_repo,
)

__all__ = [
    "AIReviewResult",
    "_STRICT_REFUSAL",
    "_call_ollama_chat",
    "_deterministic_fallback",
    "answer_repo_question",
    "build_repo_context",
    "generate_ai_review",
    "summarize_scanned_repo",
]
