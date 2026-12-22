"""Signed GitHub webhook ingestion endpoint using FastAPI BackgroundTasks."""

from __future__ import annotations

import json

from fastapi import APIRouter, BackgroundTasks, Header, HTTPException, Request, status

from app.config import get_settings
from app.database import SessionLocal
from app.routes.auth import ensure_demo_user
from app.services.github_service import GitHubServiceError, verify_webhook_signature
from app.services.review_pipeline import scan_pull_request_by_url

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])

_MAX_BODY_BYTES = 1_048_576


def _run_background_pr_scan(pr_url: str) -> None:
    db = SessionLocal()
    try:
        user = ensure_demo_user(db)
        scan_pull_request_by_url(db, user, pr_url)
    except GitHubServiceError:
        return
    finally:
        db.close()


@router.post("/github", status_code=status.HTTP_202_ACCEPTED)
async def github_webhook(
    request: Request,
    background_tasks: BackgroundTasks,
    x_github_event: str | None = Header(default=None),
    x_hub_signature_256: str | None = Header(default=None),
) -> dict[str, str]:
    settings = get_settings()
    if not settings.GITHUB_WEBHOOK_SECRET:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="GITHUB_WEBHOOK_SECRET is not configured.",
        )

    raw_body = await request.body()
    if len(raw_body) > _MAX_BODY_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Webhook payload exceeds 1 MB limit.",
        )

    if not verify_webhook_signature(raw_body, x_hub_signature_256, settings.GITHUB_WEBHOOK_SECRET):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid GitHub webhook signature.",
        )

    if x_github_event != "pull_request":
        return {"status": "ignored", "event": x_github_event or "unknown"}

    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid JSON.") from exc

    action = payload.get("action")
    pr_url = (payload.get("pull_request") or {}).get("html_url")
    if action in {"opened", "synchronize", "reopened"} and isinstance(pr_url, str):
        background_tasks.add_task(_run_background_pr_scan, pr_url)
        return {"status": "queued", "pr_url": pr_url}

    return {"status": "ignored", "action": str(action)}
