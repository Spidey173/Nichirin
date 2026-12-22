"""Overview KPI summary endpoint."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cache import OVERVIEW_TTL_SECONDS, overview_cache
from app.database import get_db
from app.models import AIReview, PullRequest, Repository, SecurityFinding, User
from app.schemas import OverviewResponse, PullRequestOut
from app.security import get_current_user

router = APIRouter(prefix="/api/v1/overview", tags=["overview"])


@router.get("", response_model=OverviewResponse)
def get_overview(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> OverviewResponse:
    cache_key = f"overview:{current_user.id}"
    cached = overview_cache.get(cache_key)
    if cached is not None:
        return cached

    repo_ids_subq = select(Repository.id).where(Repository.owner_user_id == current_user.id)
    pr_ids_subq = select(PullRequest.id).where(PullRequest.repository_id.in_(repo_ids_subq))

    total_repositories = db.scalar(
        select(func.count(Repository.id)).where(Repository.owner_user_id == current_user.id)
    ) or 0
    total_pull_requests = db.scalar(
        select(func.count(PullRequest.id)).where(PullRequest.repository_id.in_(repo_ids_subq))
    ) or 0
    total_findings = db.scalar(
        select(func.count(SecurityFinding.id)).where(SecurityFinding.pull_request_id.in_(pr_ids_subq))
    ) or 0
    total_ai_reviews = db.scalar(
        select(func.count(AIReview.id)).where(AIReview.pull_request_id.in_(pr_ids_subq))
    ) or 0

    avg_risk = db.scalar(
        select(func.avg(PullRequest.risk_score)).where(PullRequest.repository_id.in_(repo_ids_subq))
    )

    severity_rows = db.execute(
        select(SecurityFinding.severity, func.count(SecurityFinding.id))
        .where(SecurityFinding.pull_request_id.in_(pr_ids_subq))
        .group_by(SecurityFinding.severity)
    ).all()
    severity_breakdown = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for sev, cnt in severity_rows:
        severity_breakdown[str(sev).upper()] = int(cnt)

    findings_count_subq = (
        select(func.count(SecurityFinding.id))
        .where(SecurityFinding.pull_request_id == PullRequest.id)
        .correlate(PullRequest)
        .scalar_subquery()
    )
    ai_reviews_count_subq = (
        select(func.count(AIReview.id))
        .where(AIReview.pull_request_id == PullRequest.id)
        .correlate(PullRequest)
        .scalar_subquery()
    )
    recent_rows = db.execute(
        select(PullRequest, Repository.full_name, findings_count_subq, ai_reviews_count_subq)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(Repository.owner_user_id == current_user.id)
        .order_by(PullRequest.scanned_at.desc())
        .limit(6)
    ).all()

    recent_out: list[PullRequestOut] = []
    for pr, full_name, f_count, ai_count in recent_rows:
        item = PullRequestOut.model_validate(pr)
        item.repo_full_name = full_name or ""
        item.findings_count = int(f_count or 0)
        item.ai_reviews_count = int(ai_count or 0)
        recent_out.append(item)

    response = OverviewResponse(
        total_repositories=int(total_repositories),
        total_pull_requests=int(total_pull_requests),
        total_findings=int(total_findings),
        high_severity_findings=severity_breakdown["HIGH"],
        total_ai_reviews=int(total_ai_reviews),
        average_risk_score=round(float(avg_risk or 0.0), 1),
        severity_breakdown=severity_breakdown,
        recent_pull_requests=recent_out,
    )
    overview_cache.set(cache_key, response, OVERVIEW_TTL_SECONDS)
    return response
