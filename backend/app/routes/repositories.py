"""Repository management, connected GitHub repo listing, and public profile repo browsing."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.cache import invalidate_user_overview
from app.database import get_db
from app.models import PullRequest, Repository, User
from app.schemas import GitHubRemoteRepoOut, RepositoryCreate, RepositoryOut
from app.security import get_current_user
from app.services.github_service import (
    GitHubServiceError,
    fetch_repository,
    list_github_user_repositories,
    list_public_profile_repositories,
    parse_repo_identifier,
)

router = APIRouter(prefix="/api/v1/repositories", tags=["repositories"])


@router.get("", response_model=list[RepositoryOut])
def list_repositories(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[RepositoryOut]:
    pr_count_subq = (
        select(func.count(PullRequest.id))
        .where(PullRequest.repository_id == Repository.id)
        .correlate(Repository)
        .scalar_subquery()
    )
    rows = db.execute(
        select(Repository, pr_count_subq)
        .where(Repository.owner_user_id == current_user.id)
        .order_by(Repository.created_at.desc())
    ).all()

    results: list[RepositoryOut] = []
    for repo, pr_count in rows:
        out = RepositoryOut.model_validate(repo)
        out.pr_count = int(pr_count or 0)
        results.append(out)
    return results


@router.get("/github/mine", response_model=list[GitHubRemoteRepoOut])
def list_my_github_repositories(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[GitHubRemoteRepoOut]:
    """List all repositories (public + private) from the signed-in user's connected GitHub account."""
    if not current_user.github_access_token:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Connect your GitHub account to view all your repositories.",
        )
    try:
        remote_repos = list_github_user_repositories(current_user.github_access_token)
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    tracked_names = set(
        db.scalars(
            select(Repository.full_name).where(Repository.owner_user_id == current_user.id)
        ).all()
    )
    return [
        GitHubRemoteRepoOut(
            full_name=r.full_name,
            name=r.name,
            owner=r.owner,
            description=r.description,
            html_url=r.html_url,
            default_branch=r.default_branch,
            language=r.language,
            is_private=r.is_private,
            stargazers_count=r.stargazers_count,
            updated_at=r.updated_at,
            already_tracked=r.full_name in tracked_names,
        )
        for r in remote_repos
    ]


@router.get("/github/profile/{username}", response_model=list[GitHubRemoteRepoOut])
def list_other_github_profile_repositories(
    username: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[GitHubRemoteRepoOut]:
    """Browse public repositories from any other GitHub user profile (works in both GitHub and Demo accounts)."""
    try:
        remote_repos = list_public_profile_repositories(
            username, token=current_user.github_access_token
        )
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    tracked_names = set(
        db.scalars(
            select(Repository.full_name).where(Repository.owner_user_id == current_user.id)
        ).all()
    )
    return [
        GitHubRemoteRepoOut(
            full_name=r.full_name,
            name=r.name,
            owner=r.owner,
            description=r.description,
            html_url=r.html_url,
            default_branch=r.default_branch,
            language=r.language,
            is_private=r.is_private,
            stargazers_count=r.stargazers_count,
            updated_at=r.updated_at,
            already_tracked=r.full_name in tracked_names,
        )
        for r in remote_repos
    ]


@router.post("/scan-direct", status_code=status.HTTP_201_CREATED)
def scan_repository_direct(
    payload: RepositoryCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    """Track (if needed) and immediately scan any GitHub repository in one click."""
    from app.routes.pull_requests import _serialize_pr
    from app.services.review_pipeline import scan_repository_full_name

    try:
        pr = scan_repository_full_name(db, current_user, payload.full_name)
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    repo = db.get(Repository, pr.repository_id)
    return _serialize_pr(db, pr, repo.full_name if repo else payload.full_name)


@router.post("", response_model=RepositoryOut, status_code=status.HTTP_201_CREATED)
def add_repository(
    payload: RepositoryCreate,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RepositoryOut:
    try:
        owner, repo_name = parse_repo_identifier(payload.full_name)
        gh_repo = fetch_repository(owner, repo_name, token=current_user.github_access_token)
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    existing = db.scalar(
        select(Repository).where(
            Repository.owner_user_id == current_user.id,
            Repository.full_name == gh_repo.full_name,
        )
    )
    if existing is not None:
        pr_count = db.scalar(
            select(func.count(PullRequest.id)).where(PullRequest.repository_id == existing.id)
        ) or 0
        out = RepositoryOut.model_validate(existing)
        out.pr_count = int(pr_count)
        return out

    repo = Repository(
        owner_user_id=current_user.id,
        full_name=gh_repo.full_name,
        html_url=gh_repo.html_url,
        default_branch=gh_repo.default_branch,
        is_private=gh_repo.is_private,
    )
    db.add(repo)
    db.commit()
    db.refresh(repo)
    invalidate_user_overview(current_user.id)

    out = RepositoryOut.model_validate(repo)
    out.pr_count = 0
    return out


@router.delete("/{repo_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_repository(
    repo_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> None:
    repo = db.scalar(
        select(Repository).where(
            Repository.id == repo_id,
            Repository.owner_user_id == current_user.id,
        )
    )
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")
    db.delete(repo)
    db.commit()
    invalidate_user_overview(current_user.id)


@router.post("/{repo_id}/scan", status_code=status.HTTP_201_CREATED)
def scan_repository(
    repo_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from app.routes.pull_requests import _serialize_pr
    from app.services.review_pipeline import scan_repository_full_name

    repo = db.scalar(
        select(Repository).where(
            Repository.id == repo_id,
            Repository.owner_user_id == current_user.id,
        )
    )
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found.")

    try:
        pr = scan_repository_full_name(db, current_user, repo.full_name)
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    return _serialize_pr(db, pr, repo.full_name)
