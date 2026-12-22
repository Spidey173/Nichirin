"""Pull request scanning, findings, AI reviews, repo summarization, Q&A chat, and GitHub publishing."""

from __future__ import annotations

import json
import re

from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy import case, func, select
from sqlalchemy.orm import Session

from app.cache import invalidate_user_overview
from app.database import get_db
from app.models import AIReview, PullRequest, Repository, SecurityFinding, User
from app.schemas import (
    AIReviewOut,
    PublishReviewRequest,
    PublishReviewResponse,
    PullRequestOut,
    RepoChatRequest,
    RepoChatResponse,
    RepoSummaryResponse,
    ScanPRRequest,
    SecurityFindingOut,
)
from app.security import audit_log, get_current_user
from app.services.ai_review_service import answer_repo_question, summarize_scanned_repo
from app.services.github_service import (
    GitHubServiceError,
    commit_batch_file_fixes,
    commit_file_fix,
    post_pr_comment,
)
from app.services.review_pipeline import (
    format_github_review_comment,
    run_built_in_sample_scan,
    scan_pull_request_by_url,
)

router = APIRouter(prefix="/api/v1", tags=["pull-requests"])


def _extract_vulnerable_line(finding: SecurityFinding) -> str:
    if not finding.code_snippet:
        return ""
    for raw_line in finding.code_snippet.replace("\r\n", "\n").split("\n"):
        match = re.match(r"^\s*(\d+)\s*[|:]\s?(.*)$", raw_line)
        if match and int(match.group(1)) == finding.line_number:
            return match.group(2)
    return ""


def _is_auth_assert_context(var_name: str, file_path: str) -> bool:
    """Return True only when an assert guard belongs to an HTTP/auth handler rather than a CLI/script."""
    low_path = (file_path or "").replace("\\", "/").lower()
    if re.search(r"(?:^|/)(?:scripts?|bin|cli|tools?|manage\.py|setup\.py)(?:/|$)", low_path):
        return False
    low_var = (var_name or "").rsplit(".", 1)[-1].lower()
    auth_vars = {"user", "current_user", "active_user", "admin_user", "token", "auth_user", "session"}
    if low_var in auth_vars:
        return True
    return any(tok in low_path for tok in ("auth", "routes", "endpoints", "deps", "security", "permission"))


def _build_fix_lines(finding: SecurityFinding, vulnerable_line: str) -> list[str]:
    if finding.remediation:
        rem_lines = [
            line.rstrip()
            for line in finding.remediation.replace("\r\n", "\n").split("\n")
            if line.strip()
        ]
        if len(rem_lines) > 1:
            code_lines = [
                line
                for line in rem_lines[1:]
                if re.search(r"[()=\[\]{}:]", line) and not line.strip().endswith(".")
            ]
            if code_lines:
                return code_lines

    v = vulnerable_line.strip()
    rule = (finding.rule_id or "").upper()

    if rule == "B101" or v.startswith("assert "):
        not_none = re.match(r"^assert\s+([a-zA-Z_][\w.]*)\s+is\s+not\s+None", v)
        if not_none:
            var_name = not_none.group(1)
            if _is_auth_assert_context(var_name, finding.file_path):
                return [
                    f"if {var_name} is None:",
                    "    raise HTTPException(status_code=401)",
                ]
            return [
                f"if {var_name} is None:",
                f'    raise ValueError("{var_name} must not be None")',
            ]
        eq_match = re.match(r"^assert\s+(.+?)\s*==\s*(.+?)(?:,|$)", v)
        if eq_match:
            lhs = eq_match.group(1).strip()
            rhs = eq_match.group(2).strip()
            if _is_auth_assert_context(lhs, finding.file_path):
                return [
                    f"if {lhs} != {rhs}:",
                    '    raise PermissionError("Authorization check failed")',
                ]
            return [
                f"if {lhs} != {rhs}:",
                '    raise ValueError("Validation check failed")',
            ]
        cond = re.sub(r"^assert\s+", "", v).split(",", 1)[0].strip()
        if cond:
            return [
                f"if not ({cond}):",
                '    raise ValueError("Validation check failed")',
            ]

    if rule == "B602" or "shell=True" in v:
        return [re.sub(r"shell\s*=\s*True", "shell=False", v)]

    if rule == "B324" or "hashlib.sha1" in v or "hashlib.md5" in v:
        return [re.sub(r"hashlib\.(sha1|md5)", "hashlib.sha256", v)]

    return []


def _build_commit_title(finding: SecurityFinding) -> str:
    filename = finding.file_path.rsplit("/", 1)[-1] or finding.file_path
    rule = (finding.rule_id or "").upper()
    low_path = finding.file_path.lower()

    if rule == "B101":
        if "auth" in low_path:
            return f"fix(security): replace assert with explicit auth check in {filename} (B101)"
        return f"fix(security): replace assert with explicit validation in {filename} (B101)"
    if rule == "B602":
        return f"fix(security): disable shell=True in subprocess call in {filename} (B602)"
    if rule == "B324":
        return f"fix(security): upgrade weak hash algorithm to SHA-256 in {filename} (B324)"
    if rule:
        return f"fix(security): remediate {rule} in {filename}"
    return f"fix(security): resolve security finding in {filename}"


def _build_batch_commit_title(patchable_count: int, file_count: int, rules: set[str]) -> str:
    file_noun = "file" if file_count == 1 else "files"
    if rules == {"B101"}:
        return f"fix(security): replace {patchable_count} assert checks across {file_count} {file_noun} (B101)"
    return f"fix(security): remediate {patchable_count} security findings across {file_count} {file_noun}"


def _serialize_pr(
    db: Session,
    pr: PullRequest,
    repo_full_name: str,
    *,
    findings_count: int | None = None,
    ai_reviews_count: int | None = None,
) -> PullRequestOut:
    if findings_count is None:
        findings_count = db.scalar(
            select(func.count(SecurityFinding.id)).where(SecurityFinding.pull_request_id == pr.id)
        ) or 0
    if ai_reviews_count is None:
        ai_reviews_count = db.scalar(
            select(func.count(AIReview.id)).where(AIReview.pull_request_id == pr.id)
        ) or 0
    out = PullRequestOut.model_validate(pr)
    out.repo_full_name = repo_full_name
    out.findings_count = int(findings_count)
    out.ai_reviews_count = int(ai_reviews_count)
    return out


def _load_context(pr: PullRequest) -> dict:
    if not pr.context_json:
        return {"readme": "", "file_count": pr.files_scanned, "imports": [], "files": []}
    try:
        parsed = json.loads(pr.context_json)
        return parsed if isinstance(parsed, dict) else {"files": []}
    except json.JSONDecodeError:
        return {"files": []}


@router.get("/pull-requests", response_model=list[PullRequestOut])
def list_pull_requests(
    repository_id: int | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[PullRequestOut]:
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
    query = (
        select(PullRequest, Repository.full_name, findings_count_subq, ai_reviews_count_subq)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(Repository.owner_user_id == current_user.id)
        .order_by(PullRequest.scanned_at.desc())
    )
    if repository_id is not None:
        query = query.where(PullRequest.repository_id == repository_id)

    rows = db.execute(query).all()
    return [
        _serialize_pr(
            db,
            pr,
            full_name,
            findings_count=int(f_count or 0),
            ai_reviews_count=int(ai_count or 0),
        )
        for pr, full_name, f_count, ai_count in rows
    ]


@router.post("/pull-requests/scan", response_model=PullRequestOut, status_code=status.HTTP_201_CREATED)
def scan_pull_request(
    payload: ScanPRRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PullRequestOut:
    try:
        pr = scan_pull_request_by_url(db, current_user, payload.pr_url)
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    repo = db.get(Repository, pr.repository_id)
    return _serialize_pr(db, pr, repo.full_name if repo else "")


@router.post("/pull-requests/demo-scan", response_model=PullRequestOut, status_code=status.HTTP_201_CREATED)
def demo_scan_pull_request(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PullRequestOut:
    pr = run_built_in_sample_scan(db, current_user)
    repo = db.get(Repository, pr.repository_id)
    return _serialize_pr(db, pr, repo.full_name if repo else "")


@router.post("/pull-requests/{pr_id}/publish", response_model=PublishReviewResponse)
def publish_pull_request_review(
    pr_id: int,
    payload: PublishReviewRequest | None = Body(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> PublishReviewResponse:
    row = db.execute(
        select(PullRequest, Repository)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(PullRequest.id == pr_id, Repository.owner_user_id == current_user.id)
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Pull request not found.")

    pr, repo = row
    owner, repo_name = repo.full_name.split("/", 1)
    findings = list(
        db.scalars(select(SecurityFinding).where(SecurityFinding.pull_request_id == pr.id)).all()
    )

    # Direct repository scans or explicit finding fix commits push directly to main (default branch)
    wants_batch = payload is not None and payload.commit_all
    should_commit_fix = (
        pr.pr_number == 0
        or wants_batch
        or (payload is not None and payload.finding_id is not None)
    )
    if should_commit_fix:
        if not findings:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No security findings found to commit for this scan.",
            )

        target_branch = (
            (payload.branch.strip() if payload and payload.branch else "")
            or repo.default_branch
            or "main"
        )

        if wants_batch:
            file_patches: dict[str, list[tuple[int, str, list[str]]]] = {}
            rules_seen: set[str] = set()
            patchable_count = 0
            for finding in findings:
                v_line = _extract_vulnerable_line(finding)
                rep_lines = _build_fix_lines(finding, v_line)
                if not rep_lines:
                    continue
                file_patches.setdefault(finding.file_path, []).append(
                    (finding.line_number, v_line, rep_lines)
                )
                if finding.rule_id:
                    rules_seen.add(finding.rule_id.upper())
                patchable_count += 1

            if not file_patches:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="No automated patches are available for the findings in this scan.",
                )

            commit_title = (
                payload.commit_message.strip()
                if payload and payload.commit_message and payload.commit_message.strip()
                else _build_batch_commit_title(patchable_count, len(file_patches), rules_seen)
            )

            try:
                commit_url, short_sha, applied_count, files_count = commit_batch_file_fixes(
                    owner=owner,
                    repo=repo_name,
                    branch=target_branch,
                    file_patches=file_patches,
                    commit_message=commit_title,
                    token=current_user.github_access_token,
                )
            except GitHubServiceError as exc:
                raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

            pr.published_comment_url = commit_url
            db.commit()
            invalidate_user_overview(current_user.id)
            audit_log(
                "github.batch_commit.pushed",
                user_id=current_user.id,
                repo=repo.full_name,
                branch=target_branch,
                commit_sha=short_sha,
                fixes_applied=applied_count,
                files_modified=files_count,
            )

            sha_note = f" ({short_sha})" if short_sha else ""
            file_noun = "file" if files_count == 1 else "files"
            fix_noun = "fix" if applied_count == 1 else "fixes"
            return PublishReviewResponse(
                pull_request_id=pr.id,
                published=True,
                comment_url=commit_url,
                message=f"Committed {applied_count} {fix_noun} across {files_count} {file_noun} in 1 commit to {target_branch}{sha_note}.",
            )

        target_finding = findings[0]
        if payload is not None and payload.finding_id is not None:
            matched = next((f for f in findings if f.id == payload.finding_id), None)
            if matched is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Requested security finding not found for this scan.",
                )
            target_finding = matched

        vulnerable_line = _extract_vulnerable_line(target_finding)
        replacement_lines = _build_fix_lines(target_finding, vulnerable_line)
        if not replacement_lines:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"No automated patch is available for {target_finding.rule_id}.",
            )

        commit_title = (
            payload.commit_message.strip()
            if payload and payload.commit_message and payload.commit_message.strip()
            else _build_commit_title(target_finding)
        )

        try:
            commit_url, short_sha = commit_file_fix(
                owner=owner,
                repo=repo_name,
                branch=target_branch,
                file_path=target_finding.file_path,
                line_number=target_finding.line_number,
                vulnerable_line=vulnerable_line,
                replacement_lines=replacement_lines,
                commit_message=commit_title,
                token=current_user.github_access_token,
            )
        except GitHubServiceError as exc:
            raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

        pr.published_comment_url = commit_url
        db.commit()
        invalidate_user_overview(current_user.id)
        audit_log(
            "github.commit.pushed",
            user_id=current_user.id,
            repo=repo.full_name,
            branch=target_branch,
            file_path=target_finding.file_path,
            commit_sha=short_sha,
        )

        sha_note = f" ({short_sha})" if short_sha else ""
        return PublishReviewResponse(
            pull_request_id=pr.id,
            published=True,
            comment_url=commit_url,
            message=f"Committed to {target_branch}{sha_note}: {commit_title}",
        )

    review = db.scalar(
        select(AIReview)
        .where(AIReview.pull_request_id == pr.id)
        .order_by(AIReview.created_at.desc())
    )

    body = format_github_review_comment(pr, findings, review)
    try:
        comment_url = post_pr_comment(
            owner, repo_name, pr.pr_number, body, token=current_user.github_access_token
        )
    except GitHubServiceError as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from exc

    pr.published_comment_url = comment_url
    db.commit()
    invalidate_user_overview(current_user.id)
    audit_log(
        "github.pr_comment.posted",
        user_id=current_user.id,
        repo=repo.full_name,
        pr_number=pr.pr_number,
    )

    return PublishReviewResponse(
        pull_request_id=pr.id,
        published=True,
        comment_url=comment_url,
        message="Review summary published to GitHub pull request.",
    )


@router.get("/findings", response_model=list[SecurityFindingOut])
def list_findings(
    severity: str | None = Query(default=None),
    pull_request_id: int | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[SecurityFindingOut]:
    severity_order = case(
        (func.upper(SecurityFinding.severity) == "CRITICAL", 0),
        (func.upper(SecurityFinding.severity) == "HIGH", 1),
        (func.upper(SecurityFinding.severity) == "MEDIUM", 2),
        (func.upper(SecurityFinding.severity) == "LOW", 3),
        else_=4,
    )
    query = (
        select(SecurityFinding, PullRequest.pr_number, Repository.full_name)
        .join(PullRequest, SecurityFinding.pull_request_id == PullRequest.id)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(Repository.owner_user_id == current_user.id)
        .order_by(severity_order, SecurityFinding.created_at.desc(), SecurityFinding.id.asc())
    )
    if severity:
        query = query.where(SecurityFinding.severity == severity.upper())
    if pull_request_id is not None:
        query = query.where(SecurityFinding.pull_request_id == pull_request_id)

    results: list[SecurityFindingOut] = []
    for finding, pr_number, full_name in db.execute(query).all():
        out = SecurityFindingOut.model_validate(finding)
        out.pr_number = pr_number
        out.repo_full_name = full_name
        results.append(out)
    return results


@router.get("/ai-reviews", response_model=list[AIReviewOut])
def list_ai_reviews(
    pull_request_id: int | None = Query(default=None),
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[AIReviewOut]:
    findings_count_subq = (
        select(func.count(SecurityFinding.id))
        .where(SecurityFinding.pull_request_id == PullRequest.id)
        .correlate(PullRequest)
        .scalar_subquery()
    )
    query = (
        select(AIReview, PullRequest, Repository.full_name, findings_count_subq)
        .join(PullRequest, AIReview.pull_request_id == PullRequest.id)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(Repository.owner_user_id == current_user.id)
        .order_by(AIReview.created_at.desc())
    )
    if pull_request_id is not None:
        query = query.where(AIReview.pull_request_id == pull_request_id)

    results: list[AIReviewOut] = []
    for review, pr, full_name, f_count in db.execute(query).all():
        out = AIReviewOut.model_validate(review)
        out.pr_number = pr.pr_number
        out.pr_title = pr.title
        out.repo_full_name = full_name
        out.risk_level = pr.risk_level
        out.risk_score = pr.risk_score
        out.files_scanned = pr.files_scanned
        out.findings_count = int(f_count or 0)
        results.append(out)
    return results


@router.post("/ai-reviews/{pr_id}/summarize", response_model=RepoSummaryResponse)
def summarize_repo_on_demand(
    pr_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RepoSummaryResponse:
    """Generate and cache a strictly repo-grounded project summary on user request."""
    row = db.execute(
        select(PullRequest, Repository)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(PullRequest.id == pr_id, Repository.owner_user_id == current_user.id)
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    pr, repo = row
    review = db.scalar(
        select(AIReview)
        .where(AIReview.pull_request_id == pr.id)
        .order_by(AIReview.created_at.desc())
    )
    if review is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="AI review not found.")

    if review.project_summary:
        return RepoSummaryResponse(
            pull_request_id=pr.id,
            project_summary=review.project_summary,
            provider=review.provider,
        )

    context = _load_context(pr)
    summary_text, provider = summarize_scanned_repo(repo.full_name, pr.title, context)
    review.project_summary = summary_text
    db.commit()

    return RepoSummaryResponse(
        pull_request_id=pr.id,
        project_summary=summary_text,
        provider=provider,
    )


@router.post("/ai-reviews/{pr_id}/chat", response_model=RepoChatResponse)
def chat_about_scanned_repo(
    pr_id: int,
    payload: RepoChatRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> RepoChatResponse:
    """Answer follow-up questions strictly grounded in the scanned repository files and findings."""
    row = db.execute(
        select(PullRequest, Repository)
        .join(Repository, PullRequest.repository_id == Repository.id)
        .where(PullRequest.id == pr_id, Repository.owner_user_id == current_user.id)
    ).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found.")

    pr, repo = row
    context = _load_context(pr)
    findings = db.scalars(
        select(SecurityFinding).where(SecurityFinding.pull_request_id == pr.id)
    ).all()
    finding_dicts = [
        {
            "rule_id": f.rule_id,
            "severity": f.severity,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "message": f.message,
            "cwe_id": f.cwe_id,
            "remediation": f.remediation,
        }
        for f in findings
    ]

    history_dicts = [{"role": turn.role, "content": turn.content} for turn in payload.history]
    answer, provider, grounded_files = answer_repo_question(
        payload.question,
        repo.full_name,
        pr.title,
        context,
        finding_dicts,
        history=history_dicts,
    )
    return RepoChatResponse(
        pull_request_id=pr.id,
        answer=answer,
        provider=provider,
        grounded_files=grounded_files,
    )
