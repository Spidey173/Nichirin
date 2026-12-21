"""End-to-end Repo & PR review pipeline: fetch GitHub files -> Bandit scan -> AI review -> risk score."""

from __future__ import annotations

import json
from datetime import UTC, datetime

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from app.cache import invalidate_user_overview
from app.models import AIReview, PullRequest, Repository, SecurityFinding, User
from app.services.ai_review_service import build_repo_context, generate_ai_review
from app.services.bandit_service import BanditFinding, run_bandit_scan
from app.services.github_service import (
    GitHubPRData,
    GitHubPRFile,
    GitHubServiceError,
    fetch_pull_request_with_files,
    fetch_repository_with_files,
    parse_pr_url,
    parse_repo_identifier,
)


def compute_risk_score(findings: list[BanditFinding]) -> tuple[int, str]:
    """Compute a bounded 0-100 risk score and P0-P4 priority tier from security findings."""
    if not findings:
        return 0, "P4"

    critical_count = sum(1 for f in findings if f.severity.upper() == "CRITICAL")
    high_count = sum(1 for f in findings if f.severity.upper() == "HIGH")
    medium_count = sum(1 for f in findings if f.severity.upper() == "MEDIUM")

    weights = {"CRITICAL": 50, "HIGH": 35, "MEDIUM": 15, "LOW": 5}
    raw_score = sum(weights.get(f.severity.upper(), 5) for f in findings)

    if critical_count > 0:
        score = min(100, raw_score)
        tier = "P0" if score >= 80 else "P1"
    elif high_count > 0:
        score = min(100, raw_score)
        if score >= 55:
            tier = "P1"
        elif score >= 30:
            tier = "P2"
        else:
            tier = "P3"
    elif medium_count > 0:
        score = min(54, raw_score)
        tier = "P2" if score >= 30 else "P3"
    else:
        score = min(25, raw_score)
        tier = "P3"
    return score, tier


def format_github_review_comment(
    pr: PullRequest, findings: list[SecurityFinding], review: AIReview | None
) -> str:
    """Format a clean Markdown PR review summary for posting to GitHub."""
    lines = [
        f"## Nichirin AI Review — Risk `{pr.risk_level}` ({pr.risk_score}/100)",
        "",
        f"- **Files Scanned:** {pr.files_scanned} Python file(s)",
        f"- **Security Findings:** {len(findings)}",
    ]
    if review:
        lines.extend(["", "### AI Review Summary", review.summary])
        if review.recommendations:
            lines.extend(["", "### Recommendations", review.recommendations])

    if findings:
        lines.extend(["", "### Top Security Findings"])
        for f in findings[:10]:
            cwe = f" ({f.cwe_id})" if f.cwe_id else ""
            lines.append(
                f"- **[{f.severity}] {f.rule_id}{cwe}** `{f.file_path}:{f.line_number}` — {f.message}"
            )
    return "\n".join(lines)


def _persist_scan(db: Session, user: User, pr_data: GitHubPRData) -> PullRequest:
    """Run Bandit + AI review on fetched files and persist results in PostgreSQL."""
    repo = db.scalar(
        select(Repository).where(
            Repository.owner_user_id == user.id,
            Repository.full_name == pr_data.repo_full_name,
        )
    )
    if repo is None:
        repo = Repository(
            owner_user_id=user.id,
            full_name=pr_data.repo_full_name,
            html_url=pr_data.repo_html_url,
            default_branch=pr_data.repo_default_branch,
            is_private=pr_data.repo_is_private,
        )
        db.add(repo)
        db.flush()

    findings = run_bandit_scan(pr_data.python_files)
    repo_context = build_repo_context(
        pr_data.python_files,
        pr_data.readme_content,
        dependency_files=pr_data.dependency_files,
        repo_file_paths=pr_data.repo_file_paths,
        is_pr_scan=pr_data.pr_number > 0,
    )
    ai_result = generate_ai_review(
        pr_data.title,
        pr_data.python_files,
        findings,
        repo_name=pr_data.repo_full_name,
        readme_content=pr_data.readme_content,
        context=repo_context,
    )
    risk_score, risk_level = compute_risk_score(findings)
    context_snapshot = json.dumps(repo_context)

    pr = db.scalar(
        select(PullRequest).where(
            PullRequest.repository_id == repo.id,
            PullRequest.pr_number == pr_data.pr_number,
        )
    )
    if pr is None:
        pr = PullRequest(
            repository_id=repo.id,
            pr_number=pr_data.pr_number,
            title=pr_data.title,
            author=pr_data.author,
            state=pr_data.state,
            head_sha=pr_data.head_sha,
            html_url=pr_data.html_url,
        )
        db.add(pr)
        db.flush()
    else:
        pr.title = pr_data.title
        pr.author = pr_data.author
        pr.state = pr_data.state
        pr.head_sha = pr_data.head_sha
        pr.html_url = pr_data.html_url
        db.execute(delete(SecurityFinding).where(SecurityFinding.pull_request_id == pr.id))
        db.execute(delete(AIReview).where(AIReview.pull_request_id == pr.id))

    pr.scan_status = "completed"
    pr.risk_score = risk_score
    pr.risk_level = risk_level
    pr.files_scanned = len(pr_data.python_files)
    pr.context_json = context_snapshot
    pr.scanned_at = datetime.now(UTC)

    for f in findings:
        db.add(
            SecurityFinding(
                pull_request_id=pr.id,
                tool="bandit",
                rule_id=f.rule_id,
                severity=f.severity,
                confidence=f.confidence,
                file_path=f.file_path,
                line_number=f.line_number,
                message=f.message,
                cwe_id=f.cwe_id,
                code_snippet=f.code_snippet,
                remediation=f.remediation,
            )
        )

    db.add(
        AIReview(
            pull_request_id=pr.id,
            provider=ai_result.provider,
            model_name=ai_result.model_name,
            status=ai_result.status,
            summary=ai_result.summary,
            recommendations=ai_result.recommendations,
            project_summary=ai_result.project_summary,
        )
    )

    db.commit()
    db.refresh(pr)
    invalidate_user_overview(user.id)
    return pr


def scan_pull_request_by_url(db: Session, user: User, target_url: str) -> PullRequest:
    """Scan either a GitHub Pull Request URL or a GitHub Repository URL/identifier."""
    token = user.github_access_token
    try:
        owner, repo_name, pr_number = parse_pr_url(target_url)
        pr_data = fetch_pull_request_with_files(owner, repo_name, pr_number, token=token)
    except GitHubServiceError:
        owner, repo_name = parse_repo_identifier(target_url)
        pr_data = fetch_repository_with_files(owner, repo_name, token=token)
    return _persist_scan(db, user, pr_data)


def scan_repository_full_name(db: Session, user: User, full_name: str) -> PullRequest:
    """Scan a repository's default branch directly by owner/repo."""
    owner, repo_name = parse_repo_identifier(full_name)
    pr_data = fetch_repository_with_files(owner, repo_name, token=user.github_access_token)
    return _persist_scan(db, user, pr_data)


def run_built_in_sample_scan(db: Session, user: User) -> PullRequest:
    """Run the real Bandit + AST + AI review pipeline on a realistic vulnerable sample PR."""
    sample_files = [
        GitHubPRFile(
            filename="app/auth.py",
            content=(
                "import hashlib\n"
                "JWT_SECRET_KEY = 'hardcoded-prod-secret-token-9921'\n\n"
                "def hash_user_pin(pin: str) -> str:\n"
                "    return hashlib.md5(pin.encode()).hexdigest()\n"
            ),
        ),
        GitHubPRFile(
            filename="app/database.py",
            content=(
                "def get_user_by_email(cursor, email: str):\n"
                "    query = f\"SELECT id, role FROM users WHERE email = '{email}'\"\n"
                "    cursor.execute(f\"SELECT id, role FROM users WHERE email = '{email}'\")\n"
                "    return cursor.fetchone()\n"
            ),
        ),
        GitHubPRFile(
            filename="app/runner.py",
            content=(
                "import subprocess\n\n"
                "def export_report(filename: str):\n"
                "    print('Exporting', filename)\n"
                "    try:\n"
                "        return subprocess.Popen(f'tar -czf /tmp/{filename}.tar.gz .', shell=True)\n"
                "    except Exception:\n"
                "        return None\n"
            ),
        ),
    ]
    sample_data = GitHubPRData(
        repo_full_name="nichirin-demo/vulnerable-api",
        repo_html_url="#sample-repo",
        repo_default_branch="main",
        repo_is_private=False,
        pr_number=14,
        title="Add quick user lookup and report export endpoint",
        author="demo-contributor",
        state="open",
        head_sha="9a7f3c2e1b4d8f0a",
        html_url="#sample-pr-14",
        python_files=sample_files,
    )
    return _persist_scan(db, user, sample_data)
