"""Pydantic v2 request and response schemas."""

from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field


class HealthResponse(BaseModel):
    status: str
    database: str
    version: str


class RegisterRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=255)
    password: str = Field(min_length=1, max_length=128)


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: str
    full_name: str
    github_username: str | None = None
    github_avatar_url: str | None = None
    github_connected: bool = False
    created_at: datetime


class AuthResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    user: UserOut


class GitHubTokenLoginRequest(BaseModel):
    access_token: str = Field(min_length=10, max_length=300)


class GitHubAuthConfigResponse(BaseModel):
    oauth_enabled: bool


class GitHubRemoteRepoOut(BaseModel):
    full_name: str
    name: str
    owner: str
    description: str = ""
    html_url: str
    default_branch: str = "main"
    language: str | None = None
    is_private: bool = False
    stargazers_count: int = 0
    updated_at: str = ""
    already_tracked: bool = False


class RepositoryCreate(BaseModel):
    full_name: str = Field(
        min_length=3,
        max_length=255,
        description="GitHub repository in owner/repo format or full GitHub URL",
    )


class RepositoryOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    full_name: str
    html_url: str
    default_branch: str
    is_private: bool
    pr_count: int = 0
    created_at: datetime


class ScanPRRequest(BaseModel):
    pr_url: str = Field(
        min_length=3,
        max_length=500,
        description="GitHub Repo (owner/repo) or PR URL (https://github.com/owner/repo/pull/123)",
    )


class SecurityFindingOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    pull_request_id: int
    repo_full_name: str = ""
    pr_number: int = 0
    tool: str
    rule_id: str
    severity: str
    confidence: str
    file_path: str
    line_number: int
    message: str
    cwe_id: str | None
    code_snippet: str | None = None
    remediation: str | None = None
    created_at: datetime


class AIReviewOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    pull_request_id: int
    repo_full_name: str = ""
    pr_number: int = 0
    pr_title: str = ""
    risk_level: str = "P4"
    risk_score: int = 0
    files_scanned: int = 0
    findings_count: int = 0
    provider: str
    model_name: str
    status: str
    summary: str
    recommendations: str
    project_summary: str | None = None
    created_at: datetime


class ChatTurn(BaseModel):
    role: str = Field(pattern="^(user|assistant)$")
    content: str = Field(min_length=1, max_length=2500)


class RepoChatRequest(BaseModel):
    question: str = Field(min_length=1, max_length=1000)
    history: list[ChatTurn] = Field(default_factory=list, max_length=12)


class RepoChatResponse(BaseModel):
    pull_request_id: int
    answer: str
    provider: str
    grounded_files: list[str]


class RepoSummaryResponse(BaseModel):
    pull_request_id: int
    project_summary: str
    provider: str


class PullRequestOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    repository_id: int
    repo_full_name: str = ""
    pr_number: int
    title: str
    author: str
    state: str
    head_sha: str
    html_url: str
    scan_status: str
    risk_score: int
    risk_level: str
    files_scanned: int
    findings_count: int = 0
    ai_reviews_count: int = 0
    published_comment_url: str | None
    scanned_at: datetime


class PublishReviewRequest(BaseModel):
    finding_id: int | None = None
    commit_all: bool = False
    branch: str | None = Field(default=None, max_length=120)
    commit_message: str | None = Field(default=None, max_length=240)


class PublishReviewResponse(BaseModel):
    pull_request_id: int
    published: bool
    comment_url: str
    message: str


class OverviewResponse(BaseModel):
    total_repositories: int
    total_pull_requests: int
    total_findings: int
    high_severity_findings: int
    total_ai_reviews: int
    average_risk_score: float
    severity_breakdown: dict[str, int]
    recent_pull_requests: list[PullRequestOut]
