"""GitHub data models, URL/identifier parsers, webhook signature verification, and HTTP headers."""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass, field

from app.config import get_settings

_PR_URL_RE = re.compile(
    r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/(\d+)(?:/.*)?$"
)
_REPO_RE = re.compile(
    r"^(?:https?://github\.com/)?([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)
_MAX_FILES_PER_SCAN = 500
_MAX_FILES_PER_PR = _MAX_FILES_PER_SCAN
_MAX_BYTES_PER_FILE = 256_000
_IGNORED_PREFIXES = (".venv/", "venv/", "node_modules/", ".git/", "__pycache__/", "dist/", "build/")
_DEPENDENCY_FILENAMES = {
    "requirements.txt",
    "pyproject.toml",
    "package.json",
    "docker-compose.yml",
    "docker-compose.yaml",
    "dockerfile",
}


@dataclass(frozen=True)
class GitHubRepoInfo:
    full_name: str
    html_url: str
    default_branch: str
    is_private: bool


@dataclass(frozen=True)
class GitHubRemoteRepo:
    full_name: str
    name: str
    owner: str
    description: str
    html_url: str
    default_branch: str
    language: str | None
    is_private: bool
    stargazers_count: int
    updated_at: str


@dataclass(frozen=True)
class GitHubPRFile:
    filename: str
    content: str


@dataclass(frozen=True)
class GitHubPRData:
    repo_full_name: str
    repo_html_url: str
    repo_default_branch: str
    repo_is_private: bool
    pr_number: int
    title: str
    author: str
    state: str
    head_sha: str
    html_url: str
    python_files: list[GitHubPRFile]
    readme_content: str | None = None
    dependency_files: dict[str, str] = field(default_factory=dict)
    repo_file_paths: list[str] = field(default_factory=list)


class GitHubServiceError(Exception):
    """Raised when a GitHub API request or input parse fails."""

    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.status_code = status_code


def _python_file_priority(path: str) -> tuple[int, str]:
    """Rank Python files so core application logic is scanned before migrations, tests, and __init__.py."""
    low = path.lower()
    base = low.rsplit("/", 1)[-1]
    if base == "__init__.py":
        return (4, low)
    if "/versions/" in low or "/migrations/" in low or low.startswith("alembic/"):
        return (5, low)
    if low.startswith("tests/") or "/tests/" in low or base.startswith("test_"):
        return (3, low)
    if any(
        token in low
        for token in (
            "main.py",
            "app.py",
            "auth",
            "security",
            "model",
            "route",
            "endpoint",
            "service",
            "schema",
            "database",
            "db.py",
            "config",
        )
    ):
        return (0, low)
    return (1, low)


def parse_repo_identifier(raw: str) -> tuple[str, str]:
    """Parse 'owner/repo' or 'https://github.com/owner/repo' into (owner, repo)."""
    match = _REPO_RE.match(raw.strip())
    if not match:
        raise GitHubServiceError(
            "Invalid repository format. Use 'owner/repo' or 'https://github.com/owner/repo'."
        )
    return match.group(1), match.group(2)


def parse_pr_url(raw: str) -> tuple[str, str, int]:
    """Parse a GitHub PR URL into (owner, repo, pr_number)."""
    match = _PR_URL_RE.match(raw.strip())
    if not match:
        raise GitHubServiceError(
            "Invalid PR URL. Expected format: https://github.com/owner/repo/pull/123"
        )
    return match.group(1), match.group(2), int(match.group(3))


def verify_webhook_signature(raw_body: bytes, signature_header: str | None, secret: str | None) -> bool:
    """Verify GitHub X-Hub-Signature-256 against exact raw body bytes in constant time."""
    if not secret or not signature_header:
        return False
    expected = "sha256=" + hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, signature_header.strip())


def _github_headers(token: str | None = None) -> dict[str, str]:
    settings = get_settings()
    effective_token = (token or settings.GITHUB_TOKEN or "").strip()
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "Nichirin-AI",
    }
    if effective_token:
        headers["Authorization"] = f"Bearer {effective_token}"
    return headers
