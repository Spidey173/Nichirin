"""GitHub integration package."""

from app.services.github.auth import (
    exchange_github_oauth_code,
    fetch_github_authenticated_user,
    fetch_repository,
    list_github_user_repositories,
    list_public_profile_repositories,
)
from app.services.github.fetcher import (
    _parse_repo_zipball,
    fetch_pull_request_with_files,
    fetch_repository_with_files,
)
from app.services.github.models import (
    GitHubPRData,
    GitHubPRFile,
    GitHubRemoteRepo,
    GitHubRepoInfo,
    GitHubServiceError,
    parse_pr_url,
    parse_repo_identifier,
    verify_webhook_signature,
)
from app.services.github.publisher import (
    commit_batch_file_fixes,
    commit_file_fix,
    post_pr_comment,
)

__all__ = [
    "GitHubPRData",
    "GitHubPRFile",
    "GitHubRemoteRepo",
    "GitHubRepoInfo",
    "GitHubServiceError",
    "_parse_repo_zipball",
    "commit_batch_file_fixes",
    "commit_file_fix",
    "exchange_github_oauth_code",
    "fetch_github_authenticated_user",
    "fetch_pull_request_with_files",
    "fetch_repository",
    "fetch_repository_with_files",
    "list_github_user_repositories",
    "list_public_profile_repositories",
    "parse_pr_url",
    "parse_repo_identifier",
    "post_pr_comment",
    "verify_webhook_signature",
]
