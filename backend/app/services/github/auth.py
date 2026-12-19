"""GitHub OAuth token exchange, authenticated user profile, and repository listing/metadata."""

from __future__ import annotations

import re

import httpx

from app.cache import (
    GITHUB_REPO_META_TTL_SECONDS,
    GITHUB_REPOS_TTL_SECONDS,
    github_cache,
    is_cache_enabled,
    token_fingerprint,
)
from app.config import get_settings
from app.services.github.models import (
    GitHubRemoteRepo,
    GitHubRepoInfo,
    GitHubServiceError,
    _github_headers,
)


def exchange_github_oauth_code(code: str) -> str:
    """Exchange a GitHub OAuth authorization code for a user access token."""
    settings = get_settings()
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_CLIENT_SECRET:
        raise GitHubServiceError("GitHub OAuth is not configured on this server.", status_code=400)
    try:
        with httpx.Client(timeout=15.0, headers={"Accept": "application/json", "User-Agent": "Nichirin-AI"}) as client:
            resp = client.post(
                "https://github.com/login/oauth/access_token",
                json={
                    "client_id": settings.GITHUB_CLIENT_ID,
                    "client_secret": settings.GITHUB_CLIENT_SECRET,
                    "code": code,
                },
            )
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Failed to contact GitHub OAuth: {exc}", status_code=502) from exc

    if resp.status_code >= 400:
        raise GitHubServiceError(f"GitHub OAuth returned HTTP {resp.status_code}.", status_code=502)
    data = resp.json()
    token = str(data.get("access_token") or "").strip()
    if not token:
        err = str(data.get("error_description") or data.get("error") or "Invalid GitHub OAuth code.")
        raise GitHubServiceError(err, status_code=400)
    return token


def fetch_github_authenticated_user(token: str) -> dict[str, str]:
    """Validate a GitHub access token and return the authenticated user's profile."""
    settings = get_settings()
    base = settings.GITHUB_API_BASE_URL.rstrip("/")
    try:
        with httpx.Client(timeout=15.0, headers=_github_headers(token)) as client:
            resp = client.get(f"{base}/user")
            if resp.status_code == 401:
                raise GitHubServiceError("Invalid or expired GitHub token.", status_code=401)
            if resp.status_code == 403:
                raise GitHubServiceError("GitHub token does not have sufficient permissions or hit rate limit.", status_code=403)
            if resp.status_code >= 400:
                raise GitHubServiceError(f"GitHub API returned HTTP {resp.status_code}.", status_code=502)
            user_data = resp.json()
            email = str(user_data.get("email") or "").strip()
            if not email:
                email_resp = client.get(f"{base}/user/emails")
                if email_resp.status_code == 200 and isinstance(email_resp.json(), list):
                    primary = next((e for e in email_resp.json() if e.get("primary")), None)
                    if primary and primary.get("email"):
                        email = str(primary["email"])
    except GitHubServiceError:
        raise
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Unable to reach GitHub API: {exc}", status_code=502) from exc

    login = str(user_data.get("login") or "").strip()
    if not login:
        raise GitHubServiceError("GitHub API did not return a valid username.", status_code=502)
    return {
        "login": login,
        "name": str(user_data.get("name") or login).strip(),
        "email": email or f"{login.lower()}@users.noreply.github.com",
        "avatar_url": str(user_data.get("avatar_url") or "").strip(),
    }


def _parse_remote_repos(raw_items: list[dict]) -> list[GitHubRemoteRepo]:
    repos: list[GitHubRemoteRepo] = []
    for item in raw_items:
        full_name = str(item.get("full_name") or "").strip()
        if not full_name:
            continue
        owner_login = str((item.get("owner") or {}).get("login") or full_name.split("/", 1)[0])
        repos.append(
            GitHubRemoteRepo(
                full_name=full_name,
                name=str(item.get("name") or full_name.split("/")[-1]),
                owner=owner_login,
                description=str(item.get("description") or "").strip(),
                html_url=str(item.get("html_url") or f"https://github.com/{full_name}"),
                default_branch=str(item.get("default_branch") or "main"),
                language=str(item["language"]) if item.get("language") else None,
                is_private=bool(item.get("private", False)),
                stargazers_count=int(item.get("stargazers_count") or 0),
                updated_at=str(item.get("updated_at") or ""),
            )
        )
    return repos


def list_github_user_repositories(token: str, per_page: int = 100) -> list[GitHubRemoteRepo]:
    """Fetch all repositories accessible to the connected GitHub user (public + private)."""
    cache_key = f"gh:user_repos:{token_fingerprint(token)}:{min(per_page, 100)}"
    if is_cache_enabled():
        cached = github_cache.get(cache_key)
        if cached is not None:
            return cached

    settings = get_settings()
    base = settings.GITHUB_API_BASE_URL.rstrip("/")
    try:
        with httpx.Client(timeout=20.0, headers=_github_headers(token)) as client:
            resp = client.get(
                f"{base}/user/repos",
                params={
                    "affiliation": "owner,collaborator,organization_member",
                    "sort": "updated",
                    "direction": "desc",
                    "per_page": min(per_page, 100),
                },
            )
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Unable to reach GitHub API: {exc}", status_code=502) from exc

    if resp.status_code == 401:
        raise GitHubServiceError("Your GitHub connection expired. Please reconnect GitHub.", status_code=401)
    if resp.status_code >= 400:
        raise GitHubServiceError(f"GitHub API returned HTTP {resp.status_code} while listing repositories.", status_code=502)
    repos = _parse_remote_repos(resp.json() if isinstance(resp.json(), list) else [])
    if is_cache_enabled():
        github_cache.set(cache_key, repos, GITHUB_REPOS_TTL_SECONDS)
    return repos


def list_public_profile_repositories(username: str, token: str | None = None, per_page: int = 100) -> list[GitHubRemoteRepo]:
    """List public repositories for any GitHub username or profile URL."""
    cleaned = username.strip().rstrip("/")
    cleaned = re.sub(r"^https?://github\.com/", "", cleaned)
    cleaned = cleaned.lstrip("@").split("/")[0].strip()
    if not cleaned or not re.match(r"^[A-Za-z0-9-]+$", cleaned):
        raise GitHubServiceError("Enter a valid GitHub username (e.g. Spidey173 or https://github.com/Spidey173).", status_code=400)

    cache_key = f"gh:profile_repos:{cleaned.lower()}:{min(per_page, 100)}"
    if is_cache_enabled():
        cached = github_cache.get(cache_key)
        if cached is not None:
            return cached

    settings = get_settings()
    base = settings.GITHUB_API_BASE_URL.rstrip("/")
    try:
        with httpx.Client(timeout=20.0, headers=_github_headers(token)) as client:
            resp = client.get(
                f"{base}/users/{cleaned}/repos",
                params={"sort": "updated", "direction": "desc", "per_page": min(per_page, 100)},
            )
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Unable to reach GitHub API: {exc}", status_code=502) from exc

    if resp.status_code == 404:
        raise GitHubServiceError(f"GitHub profile '{cleaned}' not found.", status_code=404)
    if resp.status_code == 403:
        raise GitHubServiceError(
            "GitHub API rate limit reached for unauthenticated profile lookup. Connect your GitHub account for 5,000 req/hr.",
            status_code=502,
        )
    if resp.status_code >= 400:
        raise GitHubServiceError(f"GitHub API returned HTTP {resp.status_code} for profile '{cleaned}'.", status_code=502)
    repos = _parse_remote_repos(resp.json() if isinstance(resp.json(), list) else [])
    if is_cache_enabled():
        github_cache.set(cache_key, repos, GITHUB_REPOS_TTL_SECONDS)
    return repos


def fetch_repository(owner: str, repo: str, token: str | None = None) -> GitHubRepoInfo:
    """Fetch repository metadata from GitHub REST API, falling back to public check on 403 rate limit."""
    settings = get_settings()
    effective_token = (token or settings.GITHUB_TOKEN or "").strip()
    cache_key = f"gh:repo_meta:{owner.lower()}/{repo.lower()}:{token_fingerprint(effective_token)}"
    if is_cache_enabled():
        cached = github_cache.get(cache_key)
        if cached is not None:
            return cached

    url = f"{settings.GITHUB_API_BASE_URL.rstrip('/')}/repos/{owner}/{repo}"
    try:
        with httpx.Client(timeout=15.0, headers=_github_headers(token)) as client:
            resp = client.get(url)
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Unable to reach GitHub API: {exc}", status_code=502) from exc

    if resp.status_code == 403:
        public_url = f"https://github.com/{owner}/{repo}"
        try:
            with httpx.Client(
                timeout=15.0, follow_redirects=True, headers={"User-Agent": "Nichirin-AI"}
            ) as client:
                head_resp = client.head(public_url)
            if head_resp.status_code == 200:
                info = GitHubRepoInfo(
                    full_name=f"{owner}/{repo}",
                    html_url=public_url,
                    default_branch="main",
                    is_private=False,
                )
                if is_cache_enabled():
                    github_cache.set(cache_key, info, GITHUB_REPO_META_TTL_SECONDS)
                return info
        except httpx.HTTPError:
            pass
        raise GitHubServiceError(
            "GitHub API rate limit reached (HTTP 403). Add GITHUB_TOKEN in infrastructure/.env or try again shortly.",
            status_code=502,
        )

    if resp.status_code == 404:
        raise GitHubServiceError(
            f"Repository '{owner}/{repo}' not found (or private without GITHUB_TOKEN).",
            status_code=404,
        )
    if resp.status_code >= 400:
        raise GitHubServiceError(
            f"GitHub API returned HTTP {resp.status_code} while fetching repository.",
            status_code=502,
        )

    data = resp.json()
    info = GitHubRepoInfo(
        full_name=data["full_name"],
        html_url=data["html_url"],
        default_branch=data.get("default_branch", "main"),
        is_private=bool(data.get("private", False)),
    )
    if is_cache_enabled():
        github_cache.set(cache_key, info, GITHUB_REPO_META_TTL_SECONDS)
    return info
