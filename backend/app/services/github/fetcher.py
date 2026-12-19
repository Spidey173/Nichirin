"""GitHub PR file fetcher and repository zipball/tree archive extractor."""

from __future__ import annotations

import base64
import io
import zipfile

import httpx

from app.config import get_settings
from app.services.github.models import (
    _DEPENDENCY_FILENAMES,
    _IGNORED_PREFIXES,
    _MAX_BYTES_PER_FILE,
    _MAX_FILES_PER_SCAN,
    GitHubPRData,
    GitHubPRFile,
    GitHubServiceError,
    _github_headers,
    _python_file_priority,
)


def fetch_pull_request_with_files(owner: str, repo: str, pr_number: int, token: str | None = None) -> GitHubPRData:
    """Fetch PR metadata and changed Python files at head_sha from GitHub REST API."""
    settings = get_settings()
    base = settings.GITHUB_API_BASE_URL.rstrip("/")

    try:
        with httpx.Client(timeout=20.0, headers=_github_headers(token)) as client:
            pr_resp = client.get(f"{base}/repos/{owner}/{repo}/pulls/{pr_number}")
            if pr_resp.status_code == 403:
                raise GitHubServiceError(
                    "GitHub API rate limit reached (HTTP 403). Add GITHUB_TOKEN in infrastructure/.env for 5,000 req/hr.",
                    status_code=502,
                )
            if pr_resp.status_code == 404:
                raise GitHubServiceError(
                    f"Pull request {owner}/{repo}#{pr_number} not found.", status_code=404
                )
            if pr_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub API returned HTTP {pr_resp.status_code} for PR metadata.",
                    status_code=502,
                )

            pr_json = pr_resp.json()
            base_repo = pr_json.get("base", {}).get("repo", {})
            head_sha = pr_json.get("head", {}).get("sha", "")

            raw_items: list[dict] = []
            page = 1
            while len(raw_items) < _MAX_FILES_PER_SCAN:
                files_resp = client.get(
                    f"{base}/repos/{owner}/{repo}/pulls/{pr_number}/files",
                    params={"per_page": 100, "page": page},
                )
                if files_resp.status_code >= 400:
                    raise GitHubServiceError(
                        f"GitHub API returned HTTP {files_resp.status_code} for PR files.",
                        status_code=502,
                    )
                batch = files_resp.json()
                if not isinstance(batch, list) or not batch:
                    break
                raw_items.extend(batch)
                if len(batch) < 100:
                    break
                page += 1

            changed_paths = [str(item.get("filename", "")) for item in raw_items if item.get("filename")]
            py_items = [
                item
                for item in raw_items
                if str(item.get("filename", "")).endswith(".py")
                and str(item.get("status", "")) != "removed"
            ]
            py_items.sort(key=lambda item: _python_file_priority(str(item.get("filename", ""))))

            python_files: list[GitHubPRFile] = []
            for item in py_items[:_MAX_FILES_PER_SCAN]:
                filename = str(item.get("filename", ""))
                content = _fetch_file_content(client, base, owner, repo, filename, head_sha)
                if content is not None:
                    python_files.append(GitHubPRFile(filename=filename, content=content))
    except GitHubServiceError:
        raise
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"GitHub API network error: {exc}", status_code=502) from exc

    return GitHubPRData(
        repo_full_name=base_repo.get("full_name", f"{owner}/{repo}"),
        repo_html_url=base_repo.get("html_url", f"https://github.com/{owner}/{repo}"),
        repo_default_branch=base_repo.get("default_branch", "main"),
        repo_is_private=bool(base_repo.get("private", False)),
        pr_number=pr_number,
        title=str(pr_json.get("title", f"PR #{pr_number}")),
        author=str((pr_json.get("user") or {}).get("login", "unknown")),
        state=str(pr_json.get("state", "open")),
        head_sha=head_sha,
        html_url=str(pr_json.get("html_url", f"https://github.com/{owner}/{repo}/pull/{pr_number}")),
        python_files=python_files,
        repo_file_paths=changed_paths[:1000],
    )


def _fetch_file_content(
    client: httpx.Client,
    base_url: str,
    owner: str,
    repo: str,
    filename: str,
    ref: str,
) -> str | None:
    """Fetch a single file's UTF-8 content at a pinned commit SHA."""
    resp = client.get(
        f"{base_url}/repos/{owner}/{repo}/contents/{filename}",
        params={"ref": ref} if ref else None,
    )
    if resp.status_code != 200:
        return None
    payload = resp.json()
    if payload.get("encoding") == "base64" and isinstance(payload.get("content"), str):
        raw_bytes = base64.b64decode(payload["content"])
        if len(raw_bytes) > _MAX_BYTES_PER_FILE:
            return None
        return raw_bytes.decode("utf-8", errors="replace")
    return None


def _parse_repo_zipball(
    zip_bytes: bytes,
    owner: str,
    repo: str,
    *,
    default_branch: str | None = None,
    is_private: bool = False,
    head_sha: str = "archive-head",
    repo_full_name: str | None = None,
    repo_html_url: str | None = None,
) -> GitHubPRData:
    """Extract all Python files (up to _MAX_FILES_PER_SCAN), README, and manifests from a repository zipball."""
    py_candidates: list[tuple[tuple[int, str], str, zipfile.ZipInfo]] = []
    readme_content: str | None = None
    dependency_files: dict[str, str] = {}
    repo_file_paths: list[str] = []
    resolved_branch = default_branch or "main"
    resolved_sha = head_sha

    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            for info in zf.infolist():
                if info.is_dir():
                    continue
                parts = info.filename.split("/", 1)
                if len(parts) < 2:
                    continue
                root_dir, rel_path = parts[0], parts[1]
                if default_branch is None and root_dir.endswith("-master"):
                    resolved_branch = "master"
                if resolved_sha == "archive-head":
                    tail = root_dir.rsplit("-", 1)[-1]
                    if len(tail) >= 7 and all(c in "0123456789abcdef" for c in tail.lower()):
                        resolved_sha = tail

                if any(rel_path.startswith(prefix) or f"/{prefix}" in rel_path for prefix in _IGNORED_PREFIXES):
                    continue

                if len(repo_file_paths) < 1000:
                    repo_file_paths.append(rel_path)

                if info.file_size > _MAX_BYTES_PER_FILE:
                    continue

                low_rel = rel_path.lower()
                base_name = low_rel.rsplit("/", 1)[-1]

                if low_rel in {"readme.md", "readme.txt", "readme.rst"} and readme_content is None:
                    readme_content = zf.read(info).decode("utf-8", errors="replace")[:8000]
                    continue

                if base_name in _DEPENDENCY_FILENAMES and len(dependency_files) < 8:
                    dependency_files[rel_path] = zf.read(info).decode("utf-8", errors="replace")[:4000]

                if rel_path.endswith(".py"):
                    py_candidates.append((_python_file_priority(rel_path), rel_path, info))

            py_candidates.sort(key=lambda entry: entry[0])
            python_files: list[GitHubPRFile] = []
            for _, rel_path, info in py_candidates[:_MAX_FILES_PER_SCAN]:
                content = zf.read(info).decode("utf-8", errors="replace")
                python_files.append(GitHubPRFile(filename=rel_path, content=content))
    except zipfile.BadZipFile as exc:
        raise GitHubServiceError("Downloaded repository archive was invalid.", status_code=502) from exc

    full_name = repo_full_name or f"{owner}/{repo}"
    html_url = repo_html_url or f"https://github.com/{owner}/{repo}"
    return GitHubPRData(
        repo_full_name=full_name,
        repo_html_url=html_url,
        repo_default_branch=resolved_branch,
        repo_is_private=is_private,
        pr_number=0,
        title=f"Repository Scan ({resolved_branch} branch)",
        author=owner,
        state="branch",
        head_sha=resolved_sha,
        html_url=html_url,
        python_files=python_files,
        readme_content=readme_content,
        dependency_files=dependency_files,
        repo_file_paths=repo_file_paths,
    )


def _fetch_repo_via_archive(owner: str, repo: str) -> GitHubPRData:
    """Download public repo zipball in 1 HTTP request (0 GitHub REST API rate-limit quota) and extract all Python files."""
    archive_url = f"https://github.com/{owner}/{repo}/archive/HEAD.zip"
    try:
        with httpx.Client(
            timeout=45.0, follow_redirects=True, headers={"User-Agent": "Nichirin-AI"}
        ) as client:
            resp = client.get(archive_url)
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Unable to download repository archive: {exc}", status_code=502) from exc

    if resp.status_code == 404:
        raise GitHubServiceError(
            f"Repository '{owner}/{repo}' not found (or private without GITHUB_TOKEN).",
            status_code=404,
        )
    if resp.status_code >= 400:
        raise GitHubServiceError(
            f"GitHub returned HTTP {resp.status_code} while downloading repository archive.",
            status_code=502,
        )

    return _parse_repo_zipball(resp.content, owner, repo)


def fetch_repository_with_files(owner: str, repo: str, token: str | None = None) -> GitHubPRData:
    """Fetch all repository Python files, README, and dependency manifests using a 1-request zipball when available."""
    settings = get_settings()
    effective_token = (token or settings.GITHUB_TOKEN or "").strip()
    if not effective_token:
        return _fetch_repo_via_archive(owner, repo)

    base = settings.GITHUB_API_BASE_URL.rstrip("/")
    try:
        with httpx.Client(timeout=45.0, follow_redirects=True, headers=_github_headers(effective_token)) as client:
            repo_resp = client.get(f"{base}/repos/{owner}/{repo}")
            if repo_resp.status_code == 403:
                return _fetch_repo_via_archive(owner, repo)
            if repo_resp.status_code == 404:
                raise GitHubServiceError(
                    f"Repository '{owner}/{repo}' not found (or private without GITHUB_TOKEN).",
                    status_code=404,
                )
            if repo_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub API returned HTTP {repo_resp.status_code} while fetching repository.",
                    status_code=502,
                )

            repo_json = repo_resp.json()
            default_branch = str(repo_json.get("default_branch", "main"))
            full_name = str(repo_json.get("full_name", f"{owner}/{repo}"))
            html_url = str(repo_json.get("html_url", f"https://github.com/{owner}/{repo}"))
            is_private = bool(repo_json.get("private", False))

            # Fast path: fetch all files (public or private) in 1 HTTP request via GitHub zipball API
            zip_resp = client.get(f"{base}/repos/{owner}/{repo}/zipball/{default_branch}")
            if zip_resp.status_code == 200 and zip_resp.content:
                try:
                    return _parse_repo_zipball(
                        zip_resp.content,
                        owner,
                        repo,
                        default_branch=default_branch,
                        is_private=is_private,
                        repo_full_name=full_name,
                        repo_html_url=html_url,
                    )
                except GitHubServiceError:
                    pass

            # Fallback: recursive git tree + contents API
            tree_resp = client.get(
                f"{base}/repos/{owner}/{repo}/git/trees/{default_branch}",
                params={"recursive": "1"},
            )
            if tree_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub API returned HTTP {tree_resp.status_code} while listing repository files.",
                    status_code=502,
                )

            tree_json = tree_resp.json()
            tree_sha = str(tree_json.get("sha", ""))
            all_blob_paths = [
                str(entry["path"])
                for entry in tree_json.get("tree", [])
                if entry.get("type") == "blob"
                and not any(
                    str(entry.get("path", "")).startswith(prefix)
                    or f"/{prefix}" in str(entry.get("path", ""))
                    for prefix in _IGNORED_PREFIXES
                )
            ]

            py_paths = sorted(
                (p for p in all_blob_paths if p.endswith(".py")),
                key=_python_file_priority,
            )

            python_files: list[GitHubPRFile] = []
            for path in py_paths[:_MAX_FILES_PER_SCAN]:
                content = _fetch_file_content(client, base, owner, repo, path, default_branch)
                if content is not None:
                    python_files.append(GitHubPRFile(filename=path, content=content))

            readme_content: str | None = None
            readme_paths = [
                p for p in all_blob_paths if p.lower() in {"readme.md", "readme.txt", "readme.rst"}
            ]
            if readme_paths:
                raw_readme = _fetch_file_content(client, base, owner, repo, readme_paths[0], default_branch)
                if raw_readme:
                    readme_content = raw_readme[:8000]

            dependency_files: dict[str, str] = {}
            dep_paths = [
                p for p in all_blob_paths if p.lower().rsplit("/", 1)[-1] in _DEPENDENCY_FILENAMES
            ]
            for dep_path in dep_paths[:8]:
                dep_content = _fetch_file_content(client, base, owner, repo, dep_path, default_branch)
                if dep_content:
                    dependency_files[dep_path] = dep_content[:4000]
    except GitHubServiceError:
        raise
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"GitHub API network error: {exc}", status_code=502) from exc

    return GitHubPRData(
        repo_full_name=full_name,
        repo_html_url=html_url,
        repo_default_branch=default_branch,
        repo_is_private=is_private,
        pr_number=0,
        title=f"Repository Scan ({default_branch} branch)",
        author=owner,
        state="branch",
        head_sha=tree_sha,
        html_url=html_url,
        python_files=python_files,
        readme_content=readme_content,
        dependency_files=dependency_files,
        repo_file_paths=all_blob_paths[:1000],
    )
