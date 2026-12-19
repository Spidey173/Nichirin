"""GitHub PR comment publishing, single-file commits, and atomic multi-file batch commits."""

from __future__ import annotations

import base64
import re

import httpx

from app.config import get_settings
from app.services.github.models import GitHubServiceError, _github_headers


def post_pr_comment(owner: str, repo: str, pr_number: int, body: str, token: str | None = None) -> str:
    """Publish a review summary comment to a GitHub pull request (uses user's GitHub token or GITHUB_TOKEN)."""
    settings = get_settings()
    effective_token = (token or settings.GITHUB_TOKEN or "").strip()
    if not effective_token:
        raise GitHubServiceError(
            "Connect your GitHub account (or set GITHUB_TOKEN) to publish PR comments.",
            status_code=400,
        )

    url = f"{settings.GITHUB_API_BASE_URL.rstrip('/')}/repos/{owner}/{repo}/issues/{pr_number}/comments"
    try:
        with httpx.Client(timeout=15.0, headers=_github_headers(effective_token)) as client:
            resp = client.post(url, json={"body": body})
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Failed to post GitHub comment: {exc}", status_code=502) from exc

    if resp.status_code >= 400:
        raise GitHubServiceError(
            f"GitHub rejected comment publication with HTTP {resp.status_code}.",
            status_code=502,
        )

    return str(resp.json().get("html_url", f"https://github.com/{owner}/{repo}/pull/{pr_number}"))


def commit_file_fix(
    owner: str,
    repo: str,
    branch: str,
    file_path: str,
    line_number: int,
    vulnerable_line: str,
    replacement_lines: list[str],
    commit_message: str,
    token: str | None = None,
) -> tuple[str, str]:
    """Patch a vulnerable line in a file and commit directly to the target GitHub branch."""
    settings = get_settings()
    effective_token = (token or settings.GITHUB_TOKEN or "").strip()
    if not effective_token:
        raise GitHubServiceError(
            "Connect your GitHub account (or set GITHUB_TOKEN) to commit fixes to GitHub.",
            status_code=400,
        )

    base = settings.GITHUB_API_BASE_URL.rstrip("/")
    contents_url = f"{base}/repos/{owner}/{repo}/contents/{file_path.lstrip('/')}"

    try:
        with httpx.Client(timeout=20.0, headers=_github_headers(effective_token)) as client:
            get_resp = client.get(contents_url, params={"ref": branch})
            if get_resp.status_code == 401:
                raise GitHubServiceError(
                    "Your GitHub token expired or is invalid. Please reconnect GitHub.",
                    status_code=401,
                )
            if get_resp.status_code == 403:
                raise GitHubServiceError(
                    "GitHub denied read access to this file. Ensure your token has 'repo' scope.",
                    status_code=403,
                )
            if get_resp.status_code == 404:
                raise GitHubServiceError(
                    f"File '{file_path}' was not found on branch '{branch}'.",
                    status_code=404,
                )
            if get_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {get_resp.status_code} while reading '{file_path}'.",
                    status_code=502,
                )

            payload = get_resp.json()
            file_sha = str(payload.get("sha") or "")
            raw_b64 = str(payload.get("content") or "")
            if not file_sha or not raw_b64:
                raise GitHubServiceError(
                    f"GitHub did not return file content for '{file_path}'.",
                    status_code=502,
                )

            original_text = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
            newline = "\r\n" if "\r\n" in original_text else "\n"
            has_trailing_newline = original_text.endswith(("\n", "\r\n"))
            lines = original_text.splitlines()

            needle = vulnerable_line.strip()
            target_idx: int | None = None

            if 1 <= line_number <= len(lines):
                candidate = lines[line_number - 1]
                if not needle or needle in candidate:
                    target_idx = line_number - 1

            if target_idx is None and needle:
                start = max(0, line_number - 12)
                end = min(len(lines), line_number + 12)
                for idx in range(start, end):
                    if needle in lines[idx]:
                        target_idx = idx
                        break

            if target_idx is None and needle:
                for idx, line in enumerate(lines):
                    if line.strip() == needle:
                        target_idx = idx
                        break

            if target_idx is None:
                raise GitHubServiceError(
                    f"Could not find the vulnerable line in '{file_path}' on '{branch}'. It may already be fixed.",
                    status_code=409,
                )

            leading_ws_match = re.match(r"^(\s*)", lines[target_idx])
            leading_ws = leading_ws_match.group(1) if leading_ws_match else ""
            formatted_replacement = [f"{leading_ws}{rep}" for rep in replacement_lines]

            updated_lines = lines[:target_idx] + formatted_replacement + lines[target_idx + 1 :]
            updated_text = newline.join(updated_lines) + (newline if has_trailing_newline else "")
            encoded_content = base64.b64encode(updated_text.encode("utf-8")).decode("ascii")

            put_resp = client.put(
                contents_url,
                json={
                    "message": commit_message,
                    "content": encoded_content,
                    "sha": file_sha,
                    "branch": branch,
                },
            )
            if put_resp.status_code == 401:
                raise GitHubServiceError(
                    "GitHub authentication failed while committing. Please reconnect GitHub.",
                    status_code=401,
                )
            if put_resp.status_code == 403:
                raise GitHubServiceError(
                    f"Write access denied for '{owner}/{repo}' ({branch}). Make sure you have push access and 'repo' scope.",
                    status_code=403,
                )
            if put_resp.status_code == 409:
                raise GitHubServiceError(
                    f"Branch '{branch}' changed while committing. Please retry.",
                    status_code=409,
                )
            if put_resp.status_code == 422:
                detail = str(put_resp.json().get("message") or "GitHub rejected the commit.")
                raise GitHubServiceError(f"GitHub rejected the commit: {detail}", status_code=422)
            if put_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {put_resp.status_code} while committing fix.",
                    status_code=502,
                )

            commit_data = put_resp.json().get("commit") or {}
            commit_url = str(
                commit_data.get("html_url")
                or f"https://github.com/{owner}/{repo}/commits/{branch}"
            )
            short_sha = str(commit_data.get("sha") or "")[:7]
            return commit_url, short_sha
    except GitHubServiceError:
        raise
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Failed to commit fix to GitHub: {exc}", status_code=502) from exc


def commit_batch_file_fixes(
    owner: str,
    repo: str,
    branch: str,
    file_patches: dict[str, list[tuple[int, str, list[str]]]],
    commit_message: str,
    token: str | None = None,
) -> tuple[str, str, int, int]:
    """Apply patches across one or many files and push them as a single atomic GitHub commit."""
    settings = get_settings()
    effective_token = (token or settings.GITHUB_TOKEN or "").strip()
    if not effective_token:
        raise GitHubServiceError(
            "Connect your GitHub account (or set GITHUB_TOKEN) to commit fixes to GitHub.",
            status_code=400,
        )

    base = settings.GITHUB_API_BASE_URL.rstrip("/")

    try:
        with httpx.Client(timeout=30.0, headers=_github_headers(effective_token)) as client:
            ref_resp = client.get(f"{base}/repos/{owner}/{repo}/git/ref/heads/{branch}")
            if ref_resp.status_code == 401:
                raise GitHubServiceError(
                    "Your GitHub token expired or is invalid. Please reconnect GitHub.",
                    status_code=401,
                )
            if ref_resp.status_code == 403:
                raise GitHubServiceError(
                    f"Write access denied for '{owner}/{repo}' ({branch}). Ensure your token has 'repo' scope.",
                    status_code=403,
                )
            if ref_resp.status_code == 404:
                raise GitHubServiceError(
                    f"Branch '{branch}' was not found in '{owner}/{repo}'.",
                    status_code=404,
                )
            if ref_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {ref_resp.status_code} while reading branch '{branch}'.",
                    status_code=502,
                )

            head_commit_sha = str((ref_resp.json().get("object") or {}).get("sha") or "")
            if not head_commit_sha:
                raise GitHubServiceError(
                    f"Could not resolve HEAD commit SHA for branch '{branch}'.",
                    status_code=502,
                )

            commit_resp = client.get(f"{base}/repos/{owner}/{repo}/git/commits/{head_commit_sha}")
            if commit_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {commit_resp.status_code} while reading HEAD commit.",
                    status_code=502,
                )
            base_tree_sha = str((commit_resp.json().get("tree") or {}).get("sha") or "")
            if not base_tree_sha:
                raise GitHubServiceError("Could not resolve base git tree SHA.", status_code=502)

            tree_entries: list[dict[str, str]] = []
            total_applied = 0

            for file_path, patches in file_patches.items():
                clean_path = file_path.lstrip("/")
                file_resp = client.get(
                    f"{base}/repos/{owner}/{repo}/contents/{clean_path}",
                    params={"ref": branch},
                )
                if file_resp.status_code != 200:
                    continue
                payload = file_resp.json()
                raw_b64 = str(payload.get("content") or "")
                if not raw_b64:
                    continue

                original_text = base64.b64decode(raw_b64).decode("utf-8", errors="replace")
                newline = "\r\n" if "\r\n" in original_text else "\n"
                has_trailing_newline = original_text.endswith(("\n", "\r\n"))
                lines = original_text.splitlines()

                resolved_by_idx: dict[int, list[str]] = {}
                for line_number, vulnerable_line, replacement_lines in patches:
                    needle = vulnerable_line.strip()
                    target_idx: int | None = None

                    if 1 <= line_number <= len(lines):
                        candidate = lines[line_number - 1]
                        if not needle or needle in candidate:
                            target_idx = line_number - 1

                    if target_idx is None and needle:
                        start = max(0, line_number - 12)
                        end = min(len(lines), line_number + 12)
                        for idx in range(start, end):
                            if idx not in resolved_by_idx and needle in lines[idx]:
                                target_idx = idx
                                break

                    if target_idx is None and needle:
                        for idx, line in enumerate(lines):
                            if idx not in resolved_by_idx and line.strip() == needle:
                                target_idx = idx
                                break

                    if target_idx is not None and target_idx not in resolved_by_idx:
                        resolved_by_idx[target_idx] = replacement_lines

                if not resolved_by_idx:
                    continue

                updated_lines = list(lines)
                for idx in sorted(resolved_by_idx.keys(), reverse=True):
                    ws_match = re.match(r"^(\s*)", updated_lines[idx])
                    leading_ws = ws_match.group(1) if ws_match else ""
                    formatted = [f"{leading_ws}{rep}" for rep in resolved_by_idx[idx]]
                    updated_lines[idx : idx + 1] = formatted
                    total_applied += 1

                updated_text = newline.join(updated_lines) + (newline if has_trailing_newline else "")
                blob_resp = client.post(
                    f"{base}/repos/{owner}/{repo}/git/blobs",
                    json={"content": updated_text, "encoding": "utf-8"},
                )
                if blob_resp.status_code >= 400:
                    raise GitHubServiceError(
                        f"GitHub returned HTTP {blob_resp.status_code} while creating blob for '{clean_path}'.",
                        status_code=502,
                    )
                blob_sha = str(blob_resp.json().get("sha") or "")
                if blob_sha:
                    tree_entries.append(
                        {
                            "path": clean_path,
                            "mode": "100644",
                            "type": "blob",
                            "sha": blob_sha,
                        }
                    )

            if not tree_entries:
                raise GitHubServiceError(
                    f"No matching unpatched lines were found on branch '{branch}'. They may already be fixed.",
                    status_code=409,
                )

            tree_resp = client.post(
                f"{base}/repos/{owner}/{repo}/git/trees",
                json={"base_tree": base_tree_sha, "tree": tree_entries},
            )
            if tree_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {tree_resp.status_code} while creating git tree.",
                    status_code=502,
                )
            new_tree_sha = str(tree_resp.json().get("sha") or "")

            new_commit_resp = client.post(
                f"{base}/repos/{owner}/{repo}/git/commits",
                json={
                    "message": commit_message,
                    "tree": new_tree_sha,
                    "parents": [head_commit_sha],
                },
            )
            if new_commit_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {new_commit_resp.status_code} while creating batch commit.",
                    status_code=502,
                )
            new_commit_data = new_commit_resp.json()
            new_commit_sha = str(new_commit_data.get("sha") or "")

            update_ref_resp = client.patch(
                f"{base}/repos/{owner}/{repo}/git/refs/heads/{branch}",
                json={"sha": new_commit_sha, "force": False},
            )
            if update_ref_resp.status_code == 403:
                raise GitHubServiceError(
                    f"Write access denied for '{owner}/{repo}' ({branch}). Make sure you have push access and 'repo' scope.",
                    status_code=403,
                )
            if update_ref_resp.status_code in (409, 422):
                detail = str(update_ref_resp.json().get("message") or "Branch updated concurrently.")
                raise GitHubServiceError(f"Could not update branch '{branch}': {detail}", status_code=409)
            if update_ref_resp.status_code >= 400:
                raise GitHubServiceError(
                    f"GitHub returned HTTP {update_ref_resp.status_code} while updating branch '{branch}'.",
                    status_code=502,
                )

            commit_url = f"https://github.com/{owner}/{repo}/commit/{new_commit_sha}"
            return commit_url, new_commit_sha[:7], total_applied, len(tree_entries)
    except GitHubServiceError:
        raise
    except httpx.HTTPError as exc:
        raise GitHubServiceError(f"Failed to commit batch fixes to GitHub: {exc}", status_code=502) from exc
