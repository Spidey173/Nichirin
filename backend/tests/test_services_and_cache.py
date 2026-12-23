"""Unit tests for caching, GitHub services, commit patching, rate limiting, and pipeline formatting."""

from __future__ import annotations

import base64
import time
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from app.cache import TTLCache, invalidate_user_overview, overview_cache, token_fingerprint
from app.routes.pull_requests import (
    _build_batch_commit_title,
    _build_commit_title,
    _build_fix_lines,
    _extract_vulnerable_line,
)
from app.security import decode_access_token, enforce_auth_rate_limit
from app.services.bandit_service import BanditFinding
from app.services.github.models import _python_file_priority
from app.services.github_service import (
    GitHubServiceError,
    commit_batch_file_fixes,
    commit_file_fix,
    list_public_profile_repositories,
    parse_pr_url,
    parse_repo_identifier,
)
from app.services.review_pipeline import compute_risk_score, format_github_review_comment
from fastapi import HTTPException

# ---------------------------------------------------------------------------
# TTL / LRU Cache Tests
# ---------------------------------------------------------------------------


def test_ttl_cache_lru_eviction_order() -> None:
    cache = TTLCache(max_entries=2)
    cache.set("k1", "v1", 60)
    cache.set("k2", "v2", 60)
    assert cache.get("k1") == "v1"  # promotes k1 to most-recently used
    cache.set("k3", "v3", 60)  # evicts k2
    assert cache.get("k2") is None
    assert cache.get("k1") == "v1"
    assert cache.get("k3") == "v3"


def test_ttl_cache_expiry_and_prefix_invalidation() -> None:
    cache = TTLCache(max_entries=10)
    cache.set("ephemeral", 123, 0.03)
    cache.set("user:1:a", "x", 60)
    cache.set("user:1:b", "y", 60)
    cache.set("user:2:a", "z", 60)

    time.sleep(0.05)
    assert cache.get("ephemeral") is None

    cache.delete_prefix("user:1:")
    assert cache.get("user:1:a") is None
    assert cache.get("user:1:b") is None
    assert cache.get("user:2:a") == "z"


def test_token_fingerprint_and_overview_invalidation() -> None:
    assert token_fingerprint(None) == "anon"
    assert token_fingerprint("   ") == "anon"
    fp = token_fingerprint("ghp_super_secret_token")
    assert len(fp) == 16
    assert "ghp_" not in fp
    assert fp == token_fingerprint("ghp_super_secret_token")

    overview_cache.set("overview:99", {"total_repositories": 3}, 60)
    assert overview_cache.get("overview:99") == {"total_repositories": 3}
    invalidate_user_overview(99)
    assert overview_cache.get("overview:99") is None


# ---------------------------------------------------------------------------
# Security & Rate-Limiting Tests
# ---------------------------------------------------------------------------


def test_decode_access_token_rejects_tampered_jwt() -> None:
    with pytest.raises(HTTPException) as exc_info:
        decode_access_token("not.a.valid.jwt")
    assert exc_info.value.status_code == 401


def test_auth_rate_limit_blocks_after_threshold() -> None:
    fake_request = SimpleNamespace(
        headers={"x-forwarded-for": "198.51.100.77"},
        client=SimpleNamespace(host="127.0.0.1"),
        url=SimpleNamespace(path="/unit-test-rate-limit"),
    )
    with patch("app.security.get_settings") as mock_settings:
        mock_settings.return_value = SimpleNamespace(
            APP_ENV="development",
            AUTH_RATE_LIMIT_MAX_ATTEMPTS=2,
            AUTH_RATE_LIMIT_WINDOW_SECONDS=60,
        )
        enforce_auth_rate_limit(fake_request)
        enforce_auth_rate_limit(fake_request)
        with pytest.raises(HTTPException) as exc_info:
            enforce_auth_rate_limit(fake_request)
        assert exc_info.value.status_code == 429


# ---------------------------------------------------------------------------
# GitHub Parsing, File Priority & Publishing Tests
# ---------------------------------------------------------------------------


def test_parse_repo_and_pr_url_variants() -> None:
    assert parse_repo_identifier("octocat/hello-world/") == ("octocat", "hello-world")
    assert parse_repo_identifier("octocat/hello-world.git") == ("octocat", "hello-world")
    assert parse_pr_url("octocat/hello-world/pull/19/files") == ("octocat", "hello-world", 19)

    with pytest.raises(GitHubServiceError):
        parse_repo_identifier("invalid-no-slash")


def test_python_file_priority_orders_core_before_tests_and_migrations() -> None:
    paths = [
        "migrations/versions/0001_init.py",
        "app/__init__.py",
        "tests/test_auth.py",
        "app/utils.py",
        "app/security.py",
    ]
    ranked = sorted(paths, key=_python_file_priority)
    assert ranked[0] == "app/security.py"
    assert ranked[-1] == "migrations/versions/0001_init.py"


def test_list_public_profile_repositories_validates_username() -> None:
    with pytest.raises(GitHubServiceError) as exc_info:
        list_public_profile_repositories("   ")
    assert exc_info.value.status_code == 400


def test_commit_file_fix_preserves_indentation_and_pushes_update() -> None:
    original = "def auth(user):\n    assert user is not None\n    return user\n"
    encoded = base64.b64encode(original.encode("utf-8")).decode("ascii")

    get_resp = MagicMock(status_code=200)
    get_resp.json.return_value = {"sha": "abc123", "content": encoded}

    put_resp = MagicMock(status_code=200)
    put_resp.json.return_value = {
        "commit": {"sha": "deadbeef1234567", "html_url": "/acme/repo/commit/deadbeef"}
    }

    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.return_value = get_resp
    mock_client.put.return_value = put_resp

    with patch("app.services.github.publisher.httpx.Client", return_value=mock_client):
        url, short_sha = commit_file_fix(
            owner="acme",
            repo="repo",
            branch="main",
            file_path="app/auth.py",
            line_number=2,
            vulnerable_line="assert user is not None",
            replacement_lines=["if user is None:", "    raise HTTPException(status_code=401)"],
            commit_message="fix(security): replace assert in auth.py (B101)",
            token="ghp_testtoken",
        )

    assert url.endswith("/acme/repo/commit/deadbeef")
    assert short_sha == "deadbee"
    sent_b64 = mock_client.put.call_args.kwargs["json"]["content"]
    patched = base64.b64decode(sent_b64).decode("utf-8")
    assert "    if user is None:\n        raise HTTPException(status_code=401)\n" in patched


def test_commit_batch_file_fixes_creates_single_atomic_commit() -> None:
    file_a = base64.b64encode(b"assert x == 1\nassert y == 2\n").decode("ascii")
    file_b = base64.b64encode(b"h = hashlib.md5(b'a')\n").decode("ascii")

    def fake_get(url: str, **kwargs):
        resp = MagicMock(status_code=200)
        if url.endswith("/git/ref/heads/main"):
            resp.json.return_value = {"object": {"sha": "headsha"}}
        elif url.endswith("/git/commits/headsha"):
            resp.json.return_value = {"tree": {"sha": "basetreesha"}}
        elif url.endswith("/contents/a.py"):
            resp.json.return_value = {"content": file_a}
        elif url.endswith("/contents/b.py"):
            resp.json.return_value = {"content": file_b}
        return resp

    def fake_post(url: str, **kwargs):
        resp = MagicMock(status_code=201)
        if url.endswith("/git/blobs"):
            resp.json.return_value = {"sha": "blobsha"}
        elif url.endswith("/git/trees"):
            resp.json.return_value = {"sha": "newtreesha"}
        elif url.endswith("/git/commits"):
            resp.json.return_value = {"sha": "1234567890abcdef"}
        return resp

    patch_resp = MagicMock(status_code=200)
    mock_client = MagicMock()
    mock_client.__enter__.return_value = mock_client
    mock_client.get.side_effect = fake_get
    mock_client.post.side_effect = fake_post
    mock_client.patch.return_value = patch_resp

    with patch("app.services.github.publisher.httpx.Client", return_value=mock_client):
        url, short_sha, applied, files_count = commit_batch_file_fixes(
            owner="acme",
            repo="repo",
            branch="main",
            file_patches={
                "a.py": [
                    (1, "assert x == 1", ["if x != 1:", '    raise PermissionError("bad")']),
                    (2, "assert y == 2", ["if y != 2:", '    raise PermissionError("bad")']),
                ],
                "b.py": [
                    (1, "h = hashlib.md5(b'a')", ["h = hashlib.sha256(b'a')"]),
                ],
            },
            commit_message="fix(security): remediate 3 findings across 2 files",
            token="ghp_testtoken",
        )

    assert url.endswith("/acme/repo/commit/1234567890abcdef")
    assert short_sha == "1234567"
    assert applied == 3
    assert files_count == 2


# ---------------------------------------------------------------------------
# Auto-Patch Helpers & Review Pipeline Formatting Tests
# ---------------------------------------------------------------------------


def test_fix_line_generation_and_commit_titles() -> None:
    finding_b101 = SimpleNamespace(
        rule_id="B101",
        file_path="app/dependencies/auth.py",
        line_number=97,
        code_snippet="96 | user = get_user()\n97 | assert user is not None\n98 | return user",
        remediation="Replace assert with explicit check.",
    )
    vuln = _extract_vulnerable_line(finding_b101)
    assert vuln == "assert user is not None"
    assert _build_fix_lines(finding_b101, vuln) == [
        "if user is None:",
        "    raise HTTPException(status_code=401)",
    ]
    assert "auth.py" in _build_commit_title(finding_b101)
    assert "B101" in _build_commit_title(finding_b101)

    finding_b602 = SimpleNamespace(rule_id="B602", file_path="app/run.py", remediation="")
    assert _build_fix_lines(finding_b602, "subprocess.Popen(cmd, shell=True)") == [
        "subprocess.Popen(cmd, shell=False)"
    ]

    finding_b324 = SimpleNamespace(rule_id="B324", file_path="app/hash.py", remediation="")
    assert _build_fix_lines(finding_b324, "hashlib.md5(data)") == ["hashlib.sha256(data)"]

    assert "12 assert checks across 3 files (B101)" in _build_batch_commit_title(12, 3, {"B101"})
    assert "4 security findings across 1 file" in _build_batch_commit_title(4, 1, {"B101", "B602"})


def test_risk_score_bounds_and_github_comment_format() -> None:
    assert compute_risk_score([]) == (0, "P4")
    high_findings = [BanditFinding("B602", "HIGH", "HIGH", "a.py", i, "shell=True", "CWE-78") for i in range(5)]
    assert compute_risk_score(high_findings) == (100, "P1")
    critical_findings = [BanditFinding("B608", "CRITICAL", "HIGH", "a.py", i, "sql", "CWE-89") for i in range(2)]
    assert compute_risk_score(critical_findings) == (100, "P0")

    pr = SimpleNamespace(risk_level="P1", risk_score=65, files_scanned=4)
    finding = SimpleNamespace(
        severity="HIGH",
        rule_id="B602",
        cwe_id="CWE-78",
        file_path="app/run.py",
        line_number=10,
        message="subprocess with shell=True",
    )
    review = SimpleNamespace(summary="High risk command execution.", recommendations="- Use shell=False")
    comment = format_github_review_comment(pr, [finding], review)
    assert "Risk `P1` (65/100)" in comment
    assert "B602 (CWE-78)" in comment
    assert "High risk command execution." in comment
