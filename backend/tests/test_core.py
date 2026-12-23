"""Unit tests for Nichirin AI core security, GitHub parsing, Bandit scanning, and Repository Insight Engine."""

from __future__ import annotations

import hashlib
import hmac
import io
import zipfile
from unittest.mock import patch

import pytest
from app.config import Settings
from app.security import (
    create_access_token,
    decode_access_token,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    verify_password,
)
from app.services.ai_review_service import (
    _STRICT_REFUSAL,
    _deterministic_fallback,
    answer_repo_question,
    build_repo_context,
)
from app.services.bandit_service import BanditFinding, run_bandit_scan
from app.services.github_service import (
    GitHubPRFile,
    GitHubServiceError,
    _parse_repo_zipball,
    parse_pr_url,
    parse_repo_identifier,
    verify_webhook_signature,
)
from app.services.review_pipeline import compute_risk_score


def _sample_ecommerce_context() -> dict:
    """Build a realistic FastAPI + PostgreSQL + JWT repository context for insight tests."""
    files = [
        GitHubPRFile(
            filename="app/auth.py",
            content=(
                '"""JWT authentication and role-based access control."""\n'
                "import jwt\n"
                "from argon2 import PasswordHasher\n"
                "from fastapi import APIRouter, Depends\n"
                "router = APIRouter()\n"
                "def get_current_user():\n"
                "    return jwt.decode('tok', 'key', algorithms=['HS256'])\n"
                "def require_admin(user=Depends(get_current_user)):\n"
                "    return user\n"
                "@router.post('/auth/login')\n"
                "def login_user():\n"
                '    """Authenticate user credentials and return JWT access token."""\n'
                "    return {'access_token': 'x'}\n"
            ),
        ),
        GitHubPRFile(
            filename="app/models.py",
            content=(
                '"""SQLAlchemy ORM models for catalog and orders."""\n'
                "from sqlalchemy import Column, ForeignKey, Integer, String\n"
                "class Base:\n"
                "    pass\n"
                "class Product(Base):\n"
                "    __tablename__ = 'products'\n"
                "    id = Column(Integer, primary_key=True)\n"
                "    name = Column(String)\n"
                "    price = Column(Integer)\n"
                "class Order(Base):\n"
                "    __tablename__ = 'orders'\n"
                "    id = Column(Integer, primary_key=True)\n"
                "    product_id = Column(Integer, ForeignKey('products.id'))\n"
            ),
        ),
        GitHubPRFile(
            filename="app/routes/products.py",
            content=(
                '"""Catalog browsing and admin product management endpoints."""\n'
                "from fastapi import APIRouter\n"
                "router = APIRouter()\n"
                "@router.get('/products')\n"
                "def list_products():\n"
                '    """List available store products."""\n'
                "    return []\n"
                "@router.post('/orders/checkout')\n"
                "def checkout_order():\n"
                '    """Submit a customer order at checkout."""\n'
                "    print('debug order')\n"
                "    try:\n"
                "        return {'ok': True}\n"
                "    except:\n"
                "        return {'ok': False}\n"
            ),
        ),
    ]
    readme = (
        "# DailyDrop\n\n"
        "DailyDrop is a quick-commerce grocery backend that lets customers browse products and place orders "
        "while admins manage catalog pricing and inventory.\n"
    )
    dep_files = {
        "requirements.txt": "fastapi==0.115.0\nsqlalchemy==2.0.35\nasyncpg==0.29.0\nalembic==1.13.0\n",
        "frontend/package.json": '{"dependencies": {"react": "^18.3.0", "vite": "^5.4.0"}}',
    }
    repo_paths = [
        "app/auth.py",
        "app/models.py",
        "app/routes/products.py",
        "alembic/versions/0001_init.py",
        "frontend/src/App.tsx",
        "requirements.txt",
        "frontend/package.json",
    ]
    return build_repo_context(
        files,
        readme_content=readme,
        dependency_files=dep_files,
        repo_file_paths=repo_paths,
    )


def test_postgres_only_config_rejects_sqlite() -> None:
    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(DATABASE_URL="sqlite:///./local.db")


def test_password_hashing_and_verification() -> None:
    hashed = hash_password("SuperSecret123!")
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("SuperSecret123!", hashed) is True
    assert verify_password("WrongPassword", hashed) is False


def test_jwt_token_roundtrip() -> None:
    token = create_access_token(user_id=42, email="dev@nichirin.dev")
    payload = decode_access_token(token)
    assert payload["sub"] == "42"
    assert payload["email"] == "dev@nichirin.dev"


def test_parse_repo_and_pr_url() -> None:
    assert parse_repo_identifier("acme/backend") == ("acme", "backend")
    assert parse_repo_identifier("acme/backend.git") == ("acme", "backend")
    assert parse_pr_url("acme/backend/pull/42") == ("acme", "backend", 42)

    with pytest.raises(GitHubServiceError):
        parse_pr_url("not-a-valid-pr-reference")


def test_hmac_webhook_signature_verification() -> None:
    secret = "test-webhook-secret"
    body = b'{"action":"opened"}'
    valid_sig = "sha256=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()

    assert verify_webhook_signature(body, valid_sig, secret) is True
    assert verify_webhook_signature(body, "sha256=deadbeef", secret) is False
    assert verify_webhook_signature(body, None, secret) is False


def test_bandit_real_ast_scan_detects_vulnerabilities() -> None:
    vulnerable_file = GitHubPRFile(
        filename="app/unsafe.py",
        content=(
            "import subprocess\n"
            "def run_user_cmd(cmd):\n"
            "    return subprocess.Popen(cmd, shell=True)\n"
        ),
    )
    findings = run_bandit_scan([vulnerable_file])
    assert any(f.rule_id == "B602" for f in findings)
    assert all(f.file_path == "app/unsafe.py" for f in findings)


def test_risk_score_and_fallback_review_with_findings() -> None:
    findings = [
        BanditFinding("B602", "HIGH", "HIGH", "a.py", 3, "subprocess shell=True", "CWE-78"),
        BanditFinding("B101", "LOW", "HIGH", "a.py", 10, "assert used", "CWE-703"),
    ]
    score, tier = compute_risk_score(findings)
    assert score == 40
    assert tier == "P2"

    review = _deterministic_fallback("Add shell runner", [GitHubPRFile("a.py", "pass")], findings)
    assert review.provider == "ast-engine"
    assert "1 high" in review.summary.lower()
    assert review.project_summary is None


def test_clean_repo_overview_and_accurate_security_framing() -> None:
    clean_file = GitHubPRFile(
        filename="app/math_utils.py",
        content='"""Pure math helpers."""\ndef add_numbers(a: int, b: int) -> int:\n    return a + b\n',
    )
    review = _deterministic_fallback(
        "Repository Scan: acme/math-lib",
        [clean_file],
        [],
        repo_name="acme/math-lib",
        readme_content="# Math Lib\nA lightweight library providing arithmetic utilities for Python apps.",
    )
    assert review.provider == "ast-engine"
    assert "no security issues were detected" in review.summary.lower()
    assert "not replace a full manual security audit" in review.summary.lower()
    assert review.project_summary is not None
    assert "arithmetic utilities" in review.project_summary.lower()
    # Must NOT force rigid report template
    assert "Verdict:" not in review.project_summary


@patch("app.services.ai_review_service._call_ollama_chat", return_value=None)
def test_conversational_overview_and_short_followups(_mock_ollama) -> None:
    ctx = _sample_ecommerce_context()
    overview_ans, provider, _ = answer_repo_question(
        "What does this project do?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert provider == "ast-engine"
    assert "quick-commerce" in overview_ans.lower()

    # Short follow-up: "Explain." must expand rather than repeat or refuse
    history = [
        {"role": "user", "content": "What does this project do?"},
        {"role": "assistant", "content": overview_ans},
    ]
    explain_ans, _, _ = answer_repo_question(
        "Explain.", "spidey/dailydrop", "Repo Scan", ctx, [], history=history
    )
    assert explain_ans != _STRICT_REFUSAL
    assert explain_ans.strip() != overview_ans.strip()
    assert "Product" in explain_ans or "/products" in explain_ans

    # Multiple consecutive follow-ups: "Give an example." -> "Can you simplify that?"
    history.extend([{"role": "user", "content": "Explain."}, {"role": "assistant", "content": explain_ans}])
    example_ans, _, _ = answer_repo_question(
        "Give an example.", "spidey/dailydrop", "Repo Scan", ctx, [], history=history
    )
    assert example_ans != _STRICT_REFUSAL
    assert "for example" in example_ans.lower()

    history.extend([{"role": "user", "content": "Give an example."}, {"role": "assistant", "content": example_ans}])
    simple_ans, _, _ = answer_repo_question(
        "Can you simplify that?", "spidey/dailydrop", "Repo Scan", ctx, [], history=history
    )
    assert simple_ans != _STRICT_REFUSAL
    assert len(simple_ans) < len(explain_ans)


@patch("app.services.ai_review_service._call_ollama_chat", return_value=None)
def test_authentication_database_and_tech_stack_answers(_mock_ollama) -> None:
    ctx = _sample_ecommerce_context()

    auth_ans, _, _ = answer_repo_question(
        "How does authentication work?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert "jwt" in auth_ans.lower()
    assert "argon2" in auth_ans.lower()
    assert "require_admin" in auth_ans or "get_current_user" in auth_ans

    db_ans, _, _ = answer_repo_question(
        "What database does it use?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert "postgresql" in db_ans.lower()
    assert "sqlalchemy" in db_ans.lower()
    assert "Product" in db_ans
    # Must NOT hallucinate MongoDB or MySQL
    assert "mongodb" not in db_ans.lower()
    assert "mysql" not in db_ans.lower()

    stack_ans, _, _ = answer_repo_question(
        "What tech stack does it use?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert "FastAPI" in stack_ans
    assert "React" in stack_ans
    assert auth_ans != db_ans != stack_ans


@patch("app.services.ai_review_service._call_ollama_chat", return_value=None)
def test_security_findings_and_improvements(_mock_ollama) -> None:
    ctx = _sample_ecommerce_context()
    findings = [
        {
            "rule_id": "B602",
            "severity": "HIGH",
            "file_path": "app/routes/products.py",
            "line_number": 12,
            "message": "subprocess call with shell=True",
            "remediation": "Pass an argument list with shell=False.",
        }
    ]

    sec_ans, _, cited = answer_repo_question(
        "Is it safe to merge?", "spidey/dailydrop", "Repo Scan", ctx, findings
    )
    assert "B602" in sec_ans
    assert "HIGH" in sec_ans
    assert "app/routes/products.py" in cited

    # Zero findings must NOT claim the entire application is completely secure
    clean_sec_ans, _, _ = answer_repo_question(
        "Is it safe to merge?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert "no security issues were detected" in clean_sec_ans.lower()
    assert "security audit" in clean_sec_ans.lower()

    imp_ans, _, _ = answer_repo_question(
        "How can I improve this project?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert "except" in imp_ans.lower() or "print" in imp_ans.lower() or "test" in imp_ans.lower()


@patch("app.services.ai_review_service._call_ollama_chat", return_value=None)
def test_unrelated_question_missing_readme_partial_and_empty_scans(_mock_ollama) -> None:
    ctx = _sample_ecommerce_context()

    # Unrelated question -> strict refusal
    off_topic, _, cited = answer_repo_question(
        "Who won the FIFA World Cup?", "spidey/dailydrop", "Repo Scan", ctx, []
    )
    assert off_topic == _STRICT_REFUSAL
    assert cited == []

    # Missing README + partial scan coverage
    partial_ctx = build_repo_context(
        [GitHubPRFile("app/worker.py", "def run_job():\n    return 1\n")],
        readme_content="",
        repo_file_paths=["app/worker.py", "app/a.py", "app/b.py"],
        is_pr_scan=True,
    )
    partial_ans, _, _ = answer_repo_question(
        "Explain this project in detail", "acme/worker", "PR #5", partial_ctx, []
    )
    assert "no readme" in partial_ans.lower() or "thinly documented" in partial_ans.lower()
    assert "pull-request scan" in partial_ans.lower()

    # Empty scan results
    empty_ctx = build_repo_context([], readme_content="")
    empty_ans, _, _ = answer_repo_question(
        "What does this project do?", "acme/empty", "Repo Scan", empty_ctx, []
    )
    assert "not enough" in empty_ans.lower() or "isn't enough" in empty_ans.lower()
    assert "postgresql" not in empty_ans.lower()


def test_ollama_path_forwards_conversation_history() -> None:
    ctx = _sample_ecommerce_context()
    captured_messages: list[dict] = []

    def fake_ollama(messages: list[dict[str, str]]) -> str:
        captured_messages.extend(messages)
        return "Custom Ollama grounded explanation."

    with patch("app.services.ai_review_service._call_ollama_chat", side_effect=fake_ollama):
        ans, provider, _ = answer_repo_question(
            "Explain.",
            "spidey/dailydrop",
            "Repo Scan",
            ctx,
            [],
            history=[
                {"role": "user", "content": "What does this project do?"},
                {"role": "assistant", "content": "It is a grocery backend."},
            ],
        )

    assert provider == "ollama"
    assert ans == "Custom Ollama grounded explanation."
    assert any(m["role"] == "assistant" and "grocery backend" in m["content"] for m in captured_messages)
    assert captured_messages[-1] == {"role": "user", "content": "Explain."}


def test_real_user_prompts_and_starter_chips_never_refused() -> None:
    ctx = _sample_ecommerce_context()
    # Verify docker-compose volumes are not misreported as services
    assert "postgres_data" not in (ctx.get("docker_services") or [])

    findings = [
        {
            "rule_id": "B105",
            "severity": "HIGH",
            "file_path": "app/auth.py",
            "line_number": 12,
            "message": "Hardcoded password string.",
            "remediation": "Load secrets from environment variables.",
        }
    ]
    with patch("app.services.ai_review_service._call_ollama_chat", return_value=None):
        overview, _, _ = answer_repo_question("What does this project do?", "spidey/dailydrop", "Repo Scan", ctx, [])
        hist = [{"role": "user", "content": "What does this project do?"}, {"role": "assistant", "content": overview}]

        # "Explain in details" and "Same answer" must expand instead of repeating or refusing
        detail_ans, _, _ = answer_repo_question("Explain in details", "spidey/dailydrop", "Repo Scan", ctx, [], history=hist)
        assert detail_ans.strip() != overview.strip()
        assert "Core modules" in detail_ans or "Key API endpoints" in detail_ans

        same_ans, _, _ = answer_repo_question("Same answer", "spidey/dailydrop", "Repo Scan", ctx, [], history=hist)
        assert same_ans != _STRICT_REFUSAL
        assert same_ans.strip() != overview.strip()

        # Language and Frontend questions must answer specifically
        lang_ans, _, _ = answer_repo_question("language used?", "spidey/dailydrop", "Repo Scan", ctx, [])
        assert "Python" in lang_ans

        fe_ans, _, _ = answer_repo_question("Frontend?", "spidey/dailydrop", "Repo Scan", ctx, [])
        assert "Argon2" not in fe_ans and "FastAPI" not in fe_ans

        # Starter chips must never be refused
        for starter in (
            "What needs to be fixed first?",
            "What security issues need to be fixed first?",
            "How does authentication & the database work?",
            "What languages and tech stack are used?",
            "Is this repo safe to merge?",
            "How can I improve this codebase?",
        ):
            ans, _, _ = answer_repo_question(starter, "spidey/dailydrop", "Repo Scan", ctx, findings)
            assert ans != _STRICT_REFUSAL, f"Starter chip was refused: {starter}"


def test_full_repo_scan_continues_past_25_files_and_multiple_issues() -> None:
    """Verify all 71 Python files are extracted, indexed, and scanned even when file #25 has an issue."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(1, 72):
            rel = f"repo-main/src/mod_{i:02d}.py"
            if i == 25:
                body = "import subprocess\ndef run_cmd(x):\n    return subprocess.Popen(x, shell=True)\n"
            elif i == 71:
                body = "def bad_eval(x):\n    return eval(x)\n"
            else:
                body = f"def helper_{i}():\n    return {i}\n"
            zf.writestr(rel, body)

    pr_data = _parse_repo_zipball(buf.getvalue(), "acme", "big-repo")
    assert len(pr_data.python_files) == 71

    ctx = build_repo_context(pr_data.python_files, repo_file_paths=pr_data.repo_file_paths)
    assert ctx["file_count"] == 71
    assert ctx["total_python_files"] == 71

    findings = run_bandit_scan(pr_data.python_files)
    flagged_files = {f.file_path for f in findings}
    assert "src/mod_25.py" in flagged_files
    assert "src/mod_71.py" in flagged_files


def test_secret_encryption_roundtrip_and_legacy_plaintext_compat() -> None:
    raw = "gho_exampleSuperSecretToken123456"
    encrypted = encrypt_secret(raw)
    assert encrypted is not None
    assert encrypted.startswith("enc_v1$")
    assert raw not in encrypted
    assert decrypt_secret(encrypted) == raw
    # Existing plaintext DB tokens remain readable
    assert decrypt_secret(raw) == raw


def test_production_config_rejects_dev_defaults() -> None:
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(
            _env_file=None,
            APP_ENV="production",
            DATABASE_URL="postgresql+psycopg2://nichirin:prod_strong_pw@db:5432/nichirin",
            JWT_SECRET_KEY="dev-insecure-secret-change-in-production",
        )
    with pytest.raises(ValueError, match="DATABASE_URL"):
        Settings(
            _env_file=None,
            APP_ENV="production",
            DATABASE_URL="postgresql+psycopg2://nichirin:nichirin_dev@127.0.0.1:5432/nichirin",
            JWT_SECRET_KEY="a" * 32,
        )


def test_custom_scanner_rules_detect_cors_jwt_and_debug() -> None:
    sample = GitHubPRFile(
        filename="app/server.py",
        content=(
            "app = FastAPI(debug=True)\n"
            "app.add_middleware(CORSMiddleware, allow_origins=['*'])\n"
            "tok = jwt.encode({'sub': '1'}, key, algorithm='HS256')\n"
        ),
    )
    findings = run_bandit_scan([sample])
    rule_ids = {f.rule_id for f in findings}
    assert "NR003" in rule_ids
    assert "NR004" in rule_ids
    assert "NR005" in rule_ids


def test_risk_score_never_marks_low_only_as_critical_or_high() -> None:
    low_only = [
        BanditFinding("B101", "LOW", "HIGH", f"mod_{i}.py", 1, "assert used", "CWE-703")
        for i in range(180)
    ]
    score, tier = compute_risk_score(low_only)
    assert tier == "P3"
    assert score <= 25

    high_without_critical = [
        BanditFinding("B602", "HIGH", "HIGH", "app/runner.py", 6, "shell=True", "CWE-78"),
        BanditFinding("NR001", "HIGH", "HIGH", "app/auth.py", 2, "secret", "CWE-798"),
        BanditFinding("B324", "HIGH", "HIGH", "app/auth.py", 5, "md5", "CWE-327"),
    ]
    h_score, h_tier = compute_risk_score(high_without_critical)
    assert h_score == 100
    assert h_tier == "P1"


def test_bandit_suppresses_b101_in_test_files_and_cli_autofix_avoids_httpexception() -> None:
    from app.models import SecurityFinding
    from app.routes.pull_requests import _build_fix_lines

    files = [
        GitHubPRFile("tests/test_items.py", "def test_ok():\n    assert 1 == 1\n"),
        GitHubPRFile("scripts/prepare_release.py", "def run(m):\n    assert m is not None\n"),
    ]
    findings = run_bandit_scan(files)
    assert not any(f.rule_id == "B101" and "test_items.py" in f.file_path for f in findings)
    assert any(f.rule_id == "B101" and f.file_path == "scripts/prepare_release.py" for f in findings)

    cli_finding = SecurityFinding(
        pull_request_id=1,
        tool="bandit",
        rule_id="B101",
        severity="LOW",
        confidence="HIGH",
        file_path="scripts/prepare_release.py",
        line_number=59,
        message="Use of assert detected.",
        code_snippet="59 | assert current_match is not None",
    )
    cli_fix = _build_fix_lines(cli_finding, "assert current_match is not None")
    assert any("ValueError" in line for line in cli_fix)
    assert not any("HTTPException" in line for line in cli_fix)

    auth_finding = SecurityFinding(
        pull_request_id=1,
        tool="bandit",
        rule_id="B101",
        severity="LOW",
        confidence="HIGH",
        file_path="app/api/deps.py",
        line_number=97,
        message="Use of assert detected.",
        code_snippet="97 | assert user is not None",
    )
    auth_fix = _build_fix_lines(auth_finding, "assert user is not None")
    assert any("HTTPException(status_code=401)" in line for line in auth_fix)

