"""Add search and sort indexes for repositories, pull requests, findings, and AI reviews."""

from __future__ import annotations

from alembic import op

revision = "0005_add_search_and_sort_indexes"
down_revision = "0004_add_github_auth"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index(
        "ix_repositories_owner_created_at",
        "repositories",
        ["owner_user_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_pull_requests_repo_scanned_at",
        "pull_requests",
        ["repository_id", "scanned_at"],
        unique=False,
    )
    op.create_index(
        "ix_pull_requests_scanned_at",
        "pull_requests",
        ["scanned_at"],
        unique=False,
    )
    op.create_index(
        "ix_security_findings_pr_severity",
        "security_findings",
        ["pull_request_id", "severity"],
        unique=False,
    )
    op.create_index(
        "ix_security_findings_severity_created_at",
        "security_findings",
        ["severity", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_security_findings_created_at",
        "security_findings",
        ["created_at"],
        unique=False,
    )
    op.create_index(
        "ix_ai_reviews_pr_created_at",
        "ai_reviews",
        ["pull_request_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_ai_reviews_created_at",
        "ai_reviews",
        ["created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_ai_reviews_created_at", table_name="ai_reviews")
    op.drop_index("ix_ai_reviews_pr_created_at", table_name="ai_reviews")
    op.drop_index("ix_security_findings_created_at", table_name="security_findings")
    op.drop_index("ix_security_findings_severity_created_at", table_name="security_findings")
    op.drop_index("ix_security_findings_pr_severity", table_name="security_findings")
    op.drop_index("ix_pull_requests_scanned_at", table_name="pull_requests")
    op.drop_index("ix_pull_requests_repo_scanned_at", table_name="pull_requests")
    op.drop_index("ix_repositories_owner_created_at", table_name="repositories")
