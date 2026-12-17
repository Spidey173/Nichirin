"""Add context_json to pull_requests and project_summary to ai_reviews."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0003_add_repo_context"
down_revision = "0002_add_snippet_and_remediation"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("pull_requests", sa.Column("context_json", sa.Text(), nullable=True))
    op.add_column("ai_reviews", sa.Column("project_summary", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("ai_reviews", "project_summary")
    op.drop_column("pull_requests", "context_json")
