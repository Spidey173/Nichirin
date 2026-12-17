"""Add GitHub OAuth/PAT identity columns to users table."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0004_add_github_auth"
down_revision = "0003_add_repo_context"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("users", sa.Column("github_username", sa.String(length=120), nullable=True))
    op.add_column("users", sa.Column("github_avatar_url", sa.String(length=500), nullable=True))
    op.add_column("users", sa.Column("github_access_token", sa.Text(), nullable=True))
    op.create_index("ix_users_github_username", "users", ["github_username"], unique=False)


def downgrade() -> None:
    op.drop_index("ix_users_github_username", table_name="users")
    op.drop_column("users", "github_access_token")
    op.drop_column("users", "github_avatar_url")
    op.drop_column("users", "github_username")
