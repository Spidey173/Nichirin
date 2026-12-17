"""Add code_snippet and remediation columns to security_findings."""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0002_add_snippet_and_remediation"
down_revision = "0001_initial_schema"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("security_findings", sa.Column("code_snippet", sa.Text(), nullable=True))
    op.add_column("security_findings", sa.Column("remediation", sa.Text(), nullable=True))


def downgrade() -> None:
    op.drop_column("security_findings", "remediation")
    op.drop_column("security_findings", "code_snippet")
