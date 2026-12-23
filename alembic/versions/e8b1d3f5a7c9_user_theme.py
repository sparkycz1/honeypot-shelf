"""The colour theme kept on the account.

Revision ID: e8b1d3f5a7c9
Revises: d7a9c1e3f5b8
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "e8b1d3f5a7c9"
down_revision: str | None = "d7a9c1e3f5b8"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("theme", sa.String(length=8), nullable=True))


def downgrade() -> None:
    op.drop_column("users", "theme")
