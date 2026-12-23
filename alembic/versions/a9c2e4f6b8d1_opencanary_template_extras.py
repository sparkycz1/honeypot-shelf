"""Detectors switched on along with an OpenCanary template.

Revision ID: a9c2e4f6b8d1
Revises: e8b1d3f5a7c9
Create Date: 2026-12-23

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "a9c2e4f6b8d1"
down_revision: str | None = "e8b1d3f5a7c9"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "opencanary_deployments", sa.Column("extras", sa.String(length=64), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("opencanary_deployments", "extras")
