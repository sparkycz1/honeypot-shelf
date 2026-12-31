"""Cowrie and Dionaea honeypots: the mode, and where the reading of a
rotating log is. Every existing honeypot is OpenCanary.

Revision ID: b3d5f7a9c1e2
Revises: a9c2e4f6b8d1
Create Date: 2026-12-31

"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "b3d5f7a9c1e2"
down_revision: str | None = "a9c2e4f6b8d1"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "honeypots",
        sa.Column("mode", sa.String(length=20), server_default="opencanary", nullable=False),
    )
    op.add_column("honeypots", sa.Column("log_inode", sa.String(length=20), nullable=True))
    op.add_column(
        "honeypots",
        sa.Column("log_unreadable", sa.Boolean(), server_default=sa.false(), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("honeypots", "log_unreadable")
    op.drop_column("honeypots", "log_inode")
    op.drop_column("honeypots", "mode")
