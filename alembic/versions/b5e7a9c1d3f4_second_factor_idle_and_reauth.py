"""Required second factor, switchable idle sign-out, confirming before sensitive actions.

Revision ID: b5e7a9c1d3f4
Revises: a4d6f8b0c2e3
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "b5e7a9c1d3f4"
down_revision: str | None = "a4d6f8b0c2e3"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "app_settings",
        sa.Column(
            "session_idle_timeout_enabled", sa.Boolean(), server_default="true", nullable=False
        ),
    )
    op.add_column(
        "app_settings",
        sa.Column("second_factor_required", sa.String(16), server_default="off", nullable=False),
    )
    op.add_column(
        "app_settings",
        sa.Column("reauth_enabled", sa.Boolean(), server_default="false", nullable=False),
    )
    op.add_column(
        "app_settings",
        sa.Column("reauth_minutes", sa.Integer(), server_default="15", nullable=False),
    )
    op.add_column(
        "user_sessions", sa.Column("verified_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("user_sessions", "verified_at")
    op.drop_column("app_settings", "reauth_minutes")
    op.drop_column("app_settings", "reauth_enabled")
    op.drop_column("app_settings", "second_factor_required")
    op.drop_column("app_settings", "session_idle_timeout_enabled")
