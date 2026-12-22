"""An authenticator code is accepted only once; where the audit log was cut by retention.

Revision ID: a4d6f8b0c2e3
Revises: f3c5e7a9b1d2
Create Date: 2026-12-22
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "a4d6f8b0c2e3"
down_revision: str | None = "f3c5e7a9b1d2"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("users", sa.Column("totp_last_step", sa.BigInteger(), nullable=True))
    op.add_column("audit_chain_state", sa.Column("purged_sequence", sa.Integer(), nullable=True))
    op.add_column("audit_chain_state", sa.Column("purged_hash", sa.String(64), nullable=True))


def downgrade() -> None:
    op.drop_column("audit_chain_state", "purged_hash")
    op.drop_column("audit_chain_state", "purged_sequence")
    op.drop_column("users", "totp_last_step")
