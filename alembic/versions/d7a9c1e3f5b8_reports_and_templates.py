"""Regular reports by e-mail, OpenCanary template deployments.

Revision ID: d7a9c1e3f5b8
Revises: c6f8a0b2d4e7
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "d7a9c1e3f5b8"
down_revision: str | None = "c6f8a0b2d4e7"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        op.execute("ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS 'report'")
    op.create_table(
        "notification_reports",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=255), nullable=False),
        sa.Column("is_enabled", sa.Boolean(), nullable=False),
        sa.Column("scope", sa.String(length=16), nullable=False),
        sa.Column("frequency", sa.String(length=16), nullable=False),
        sa.Column("sections", sa.JSON(), nullable=False),
        sa.Column("weekday", sa.Integer(), nullable=False),
        sa.Column("day_of_month", sa.Integer(), nullable=False),
        sa.Column("hour", sa.Integer(), nullable=False),
        sa.Column("timezone", sa.String(length=64), nullable=False),
        sa.Column("recipients", sa.JSON(), nullable=False),
        sa.Column("skip_if_quiet", sa.Boolean(), nullable=False),
        sa.Column("next_run_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    op.create_index(op.f("ix_notification_reports_user_id"), "notification_reports", ["user_id"])
    op.create_index(
        op.f("ix_notification_reports_next_run_at"), "notification_reports", ["next_run_at"]
    )
    for name, column, target in (
        ("notification_report_companies", "company_id", "companies.id"),
        ("notification_report_honeypots", "honeypot_id", "honeypots.id"),
    ):
        op.create_table(
            name,
            sa.Column("report_id", sa.Uuid(), nullable=False),
            sa.Column(column, sa.Uuid(), nullable=False),
            sa.ForeignKeyConstraint(["report_id"], ["notification_reports.id"], ondelete="CASCADE"),
            sa.ForeignKeyConstraint([column], [target], ondelete="CASCADE"),
            sa.PrimaryKeyConstraint("report_id", column),
        )
    op.create_table(
        "opencanary_deployments",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("honeypot_id", sa.Uuid(), nullable=False),
        sa.Column("template", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("error", sa.Text(), nullable=True),
        sa.Column("left_out", sa.String(length=255), nullable=True),
        sa.Column("created_by", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["honeypot_id"], ["honeypots.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
    )
    for column in ("honeypot_id", "created_at"):
        op.create_index(
            op.f(f"ix_opencanary_deployments_{column}"), "opencanary_deployments", [column]
        )


def downgrade() -> None:
    # The enum value stays: Postgres cannot drop a value from a type.
    op.drop_table("opencanary_deployments")
    op.drop_table("notification_report_honeypots")
    op.drop_table("notification_report_companies")
    op.drop_table("notification_reports")
