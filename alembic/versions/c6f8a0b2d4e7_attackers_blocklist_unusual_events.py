"""Network provider of a source, company blocklists, unusual-event notifications.

Revision ID: c6f8a0b2d4e7
Revises: b5e7a9c1d3f4
Create Date: 2026-12-23
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "c6f8a0b2d4e7"
down_revision: str | None = "b5e7a9c1d3f4"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_KINDS = ("internal_source", "event_spike", "multi_honeypot")


def upgrade() -> None:
    if op.get_bind().dialect.name == "postgresql":
        for value in _NEW_KINDS:
            op.execute(f"ALTER TYPE notification_kind ADD VALUE IF NOT EXISTS '{value}'")
    # Nullable, no default: allowed on a compressed TimescaleDB hypertable.
    op.add_column("honeypot_events", sa.Column("src_asn", sa.BigInteger(), nullable=True))
    op.add_column(
        "honeypot_events", sa.Column("src_as_name", sa.String(length=255), nullable=True)
    )
    op.add_column(
        "app_settings", sa.Column("geoip_asn_url_encrypted", sa.LargeBinary(), nullable=True)
    )
    op.add_column(
        "app_settings",
        sa.Column("blocklist_sharing", sa.Boolean(), server_default="false", nullable=False),
    )
    for flag in ("internal_source", "event_spike", "multi_honeypot"):
        op.add_column(
            "notification_rules",
            sa.Column(f"notify_on_{flag}", sa.Boolean(), server_default="false", nullable=False),
        )
    op.add_column(
        "notification_rules",
        sa.Column("multi_honeypot_count", sa.Integer(), server_default="3", nullable=False),
    )
    op.create_table(
        "company_blocklists",
        sa.Column("company_id", sa.Uuid(), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("token_hash", sa.String(length=64), nullable=True),
        sa.Column("min_events", sa.Integer(), server_default="5", nullable=False),
        sa.Column("min_honeypots", sa.Integer(), server_default="1", nullable=False),
        sa.Column("window_days", sa.Integer(), server_default="7", nullable=False),
        sa.Column("include_scans", sa.Boolean(), server_default="false", nullable=False),
        sa.Column("last_fetched_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(["company_id"], ["companies.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("company_id"),
        sa.UniqueConstraint("token_hash"),
    )
    op.create_table(
        "unusual_notices",
        sa.Column("rule_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("subject", sa.String(length=128), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("muted_until", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["rule_id"], ["notification_rules.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("rule_id", "kind", "subject"),
    )
    op.create_index(
        op.f("ix_unusual_notices_last_seen_at"), "unusual_notices", ["last_seen_at"]
    )


def downgrade() -> None:
    # The enum values stay: Postgres cannot drop a value from a type.
    op.drop_table("unusual_notices")
    op.drop_table("company_blocklists")
    for column in (
        "multi_honeypot_count",
        "notify_on_multi_honeypot",
        "notify_on_event_spike",
        "notify_on_internal_source",
    ):
        op.drop_column("notification_rules", column)
    op.drop_column("app_settings", "blocklist_sharing")
    op.drop_column("app_settings", "geoip_asn_url_encrypted")
    op.drop_column("honeypot_events", "src_as_name")
    op.drop_column("honeypot_events", "src_asn")
