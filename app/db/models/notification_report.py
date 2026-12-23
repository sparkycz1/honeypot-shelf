"""`NotificationReport` — a regular summary by e-mail that a user sets up
for themselves on the Notifications page: what happened on their honeypots
over the past week or month (`app.services.reports`).

Like a `NotificationRule` it belongs to one user, is open to every account
whatever its access level, and covers only what that user can see. The
scope is worked out again for every report, so a honeypot added to a
company later is included and one the user lost access to is not.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import JSON, Boolean, Column, ForeignKey, Integer, String, Table, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base

MAX_REPORT_RECIPIENTS = 5
MAX_REPORTS_PER_USER = 20

notification_report_companies = Table(
    "notification_report_companies",
    Base.metadata,
    Column(
        "report_id", ForeignKey("notification_reports.id", ondelete="CASCADE"), primary_key=True
    ),
    Column("company_id", ForeignKey("companies.id", ondelete="CASCADE"), primary_key=True),
)

notification_report_honeypots = Table(
    "notification_report_honeypots",
    Base.metadata,
    Column(
        "report_id", ForeignKey("notification_reports.id", ondelete="CASCADE"), primary_key=True
    ),
    Column("honeypot_id", ForeignKey("honeypots.id", ondelete="CASCADE"), primary_key=True),
)


class ReportScope(enum.StrEnum):
    ALL = "all"  # everything the owner can see
    COMPANY = "company"
    HONEYPOT = "honeypot"


class ReportFrequency(enum.StrEnum):
    WEEKLY = "weekly"
    MONTHLY = "monthly"


class ReportSection(enum.StrEnum):
    """The parts a report can leave out; the totals are always in it."""

    HONEYPOTS = "honeypots"
    DAYS = "days"
    ATTACKERS = "attackers"
    COUNTRIES = "countries"
    TYPES = "types"


class NotificationReport(Base):
    __tablename__ = "notification_reports"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(255), nullable=False)
    is_enabled: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    # `ReportScope`, `ReportFrequency` and `ReportSection` values.
    scope: Mapped[str] = mapped_column(String(16), nullable=False)
    frequency: Mapped[str] = mapped_column(String(16), nullable=False)
    sections: Mapped[list[str]] = mapped_column(JSON, nullable=False)

    # When it is sent, in `timezone`. `weekday` (0 = Monday) counts for a
    # weekly report, `day_of_month` for a monthly one; the 31st means the
    # last day of a shorter month.
    weekday: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    day_of_month: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    hour: Mapped[int] = mapped_column(Integer, default=7, nullable=False)
    timezone: Mapped[str] = mapped_column(String(64), default="UTC", nullable=False)

    # Empty = the owner's own account e-mail.
    recipients: Mapped[list[str]] = mapped_column(JSON, nullable=False)
    # Send nothing when the period had no event at all.
    skip_if_quiet: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)

    # When it goes out next; empty while it is switched off.
    next_run_at: Mapped[datetime | None] = mapped_column(nullable=True, index=True)
    last_sent_at: Mapped[datetime | None] = mapped_column(nullable=True)

    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    user: Mapped[User] = relationship(back_populates="notification_reports")
    companies: Mapped[list[Company]] = relationship(
        secondary=notification_report_companies, order_by="Company.name", lazy="selectin"
    )
    honeypots: Mapped[list[Honeypot]] = relationship(
        secondary=notification_report_honeypots, order_by="Honeypot.name", lazy="selectin"
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"NotificationReport(id={self.id!r}, name={self.name!r})"


# Only for type checking — see `app.db.models.notification_rule`.
if TYPE_CHECKING:
    from app.db.models.company import Company
    from app.db.models.honeypot import Honeypot
    from app.db.models.user import User
