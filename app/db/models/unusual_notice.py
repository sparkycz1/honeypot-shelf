"""What a notification rule has already been told about by the check for
unusual events (`app.services.unusual_events`), so that the same address
or the same spike is announced once, not every few minutes.

`subject` is what the notice was about: an address, a honeypot, or both.
`last_seen_at` moves while it goes on; once it has been quiet for a day
the row is dropped and the next occurrence is news again.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base


class UnusualNotice(Base):
    __tablename__ = "unusual_notices"

    rule_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("notification_rules.id", ondelete="CASCADE"), primary_key=True
    )
    # A `NotificationKind` value.
    kind: Mapped[str] = mapped_column(String(32), primary_key=True)
    subject: Mapped[str] = mapped_column(String(128), primary_key=True)
    last_seen_at: Mapped[datetime] = mapped_column(nullable=False, index=True)
    # The end of the maintenance window that muted the announcement; seen
    # again after it, it is news. NULL: announced.
    muted_until: Mapped[datetime | None] = mapped_column(nullable=True)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"UnusualNotice(kind={self.kind!r}, subject={self.subject!r})"
