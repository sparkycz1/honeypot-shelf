"""One company's blocklist: a plain-text list of the addresses that attack
its honeypots, for a firewall to fetch by a secret address
(`app.services.blocklist`, `GET /api/blocklist/<token>.txt`).

Off until someone with write access to the company switches it on. Only a
hash of the token is stored, like an API token, so the address is shown
once, when it is made.
"""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import Boolean, ForeignKey, Integer, String, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class CompanyBlocklist(Base):
    __tablename__ = "company_blocklists"

    company_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("companies.id", ondelete="CASCADE"), primary_key=True
    )
    company: Mapped[Company] = relationship(lazy="joined")
    enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    # SHA-256 of the token in the list's address; NULL until one is made.
    token_hash: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)

    # What puts an address on the list: at least this many events, on at
    # least this many honeypots, within the last `window_days` days. An
    # address drops off by itself once it no longer meets that.
    min_events: Mapped[int] = mapped_column(
        Integer, default=5, server_default="5", nullable=False
    )
    min_honeypots: Mapped[int] = mapped_column(
        Integer, default=1, server_default="1", nullable=False
    )
    window_days: Mapped[int] = mapped_column(
        Integer, default=7, server_default="7", nullable=False
    )
    # Port scans and one-packet services too. Off by default: their sender
    # address can be forged, so anyone could get an innocent address listed.
    include_scans: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )

    last_fetched_at: Mapped[datetime | None] = mapped_column(nullable=True)
    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"CompanyBlocklist(company_id={self.company_id!r}, enabled={self.enabled!r})"


# Imported last, and only for type checking — see app.db.models.api_token.
if TYPE_CHECKING:
    from app.db.models.company import Company
