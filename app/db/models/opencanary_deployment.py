"""One application of an OpenCanary template (`app.services.
opencanary_templates`) to one honeypot: who started it and how it ended.
The config itself is never stored here — it lives on the honeypot only.
"""

from __future__ import annotations

import enum
import uuid
from datetime import datetime
from typing import TYPE_CHECKING

from sqlalchemy import ForeignKey, String, Text, func
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class DeploymentStatus(enum.StrEnum):
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class OpenCanaryDeployment(Base):
    __tablename__ = "opencanary_deployments"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid7)
    honeypot_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("honeypots.id", ondelete="CASCADE"), nullable=False, index=True
    )
    # `OpenCanaryTemplate.key`; `DeploymentStatus` value.
    template: Mapped[str] = mapped_column(String(32), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), default=DeploymentStatus.PENDING.value, nullable=False
    )
    error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Services of the template left off, because the honeypot is managed
    # over the port they would need (comma-separated module keys).
    left_out: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Detectors switched on along with it (`opencanary_templates.EXTRAS`).
    extras: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_by: Mapped[str] = mapped_column(String(255), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), nullable=False, index=True
    )
    finished_at: Mapped[datetime | None] = mapped_column(nullable=True)

    honeypot: Mapped[Honeypot] = relationship()


# Only for type checking — see `app.db.models.notification_rule`.
if TYPE_CHECKING:
    from app.db.models.honeypot import Honeypot
