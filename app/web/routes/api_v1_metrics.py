"""`GET /api/v1/metrics` — the fleet's current state for Prometheus (see
`app.services.prometheus_metrics`).

Authenticated like the rest of the REST API, with a bearer API token; a
read-only one is enough and is what a scraper should carry. In Prometheus:

    scrape_configs:
      - job_name: honeypotshelf
        metrics_path: /api/v1/metrics
        scheme: https
        authorization:
          credentials: <API token>
        static_configs:
          - targets: ["shelf.example.com"]

The honeypots are the ones the token's account can see. The job queue
belongs to the whole installation, so only a superadmin's token that isn't
limited to some companies gets it.
"""

from __future__ import annotations

import logging
from datetime import UTC, datetime, timedelta

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased

from app.auth.dependencies import get_api_token_user
from app.auth.scope import can_write_honeypot, honeypots_visible_to, visible_company_ids
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.honeypot_monitoring_sample import HoneypotMonitoringSample
from app.db.models.user import User
from app.db.session import get_db
from app.services import prometheus_metrics, ssh_failures

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1", tags=["metrics"])

# Celery's own default queue, a Redis list.
_QUEUE = "celery"


async def _newest_samples(db: AsyncSession, user: User) -> dict[object, HoneypotMonitoringSample]:
    """The newest sample per honeypot: one step into the `(honeypot_id,
    sampled_at)` index each, however long the history."""
    other = aliased(HoneypotMonitoringSample)
    newest = (
        select(func.max(other.sampled_at))
        .where(other.honeypot_id == Honeypot.id)
        .correlate(Honeypot)
        .scalar_subquery()
    )
    rows = await db.execute(
        select(HoneypotMonitoringSample)
        .join(
            Honeypot,
            (Honeypot.id == HoneypotMonitoringSample.honeypot_id)
            & (HoneypotMonitoringSample.sampled_at == newest),
        )
        .where(
            Honeypot.id.in_(honeypots_visible_to(user).with_only_columns(Honeypot.id)),
            Honeypot.is_active,
        )
    )
    return {sample.honeypot_id: sample for sample in rows.scalars()}


@router.get(
    "/metrics", response_class=Response, responses={200: {"content": {"text/plain": {}}}}
)
async def metrics_api(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    """Prometheus text format: per honeypot reachability, events of the last
    24 hours, when its log was last read, failed SSH connections, the newest
    CPU/RAM/disk/load reading and (with write access) pending updates; for
    a superadmin also the length of the job queue. Nothing is measured at
    scrape time."""
    honeypots = list(
        (
            await db.execute(
                honeypots_visible_to(user).where(Honeypot.is_active).order_by(Honeypot.name)
            )
        ).scalars()
    )
    samples = await _newest_samples(db, user)
    counted = await db.execute(
        select(HoneypotEvent.honeypot_id, func.count())
        .where(
            HoneypotEvent.occurred_at >= datetime.now(UTC) - timedelta(hours=24),
            HoneypotEvent.ignored.is_(False),
        )
        .group_by(HoneypotEvent.honeypot_id)
    )
    events = {row[0]: row[1] for row in counted.all()}
    failures: dict[str, str] | None = None
    queue_length: int | None = None
    try:
        redis = request.app.state.redis
        failures = {
            _text(key): _text(value)
            for key, value in (await redis.hgetall(ssh_failures.KEY)).items()
        }
        if user.sees_every_company:
            queue_length = await redis.llen(_QUEUE)
    except Exception:
        # The rest is still worth having, and a missing metric is something
        # Prometheus can alert on (`absent()`).
        logger.warning("Metrics: Redis did not answer", exc_info=True)
    company_ids = visible_company_ids(user)
    readings = [
        prometheus_metrics.HoneypotReading(
            honeypot=honeypot,
            companies=[
                company.name
                for company in honeypot.companies
                if company_ids is None or company.id in company_ids
            ],
            writable=can_write_honeypot(user, honeypot),
            sample=samples.get(honeypot.id),
            events_24h=events.get(honeypot.id, 0),
            ssh_failures=prometheus_metrics.failures_of(failures, honeypot.id),
        )
        for honeypot in honeypots
    ]
    return Response(
        content=prometheus_metrics.render(readings, queue_length=queue_length),
        media_type=prometheus_metrics.CONTENT_TYPE,
    )


def _text(value: str | bytes) -> str:
    return value.decode() if isinstance(value, bytes) else value
