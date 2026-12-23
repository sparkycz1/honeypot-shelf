"""REST API for the Dashboard's trend snapshots — the raw daily series
behind the Dashboard's SVG chart, for anyone who wants to graph it
externally (Grafana, a spreadsheet, ...). Read-only.

Unlike debcontrol's single fleet-wide `FleetSnapshot`, this app's
`CompanySnapshot` is per-company — a superadmin sees every company's
series; a company-scoped account only ever sees its own, scoped the same
way `honeypots_visible_to`/`companies_visible_to` scope everything else
(see `app.auth.scope`).
"""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_api_token_user
from app.auth.scope import visible_company_ids, writable_company_ids
from app.db.models.company_snapshot import CompanySnapshot
from app.db.models.user import User
from app.db.session import get_db
from app.web.routes.map import _build_map_context

router = APIRouter(prefix="/api/v1/dashboard")

_view = Depends(get_api_token_user)


def _snapshot_to_dict(snapshot: CompanySnapshot, *, with_updates: bool) -> dict[str, object]:
    """`with_updates` is False for a company the account may only read: the
    three update counts are then null."""
    return {
        "company_id": str(snapshot.company_id),
        "date": snapshot.snapshot_date.isoformat(),
        "honeypot_count": snapshot.honeypot_count,
        "honeypots_online": snapshot.honeypots_online,
        "event_count": snapshot.event_count,
        "honeypots_reachable": snapshot.honeypots_reachable,
        "needs_updates": snapshot.needs_updates if with_updates else None,
        "needs_security_updates": snapshot.needs_security_updates if with_updates else None,
        "needs_reboot": snapshot.needs_reboot if with_updates else None,
    }


@router.get("/trends", dependencies=[_view])
async def dashboard_trends_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Every retained daily snapshot, oldest first, for every company this
    account can see — whatever the retention purge
    (`app.tasks.jobs.purge_old_company_snapshots`) has left in the table,
    with no further filtering here (mirrors the web Dashboard)."""
    query = select(CompanySnapshot).order_by(CompanySnapshot.snapshot_date.asc())
    company_ids = visible_company_ids(user)
    if company_ids is not None:
        query = query.where(CompanySnapshot.company_id.in_(company_ids))
    result = await db.execute(query)
    snapshots = list(result.scalars().all())
    writable = writable_company_ids(user)
    return {
        "snapshots": [
            _snapshot_to_dict(s, with_updates=writable is None or s.company_id in writable)
            for s in snapshots
        ]
    }


@router.get("/map", dependencies=[_view])
async def dashboard_map_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
    range: str = "all",
    company_id: str = "",
) -> dict[str, object]:
    """`range` is 1h, 24h, 7d, 30d or all; `company_id` one company. The Map
    page's data: every located event source (latitude,
    longitude, how many events), the top countries, the busiest internal
    sources, and whether a GeoIP database is installed — scoped to the
    companies this account can see, ignored events left out, exactly like
    the web Map."""
    context = await _build_map_context(db, user, range_key=range, company_id=company_id)
    return {
        key: context[key]
        for key in (
            "geoip_ready",
            "total_events",
            "located_events",
            "locations",
            "top_countries",
            "top_internal",
        )
    }
