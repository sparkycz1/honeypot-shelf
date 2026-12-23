"""The Map page — where honeypot alerts are coming from, geographically.
Company-scoped exactly like the Dashboard (`app.web.routes.dashboard`):
every user sees the sum across every company they have access to, a
superadmin sees every company. Reads only the geo columns
`app.tasks.jobs._poll_honeypot_canary_log` already resolved and stored on
`HoneypotEvent` at ingestion time (see `app.services.geoip`'s module
docstring for why) — this route does no GeoIP lookups of its own.

**Deliberately only ever plots a public source IP** — `src_latitude`/
`src_longitude`/`src_country_code` are `None` for any event whose `src_ip`
was private/reserved/malformed, or wasn't resolved at all (GeoIP not
configured, or ingested before it was) — see `app.services.geoip`. Those
rows are simply excluded here, not shown as "unknown location" dots; a
company's own internal scanning/testing traffic hitting its own honeypot
from inside its LAN has no real-world location to plot.

**Real coastlines, no country borders/labels** — the landmass silhouette
under the dots is traced from Natural Earth's public-domain 1:110m land
outline, projected with the exact same Plate Carrée formula as every
`src_latitude`/`src_longitude` dot on top of it (see
`app.services.geoip_display.WORLD_LAND_PATH`'s own docstring for how
that's built). No country borders or place labels — just enough
geography to tell at a glance where a cluster of dots actually is,
without turning this into a full political map. The page itself is
pannable/zoomable (`app/web/static/js/map-zoom.js` — wheel, drag,
pinch, or the +/-/reset buttons), for the same reason: a screenful of
dots at world scale hides exactly the clustering a company with lots of
regional traffic most wants to see.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

from fastapi import APIRouter, Depends, Request
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.auth.scope import companies_visible_to
from app.db.models.company import Company
from app.db.models.geoip_database import SINGLETON_ID as GEOIP_SINGLETON_ID
from app.db.models.geoip_database import GeoipDatabase
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.user import User
from app.db.session import get_db
from app.i18n import Locale, country_name, get_locale
from app.services.event_search import (
    RANGES,
    EventFilters,
    event_conditions,
    parse_uuid,
    range_start,
)
from app.services.geoip_display import (
    WORLD_LAND_PATH,
    country_flag,
    dot_radius,
    is_internal_address,
    project,
)
from app.web.templating import templates

router = APIRouter()

_TOP_COUNTRIES_LIMIT = 20
# Of the page; the REST API counts everything unless asked otherwise.
DEFAULT_RANGE = "30d"
_MAP_WIDTH = 760
_MAP_HEIGHT = 380


@dataclass(frozen=True)
class MapDot:
    x: float
    y: float
    radius: float
    label: str
    # The Events page, narrowed to this place.
    href: str


_TOP_INTERNAL_SOURCES = 10
# Unlocated sources looked at to find that many internal ones (a public
# address the GeoIP database simply doesn't know is unlocated too).
_UNLOCATED_SOURCES_SCANNED = 100


async def _build_map_context(
    db: AsyncSession,
    user: User,
    *,
    locale: Locale | None = None,
    range_key: str = "all",
    company_id: str = "",
) -> dict[str, object]:
    """`locale`: the viewer's, for country names; the REST API leaves it out
    and always gets them in English."""
    locale = locale or get_locale(None)
    filters = EventFilters(since=range_start(range_key), company_id=parse_uuid(company_id))
    # What the links to the Events page carry over.
    carried = {
        key: value
        for key, value in (
            ("range", range_key if range_key in RANGES else ""),
            ("company_id", str(filters.company_id or "")),
        )
        if value
    }
    scope_filters = event_conditions(user, filters)

    location_rows = (
        await db.execute(
            select(
                HoneypotEvent.src_country_code,
                HoneypotEvent.src_country_name,
                HoneypotEvent.src_city_name,
                HoneypotEvent.src_latitude,
                HoneypotEvent.src_longitude,
                func.count().label("event_count"),
            )
            .where(
                *scope_filters,
                HoneypotEvent.src_latitude.is_not(None),
                HoneypotEvent.src_longitude.is_not(None),
            )
            .group_by(
                HoneypotEvent.src_country_code,
                HoneypotEvent.src_country_name,
                HoneypotEvent.src_city_name,
                HoneypotEvent.src_latitude,
                HoneypotEvent.src_longitude,
            )
        )
    ).all()

    country_rows = (
        await db.execute(
            select(
                HoneypotEvent.src_country_code,
                HoneypotEvent.src_country_name,
                func.count().label("event_count"),
            )
            .where(*scope_filters, HoneypotEvent.src_country_code.is_not(None))
            .group_by(HoneypotEvent.src_country_code, HoneypotEvent.src_country_name)
            .order_by(func.count().desc())
            .limit(_TOP_COUNTRIES_LIMIT)
        )
    ).all()

    max_count = max((row.event_count for row in location_rows), default=0)
    dots = [
        MapDot(
            *project(row.src_latitude, row.src_longitude, _MAP_WIDTH, _MAP_HEIGHT),
            radius=dot_radius(row.event_count, max_count),
            label=(
                f"{row.src_city_name + ', ' if row.src_city_name else ''}"
                f"{country_name(locale, row.src_country_code, row.src_country_name)}"
                f": {row.event_count}"
            ),
            href="/events?"
            + urlencode(
                {
                    "country": row.src_country_code or "",
                    **({"city": row.src_city_name} if row.src_city_name else {}),
                    **carried,
                }
            ),
        )
        for row in location_rows
    ]

    top_countries = [
        {
            "code": row.src_country_code,
            "name": country_name(locale, row.src_country_code, row.src_country_name),
            "flag": country_flag(row.src_country_code),
            "count": row.event_count,
            "href": "/events?" + urlencode({"country": row.src_country_code, **carried}),
        }
        for row in country_rows
    ]

    geoip_status = await db.get(GeoipDatabase, GEOIP_SINGLETON_ID)
    geoip_ready = geoip_status is not None and geoip_status.mmdb_data is not None

    total_events_result = await db.execute(
        select(func.count()).select_from(HoneypotEvent).where(*scope_filters)
    )
    total_events = total_events_result.scalar_one()
    located_events = sum(row.event_count for row in location_rows)

    # Sources with no location at all: mostly the internal network, which
    # is the whole picture on an installation that only watches a LAN.
    unlocated_rows = (
        await db.execute(
            select(HoneypotEvent.src_ip, func.count().label("event_count"))
            .where(
                *scope_filters,
                HoneypotEvent.src_ip.is_not(None),
                HoneypotEvent.src_country_code.is_(None),
            )
            .group_by(HoneypotEvent.src_ip)
            .order_by(func.count().desc())
            .limit(_UNLOCATED_SOURCES_SCANNED)
        )
    ).all()
    top_internal = [
        {"src_ip": row.src_ip, "count": row.event_count}
        for row in unlocated_rows
        if is_internal_address(row.src_ip)
    ][:_TOP_INTERNAL_SOURCES]

    return {
        # The same points unprojected, for the REST API (`/api/v1/dashboard/map`).
        "locations": [
            {
                "country_code": row.src_country_code,
                "country_name": row.src_country_name,
                "city": row.src_city_name,
                "latitude": row.src_latitude,
                "longitude": row.src_longitude,
                "count": row.event_count,
            }
            for row in location_rows
        ],
        "dots": dots,
        "top_countries": top_countries,
        "top_internal": top_internal,
        "map_width": _MAP_WIDTH,
        "map_height": _MAP_HEIGHT,
        "world_land_path": WORLD_LAND_PATH,
        "geoip_ready": geoip_ready,
        "total_events": total_events,
        "located_events": located_events,
        "is_superadmin": user.is_superadmin,
        "range_key": range_key if range_key in RANGES else "all",
        "ranges": [*RANGES, "all"],
        "company_id": filters.company_id,
        "companies": list(
            (await db.execute(companies_visible_to(user).order_by(Company.name))).scalars()
        ),
        "query": carried,
        "query_string": urlencode({"range": range_key, **carried}),
    }


@router.get("/map")
async def map_page(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    range: str = DEFAULT_RANGE,
    company_id: str = "",
) -> object:
    context = await _build_map_context(
        db, user, locale=request.state.locale, range_key=range, company_id=company_id
    )
    return templates.TemplateResponse(request, "map/index.html", context)


@router.get("/map/panel")
async def map_panel(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    range: str = DEFAULT_RANGE,
    company_id: str = "",
) -> object:
    """The live-refreshed content div's own fetch target (see
    map/index.html) — same query as the full page, rendering just the
    inner partial."""
    context = await _build_map_context(
        db, user, locale=request.state.locale, range_key=range, company_id=company_id
    )
    return templates.TemplateResponse(request, "partials/_map_content.html", context)
