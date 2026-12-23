"""The Dashboard — the one page every user lands on after login. Per the
product brief: every user (whatever their access level) sees the *sum*
across every company they have access to; a superadmin sees the sum
across every company, plus a per-company breakdown — now also shown to a
non-superadmin holding membership in more than one company, since "sum
across your companies" stops being obviously readable once there's more
than one of them.

Scoped entirely through `app.auth.scope.visible_company_ids` — `None` for
a superadmin (no filter, i.e. every company), a set of ids otherwise (any
number, including a single one — the common case).
"""

from __future__ import annotations

import uuid
from datetime import UTC, date, datetime, time, timedelta

from fastapi import APIRouter, Depends, Form, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy import ColumnElement, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.dependencies import get_current_user
from app.auth.scope import can_write_honeypot, visible_company_ids, writable_company_ids
from app.core.app_settings import get_or_create_app_settings
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.db.honeypot_columns import honeypot_of, without_details
from app.db.models.company import Company
from app.db.models.company_snapshot import CompanySnapshot
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_company import honeypot_companies
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.user import User
from app.db.session import get_db
from app.services import attention, dashboard_layout
from app.services.canary_activity_history import load_activity_history
from app.services.honeypot_status import is_online, offline_cutoff
from app.services.opencanary_logtypes import localized_logtype_label
from app.web.templating import t, templates

router = APIRouter()

_RECENT_EVENTS_LIMIT = 20


def _event_company_filter(company_ids: set[uuid.UUID]) -> ColumnElement[bool]:
    return HoneypotEvent.honeypot.has(Honeypot.companies.any(Company.id.in_(company_ids)))


async def _events_last_day_by_company(db: AsyncSession, now: datetime) -> dict[uuid.UUID, int]:
    per_honeypot = (
        select(HoneypotEvent.honeypot_id, func.count().label("events"))
        .where(
            HoneypotEvent.occurred_at >= now - timedelta(days=1),
            HoneypotEvent.ignored.is_(False),
        )
        .group_by(HoneypotEvent.honeypot_id)
        .subquery()
    )
    rows = await db.execute(
        select(honeypot_companies.c.company_id, func.sum(per_honeypot.c.events))
        .join(per_honeypot, per_honeypot.c.honeypot_id == honeypot_companies.c.honeypot_id)
        .group_by(honeypot_companies.c.company_id)
    )
    return {company_id: int(events) for company_id, events in rows}


async def _build_dashboard_context(
    request: Request, db: AsyncSession, user: User
) -> dict[str, object]:
    company_ids = visible_company_ids(user)
    settings_row = await get_or_create_app_settings(db)

    honeypot_query = select(Honeypot)
    if company_ids is not None:
        honeypot_query = honeypot_query.where(Honeypot.companies.any(Company.id.in_(company_ids)))
    honeypots = (
        (
            await db.execute(
                honeypot_query.options(*without_details(*attention.READS)).order_by(Honeypot.name)
            )
        )
        .scalars()
        .all()
    )

    offline_after = offline_cutoff()
    online_count = sum(1 for h in honeypots if is_online(h.last_seen_at, cutoff=offline_after))
    honeypot_stats = {
        "total": len(honeypots),
        "online": online_count,
        "offline": len(honeypots) - online_count,
        # The other, independent signal: the SSH port does not answer.
        "ssh_unreachable": sum(1 for h in honeypots if h.is_reachable is False),
        "security_updates": sum(
            1
            for h in honeypots
            if h.security_upgradable_count and can_write_honeypot(user, h)
        ),
    }

    now = datetime.now(UTC)
    # Both counts in one pass over the last week.
    event_query = (
        select(
            func.count().filter(HoneypotEvent.occurred_at >= now - timedelta(days=1)),
            func.count(),
        )
        .select_from(HoneypotEvent)
        .where(
            HoneypotEvent.ignored.is_(False),
            HoneypotEvent.occurred_at >= now - timedelta(days=7),
        )
    )
    if company_ids is not None:
        event_query = event_query.where(_event_company_filter(company_ids))
    last_24h, last_7d = (await db.execute(event_query)).one()
    event_stats = {"last_24h": last_24h, "last_7d": last_7d}

    recent_query = (
        select(HoneypotEvent)
        .where(HoneypotEvent.ignored.is_(False))
        .options(honeypot_of(HoneypotEvent.honeypot))
        .order_by(HoneypotEvent.occurred_at.desc())
        .limit(_RECENT_EVENTS_LIMIT)
    )
    if company_ids is not None:
        recent_query = recent_query.where(_event_company_filter(company_ids))
    recent_events = (await db.execute(recent_query)).scalars().all()

    # Fleet-wide (or, for a company-scoped account, its own companies')
    # "what kind of activity" breakdown — the same per-type bucketing the
    # honeypot Activity tab uses (`app.services.canary_activity_history`),
    # just counted across every honeypot in scope instead of one, in the
    # database, so a flood (portscan) is counted in full.
    activity_conditions: list[ColumnElement[bool]] = [
        HoneypotEvent.occurred_at >= now - timedelta(days=1),
        HoneypotEvent.occurred_at <= now,
        HoneypotEvent.ignored.is_(False),
    ]
    if company_ids is not None:
        activity_conditions.append(_event_company_filter(company_ids))
    activity = await load_activity_history(
        db,
        activity_conditions,
        "24h",
        now=now,
        label_of=lambda logtype: localized_logtype_label(lambda key: t(request, key), logtype),
        other_label=t(request, "dashboard.activity_other"),
    )

    company_count = None
    company_breakdown = None
    show_breakdown = user.is_superadmin or (company_ids is not None and len(company_ids) > 1)
    if show_breakdown:
        companies_query = select(Company)
        if company_ids is not None:
            companies_query = companies_query.where(Company.id.in_(company_ids))
        companies = (await db.execute(companies_query)).scalars().all()
        company_count = len(companies)
        company_breakdown = []
        # One grouped query for every company, not one per company. A
        # honeypot shared by two companies counts for both.
        events_by_company = await _events_last_day_by_company(db, now)
        honeypots_by_company: dict[uuid.UUID, list[Honeypot]] = {}
        for honeypot in honeypots:
            for owner in honeypot.companies:
                honeypots_by_company.setdefault(owner.id, []).append(honeypot)
        for company in companies:
            company_honeypots = honeypots_by_company.get(company.id, [])
            company_online = sum(
                1 for h in company_honeypots if is_online(h.last_seen_at, cutoff=offline_after)
            )
            company_breakdown.append(
                {
                    "company_id": company.id,
                    "company_name": company.name,
                    "honeypot_count": len(company_honeypots),
                    "online_count": company_online,
                    "reachable_count": sum(1 for h in company_honeypots if h.is_reachable),
                    "events_24h": events_by_company.get(company.id, 0),
                }
            )

    snapshot_query = select(CompanySnapshot).order_by(CompanySnapshot.snapshot_date)
    if company_ids is not None:
        snapshot_query = snapshot_query.where(CompanySnapshot.company_id.in_(company_ids))
    daily_snapshots = (await db.execute(snapshot_query)).scalars().all()
    # One point per day for the trend charts: a day's rows (one per
    # company in view) summed, drawn at midnight UTC — the chart cards the
    # Monitoring tab uses need datetimes.
    by_day: dict[date, dict[str, int]] = {}
    # "Needs updates" counts only the companies the account may write.
    writable_ids = writable_company_ids(user)
    for snapshot in daily_snapshots:
        day = by_day.setdefault(
            snapshot.snapshot_date, {"events": 0, "online": 0, "needs_updates": 0}
        )
        day["events"] += snapshot.event_count
        day["online"] += snapshot.honeypots_online
        if writable_ids is None or snapshot.company_id in writable_ids:
            day["needs_updates"] += snapshot.needs_updates
    trend_days = sorted(by_day)

    return {
        # base.html normally sets this itself (`{% set current_user =
        # request.state.user %}`) for a full page render, but the panel
        # route below renders this same content standalone, without
        # extending base.html at all — pass it explicitly so both call
        # sites work.
        "current_user": user,
        "honeypot_stats": honeypot_stats,
        "event_stats": event_stats,
        "attention": attention.entries(user, honeypots),
        "attention_applies": bool(honeypots),
        "recent_events": recent_events,
        "company_count": company_count,
        "company_breakdown": company_breakdown,
        "daily_snapshots": daily_snapshots,
        "trend_timestamps": [datetime.combine(d, time.min, tzinfo=UTC) for d in trend_days],
        "trend_events": [by_day[d]["events"] for d in trend_days],
        "trend_online": [by_day[d]["online"] for d in trend_days],
        "trend_needs_updates": [by_day[d]["needs_updates"] for d in trend_days],
        "dashboard_trends_retention_days": settings_row.dashboard_trends_retention_days,
        "activity": activity,
        # Which sections this account wants, and in what order
        # (`app.services.dashboard_layout`).
        "layout": dashboard_layout.resolve(user.dashboard_layout),
    }


@router.get("/dashboard")
async def dashboard(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> object:
    context = await _build_dashboard_context(request, db, user)
    layout = context["layout"]
    assert isinstance(layout, dashboard_layout.Layout)
    activity = context["activity"]
    # Only sections with something to show are offered for arranging.
    present = {
        "attention": bool(context["attention_applies"]),
        "overview": True,
        "companies": bool(context["company_breakdown"]),
        "trend": bool(context["trend_timestamps"]),
        "types": bool(getattr(activity, "counts_by_type", None)),
        "recent": True,
    }
    context["arrangeable"] = [key for key in layout.order if present[key]]
    context["layout_open"] = request.query_params.get("arrange") == "1"
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    context["csrf_token"] = csrf_token
    response = templates.TemplateResponse(request, "dashboard/index.html", context)
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.post("/dashboard/layout", dependencies=[Depends(verify_csrf)])
async def update_dashboard_layout(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
    action: str = Form(""),
    section: str = Form(""),
) -> Response:
    """One step of arranging the account's own Dashboard: move a section up
    or down, hide or show it, or go back to the default. Only the account's
    own preference changes, so it is not audited (like the theme and the
    list's view mode)."""
    layout = dashboard_layout.resolve(user.dashboard_layout)
    try:
        if action == "reset":
            layout = dashboard_layout.DEFAULT
        elif action in ("up", "down"):
            layout = dashboard_layout.move(layout, section, up=action == "up")
        elif action in ("hide", "show"):
            layout = dashboard_layout.set_hidden(layout, section, hidden=action == "hide")
        else:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown action.")
    except dashboard_layout.UnknownSectionError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown section."
        ) from None
    # The signed-in user comes from the auth middleware's own session;
    # the change has to be made on this request's.
    account = await db.get(User, user.id)
    if account is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Account not found.")
    account.dashboard_layout = dashboard_layout.to_store(layout)
    await db.commit()
    return RedirectResponse(url="/dashboard?arrange=1", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/dashboard/panel")
async def dashboard_panel(
    request: Request,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
) -> object:
    """The live-refreshed content div's own fetch target (see
    dashboard/index.html) — a plain re-read of whatever's currently in the
    DB, no different from the full page's own query, just rendering the
    inner partial alone."""
    context = await _build_dashboard_context(request, db, user)
    return templates.TemplateResponse(request, "partials/_dashboard_content.html", context)
