"""The Attackers page (`/events/attackers`) and its REST API twin: one row
per source address over a period, instead of one per event — how many
events it caused, on how many honeypots, since when, and which network it
belongs to.

Everything goes through `app.services.event_search`, so an account only
ever counts events of the honeypots it may see.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from sqlalchemy import ColumnElement, Select, and_, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.scope import visible_company_ids
from app.db.models.honeypot_company import honeypot_companies
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.user import User
from app.services.event_search import EventFilters, event_conditions
from app.services.event_severity import SCAN, worst
from app.services.geoip import get_asn_reader, lookup_provider

PAGE_SIZE = 50
TOP_PROVIDERS = 10
SORTS = ("events", "honeypots", "last_seen")


@dataclass
class Attacker:
    src_ip: str
    events: int
    honeypots: int
    first_seen: datetime
    last_seen: datetime
    country_code: str | None = None
    country_name: str | None = None
    asn: int | None = None
    as_name: str | None = None
    # How many of the companies the account may see it reached.
    companies: int = 0
    # (event type, events), most frequent first.
    event_types: list[tuple[str, int]] = field(default_factory=list)
    severity: str = SCAN


@dataclass(frozen=True)
class Provider:
    asn: int
    name: str | None
    addresses: int
    events: int


def _reached_companies(user: User, filters: EventFilters) -> Select[str | None, int]:
    """(address, how many of the companies `user` may see it reached) — also
    companies other than the one `filters` picks."""
    filters = replace(filters, company_id=None)
    query = (
        select(HoneypotEvent.src_ip, func.count(honeypot_companies.c.company_id.distinct()))
        .join(honeypot_companies, honeypot_companies.c.honeypot_id == HoneypotEvent.honeypot_id)
        .where(*event_conditions(user, filters), HoneypotEvent.src_ip.is_not(None))
        .group_by(HoneypotEvent.src_ip)
    )
    company_ids = visible_company_ids(user)
    if company_ids is not None:
        query = query.where(honeypot_companies.c.company_id.in_(company_ids))
    return query


async def _add_origins(
    db: AsyncSession, by_ip: dict[str, Attacker], conditions: list[ColumnElement[bool]]
) -> None:
    """Where each address belongs, as its newest located event says: an
    address can move, and code and name must come from the same event."""
    located = (
        *conditions,
        or_(HoneypotEvent.src_country_code.is_not(None), HoneypotEvent.src_asn.is_not(None)),
    )
    newest = (
        select(HoneypotEvent.src_ip, func.max(HoneypotEvent.occurred_at).label("at"))
        .where(*located)
        .group_by(HoneypotEvent.src_ip)
        .subquery()
    )
    rows = await db.execute(
        select(
            HoneypotEvent.src_ip,
            HoneypotEvent.src_country_code,
            HoneypotEvent.src_country_name,
            HoneypotEvent.src_asn,
            HoneypotEvent.src_as_name,
        )
        .join(
            newest,
            and_(
                newest.c.src_ip == HoneypotEvent.src_ip, newest.c.at == HoneypotEvent.occurred_at
            ),
        )
        .where(*located)
    )
    for src_ip, country_code, country_name, asn, as_name in rows.all():
        attacker = by_ip[str(src_ip)]
        attacker.country_code, attacker.country_name = country_code, country_name
        attacker.asn, attacker.as_name = asn, as_name


async def page_of_attackers(
    db: AsyncSession,
    user: User,
    filters: EventFilters,
    *,
    page: int = 1,
    sort: str = "events",
    min_honeypots: int = 1,
    min_companies: int = 1,
) -> tuple[list[Attacker], bool]:
    """One page of source addresses, and whether there is another."""
    events = func.count()
    honeypots = func.count(HoneypotEvent.honeypot_id.distinct())
    last_seen = func.max(HoneypotEvent.occurred_at)
    order: ColumnElement[Any] = events
    if sort == "honeypots":
        order = honeypots
    elif sort == "last_seen":
        order = last_seen
    query = (
        select(
            HoneypotEvent.src_ip,
            events,
            honeypots,
            func.min(HoneypotEvent.occurred_at),
            last_seen,
        )
        .where(*event_conditions(user, filters), HoneypotEvent.src_ip.is_not(None))
        .group_by(HoneypotEvent.src_ip)
        .order_by(order.desc(), last_seen.desc(), HoneypotEvent.src_ip)
        .offset((max(page, 1) - 1) * PAGE_SIZE)
        .limit(PAGE_SIZE + 1)
    )
    if min_honeypots > 1:
        query = query.having(honeypots >= min_honeypots)
    if min_companies > 1:
        several = _reached_companies(user, filters).having(
            func.count(honeypot_companies.c.company_id.distinct()) >= min_companies
        )
        query = query.where(
            HoneypotEvent.src_ip.in_(
                several.with_only_columns(HoneypotEvent.src_ip, maintain_column_froms=True)
            )
        )
    # `src_ip` is never NULL here (see the WHERE above).
    found = [Attacker(str(row[0]), *row[1:]) for row in (await db.execute(query)).all()]
    attackers, has_more = found[:PAGE_SIZE], len(found) > PAGE_SIZE
    if not attackers:
        return [], False

    by_ip = {attacker.src_ip: attacker for attacker in attackers}
    on_page = HoneypotEvent.src_ip.in_(list(by_ip))
    for src_ip, count in (await db.execute(_reached_companies(user, filters).where(on_page))).all():
        by_ip[str(src_ip)].companies = count
    await _add_origins(db, by_ip, [*event_conditions(user, filters), on_page])
    types = await db.execute(
        select(HoneypotEvent.src_ip, HoneypotEvent.event_type, func.count())
        .where(*event_conditions(user, filters), on_page)
        .group_by(HoneypotEvent.src_ip, HoneypotEvent.event_type)
        .order_by(func.count().desc(), HoneypotEvent.event_type)
    )
    for src_ip, event_type, count in types.all():
        by_ip[str(src_ip)].event_types.append((event_type, count))

    # Events from before the provider database was set up carry no provider.
    asn_reader = await get_asn_reader(db)
    for attacker in attackers:
        attacker.severity = worst((t for t, _count in attacker.event_types), attacker.src_ip)
        if attacker.asn is None:
            provider = lookup_provider(asn_reader, attacker.src_ip)
            if provider is not None:
                attacker.asn, attacker.as_name = provider.asn, provider.name
    return attackers, has_more


async def count_attackers(db: AsyncSession, user: User, filters: EventFilters) -> int:
    """How many different addresses the period holds, before the "on
    several honeypots/companies" conditions."""
    return (
        await db.execute(
            select(func.count(HoneypotEvent.src_ip.distinct())).where(
                *event_conditions(user, filters)
            )
        )
    ).scalar_one()


async def top_providers(db: AsyncSession, user: User, filters: EventFilters) -> list[Provider]:
    """The networks most events came from. Empty without the provider
    database."""
    rows = await db.execute(
        select(
            HoneypotEvent.src_asn,
            func.max(HoneypotEvent.src_as_name),
            func.count(HoneypotEvent.src_ip.distinct()),
            func.count(),
        )
        .where(*event_conditions(user, filters), HoneypotEvent.src_asn.is_not(None))
        .group_by(HoneypotEvent.src_asn)
        .order_by(func.count().desc())
        .limit(TOP_PROVIDERS)
    )
    return [
        Provider(asn, name, addresses, events)
        for asn, name, addresses, events in rows.all()
        if asn is not None
    ]
