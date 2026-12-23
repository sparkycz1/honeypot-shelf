"""Regular reports (`NotificationReport`): when one is due, what it says and
sending it.

A weekly report covers the seven whole days before the day it is sent, a
monthly one the calendar month before it, both in the report's own time
zone, and compares them with the period before.

What it covers is worked out from what the owner can see at that moment;
every event query goes through `app.services.event_search`. The e-mail has
a plain-text and an HTML version. The HTML keeps all its styling in one
fixed `<style>` block, so the preview page can allow exactly that block in
its Content-Security-Policy (`PREVIEW_CSP`) and nothing else.
"""

from __future__ import annotations

import base64
import calendar
import hashlib
import logging
import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, date, datetime, time, timedelta
from functools import lru_cache
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, StrictUndefined, select_autoescape
from markupsafe import Markup
from sqlalchemy import case, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.auth.scope import honeypots_visible_to
from app.core.app_settings import effective_event_retention_days, get_or_create_app_settings
from app.core.config import get_settings
from app.core.timezones import zone
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.honeypot_reachability_sample import HoneypotReachabilitySample
from app.db.models.notification_report import (
    NotificationReport,
    ReportFrequency,
    ReportScope,
    ReportSection,
)
from app.db.models.user import User
from app.i18n import Locale, country_name, get_locale, translate
from app.services.attackers import Attacker, page_of_attackers
from app.services.event_search import EventFilters, event_conditions
from app.services.event_severity import LOGIN_TYPES
from app.services.geoip_display import is_internal_address
from app.services.honeypot_status import as_aware_utc
from app.services.notifications import deliver_report
from app.services.opencanary_logtypes import localized_logtype_label, logtype_label

logger = logging.getLogger(__name__)

TOP = 10
# Rows of the per-honeypot table; the busiest and the least available first.
MAX_HONEYPOT_ROWS = 50
# Below this availability a honeypot is listed among the things to look at.
LOW_AVAILABILITY = 99.0

_TEMPLATES = Path(__file__).resolve().parent.parent / "web" / "templates" / "email"
# A first, cheap filter for the database; `is_internal_address` decides.
_INTERNAL_PREFIXES = (
    *("10.", "172.", "192.168.", "100.", "127.", "169.254."),
    *("::1", "fc", "fd", "fe"),
)


# --- when -----------------------------------------------------------------


def _at(day: date, report: NotificationReport) -> datetime:
    local = datetime.combine(day, time(report.hour), tzinfo=zone(report.timezone))
    return local.astimezone(UTC)


def _day_in_month(year: int, month: int, day: int) -> date:
    return date(year, month, min(day, calendar.monthrange(year, month)[1]))


def next_run(report: NotificationReport, after: datetime) -> datetime:
    """The first time after `after` the report is due, in UTC."""
    today = after.astimezone(zone(report.timezone)).date()
    if report.frequency == ReportFrequency.WEEKLY:
        day = today + timedelta(days=(report.weekday - today.weekday()) % 7)
        due = _at(day, report)
        return due if due > after else _at(day + timedelta(days=7), report)
    due = _at(_day_in_month(today.year, today.month, report.day_of_month), report)
    if due > after:
        return due
    year, month = (today.year + 1, 1) if today.month == 12 else (today.year, today.month + 1)
    return _at(_day_in_month(year, month, report.day_of_month), report)


@dataclass(frozen=True)
class Period:
    """Whole days, `first` to `last` inclusive, in the report's time zone."""

    first: date
    last: date
    timezone: str

    @property
    def start(self) -> datetime:
        return self._midnight(self.first)

    @property
    def end(self) -> datetime:
        """The first moment after the period."""
        return self._midnight(self.last + timedelta(days=1))

    @property
    def days(self) -> list[date]:
        return [self.first + timedelta(days=n) for n in range((self.last - self.first).days + 1)]

    def _midnight(self, day: date) -> datetime:
        return datetime.combine(day, time(), tzinfo=zone(self.timezone)).astimezone(UTC)

    def bounds(self, day: date) -> tuple[datetime, datetime]:
        return self._midnight(day), self._midnight(day + timedelta(days=1))


def periods(report: NotificationReport, at: datetime) -> tuple[Period, Period]:
    """(what a report sent at `at` covers, the period before it)."""
    today = at.astimezone(zone(report.timezone)).date()
    if report.frequency == ReportFrequency.WEEKLY:
        last = today - timedelta(days=1)
        first = last - timedelta(days=6)
        before = (first - timedelta(days=7), first - timedelta(days=1))
    else:
        last = today.replace(day=1) - timedelta(days=1)
        first = last.replace(day=1)
        previous_last = first - timedelta(days=1)
        before = (previous_last.replace(day=1), previous_last)
    return (
        Period(first, last, report.timezone),
        Period(before[0], before[1], report.timezone),
    )


# --- what -----------------------------------------------------------------


@dataclass
class HoneypotRow:
    id: uuid.UUID
    name: str
    events: int = 0
    attackers: int = 0
    # Percent of the reachability checks it answered; None = never checked.
    availability: float | None = None


@dataclass
class ReportData:
    name: str
    period: Period
    # Empty: everything the owner can see.
    covers: list[str]
    honeypot_count: int
    events: int = 0
    attackers: int = 0
    logins: int = 0
    # None when the period before is no longer (or not yet) on record.
    previous_events: int | None = None
    previous_attackers: int | None = None
    availability: float | None = None
    # Set when older events of the period were already deleted: the first
    # whole day still on record.
    complete_since: date | None = None
    # (address, events), most events first: attacks from inside the network.
    internal: list[tuple[str, int]] = field(default_factory=list)
    unavailable: list[HoneypotRow] = field(default_factory=list)
    honeypots: list[HoneypotRow] = field(default_factory=list)
    days: list[tuple[date, int]] = field(default_factory=list)
    top_attackers: list[Attacker] = field(default_factory=list)
    # (country code, country name, events)
    countries: list[tuple[str, str, int]] = field(default_factory=list)
    # (event type, events)
    types: list[tuple[str, int]] = field(default_factory=list)
    sections: tuple[str, ...] = ()

    @property
    def quiet(self) -> bool:
        return self.events == 0

    @property
    def change_percent(self) -> int | None:
        if not self.previous_events:
            return None
        return round((self.events - self.previous_events) / self.previous_events * 100)


async def covered_honeypots(
    db: AsyncSession, user: User, report: NotificationReport
) -> list[tuple[uuid.UUID, str]]:
    """(id, name) of the honeypots the report is about, never one its owner
    can't see now."""
    query = honeypots_visible_to(user)
    if report.scope == ReportScope.COMPANY:
        own = {company.id for company in report.companies}
        if not user.sees_every_company:
            # Out of the company, but still seeing a honeypot it shares
            # with another one: that no longer comes under its name.
            own &= user.company_ids()
        query = query.where(Honeypot.companies.any(Company.id.in_(own)))
    elif report.scope == ReportScope.HONEYPOT:
        query = query.where(Honeypot.id.in_([honeypot.id for honeypot in report.honeypots]))
    rows = await db.execute(
        query.with_only_columns(
            Honeypot.id, Honeypot.name, maintain_column_froms=True
        ).order_by(Honeypot.name)
    )
    return [(honeypot_id, name) for honeypot_id, name in rows.all()]


async def _totals(db: AsyncSession, user: User, filters: EventFilters) -> tuple[int, int, int]:
    """(events, different addresses, attempts to get in)."""
    row = (
        await db.execute(
            select(
                func.count(),
                func.count(HoneypotEvent.src_ip.distinct()),
                func.count(case((HoneypotEvent.event_type.in_(sorted(LOGIN_TYPES)), 1))),
            ).where(*event_conditions(user, filters))
        )
    ).one()
    return row[0], row[1], row[2]


async def _internal(
    db: AsyncSession, user: User, filters: EventFilters
) -> list[tuple[str, int]]:
    rows = await db.execute(
        select(HoneypotEvent.src_ip, func.count())
        .where(
            *event_conditions(user, filters),
            or_(*(HoneypotEvent.src_ip.startswith(prefix) for prefix in _INTERNAL_PREFIXES)),
        )
        .group_by(HoneypotEvent.src_ip)
        .order_by(func.count().desc(), HoneypotEvent.src_ip)
    )
    return [(ip, count) for ip, count in rows.all() if ip and is_internal_address(ip)]


async def _per_day(
    db: AsyncSession, user: User, filters: EventFilters, period: Period
) -> list[tuple[date, int]]:
    # One counter per day in a single pass: the days are the report's own
    # (its time zone, 23 or 25 hours long at a clock change), which no SQL
    # date function shared by both databases could tell.
    counters = []
    for day in period.days:
        start, end = period.bounds(day)
        inside = (HoneypotEvent.occurred_at >= start) & (HoneypotEvent.occurred_at < end)
        counters.append(func.count(case((inside, 1))))
    row = (await db.execute(select(*counters).where(*event_conditions(user, filters)))).one()
    return list(zip(period.days, row, strict=True))


async def _fill_honeypots(
    db: AsyncSession, user: User, filters: EventFilters, period: Period, rows: list[HoneypotRow]
) -> float | None:
    """Events and availability per honeypot; returns the overall one."""
    by_id = {row.id: row for row in rows}
    counts = await db.execute(
        select(HoneypotEvent.honeypot_id, func.count(), func.count(HoneypotEvent.src_ip.distinct()))
        .where(*event_conditions(user, filters))
        .group_by(HoneypotEvent.honeypot_id)
    )
    for honeypot_id, events, addresses in counts.all():
        by_id[honeypot_id].events, by_id[honeypot_id].attackers = events, addresses

    checks = await db.execute(
        select(
            HoneypotReachabilitySample.honeypot_id,
            func.count(),
            func.count(case((HoneypotReachabilitySample.reachable.is_(True), 1))),
        )
        .where(
            HoneypotReachabilitySample.honeypot_id.in_(list(by_id)),
            HoneypotReachabilitySample.checked_at >= period.start,
            HoneypotReachabilitySample.checked_at < period.end,
        )
        .group_by(HoneypotReachabilitySample.honeypot_id)
    )
    all_checks = all_answered = 0
    for honeypot_id, total, answered in checks.all():
        by_id[honeypot_id].availability = _percent(answered, total)
        all_checks, all_answered = all_checks + total, all_answered + answered
    return _percent(all_answered, all_checks) if all_checks else None


def _percent(part: int, whole: int) -> float:
    """Rounded down to a tenth: 100 % must mean not one check failed."""
    return part * 1000 // whole / 10


async def _countries(
    db: AsyncSession, user: User, filters: EventFilters
) -> list[tuple[str, str, int]]:
    rows = await db.execute(
        select(
            HoneypotEvent.src_country_code, func.max(HoneypotEvent.src_country_name), func.count()
        )
        .where(*event_conditions(user, filters), HoneypotEvent.src_country_code.is_not(None))
        .group_by(HoneypotEvent.src_country_code)
        .order_by(func.count().desc(), HoneypotEvent.src_country_code)
        .limit(TOP)
    )
    return [(code, name or code, count) for code, name, count in rows.all() if code]


async def _types(db: AsyncSession, user: User, filters: EventFilters) -> list[tuple[str, int]]:
    rows = await db.execute(
        select(HoneypotEvent.event_type, func.count())
        .where(*event_conditions(user, filters))
        .group_by(HoneypotEvent.event_type)
        .order_by(func.count().desc(), HoneypotEvent.event_type)
        .limit(TOP)
    )
    return [(event_type, count) for event_type, count in rows.all()]


async def build(
    db: AsyncSession, user: User, report: NotificationReport, at: datetime
) -> ReportData:
    """The report as it is sent at `at`."""
    period, previous = periods(report, at)
    covered = await covered_honeypots(db, user, report)
    ids = tuple(honeypot_id for honeypot_id, _name in covered)
    last_moment = timedelta(microseconds=1)
    filters = EventFilters(
        honeypot_ids=ids, since=period.start, until=period.end - last_moment
    )
    covers: list[str] = []
    if report.scope == ReportScope.COMPANY:
        covers = [
            company.name
            for company in report.companies
            if user.sees_every_company or company.id in user.company_ids()
        ]
    elif report.scope == ReportScope.HONEYPOT:
        covers = [name for _id, name in covered]
    data = ReportData(
        name=report.name,
        period=period,
        covers=covers,
        honeypot_count=len(covered),
        sections=tuple(report.sections),
    )
    if not covered:
        return data

    data.events, data.attackers, data.logins = await _totals(db, user, filters)

    # Old events are deleted: half a period on record would read as a surge.
    app_settings = await get_or_create_app_settings(db)
    kept_since = at - timedelta(days=effective_event_retention_days(app_settings))
    if period.start < kept_since:
        data.complete_since = kept_since.astimezone(zone(report.timezone)).date() + timedelta(
            days=1
        )
    oldest = (
        await db.execute(
            select(func.min(HoneypotEvent.occurred_at)).where(
                HoneypotEvent.honeypot_id.in_(ids)
            )
        )
    ).scalar_one()
    if (
        previous.start >= kept_since
        and oldest is not None
        and as_aware_utc(oldest) < previous.start + timedelta(days=1)
    ):
        before = await _totals(
            db,
            user,
            replace(filters, since=previous.start, until=previous.end - last_moment),
        )
        data.previous_events, data.previous_attackers = before[:2]

    rows = [HoneypotRow(honeypot_id, name) for honeypot_id, name in covered]
    data.availability = await _fill_honeypots(db, user, filters, period, rows)
    data.unavailable = sorted(
        (r for r in rows if r.availability is not None and r.availability < LOW_AVAILABILITY),
        key=lambda r: (r.availability or 0, r.name),
    )[:TOP]
    data.internal = (await _internal(db, user, filters))[:TOP]
    if ReportSection.HONEYPOTS in report.sections:
        data.honeypots = sorted(rows, key=lambda r: (-r.events, r.name))[:MAX_HONEYPOT_ROWS]
    if ReportSection.DAYS in report.sections:
        data.days = await _per_day(db, user, filters, period)
    if ReportSection.ATTACKERS in report.sections:
        found, _more = await page_of_attackers(db, user, filters)
        data.top_attackers = found[:TOP]
    if ReportSection.COUNTRIES in report.sections:
        data.countries = await _countries(db, user, filters)
    if ReportSection.TYPES in report.sections:
        data.types = await _types(db, user, filters)
    return data


def as_dict(data: ReportData) -> dict[str, Any]:
    """The same figures for the REST API."""
    return {
        "name": data.name,
        "from": data.period.first.isoformat(),
        "to": data.period.last.isoformat(),
        "timezone": data.period.timezone,
        "honeypot_count": data.honeypot_count,
        "events": data.events,
        "attackers": data.attackers,
        "login_attempts": data.logins,
        "complete_since": data.complete_since.isoformat() if data.complete_since else None,
        "previous_events": data.previous_events,
        "previous_attackers": data.previous_attackers,
        "availability_percent": data.availability,
        "internal_sources": [{"src_ip": ip, "events": n} for ip, n in data.internal],
        "low_availability": [
            {"id": str(r.id), "name": r.name, "availability_percent": r.availability}
            for r in data.unavailable
        ],
        "honeypots": [
            {
                "id": str(r.id),
                "name": r.name,
                "events": r.events,
                "attackers": r.attackers,
                "availability_percent": r.availability,
            }
            for r in data.honeypots
        ],
        "days": [{"date": day.isoformat(), "events": n} for day, n in data.days],
        "top_attackers": [
            {
                "src_ip": a.src_ip,
                "events": a.events,
                "honeypots": a.honeypots,
                "country_code": a.country_code,
                "asn": a.asn,
                "as_name": a.as_name,
            }
            for a in data.top_attackers
        ],
        "countries": [{"code": c, "name": name, "events": n} for c, name, n in data.countries],
        "event_types": [
            {"event_type": value, "label": logtype_label(value), "events": n}
            for value, n in data.types
        ],
    }


# --- how it looks ---------------------------------------------------------


@lru_cache
def _style() -> str:
    return (_TEMPLATES / "report.css").read_text(encoding="utf-8")


@lru_cache
def preview_csp() -> str:
    """What the browser may do with the preview: show it with its own style
    block. No script, no request to anywhere."""
    digest = base64.b64encode(hashlib.sha256(_style().encode()).digest()).decode()
    return (
        f"default-src 'none'; style-src 'sha256-{digest}'; base-uri 'none';"
        " form-action 'none'; frame-ancestors 'none'"
    )


def _shown_day(value: date, locale: Locale) -> str:
    if locale.code == "cs":
        return f"{value.day}. {value.month}. {value.year}"
    return value.isoformat()


def _number(value: int) -> str:
    """12 345 with a no-break space, which reads the same in every language."""
    return f"{value:,}".replace(",", "\u00a0")


@lru_cache
def _templates() -> Environment:
    """HTML is escaped; plain text is not, or the reader would see "&amp;"."""
    return Environment(
        loader=FileSystemLoader(str(_TEMPLATES)),
        autoescape=select_autoescape(enabled_extensions=("html",), default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )


def owner_locale(user: User) -> Locale:
    return get_locale(user.locale, default=get_settings().default_language)


def render(data: ReportData, locale: Locale) -> tuple[str, str, str]:
    """(subject, plain text, HTML), in the owner's language."""

    def tr(key: str, **values: object) -> str:
        return translate(locale, key, **values)

    first, last = _shown_day(data.period.first, locale), _shown_day(data.period.last, locale)
    context: dict[str, Any] = {
        "data": data,
        "tr": tr,
        "number": _number,
        "country": lambda code, name: country_name(locale, code, name),
        "percent": lambda value: f"{value} %".replace(".", "," if locale.code == "cs" else "."),
        "day": lambda value: _shown_day(value, locale),
        "event_label": lambda value: localized_logtype_label(tr, value),
        "period": tr("report.period", first=first, last=last),
        "most_events_a_day": max((n for _day, n in data.days), default=0) or 1,
        "lang": locale.code,
        "style": Markup(_style()),  # nosec B704 - a file of this app, no user input  # noqa: S704
    }
    templates = _templates()
    subject = tr("report.subject", name=data.name, first=first, last=last)
    return (
        # A line break in a name must not start another header.
        " ".join(subject.split()),
        templates.get_template("report.txt").render(context),
        templates.get_template("report.html").render(context),
    )


# --- sending --------------------------------------------------------------


def recipients_of(report: NotificationReport, user: User) -> list[str]:
    return list(report.recipients) or ([user.email] if user.email else [])


async def send(
    db: AsyncSession,
    user: User,
    report: NotificationReport,
    at: datetime,
    *,
    recipients: Iterable[str] | None = None,
    even_if_quiet: bool = False,
) -> list[str]:
    """Send the report as of `at`; returns the addresses it could not be
    delivered to (each with its reason in the owner's send history)."""
    addresses = list(recipients) if recipients is not None else recipients_of(report, user)
    if not addresses:
        return []
    data = await build(db, user, report, at)
    if data.honeypot_count == 0 or (data.quiet and report.skip_if_quiet and not even_if_quiet):
        return []
    subject, text, html = render(data, owner_locale(user))
    app_settings = await get_or_create_app_settings(db)
    user_id = user.id
    failed = [
        address
        for address in addresses
        if await deliver_report(
            app_settings,
            db,
            user_id=user_id,
            to_address=address,
            subject=subject,
            body=text,
            html=html,
        )
    ]
    if len(failed) < len(addresses):
        report.last_sent_at = datetime.now(UTC)
        await db.commit()
    return failed
