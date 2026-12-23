"""Regular reports (`app.services.reports`, the web pages and the API)."""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import UTC, date, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.auth.api_tokens import create_api_token
from app.core.app_settings import get_or_create_app_settings
from app.db.models.company import Company
from app.db.models.company_membership import CompanyMembership
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.honeypot_reachability_sample import HoneypotReachabilitySample
from app.db.models.notification_log import NotificationKind, NotificationLog
from app.db.models.notification_report import NotificationReport
from app.db.models.user import AccessLevel, User
from app.i18n import get_locale
from app.services import reports
from app.tasks import jobs
from tests.conftest import _create_user, create_company

ALL_SECTIONS = ["honeypots", "days", "attackers", "countries", "types"]


def _report(**values: Any) -> NotificationReport:
    defaults: dict[str, Any] = {
        "name": "Monthly",
        "is_enabled": True,
        "scope": "all",
        "frequency": "monthly",
        "sections": ALL_SECTIONS,
        "weekday": 0,
        "day_of_month": 1,
        "hour": 7,
        "timezone": "Europe/Prague",
        "recipients": [],
        "skip_if_quiet": False,
    }
    return NotificationReport(**(defaults | values))


@pytest.mark.parametrize(
    ("values", "after", "expected"),
    [
        # 7:00 in Prague is 6:00 UTC in winter, 5:00 in summer.
        ({}, "2026-12-23T12:00", "2027-01-01T06:00"),
        ({"day_of_month": 31}, "2027-02-01T12:00", "2027-02-28T06:00"),
        ({"day_of_month": 31}, "2027-02-28T06:00", "2027-03-31T05:00"),
        ({"day_of_month": 23}, "2026-12-23T05:00", "2026-12-23T06:00"),
        # 2026-12-23 is a Wednesday.
        ({"frequency": "weekly"}, "2026-12-23T12:00", "2026-12-28T06:00"),
        ({"frequency": "weekly", "weekday": 2}, "2026-12-23T05:00", "2026-12-23T06:00"),
        ({"frequency": "weekly", "weekday": 2}, "2026-12-23T06:00", "2026-12-30T06:00"),
    ],
)
def test_next_run(values: dict[str, Any], after: str, expected: str) -> None:
    result = reports.next_run(_report(**values), datetime.fromisoformat(after + "+00:00"))
    assert result == datetime.fromisoformat(expected + "+00:00")


def test_periods() -> None:
    at = datetime(2026, 12, 1, 6, tzinfo=UTC)
    period, before = reports.periods(_report(), at)
    assert (period.first, period.last) == (date(2026, 11, 1), date(2026, 11, 30))
    assert (before.first, before.last) == (date(2026, 10, 1), date(2026, 10, 31))
    # Midnight in Prague; October has the hour more of the clock change.
    assert period.start == datetime(2026, 10, 31, 23, tzinfo=UTC)
    assert before.end - before.start == timedelta(days=31, hours=1)

    period, before = reports.periods(_report(frequency="weekly"), at)
    assert (period.first, period.last) == (date(2026, 11, 24), date(2026, 11, 30))
    assert (before.first, before.last) == (date(2026, 11, 17), date(2026, 11, 23))


async def _fleet(db_session_factory: Any) -> tuple[Any, Any, Any, uuid.UUID, uuid.UUID]:
    """A reader of one company, whose honeypot had 3 events in November and
    2 in October; another company's honeypot had 1."""
    ours = await create_company(db_session_factory, name="Ours")
    theirs = await create_company(db_session_factory, name="Theirs")
    user, token = await _create_user(
        db_session_factory,
        username="reader",
        company_id=ours.id,
        access_level=AccessLevel.READ,
        email="reader@example.com",
    )
    async with db_session_factory() as db:
        mine = Honeypot(name="ours-1", companies=[await db.get(Company, ours.id)])
        other = Honeypot(name="theirs-1", companies=[await db.get(Company, theirs.id)])
        db.add_all([mine, other])
        await db.flush()

        def event(honeypot: Honeypot, at: datetime, ip: str, kind: str = "4002") -> None:
            db.add(
                HoneypotEvent(
                    honeypot_id=honeypot.id,
                    occurred_at=at,
                    event_type=kind,
                    source="opencanary",
                    src_ip=ip,
                    src_country_code=None if ip.startswith("192.168.") else "NL",
                    src_country_name=None if ip.startswith("192.168.") else "Netherlands",
                    raw={},
                )
            )

        event(mine, datetime(2026, 11, 3, 12, tzinfo=UTC), "203.0.113.5")
        event(mine, datetime(2026, 11, 3, 13, tzinfo=UTC), "203.0.113.5", "5001")
        # 23:30 UTC on 31 October is already November in Prague.
        event(mine, datetime(2026, 10, 31, 23, 30, tzinfo=UTC), "192.168.1.9")
        event(mine, datetime(2026, 10, 1, 1, tzinfo=UTC), "203.0.113.6")
        event(mine, datetime(2026, 10, 9, 1, tzinfo=UTC), "203.0.113.6")
        event(other, datetime(2026, 11, 3, 12, tzinfo=UTC), "198.51.100.1")
        for minute in range(10):
            db.add(
                HoneypotReachabilitySample(
                    honeypot_id=mine.id,
                    checked_at=datetime(2026, 11, 5, 1, minute, tzinfo=UTC),
                    reachable=minute != 0,
                )
            )
        await db.commit()
        return user, token, ours, mine.id, other.id


async def _build(db_session_factory: Any, user_id: uuid.UUID, **values: Any) -> reports.ReportData:
    async with db_session_factory() as db:
        user = await db.get(User, user_id)
        settings = await get_or_create_app_settings(db)
        settings.event_retention_days = values.pop("retention", 365)
        return await reports.build(
            db, user, _report(**values), datetime(2026, 12, 1, 6, tzinfo=UTC)
        )


async def test_build_counts_only_the_period_and_what_the_owner_sees(
    db_session_factory: Any,
) -> None:
    user, _token, _company, mine, _other = await _fleet(db_session_factory)
    data = await _build(db_session_factory, user.id)
    assert (data.honeypot_count, data.events, data.attackers, data.logins) == (1, 3, 2, 2)
    assert (data.previous_events, data.previous_attackers) == (2, 1)
    assert data.change_percent == 50
    assert data.availability == 90.0
    assert [row.name for row in data.unavailable] == ["ours-1"]
    assert data.internal == [("192.168.1.9", 1)]
    assert [(row.id, row.events) for row in data.honeypots] == [(mine, 3)]
    assert dict(data.days)[date(2026, 11, 1)] == 1
    assert dict(data.days)[date(2026, 11, 3)] == 2
    assert len(data.days) == 30
    assert data.top_attackers[0].src_ip == "203.0.113.5"
    assert data.countries == [("NL", "Netherlands", 2)]


async def test_no_comparison_when_the_period_before_was_deleted(db_session_factory: Any) -> None:
    user, *_ = await _fleet(db_session_factory)
    data = await _build(db_session_factory, user.id, retention=45)
    assert data.events == 3
    assert data.previous_events is None
    assert data.complete_since is None
    data = await _build(db_session_factory, user.id, retention=14)
    assert data.complete_since == date(2026, 11, 18)
    _subject, text, html = reports.render(data, get_locale("en"))
    assert "Events before 2026-11-18" in text
    assert "Events before 2026-11-18" in html


async def test_a_company_the_owner_left_is_not_reported(db_session_factory: Any) -> None:
    user, _token, company, mine, _other = await _fleet(db_session_factory)
    async with db_session_factory() as db:
        report = _report(user_id=user.id, scope="company")
        report.companies = [await db.get(Company, company.id)]
        named = _report(user_id=user.id, scope="honeypot")
        named.honeypots = [await db.get(Honeypot, mine)]
        db.add_all([report, named])
        membership = (await db.execute(select(CompanyMembership))).scalars().one()
        await db.delete(membership)
        await db.commit()
        owner = await db.get(User, user.id, populate_existing=True)
        for one in (report, named):
            data = await reports.build(db, owner, one, datetime(2026, 12, 1, 6, tzinfo=UTC))
            assert (data.honeypot_count, data.events, data.covers) == (0, 0, [])


async def test_render_escapes_and_translates(db_session_factory: Any) -> None:
    user, *_ = await _fleet(db_session_factory)
    data = await _build(db_session_factory, user.id, name="<b>A & B</b>\nBcc: x@example.com")
    subject, text, html = reports.render(data, get_locale("cs"))
    assert "\n" not in subject
    assert "<b>A" not in html
    assert "&lt;b&gt;A &amp; B" in html
    assert "A & B" in text
    assert "Vyžaduje pozornost" in html
    assert "90,0 %" in html
    # No key without a text, in either language.
    for code in ("cs", "en"):
        for part in reports.render(data, get_locale(code)):
            assert "report." not in part
            assert "notifications." not in part
    # The preview's policy allows only the one style block, so no inline style.
    assert "style=" not in html


def _capture_mail(monkeypatch: pytest.MonkeyPatch, *, failing: tuple[str, ...] = ()) -> list[Any]:
    sent: list[Any] = []

    def fake(app_settings: Any, *, to_address: str, subject: str, body: str, html: str, **_: Any):
        if to_address in failing:
            raise OSError("mailbox unavailable")
        sent.append((to_address, subject, body, html))

    monkeypatch.setattr("app.services.notifications.send_email", fake)
    return sent


async def test_due_report_goes_out_once(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    user, *_ = await _fleet(db_session_factory)
    due = datetime(2026, 12, 1, 6, tzinfo=UTC)
    async with db_session_factory() as db:
        db.add(_report(user_id=user.id, next_run_at=due))
        db.add(_report(user_id=user.id, name="Off", is_enabled=False, next_run_at=due))
        await db.commit()
    queued: list[Any] = []
    monkeypatch.setattr(jobs.send_report, "delay", lambda *args: queued.append(args))

    assert await jobs._send_due_reports() == 1
    assert await jobs._send_due_reports() == 0
    [(report_id, at)] = queued
    assert datetime.fromisoformat(at) == due
    async with db_session_factory() as db:
        report = await db.get(NotificationReport, uuid.UUID(report_id))
        assert report.next_run_at.replace(tzinfo=UTC) > datetime.now(UTC)

    sent = _capture_mail(monkeypatch)
    assert await jobs._send_report(report_id, at) == 0
    [(address, subject, body, html)] = sent
    assert address == "reader@example.com"
    assert "2026-11-01" in subject
    assert "ours-1" in body
    assert "theirs-1" not in body + html
    async with db_session_factory() as db:
        log = (await db.execute(select(NotificationLog))).scalars().one()
        assert (log.kind, log.success) == (NotificationKind.REPORT, True)
        report = await db.get(NotificationReport, uuid.UUID(report_id))
        assert report.last_sent_at is not None


async def test_only_the_failed_address_is_tried_again(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    user, *_ = await _fleet(db_session_factory)
    async with db_session_factory() as db:
        report = _report(user_id=user.id, recipients=["a@example.com", "b@example.com"])
        db.add(report)
        await db.commit()
        report_id = str(report.id)
    _capture_mail(monkeypatch, failing=("b@example.com",))
    retried: list[Any] = []
    monkeypatch.setattr(
        jobs.send_report, "apply_async", lambda args, countdown: retried.append(args)
    )
    at = "2026-12-01T06:00:00+00:00"
    assert await jobs._send_report(report_id, at) == 1
    assert retried == [[report_id, at, ["b@example.com"], 2]]
    # The third attempt is the last one.
    assert await jobs._send_report(report_id, at, ["b@example.com"], 3) == 1
    assert len(retried) == 1


async def test_a_report_that_cannot_be_built_is_retried_then_reported(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    user, *_ = await _fleet(db_session_factory)
    async with db_session_factory() as db:
        report = _report(user_id=user.id)
        db.add(report)
        await db.commit()
        report_id = str(report.id)
    retried: list[Any] = []
    monkeypatch.setattr(
        jobs.send_report, "apply_async", lambda args, countdown: retried.append(args)
    )
    at = "2026-12-01T06:00:00+00:00"
    await jobs._report_failed(report_id, at, None, 1, False)
    assert retried == [[report_id, at, None, 2]]
    await jobs._report_failed(report_id, at, None, 3, False)
    assert len(retried) == 1
    async with db_session_factory() as db:
        log = (await db.execute(select(NotificationLog))).scalars().one()
        assert (log.success, log.target) == (False, "reader@example.com")


async def test_quiet_period_is_skipped_unless_sent_by_hand(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    user, *_ = await _fleet(db_session_factory)
    async with db_session_factory() as db:
        report = _report(user_id=user.id, skip_if_quiet=True)
        db.add(report)
        await db.commit()
        report_id = str(report.id)
    sent = _capture_mail(monkeypatch)
    at = "2026-08-01T06:00:00+00:00"
    await jobs._send_report(report_id, at)
    assert sent == []
    await jobs._send_report(report_id, at, manual=True)
    assert len(sent) == 1


async def test_web_form_preview_and_ownership(client: Any, db_session_factory: Any) -> None:
    page = await client.get("/account/notifications/reports/new")
    assert page.status_code == 200
    csrf = client.cookies.get("csrftoken")
    form = {
        "csrf_token": csrf,
        "name": "Weekly",
        "is_enabled": "on",
        "scope": "all",
        "frequency": "weekly",
        "weekday": "4",
        "hour": "8",
        "timezone": "Europe/Prague",
        "recipients": "boss@example.com, it@example.com",
        "sections": ["days", "types", "nonsense"],
    }
    bad = await client.post(
        "/account/notifications/reports", data=form | {"hour": "24", "recipients": "nobody"}
    )
    assert bad.status_code == 200
    assert "The hour must be 0 to 23." in bad.text
    assert 'value="nobody"' in bad.text  # what was typed stays

    saved = await client.post("/account/notifications/reports", data=form)
    assert saved.status_code == 303
    async with db_session_factory() as db:
        report = (await db.execute(select(NotificationReport))).scalars().one()
        assert report.recipients == ["boss@example.com", "it@example.com"]
        assert report.sections == ["days", "types"]
        assert report.next_run_at is not None
        stranger, _ = await _create_user(db_session_factory, username="stranger")
        foreign = _report(user_id=stranger.id)
        db.add(foreign)
        await db.commit()
        own_id, foreign_id = report.id, foreign.id

    listing = await client.get("/account/notifications")
    assert "Weekly: Friday, 08:00" in listing.text

    preview = await client.get(f"/account/notifications/reports/{own_id}/preview")
    assert preview.status_code == 200
    policy = preview.headers["content-security-policy"]
    assert "default-src 'none'" in policy
    assert "unsafe-inline" not in policy
    # The policy names the hash of the very block that is in the page.
    block = preview.text.split("<style>")[1].split("</style>")[0]
    assert base64.b64encode(hashlib.sha256(block.encode()).digest()).decode() in policy

    for path in ("edit", "preview"):
        url = f"/account/notifications/reports/{foreign_id}/{path}"
        assert (await client.get(url)).status_code == 404

    # Switched off: nothing is planned any more.
    form.pop("is_enabled")
    await client.post(f"/account/notifications/reports/{own_id}/edit", data=form)
    async with db_session_factory() as db:
        assert (await db.get(NotificationReport, own_id)).next_run_at is None

    nothing = await client.post(
        f"/account/notifications/reports/{own_id}/send", data={"csrf_token": csrf}
    )
    assert nothing.headers["location"].endswith("report_error=smtp")
    gone = await client.post(
        f"/account/notifications/reports/{own_id}/delete", data={"csrf_token": csrf}
    )
    assert gone.status_code == 303


async def _token(factory: Any, user_id: uuid.UUID, company_id: uuid.UUID | None = None) -> Any:
    async with factory() as db:
        owner = await db.get(User, user_id)
        owner.api_access_enabled = True
        _row, raw = await create_api_token(
            db, owner, name="t", expires_at=None, company_ids=[company_id] if company_id else None
        )
    return {"Authorization": f"Bearer {raw}"}


async def test_api_mirrors_the_page(client: Any, db_session_factory: Any) -> None:
    user, _session, company, mine, other = await _fleet(db_session_factory)
    headers = await _token(db_session_factory, user.id)
    url = "/api/v1/notifications/reports"

    created = await client.post(url, json={"name": "All"}, headers=headers)
    assert created.status_code == 201
    everything = created.json()
    assert everything["sections"] == ALL_SECTIONS
    assert everything["next_run_at"]

    foreign = {"name": "x", "scope": "honeypot", "honeypot_ids": [str(other)]}
    assert (await client.post(url, json=foreign, headers=headers)).status_code == 404
    assert (
        await client.post(url, json={"name": "x", "timezone": "Mars"}, headers=headers)
    ).status_code == 422

    one = {"name": "One", "scope": "honeypot", "honeypot_ids": [str(mine)] * 2, "hour": 9}
    named = (await client.post(url, json=one, headers=headers)).json()
    data = (await client.get(f"{url}/{named['id']}/data", headers=headers)).json()
    assert data["honeypot_count"] == 1
    assert (await client.post(f"{url}/{named['id']}/send", headers=headers)).status_code == 409

    # A company-limited token: no report that reaches past the company.
    limited = await _token(db_session_factory, user.id, company.id)
    assert [r["name"] for r in (await client.get(url, headers=limited)).json()] == ["One"]
    assert (await client.get(f"{url}/{everything['id']}", headers=limited)).status_code == 404
    assert (await client.post(url, json={"name": "All"}, headers=limited)).status_code == 422

    changed = await client.put(
        f"{url}/{named['id']}", json=one | {"is_enabled": False}, headers=headers
    )
    assert changed.json()["next_run_at"] is None
    deleted = await client.delete(f"{url}/{named['id']}", headers=headers)
    assert deleted.status_code == 204
    assert len((await client.get(url, headers=headers)).json()) == 1
