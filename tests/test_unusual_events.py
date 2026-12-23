"""Notifications about unusual attack activity
(`app.services.unusual_events`): once per news, inside the rule's own
honeypots."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.access_level import AccessLevel
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.maintenance_window import MaintenanceWindow
from app.db.models.notification_log import NotificationChannel, NotificationLog
from app.db.models.notification_rule import NotificationRule, NotificationScope
from app.db.models.unusual_notice import UnusualNotice
from app.db.models.user import User
from app.services import push_channels
from app.tasks import jobs
from tests.conftest import _create_user, create_company

NOW = datetime.now(UTC)


@pytest.fixture
def posted(monkeypatch: pytest.MonkeyPatch, db_session_factory: Any) -> list[dict[str, Any]]:
    sent: list[dict[str, Any]] = []
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    monkeypatch.setattr(
        "app.services.notifications.send_webhook", lambda _url, payload: sent.append(payload)
    )
    return sent


async def _setup(factory: Any, **flags: Any) -> list[uuid.UUID]:
    """A company with three honeypots and a rule for it, and a fourth
    honeypot of somebody else."""
    mine = await create_company(factory, name="Mine")
    theirs = await create_company(factory, name="Theirs")
    await _create_user(factory, username="owner", company_id=mine.id, access_level=AccessLevel.READ)
    async with factory() as db:
        owner = (await db.execute(select(User).where(User.username == "owner"))).scalar_one()
        company = await db.get(Company, mine.id)
        pots = [
            Honeypot(companies=[company], name=f"pot-{n}", created_at=NOW - timedelta(days=30))
            for n in range(3)
        ]
        pots.append(Honeypot(companies=[await db.get(Company, theirs.id)], name="not-yours"))
        db.add_all(pots)
        db.add(
            NotificationRule(
                user_id=owner.id,
                name="Unusual",
                scope=NotificationScope.COMPANY,
                companies=[company],
                delivery_channel=NotificationChannel.WEBHOOK,
                webhook_url="https://hooks.example.com/abc",
                notify_on_alert=False,
                notify_on_unavailable=False,
                notify_on_recovered=False,
                **flags,
            )
        )
        await db.commit()
        return [pot.id for pot in pots]


async def _add(
    factory: Any, honeypot_id: uuid.UUID, ip: str, count: int = 1, *, ago: timedelta = timedelta(0),
    ignored: bool = False,
) -> None:
    async with factory() as db:
        db.add_all(
            HoneypotEvent(
                honeypot_id=honeypot_id,
                event_type="4002",
                occurred_at=NOW - ago - timedelta(seconds=n + 1),
                src_ip=ip,
                ignored=ignored,
                raw={},
            )
            for n in range(count)
        )
        await db.commit()


async def test_nothing_happens_without_a_rule_that_asks(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory)
    await _add(db_session_factory, pots[0], "10.1.1.1")
    assert await jobs._check_unusual_events() == 0
    assert posted == []


async def test_an_internal_source_is_announced_once_with_high_priority(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_internal_source=True)
    await _add(db_session_factory, pots[0], "10.1.1.1", 3)
    await _add(db_session_factory, pots[0], "10.1.1.2", ignored=True)
    await _add(db_session_factory, pots[0], "45.83.64.1")
    await _add(db_session_factory, pots[3], "10.9.9.9")
    assert await jobs._check_unusual_events() == 1
    assert posted[0]["kind"] == "internal_source" and posted[0]["priority"] == "high"
    assert posted[0]["honeypot_name"] == "pot-0"
    assert posted[0]["details"] == "10.1.1.1: SSH login attempt, 3x"
    # Still going on: not news. A second address is.
    await _add(db_session_factory, pots[0], "10.1.1.1")
    assert await jobs._check_unusual_events() == 0
    await _add(db_session_factory, pots[0], "10.1.1.3")
    assert await jobs._check_unusual_events() == 1
    assert posted[1]["details"].startswith("10.1.1.3:")

    # After a quiet day the same address is news again.
    async with db_session_factory() as db:
        for notice in (await db.execute(select(UnusualNotice))).scalars():
            notice.last_seen_at = NOW - timedelta(days=2)
        await db.commit()
    assert await jobs._check_unusual_events() == 1
    assert "10.1.1.1" in posted[2]["details"] and "10.1.1.3" in posted[2]["details"]


async def test_one_address_on_several_of_the_rules_own_honeypots(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_multi_honeypot=True)
    ip = "45.83.64.1"
    for pot in (pots[0], pots[1], pots[3]):
        await _add(db_session_factory, pot, ip)
    # Three honeypots in all, but one is another company's.
    assert await jobs._check_unusual_events() == 0
    await _add(db_session_factory, pots[2], ip)
    assert await jobs._check_unusual_events() == 1
    assert posted[0]["details"] == f"{ip}: pot-0, pot-1, pot-2"
    assert posted[0]["priority"] == "normal"
    assert await jobs._check_unusual_events() == 0


async def test_a_spike_is_measured_against_a_normal_hour(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_event_spike=True)
    # pot-0: 60 now, 168 in the past week = one an hour. pot-1: 60 now, but
    # 60 an hour is what it always gets.
    await _add(db_session_factory, pots[0], "45.83.64.1", 60)
    await _add(db_session_factory, pots[0], "45.83.64.1", 168, ago=timedelta(days=2))
    await _add(db_session_factory, pots[1], "45.83.64.1", 60)
    await _add(db_session_factory, pots[1], "45.83.64.1", 60 * 168, ago=timedelta(days=2))
    await _add(db_session_factory, pots[2], "45.83.64.1", 49)
    for pot in pots[:3]:
        await _add(db_session_factory, pot, "45.83.64.1", ago=timedelta(days=9))
    assert await jobs._check_unusual_events() == 1
    assert posted[0]["honeypot_name"] == "pot-0"
    assert (posted[0]["count"], posted[0]["usual"]) == (60, 1.0)
    assert await jobs._check_unusual_events() == 0


async def test_a_new_honeypot_has_no_normal_yet(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_event_spike=True)
    # Registered a month ago, but reporting only since today.
    await _add(db_session_factory, pots[0], "45.83.64.1", ago=timedelta(hours=3))
    await _add(db_session_factory, pots[0], "45.83.64.1", 80)
    assert await jobs._check_unusual_events() == 0


async def _mute(factory: Any, pot: uuid.UUID, ends_at: datetime) -> None:
    async with factory() as db:
        window = (await db.execute(select(MaintenanceWindow))).scalar_one_or_none()
        if window is None:
            honeypot = await db.get(Honeypot, pot)
            company = (await db.execute(select(Company).where(Company.name == "Mine"))).scalar_one()
            window = MaintenanceWindow(
                owner_company_id=company.id,
                name="Works",
                starts_at=NOW - timedelta(hours=2),
                all_honeypots=False,
                honeypots=[honeypot],
                mute_alerts=True,
            )
            db.add(window)
        window.ends_at = ends_at
        await db.commit()


async def test_a_muted_attack_that_goes_on_after_the_window_is_news(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_internal_source=True)
    await _mute(db_session_factory, pots[0], datetime.now(UTC) + timedelta(hours=1))
    await _add(db_session_factory, pots[0], "10.1.1.1", ago=timedelta(minutes=30))
    await jobs._check_unusual_events()
    async with db_session_factory() as db:
        log = (await db.execute(select(NotificationLog))).scalar_one()
        assert log.muted_by == "Works"
        # The window has ended in the meantime.
        notice = (await db.execute(select(UnusualNotice))).scalar_one()
        notice.muted_until = NOW - timedelta(minutes=10)
        await db.commit()
    await _mute(db_session_factory, pots[0], NOW - timedelta(minutes=10))
    # What happened during it stays muted; what comes after it does not.
    assert await jobs._check_unusual_events() == 0
    await _add(db_session_factory, pots[0], "10.1.1.1")
    assert await jobs._check_unusual_events() == 1
    assert [p["honeypot_name"] for p in posted] == ["pot-0"]
    assert await jobs._check_unusual_events() == 0


async def test_one_honeypot_in_maintenance_does_not_mute_the_others(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_multi_honeypot=True)
    await _mute(db_session_factory, pots[2], datetime.now(UTC) + timedelta(hours=1))
    for n, pot in enumerate(pots[:3]):
        await _add(db_session_factory, pot, "45.83.64.1", ago=timedelta(minutes=30 - n))
    await jobs._check_unusual_events()
    assert posted[0]["details"] == "45.83.64.1: pot-0, pot-1, pot-2"
    assert posted[0]["honeypot_name"] == "pot-1"


async def test_what_could_not_be_sent_stays_news(
    db_session_factory: Any, posted: list[dict[str, Any]]
) -> None:
    pots = await _setup(db_session_factory, notify_on_internal_source=True)
    async with db_session_factory() as db:
        rule = (await db.execute(select(NotificationRule))).scalar_one()
        rule.delivery_channel = NotificationChannel.EMAIL
        await db.commit()
    await _add(db_session_factory, pots[0], "10.1.1.1")
    await jobs._check_unusual_events()  # SMTP is off
    async with db_session_factory() as db:
        assert (await db.execute(select(UnusualNotice))).first() is None
        rule = (await db.execute(select(NotificationRule))).scalar_one()
        rule.delivery_channel = NotificationChannel.WEBHOOK
        await db.commit()
    await jobs._check_unusual_events()
    assert len(posted) == 1


def test_push_channels_carry_the_priority() -> None:
    def build(channel: str, high: bool) -> dict[str, Any]:
        _url, request = push_channels.build_request(
            channel,
            url="https://push.example.com/topic",
            token="t",
            recipient="r",
            subject="s",
            body="b",
            high_priority=high,
        )
        return dict(request.get("json") or request.get("data") or {})

    assert build("ntfy", True)["priority"] == 4 and "priority" not in build("ntfy", False)
    assert build("gotify", True)["priority"] == 8 and build("gotify", False)["priority"] == 5
    assert build("pushover", True)["priority"] == 1 and "priority" not in build("pushover", False)


async def test_the_rule_form_and_api_keep_the_choice(
    client: Any, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    await client.get("/account/notifications")
    form = {
        "csrf_token": client.cookies.get("csrftoken"),
        "name": "Unusual",
        "scope": "company",
        "company_ids": str(company.id),
        "delivery_channel": "email",
        "notify_on_multi_honeypot": "on",
    }
    wrong = await client.post("/account/notifications", data={**form, "multi_honeypot_count": "1"})
    assert "The number of honeypots must be 2 to 1000." in wrong.text
    saved = await client.post("/account/notifications", data={**form, "multi_honeypot_count": "4"})
    assert saved.status_code == 303
    async with db_session_factory() as db:
        rule = (await db.execute(select(NotificationRule))).scalar_one()
        assert rule.notify_on_multi_honeypot and rule.multi_honeypot_count == 4
        assert not rule.notify_on_internal_source
