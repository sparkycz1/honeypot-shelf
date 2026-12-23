"""The Attackers page and the company blocklists: counting per address
inside the account's companies, and who and what never gets on a list."""

from __future__ import annotations

import logging
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.auth.api_tokens import create_api_token
from app.core.logging import _hide_blocklist_token
from app.db.models.access_level import AccessLevel
from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditLogEntry
from app.db.models.company import Company
from app.db.models.company_blocklist import CompanyBlocklist
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.ignored_source import IgnoredSource
from app.db.models.user import User
from app.services import event_severity
from app.services.event_search import parse_asn
from tests.conftest import create_company

# Real, public addresses: documentation ranges are not "global".
BUSY = "45.83.64.1"
WIDE = "185.220.101.5"
OTHER_ONLY = "193.32.162.9"
SCANNER = "80.82.77.33"
INTERNAL = "10.20.30.40"


async def _seed(factory: Any) -> tuple[uuid.UUID, uuid.UUID]:
    """Atlas has two honeypots, Borealis one."""
    atlas = await create_company(factory, name="Atlas")
    borealis = await create_company(factory, name="Borealis")
    now = datetime.now(UTC)
    async with factory() as db:
        a, b = await db.get(Company, atlas.id), await db.get(Company, borealis.id)
        pots = [
            Honeypot(companies=[a], name="atlas-1", ip_address="10.0.0.1"),
            Honeypot(companies=[a], name="atlas-2", ip_address="10.0.0.2"),
            Honeypot(companies=[b], name="borealis-1", ip_address="10.0.1.1"),
        ]
        db.add_all(pots)
        await db.flush()

        def add(pot: int, ip: str, event_type: str, count: int, *, days_ago: int = 0) -> None:
            db.add_all(
                HoneypotEvent(
                    honeypot_id=pots[pot].id,
                    event_type=event_type,
                    occurred_at=now - timedelta(days=days_ago, minutes=5 + n),
                    src_ip=ip,
                    src_asn=64500 if ip == BUSY else None,
                    src_as_name="Example Net" if ip == BUSY else None,
                    raw={},
                )
                for n in range(count)
            )

        add(0, BUSY, "4002", 6)
        add(0, WIDE, "4002", 3)
        add(1, WIDE, "3000", 3)
        add(2, WIDE, "4002", 1)
        add(2, OTHER_ONLY, "4002", 8)
        add(0, SCANNER, "5001", 20)
        add(0, INTERNAL, "4002", 9)
        add(0, "91.240.118.2", "4002", 9, days_ago=20)
        await db.commit()
    return atlas.id, borealis.id


async def _post(client: Any, url: str, data: dict[str, str] | None = None) -> Any:
    await client.get("/events/blocklist")  # hands out the CSRF cookie
    csrf = {"csrf_token": client.cookies.get("csrftoken")}
    return await client.post(url, data={**csrf, **(data or {})}, follow_redirects=False)


async def _token(factory: Any, user: Any) -> dict[str, str]:
    async with factory() as db:
        owner = await db.get(User, user.id)
        owner.api_access_enabled = True
        _row, raw = await create_api_token(db, owner, name="t", expires_at=None)
    return {"Authorization": f"Bearer {raw}"}


def test_severity() -> None:
    assert event_severity.severity_of("5001", INTERNAL) == "internal"
    assert event_severity.severity_of("4002", BUSY) == "login"
    assert event_severity.severity_of("4000", BUSY) == "scan"
    assert event_severity.worst(["4000", "4002"], BUSY) == "login"
    assert event_severity.worst([], None) == "scan"


@pytest.mark.parametrize(
    ("text", "number"),
    [("AS16276", 16276), ("16276", 16276), ("", None), ("x", None), ("²", None), ("9" * 40, None)],
)
def test_parse_asn(text: str, number: int | None) -> None:
    assert parse_asn(text) == number


async def test_attackers_counts_only_what_the_account_may_see(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    atlas, borealis = await _seed(db_session_factory)
    page = await client.get("/events/attackers")
    assert page.status_code == 200
    assert OTHER_ONLY in page.text and "91.240.118.2" not in page.text  # default: 7 days
    assert "Example Net (AS64500)" in page.text
    several = await client.get("/events/attackers?several_companies=1")
    assert WIDE in several.text and BUSY not in several.text
    # Limited to one company, "several companies" still means all of them.
    elsewhere = await client.get(f"/events/attackers?several_companies=1&company_id={atlas}")
    assert WIDE in elsewhere.text and BUSY not in elsewhere.text
    everything = await client.get("/events/attackers?range=all&sort=last_seen")
    assert "91.240.118.2" in everything.text

    user = await login_as(
        client, username="reader", company_id=atlas, access_level=AccessLevel.READ
    )
    mine = await client.get("/events/attackers")
    assert OTHER_ONLY not in mine.text and WIDE in mine.text
    # Another company's id gives nothing rather than what is shared with it.
    assert WIDE not in (await client.get(f"/events/attackers?company_id={borealis}")).text

    headers = await _token(db_session_factory, user)
    answer = (await client.get("/api/v1/events/attackers", headers=headers)).json()
    by_ip = {a["src_ip"]: a for a in answer["attackers"]}
    assert by_ip[WIDE]["events"] == 6 and by_ip[WIDE]["honeypots"] == 2
    assert by_ip[WIDE]["companies"] == 1  # the second one is not theirs to know
    assert by_ip[INTERNAL]["severity"] == "internal"
    assert by_ip[SCANNER]["severity"] == "scan"
    two = await client.get("/api/v1/events/attackers?min_honeypots=2", headers=headers)
    assert [a["src_ip"] for a in two.json()["attackers"]] == [WIDE]
    providers = (await client.get("/api/v1/events/providers", headers=headers)).json()
    assert providers["providers"] == [
        {"asn": 64500, "name": "Example Net", "addresses": 1, "events": 6}
    ]


async def test_blocklist_is_off_until_switched_on_and_opens_by_token(
    client: Any, anonymous_client: Any, db_session_factory: Any
) -> None:
    atlas, _borealis = await _seed(db_session_factory)
    refused = await _post(client, f"/events/blocklist/{atlas}/token")
    assert refused.status_code == 409

    saved = await _post(
        client,
        f"/events/blocklist/{atlas}",
        data={"enabled": "1", "min_events": "5", "min_honeypots": "1", "window_days": "7"},
    )
    assert saved.status_code == 303
    page = await _post(client, f"/events/blocklist/{atlas}/token")
    found = re.search(r"/api/blocklist/([\w-]+)\.txt", page.text)
    assert found is not None and page.headers["cache-control"] == "no-store"
    path = found.group(0)
    # Shown once, stored only as a hash.
    assert found.group(1) not in (await client.get("/events/blocklist")).text
    async with db_session_factory() as db:
        row = await db.get(CompanyBlocklist, atlas)
        assert row.token_hash and found.group(1) not in row.token_hash
        actions = (await db.execute(select(AuditLogEntry.action))).scalars().all()
        assert {"event.blocklist.update", "event.blocklist.token"} <= set(actions)
        logged = (await db.execute(select(AuditLogEntry.summary))).scalars().all()
        assert not any(found.group(1) in (text or "") for text in logged)

    feed = await anonymous_client.get(path)
    assert feed.status_code == 200 and feed.headers["content-type"].startswith("text/plain")
    # No scanner (forgeable), nothing internal, old or only another company's.
    assert set(feed.text.split()) == {BUSY, WIDE}

    await _post(client, f"/events/blocklist/{atlas}/token")
    assert (await anonymous_client.get(path)).status_code == 404


async def _listed(client: Any, headers: dict[str, str], company: uuid.UUID) -> dict[str, bool]:
    answer = await client.get(f"/api/v1/blocklists/{company}/addresses", headers=headers)
    return {entry["address"]: entry["shared"] for entry in answer.json()["addresses"]}


async def test_ignored_sharing_and_scans(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    atlas, borealis = await _seed(db_session_factory)
    superadmin = await login_as(client, username="root2", is_superadmin=True)
    headers = await _token(db_session_factory, superadmin)
    numbers = {"enabled": True, "min_events": 5, "min_honeypots": 1, "window_days": 7}
    url = f"/api/v1/blocklists/{atlas}"
    assert (await client.put(url, json=numbers, headers=headers)).status_code == 200
    assert await _listed(client, headers, atlas) == {BUSY: False, WIDE: False}

    await client.put(url, json={**numbers, "include_scans": True}, headers=headers)
    assert SCANNER in await _listed(client, headers, atlas)
    await client.put(url, json={**numbers, "min_honeypots": 2}, headers=headers)
    assert await _listed(client, headers, atlas) == {WIDE: False}
    await client.put(url, json=numbers, headers=headers)

    shared = await client.put(
        "/api/v1/blocklists/sharing", json={"sharing": True}, headers=headers
    )
    assert shared.json() == {"sharing": True}
    assert await _listed(client, headers, atlas) == {BUSY: False, WIDE: False, OTHER_ONLY: True}
    page = await client.get(f"/events/blocklist/{atlas}")
    assert OTHER_ONLY in page.text and "Borealis" not in page.text

    async with db_session_factory() as db:
        # Ignored by the company itself: off its own list, also when shared.
        db.add(IgnoredSource(company_id=atlas, network=f"{OTHER_ONLY}/32"))
        db.add(IgnoredSource(company_id=borealis, network=f"{BUSY}/32"))
        await db.commit()
    assert await _listed(client, headers, atlas) == {BUSY: False, WIDE: False}

    for bad in ({"min_events": 0}, {"window_days": 400}):
        wrong = await client.put(url, json={**numbers, **bad}, headers=headers)
        assert wrong.status_code == 422


async def test_a_reader_sees_but_does_not_change(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    atlas, borealis = await _seed(db_session_factory)
    user = await login_as(
        client, username="reader", company_id=atlas, access_level=AccessLevel.READ
    )
    page = await client.get("/events/blocklist")
    assert "Atlas" in page.text and "Borealis" not in page.text
    assert (await client.get(f"/events/blocklist/{atlas}")).status_code == 200
    assert (await client.get(f"/events/blocklist/{borealis}")).status_code == 404
    form = {"enabled": "1"}
    assert (await _post(client, f"/events/blocklist/{atlas}", data=form)).status_code == 403
    assert (await _post(client, f"/events/blocklist/{borealis}", data=form)).status_code == 404
    assert (await _post(client, "/events/blocklist/sharing")).status_code == 403
    headers = await _token(db_session_factory, user)
    for method, url, body in (
        ("PUT", f"/api/v1/blocklists/{atlas}", {"enabled": True}),
        ("POST", f"/api/v1/blocklists/{atlas}/url", None),
        ("PUT", "/api/v1/blocklists/sharing", {"sharing": True}),
    ):
        answer = await client.request(method, url, json=body, headers=headers)
        assert answer.status_code == 403, url
    async with db_session_factory() as db:
        stored = (await db.execute(select(AppSettings))).scalars().first()
        assert stored is None or not stored.blocklist_sharing


async def test_an_address_that_moved_keeps_code_and_name_together(
    client: Any, db_session_factory: Any
) -> None:
    await _seed(db_session_factory)
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        pot = (await db.execute(select(Honeypot).where(Honeypot.name == "atlas-1"))).scalar_one()
        for days, code, name in ((2, "CH", "Switzerland"), (1, "DE", "Germany")):
            db.add(
                HoneypotEvent(
                    honeypot_id=pot.id,
                    event_type="4002",
                    occurred_at=now - timedelta(days=days),
                    src_ip="45.83.64.77",
                    src_country_code=code,
                    src_country_name=name,
                    raw={},
                )
            )
        await db.commit()
    page = await client.get("/events/attackers?src_ip=45.83.64.77")
    assert "Germany" in page.text and "Switzerland" not in page.text


def test_the_access_log_hides_the_secret_address() -> None:
    record = logging.LogRecord(
        "uvicorn.access", logging.INFO, "", 0, '%s - "%s %s HTTP/%s" %d',
        ("203.0.113.9:1", "GET", "/api/blocklist/s3cret-Token.txt", "1.1", 200), None,
    )
    assert _hide_blocklist_token(record)
    assert record.getMessage() == '203.0.113.9:1 - "GET /api/blocklist/*** HTTP/1.1" 200'


async def test_wrong_tokens_run_into_a_limit(anonymous_client: Any) -> None:
    codes = [
        (await anonymous_client.get(f"/api/blocklist/nope{n}.txt")).status_code for n in range(31)
    ]
    assert codes[0] == 404 and codes[-1] == 429


async def test_quick_ranges_and_places(client: Any, db_session_factory: Any) -> None:
    atlas, borealis = await _seed(db_session_factory)
    old_one = {"src_ip": "91.240.118.2"}
    link = "/events/source/91.240.118.2"
    assert link in (await client.get("/events", params=old_one)).text
    week = await client.get("/events", params={**old_one, "range": "7d"})
    assert link not in week.text and 'aria-current="true"' in week.text
    # A typed date wins over the range.
    old = (datetime.now(UTC) - timedelta(days=25)).isoformat()
    typed = await client.get("/events", params={**old_one, "range": "7d", "since": old})
    assert link in typed.text
    assert OTHER_ONLY not in (await client.get(f"/events?company_id={atlas}")).text
    only = await client.get("/events?asn=AS64500")
    assert BUSY in only.text and WIDE not in only.text

    async with db_session_factory() as db:
        for event in (
            await db.execute(select(HoneypotEvent).where(HoneypotEvent.src_ip == OTHER_ONLY))
        ).scalars():
            event.src_country_code, event.src_country_name = "NL", "Netherlands"
            event.src_city_name, event.src_latitude, event.src_longitude = "A & B", 52.0, 5.0
        await db.commit()
    full = await client.get("/map/panel")
    assert "/events?country=NL" in full.text
    narrowed = await client.get(f"/map/panel?company_id={atlas}")
    assert "/events?country=NL" not in narrowed.text
    theirs = await client.get(f"/map/panel?company_id={borealis}&range=24h")
    assert f"/events?country=NL&amp;range=24h&amp;company_id={borealis}" in theirs.text
