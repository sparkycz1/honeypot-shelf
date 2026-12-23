"""What needs attention (`app.services.attention`): the Dashboard's list and
tiles, the honeypot list's order and `status` filter, and the REST API."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx2 import AsyncClient
from sqlalchemy import select

from app.auth.api_tokens import create_api_token
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.user import AccessLevel, User
from app.services import attention
from app.services.attention import StatusFilter
from app.services.honeypot_status import offline_cutoff
from app.services.saved_views import build_query_string
from tests.conftest import create_company

_NOW = datetime.now(UTC)
_FINE: dict[str, Any] = {
    "host_key_fingerprint": "SHA256:x",
    "is_reachable": True,
    "last_seen_at": _NOW,
}
# One honeypot per problem a list can sort and filter by.
_CASES: dict[str, dict[str, Any]] = {
    "host_key_changed": {"host_key_changed_fingerprint": "SHA256:y"},
    "unreachable": {"is_reachable": False},
    "silent": {"last_seen_at": _NOW - timedelta(days=2)},
    "host_key_missing": {"host_key_fingerprint": None},
    "never_reported": {"last_seen_at": None},
    "security_updates": {"security_upgradable_count": 2, "upgradable_count": 5},
    "reboot_required": {"reboot_required": True},
    "update_check_failed": {"updates_check_error": "no"},
}


async def _add(
    db_session_factory: Any, company: uuid.UUID, name: str, **fields: Any
) -> uuid.UUID:
    async with db_session_factory() as db:
        honeypot = Honeypot(
            companies=[await db.get(Company, company)], name=name, **{**_FINE, **fields}
        )
        db.add(honeypot)
        await db.commit()
        return honeypot.id


async def _fleet(db_session_factory: Any) -> uuid.UUID:
    company = await create_company(db_session_factory)
    await _add(db_session_factory, company.id, "a-fine")
    for key, fields in _CASES.items():
        await _add(db_session_factory, company.id, key, **fields)
    await _add(
        db_session_factory,
        company.id,
        "known",
        is_reachable=False,
        acknowledged_at=_NOW,
        acknowledged_by="somebody",
    )
    return company.id


async def _headers(db_session_factory: Any, user_id: uuid.UUID) -> dict[str, str]:
    async with db_session_factory() as db:
        user = await db.get(User, user_id)
        user.api_access_enabled = True
        _token, raw = await create_api_token(db, user, name="t", expires_at=None)
        await db.commit()
    return {"Authorization": f"Bearer {raw}"}


def test_every_problem_is_covered_here() -> None:
    assert set(_CASES) == set(attention.SQL_KEYS)


async def test_python_and_sql_agree(client: AsyncClient, db_session_factory: Any) -> None:
    await _fleet(db_session_factory)
    cutoff = offline_cutoff()
    async with db_session_factory() as db:
        admin = (await db.execute(select(User).where(User.is_superadmin))).scalars().one()
        honeypots = (await db.execute(select(Honeypot))).scalars().all()
        for key in attention.SQL_KEYS:
            by_sql = set(
                (await db.execute(select(Honeypot.name).where(attention._sql(key, cutoff))))
                .scalars()
                .all()
            )
            by_python = {
                one.name
                for one in honeypots
                if key in {kind.key for kind in attention.problems_of(one, writable=True)}
            }
            assert by_sql == by_python, key
            assert key in by_sql
        ordered = (
            await db.execute(
                select(Honeypot.name).order_by(attention.problems_first(admin), Honeypot.name)
            )
        ).scalars().all()
    # Broken, then worth a look, then fine or already known about.
    assert set(ordered[:3]) == {"host_key_changed", "unreachable", "silent"}
    assert ordered[-2:] == ["a-fine", "known"]


@pytest.mark.parametrize(
    ("wanted", "names"),
    [
        (StatusFilter.PROBLEM, set(_CASES)),
        (StatusFilter.SILENT, {"silent", "never_reported"}),
        (StatusFilter.UNREACHABLE, {"unreachable", "known"}),
        (StatusFilter.UPDATES, {"security_updates"}),
        (StatusFilter.SECURITY, {"security_updates"}),
        (StatusFilter.REBOOT, {"reboot_required"}),
        (StatusFilter.REPORTING, {"a-fine", "known", *_CASES} - {"silent", "never_reported"}),
    ],
)
async def test_the_status_filter(
    client: AsyncClient, db_session_factory: Any, wanted: StatusFilter, names: set[str]
) -> None:
    await _fleet(db_session_factory)
    async with db_session_factory() as db:
        admin = (await db.execute(select(User).where(User.is_superadmin))).scalars().one()
    headers = await _headers(db_session_factory, admin.id)

    listed = await client.get(f"/api/v1/honeypots?status={wanted.value}", headers=headers)
    page = (await client.get(f"/honeypots?status={wanted.value}")).text
    sheet = (await client.get(f"/honeypots/inventory.csv?status={wanted.value}")).text

    assert {one["name"] for one in listed.json()} == names
    assert f'<option value="{wanted.value}" selected>' in page
    for name in {"a-fine", "known", *_CASES}:
        assert (f'aria-label="Select {name}"' in page) == (name in names), name
    assert len(sheet.strip().splitlines()) == len(names) + 1
    refused = await client.get("/api/v1/honeypots?status=nonsense", headers=headers)
    assert refused.status_code == 422


async def test_a_reader_sees_problems_but_not_maintenance(
    client: AsyncClient, db_session_factory: Any, login_as: Any
) -> None:
    company_id = await _fleet(db_session_factory)
    other = await create_company(db_session_factory, name="Other")
    await _add(db_session_factory, other.id, "not-mine", is_reachable=False)
    reader = await login_as(
        client, username="reader", company_id=company_id, access_level=AccessLevel.READ
    )
    headers = await _headers(db_session_factory, reader.id)

    found = (await client.get("/api/v1/attention", headers=headers)).json()
    dashboard = (await client.get("/dashboard")).text
    updates = await client.get("/api/v1/honeypots?status=security", headers=headers)
    problems = await client.get("/api/v1/honeypots?status=problem", headers=headers)

    assert [entry["problem"] for entry in found] == [
        "host_key_changed",
        "unreachable",
        "silent",
        "host_key_missing",
        "never_reported",
    ]
    assert found[1]["severity"] == "error"
    assert [one["name"] for one in found[1]["honeypots"]] == ["unreachable"]
    assert "not-mine" not in dashboard and "Security updates are waiting" not in dashboard
    # Not even by filtering: which honeypots lack updates is not theirs to know.
    assert updates.json() == []
    assert "security_updates" not in {one["name"] for one in problems.json()}


async def test_the_dashboard_lists_problems_and_colours_only_those_tiles(
    client: AsyncClient, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    await _add(db_session_factory, company.id, "fine")
    calm = (await client.get("/dashboard")).text
    await _add(db_session_factory, company.id, "down", is_reachable=False)
    worse = (await client.get("/dashboard")).text

    assert "stat-card-danger" not in calm and "attention-item" not in calm
    assert worse.count("stat-card-danger") == 1
    assert 'href="/honeypots?status=unreachable"' in worse
    assert "SSH does not answer" in worse


async def test_problems_kept_in_json_are_listed_too(
    client: AsyncClient, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    await _add(
        db_session_factory, company.id, "unit", health_announced={"service_failed": ["x.service"]}
    )
    async with db_session_factory() as db:
        one = (await db.execute(select(Honeypot))).scalars().one()
        assert [kind.key for kind in attention.problems_of(one, writable=False)] == [
            "service_failed"
        ]


async def test_a_long_problem_is_cut_only_where_the_list_can_show_the_rest(
    client: AsyncClient, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    for n in range(7):
        await _add(db_session_factory, company.id, f"down-{n}", is_reachable=False)
        await _add(
            db_session_factory,
            company.id,
            f"unit-{n}",
            health_announced={"service_failed": ["x.service"]},
        )
    page = (await client.get("/dashboard")).text

    assert "down-4" in page and "down-5" not in page and "and 2 more" in page
    assert "unit-6" in page


async def test_flatpak_and_snap_updates_count_as_waiting(
    client: AsyncClient, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    await _add(db_session_factory, company.id, "fine")
    await _add(db_session_factory, company.id, "flat", flatpak_upgradable_count=3)
    await _add(db_session_factory, company.id, "snappy", snap_upgradable_count=1)
    sheet = (await client.get("/honeypots/inventory.csv?status=updates")).text

    assert "flat" in sheet and "snappy" in sheet and "fine" not in sheet


def test_a_saved_view_keeps_only_a_known_status() -> None:
    assert build_query_string({"q": "x", "status": "silent"}) == "q=x&status=silent"
    assert build_query_string({"q": "x", "status": "nonsense"}) == "q=x"
