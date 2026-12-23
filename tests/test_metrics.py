"""`GET /api/v1/metrics`: only the token's own honeypots, and the job queue
only for a superadmin."""

from __future__ import annotations

import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.auth.api_tokens import create_api_token
from app.db.models.access_level import AccessLevel
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.honeypot_monitoring_sample import HoneypotMonitoringSample
from app.db.models.user import User
from app.main import app
from app.services import ssh_failures
from tests.conftest import _create_user, create_company


class _Redis:
    def __init__(self, failures: dict[bytes, bytes]) -> None:
        self.failures = failures

    async def hgetall(self, key: str) -> dict[bytes, bytes]:
        assert key == ssh_failures.KEY
        return self.failures

    async def llen(self, key: str) -> int:
        assert key == "celery"
        return 7


async def _seed(factory: Any) -> dict[str, Any]:
    acme = await create_company(factory, name="Acme")
    other = await create_company(factory, name="Other")
    now = datetime.now(UTC)
    async with factory() as db:
        a, b = await db.get(Company, acme.id), await db.get(Company, other.id)
        pot = Honeypot(
            name='po"t', companies=[a, b], is_reachable=True, upgradable_count=3,
            opencanary_log_polled_at=now,
        )
        hidden = Honeypot(name="hidden", companies=[b], is_reachable=False)
        db.add_all([pot, hidden])
        await db.flush()
        for minutes, cpu in ((10, 90.0), (1, 12.5)):
            db.add(
                HoneypotMonitoringSample(
                    honeypot_id=pot.id,
                    sampled_at=now - timedelta(minutes=minutes),
                    cpu_percent=cpu,
                    ram_used_bytes=1,
                    ram_total_bytes=4,
                    filesystems=[
                        {"mount": "/boot", "use_percent": 20},
                        {"mount": "/", "use_percent": 71},
                    ],
                    opencanary_active=True,
                )
            )
        db.add_all(
            HoneypotEvent(
                honeypot_id=pot.id, event_type="4002", raw={}, ignored=ignored,
                occurred_at=now - timedelta(hours=hours),
            )
            for hours, ignored in ((1, False), (2, False), (3, True), (30, False))
        )
        await db.commit()
        return {"acme": acme.id, "pot": pot.id}


async def _token(factory: Any, user: User) -> dict[str, str]:
    async with factory() as db:
        owner = await db.get(User, user.id)
        owner.api_access_enabled = True
        _row, raw = await create_api_token(db, owner, name="scraper", expires_at=None)
    return {"Authorization": f"Bearer {raw}"}


def _without_ids(text: str) -> str:
    """Every per-honeypot line carries an id, which differs per run."""
    for line in text.splitlines():
        assert not line.startswith("honeypotshelf_honeypot_") or '{id="' in line
    return re.sub(r'id="[0-9a-f-]{36}",', "", text)


async def test_a_reader_gets_only_their_own_honeypots(
    anonymous_client: Any, db_session_factory: Any
) -> None:
    ids = await _seed(db_session_factory)
    app.state.redis = _Redis({str(ids["pot"]).encode(): b"4"})
    user, _ = await _create_user(
        db_session_factory, username="r", company_id=ids["acme"], access_level=AccessLevel.READ
    )
    answer = await anonymous_client.get(
        "/api/v1/metrics", headers=await _token(db_session_factory, user)
    )
    assert answer.status_code == 200
    assert answer.headers["content-type"].startswith("text/plain; version=0.0.4")
    labels = '{honeypot="po\\"t",company="Acme"}'
    lines = _without_ids(answer.text).splitlines()
    assert f"honeypotshelf_honeypot_up{labels} 1" in lines
    assert f"honeypotshelf_honeypot_events_24h{labels} 2" in lines
    assert f"honeypotshelf_honeypot_ssh_failures_total{labels} 4" in lines
    assert "# TYPE honeypotshelf_honeypot_ssh_failures_total counter" in lines
    assert f"honeypotshelf_honeypot_cpu_percent{labels} 12.5" in lines
    assert f"honeypotshelf_honeypot_memory_percent{labels} 25.0" in lines
    assert 'mount="/"} 71' in answer.text
    # Another company, what only write access shows, the installation itself.
    for secret in ("hidden", "Other", "pending_updates", "queue_length"):
        assert secret not in answer.text


async def test_a_superadmin_gets_everything(client: Any, db_session_factory: Any) -> None:
    await _seed(db_session_factory)
    app.state.redis = _Redis({})
    async with db_session_factory() as db:
        admin = (await db.execute(select(User).where(User.is_superadmin))).scalar_one()
    headers = await _token(db_session_factory, admin)
    text = _without_ids((await client.get("/api/v1/metrics", headers=headers)).text)
    assert "honeypotshelf_queue_length 7" in text
    assert 'honeypotshelf_honeypot_up{honeypot="hidden",company="Other"} 0' in text
    assert "honeypotshelf_honeypot_pending_updates" in text


async def test_without_redis_the_rest_still_answers(
    client: Any, db_session_factory: Any
) -> None:
    await _seed(db_session_factory)
    async with db_session_factory() as db:
        admin = (await db.execute(select(User).where(User.is_superadmin))).scalar_one()
    text = (
        await client.get(
            "/api/v1/metrics", headers=await _token(db_session_factory, admin)
        )
    ).text
    assert "honeypotshelf_honeypots 2" in text
    assert "ssh_failures" not in text and "queue_length" not in text


async def test_a_failure_to_count_is_not_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken(*_args: Any, **_kwargs: Any) -> None:
        raise OSError("no redis")

    monkeypatch.setattr("app.services.ssh_failures.aioredis.from_url", broken)
    await ssh_failures.note(uuid.uuid4())
