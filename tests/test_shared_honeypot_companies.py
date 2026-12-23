"""A honeypot shared by several companies does not tell one of them who the
others are: not on a page, in an export, over the API or in the messages
sent to a company's own syslog collector."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

from app.auth.api_tokens import create_api_token
from app.db.models.company import Company
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.user import AccessLevel, User
from app.services import honeypot_event_syslog
from tests.conftest import create_company


async def _shared_honeypot(db_session_factory: Any) -> tuple[Any, Any]:
    own = await create_company(db_session_factory, name="Own Company")
    other = await create_company(db_session_factory, name="Secret Neighbour")
    async with db_session_factory() as db:
        honeypot = Honeypot(
            companies=[await db.get(Company, own.id), await db.get(Company, other.id)],
            name="shared-honey1",
            ip_address="192.0.2.10",
            port=22,
            username="honeypotshelf",
            auth_method=AuthMethod.SSH_KEY,
            host_key_fingerprint="SHA256:x",
            events=[
                HoneypotEvent(
                    event_type="4002", occurred_at=datetime.now(UTC), src_ip="203.0.113.7",
                    raw={"logtype": 4002}, source="ssh_poll",
                )
            ],
        )
        db.add(honeypot)
        await db.commit()
        return own, honeypot.id


async def test_pages_exports_and_the_api_name_only_the_accounts_own_companies(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    own, honeypot_id = await _shared_honeypot(db_session_factory)
    user = await login_as(
        client, company_id=own.id, access_level=AccessLevel.READ_WRITE, api_access_enabled=True
    )
    async with db_session_factory() as db:
        _row, token = await create_api_token(
            db, await db.get(User, user.id), name="t", expires_at=None
        )
    api = {"Authorization": f"Bearer {token}"}
    names_own = {
        "/honeypots",
        f"/honeypots/{honeypot_id}",
        "/honeypots/inventory.csv",
        "/honeypots/config/export",
        "/scheduling/maintenance/new",
        "/opencanary-templates",
        "/api/v1/honeypots",
        f"/api/v1/honeypots/{honeypot_id}",
        "/api/v1/events",
        "/api/v1/events/export",
        "/api/v1/metrics",
    }
    for path in sorted(names_own):
        response = await client.get(path, headers=api if path.startswith("/api/") else {})
        assert response.status_code == 200, path
        assert "Own Company" in response.text, path
        assert "Secret Neighbour" not in response.text, path

    # The companies' own pages are for superadmins: a name, not a dead link.
    assert "/companies/" not in (await client.get("/honeypots")).text


async def test_a_superadmin_sees_every_company_of_a_shared_honeypot(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    _own, honeypot_id = await _shared_honeypot(db_session_factory)
    await login_as(client, is_superadmin=True)
    page = (await client.get(f"/honeypots/{honeypot_id}")).text
    assert "Own Company" in page
    assert "Secret Neighbour" in page


async def test_a_companys_syslog_collector_gets_only_its_own_name(
    monkeypatch: Any, db_session_factory: Any
) -> None:
    sent: list[str] = []

    async def record(_host: str, _port: int, _protocol: Any, message: str) -> None:
        sent.append(message)

    monkeypatch.setattr(honeypot_event_syslog, "send_syslog", record)
    own, honeypot_id = await _shared_honeypot(db_session_factory)
    async with db_session_factory() as db:
        company = await db.get(Company, own.id)
        company.syslog_enabled, company.syslog_host = True, "siem.example.com"
        await db.commit()
        honeypot = await db.get(Honeypot, honeypot_id)
        await db.refresh(honeypot, attribute_names=["events"])
        await honeypot_event_syslog.forward_honeypot_event_to_syslog(
            db, honeypot, honeypot.events[0]
        )
    assert len(sent) == 1
    assert "Own Company" in sent[0]
    assert "Secret Neighbour" not in sent[0]
