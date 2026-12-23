"""No route says anything about, or does anything to, a company its user
does not belong to. Every route with a honeypot or a company in its address
is walked, so a new one is covered the day it is added.

404 and not 403: a 403 would tell that the thing exists."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Iterable, Iterator
from typing import Any

from sqlalchemy import func, select

from app.auth.api_tokens import create_api_token
from app.db.models.audit_log import AuditLogEntry
from app.db.models.company import Company
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.notification_channel import NotificationChannel
from app.db.models.notification_rule import NotificationRule, NotificationScope
from app.db.models.scheduled_task import ScheduledTask, ScheduleTargetType
from app.db.models.user import AccessLevel, User
from app.main import app
from app.scheduling.targets import resolve_target_honeypots
from tests.conftest import create_company

# Enough of an answer for any body, so that a route gets past reading it.
_BODY: dict[str, Any] = {
    "action": "reboot",
    "auth_method": "ssh_key",
    "body": "A note",
    "confirm_name": "foreign-honey1",
    "enable": True,
    "enabled": True,
    "fingerprint": "SHA256:dGVzdC1maW5nZXJwcmludA",
    "ip_address": "192.0.2.11",
    "mac_address": "00:1b:63:84:45:e6",
    "name": "renamed",
    "password": "correct horse battery staple",
    "paths": ["/etc/hosts"],
    "settings": {"ssh.enabled": True},
    "strategy": "full_upgrade",
    "username": "root",
}

# Superadmin-only whatever the address says, so 403 gives nothing away.
_SUPERADMIN_ONLY = {403}


def _routes(routes: Iterable[Any]) -> Iterator[tuple[str, str]]:
    for route in routes:
        if hasattr(route, "original_router"):
            yield from _routes(route.original_router.routes)
        elif re.search(r"\{(honeypot_id|company_id)\}", getattr(route, "path", "")):
            for method in sorted((getattr(route, "methods", None) or set()) - {"HEAD"}):
                yield method, route.path


async def test_a_foreign_honeypot_or_company_is_not_there(
    client: Any, login_as: Any, db_session_factory: Any, celery_calls: Any
) -> None:
    own = await create_company(db_session_factory, name="Own")
    foreign = await create_company(db_session_factory, name="Foreign Company")
    async with db_session_factory() as db:
        honeypot = Honeypot(
            companies=[await db.get(Company, foreign.id)],
            name="foreign-honey1",
            ip_address="192.0.2.10",
            port=22,
            username="honeypotshelf",
            auth_method=AuthMethod.SSH_KEY,
            host_key_fingerprint="SHA256:dGVzdC1maW5nZXJwcmludA",
        )
        db.add(honeypot)
        await db.commit()
        honeypot_id = honeypot.id
    user = await login_as(
        client,
        company_id=own.id,
        access_level=AccessLevel.READ_WRITE,
        api_access_enabled=True,
    )
    async with db_session_factory() as db:
        account = await db.get(User, user.id)
        _token, raw = await create_api_token(db, account, name="t", expires_at=None)
        audited = await db.scalar(select(func.count()).select_from(AuditLogEntry))
    page = await client.get("/honeypots")
    csrf = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    bearer = {"Authorization": f"Bearer {raw}"}

    routes = sorted(set(_routes(app.routes)))
    assert len(routes) > 100, "the walk no longer finds the routes"
    wrong = []
    unread = []
    for method, path in routes:
        url = path.replace("{honeypot_id}", str(honeypot_id)).replace(
            "{company_id}", str(foreign.id)
        )
        url = re.sub(r"\{\w+\}", str(uuid.uuid4()), url.replace("{action}", "reboot"))
        if path.startswith("/api/"):
            body = {} if method == "GET" else {"json": _BODY}
            answer = await client.request(method, url, headers=bearer, **body)
        else:
            form = {**_BODY, "csrf_token": csrf, "settings": ""}
            body = {} if method == "GET" else {"data": form}
            answer = await client.request(method, url, **body)
        if answer.status_code == 422:
            unread.append(f"{method} {path}: {answer.text}")
        elif answer.status_code != 404 and not (
            answer.status_code in _SUPERADMIN_ONLY and "uperadmin" in answer.text
        ):
            wrong.append(f"{method} {path}: {answer.status_code}")
        if "foreign-honey1" in answer.text or "Foreign Company" in answer.text:
            wrong.append(f"{method} {path}: names it")
    assert wrong == []
    assert unread == [], "give _BODY what these want"
    assert celery_calls.names == []
    async with db_session_factory() as db:
        after = await db.scalar(select(func.count()).select_from(AuditLogEntry))
    assert after == audited


async def test_only_a_superadmin_imports_a_configuration(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    """It creates companies and puts honeypots into any company by name."""
    own = await create_company(db_session_factory, name="Own")
    await create_company(db_session_factory, name="Foreign Company")
    user = await login_as(
        client, company_id=own.id, access_level=AccessLevel.READ_WRITE, api_access_enabled=True
    )
    async with db_session_factory() as db:
        account = await db.get(User, user.id)
        _token, raw = await create_api_token(db, account, name="t", expires_at=None)
    payload = {
        "companies": [{"name": "Brand new"}],
        "honeypots": [
            {
                "name": "planted",
                "ip_address": "192.0.2.66",
                "username": "root",
                "auth_method": "ssh_key",
                "companies": ["Foreign Company"],
            }
        ],
    }
    page = await client.get("/honeypots")
    assert "/honeypots/config/import" not in page.text
    csrf = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    form = await client.get("/honeypots/config/import")
    web = await client.post(
        "/honeypots/config/import", data={"csrf_token": csrf, "json_text": json.dumps(payload)}
    )
    api = await client.post(
        "/api/v1/honeypots/config/import",
        json=payload,
        headers={"Authorization": f"Bearer {raw}"},
    )
    assert [form.status_code, web.status_code, api.status_code] == [403, 403, 403]
    async with db_session_factory() as db:
        assert await db.scalar(select(func.count()).select_from(Honeypot)) == 0
        assert await db.scalar(select(func.count()).select_from(Company)) == 2


async def test_a_read_only_account_gets_no_form_to_add_honeypots(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    own = await create_company(db_session_factory, name="Own")
    await login_as(client, company_id=own.id, access_level=AccessLevel.READ)
    for path in ("/honeypots/new", "/honeypots/import", "/honeypots/config/import"):
        assert (await client.get(path)).status_code == 403, path


async def test_a_schedule_cannot_name_a_foreign_honeypot(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    """Refused in the same words as a honeypot that does not exist."""
    own = await create_company(db_session_factory, name="Own")
    others = [await create_company(db_session_factory, name=f"Other {n}") for n in range(2)]
    async with db_session_factory() as db:
        foreign = [
            Honeypot(
                companies=[await db.get(Company, c.id) for c in companies],
                name=f"foreign-{number}",
                ip_address="192.0.2.10",
                port=22,
                username="honeypotshelf",
                auth_method=AuthMethod.SSH_KEY,
            )
            for number, companies in enumerate((others[:1], others))
        ]
        db.add_all(foreign)
        await db.commit()
        targets = [*(h.id for h in foreign), uuid.uuid4()]
    user = await login_as(
        client, company_id=own.id, access_level=AccessLevel.READ_WRITE, api_access_enabled=True
    )
    async with db_session_factory() as db:
        account = await db.get(User, user.id)
        _token, raw = await create_api_token(db, account, name="t", expires_at=None)
    page = await client.get("/scheduling/new")
    csrf = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    answers = set()
    for target in targets:
        api = await client.post(
            "/api/v1/scheduling",
            headers={"Authorization": f"Bearer {raw}"},
            json={
                "name": "x", "action": "system_update", "target_type": "honeypot",
                "target_honeypot_id": str(target), "owner_company_id": str(own.id),
                "cron_expression": "0 3 * * *",
            },
        )
        answers.add((api.status_code, api.text))
        web = await client.post(
            "/scheduling",
            data={
                "csrf_token": csrf, "name": "x", "action": "system_update",
                "target": f"honeypot:{target}", "cron_expression": "0 3 * * *",
            },
        )
        assert web.status_code == 422
        assert "Unknown honeypot." in web.text
    assert answers == {(400, '{"detail":"Unknown honeypot."}')}
    async with db_session_factory() as db:
        assert await db.scalar(select(func.count()).select_from(ScheduledTask)) == 0


async def test_a_schedule_lets_go_of_a_honeypot_that_left_its_company(
    db_session_factory: Any,
) -> None:
    before = await create_company(db_session_factory, name="Before")
    after = await create_company(db_session_factory, name="After")
    async with db_session_factory() as db:
        honeypot = Honeypot(
            companies=[await db.get(Company, before.id)],
            name="moved", ip_address="192.0.2.10", port=22,
            username="honeypotshelf", auth_method=AuthMethod.SSH_KEY,
        )
        db.add(honeypot)
        await db.flush()
        task = ScheduledTask(
            name="x", action="system_update", target_type=ScheduleTargetType.HONEYPOT,
            target_honeypot_id=honeypot.id, owner_company_id=before.id,
            cron_expression="0 3 * * *",
        )
        db.add(task)
        await db.commit()
        assert await resolve_target_honeypots(db, task) == [honeypot]
        honeypot.companies = [await db.get(Company, after.id)]
        await db.commit()
        assert await resolve_target_honeypots(db, task) == []


async def test_a_rule_that_outlived_its_owners_access_names_and_tests_nothing(
    client: Any, login_as: Any, db_session_factory: Any, monkeypatch: Any
) -> None:
    own = await create_company(db_session_factory, name="Own")
    left = await create_company(db_session_factory, name="Left Behind")
    user = await login_as(client, company_id=own.id, access_level=AccessLevel.READ)
    async with db_session_factory() as db:
        honeypot = Honeypot(
            companies=[await db.get(Company, left.id)],
            name="left-honey1", ip_address="192.0.2.10", port=22,
            username="honeypotshelf", auth_method=AuthMethod.SSH_KEY,
        )
        db.add(honeypot)
        for scope in NotificationScope:
            db.add(
                NotificationRule(
                    user_id=user.id, name=scope.value, scope=scope,
                    companies=[await db.get(Company, left.id)] if scope == "company" else [],
                    honeypots=[honeypot] if scope == "honeypot" else [],
                    delivery_channel=NotificationChannel.EMAIL, target_email="me@example.com",
                    notify_on_alert=True,
                )
            )
        await db.commit()
        rules = [r.id for r in (await db.scalars(select(NotificationRule))).all()]
    sent: list[Any] = []
    monkeypatch.setattr(
        "app.services.notifications.send_email", lambda *a, **k: sent.append((a, k))
    )
    page = await client.get("/account/notifications")
    assert "Left Behind" not in page.text
    assert "left-honey1" not in page.text
    csrf = page.text.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    for rule_id in rules:
        response = await client.post(
            f"/account/notifications/{rule_id}/test", data={"csrf_token": csrf}
        )
        assert "left-honey1" not in response.text
    assert sent == []
