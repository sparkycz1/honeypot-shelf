"""Cowrie and Dionaea honeypots: added with a mode and a log path, read
like any other honeypot, never configured."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.auth.api_tokens import create_api_token
from app.db.models.company import Company
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.notification_rule import NotificationRule, NotificationScope
from app.db.models.user import AccessLevel, User
from app.schemas.honeypot_config import HoneypotConfigExport
from app.services.honeypot_config import import_honeypot_config
from app.services.honeypot_modes import MODES, READ_ONLY_MESSAGE
from app.ssh.json_log import JsonLogPoll
from app.ssh.logs import LogAccessError, build_follow_command
from app.ssh.monitoring import MONITORING_COMMAND, build_monitoring_command
from app.tasks import jobs
from tests.conftest import create_company
from tests.test_facts_log_path_correction import _fake_facts
from tests.test_honeypot_tags import _csrf_from

_FORM = {"ip_address": "192.0.2.20", "port": "22", "username": "pi", "auth_method": "ssh_key"}


async def _add(db_session_factory: Any, mode: str = "cowrie", **fields: Any) -> Honeypot:
    company = await create_company(db_session_factory, name=f"Acme {uuid.uuid4()}")
    async with db_session_factory() as db:
        honeypot = Honeypot(
            companies=[await db.get(Company, company.id)],
            name="trap",
            ip_address="192.0.2.20",
            username="pi",
            auth_method=AuthMethod.SSH_KEY,
            host_key_fingerprint="SHA256:fake",
            mode=mode,
            opencanary_log_path=MODES[mode].default_log_path,
            **fields,
        )
        db.add(honeypot)
        await db.commit()
        await db.refresh(honeypot, attribute_names=["companies"])
        await db.refresh(honeypot)
    return honeypot


async def _stored(db_session_factory: Any, honeypot_id: uuid.UUID) -> Honeypot:
    async with db_session_factory() as db:
        honeypot = await db.get(Honeypot, honeypot_id)
        assert honeypot is not None
        return honeypot


async def _token(client: Any, login_as: Any, db_session_factory: Any, **who: Any) -> dict[str, str]:
    user = await login_as(client, username="api-modes", api_access_enabled=True, **who)
    async with db_session_factory() as db:
        owner = await db.get(User, user.id)
        _row, raw = await create_api_token(db, owner, name="t", expires_at=None)
    return {"Authorization": f"Bearer {raw}"}


# --- adding and editing ------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "mode", "path"),
    [
        ({}, "opencanary", "/mnt/tmpfs/opencanary.log"),
        ({"mode": "cowrie"}, "cowrie", "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"),
        ({"mode": "dionaea", "log_path": " /srv/dio/dionaea.json "}, "dionaea",
         "/srv/dio/dionaea.json"),
    ],
)
async def test_the_form_adds_any_mode_with_its_default_path(
    client: Any, db_session_factory: Any, given: dict[str, str], mode: str, path: str
) -> None:
    form = await client.get("/honeypots/new")
    assert '<option value="opencanary" >OpenCanary</option>' in form.text
    assert "/opt/dionaea/var/lib/dionaea/dionaea.json" in form.text
    data = _FORM | given | {"name": "new", "csrf_token": _csrf_from(form)}
    assert (await client.post("/honeypots", data=data)).status_code == 303
    async with db_session_factory() as db:
        added = (await db.execute(select(Honeypot))).scalar_one()
    assert (added.mode, added.opencanary_log_path) == (mode, path)


async def test_the_form_refuses_a_strange_path_and_keeps_what_was_typed(client: Any) -> None:
    csrf = _csrf_from(await client.get("/honeypots/new"))
    data = _FORM | {"name": "new", "mode": "cowrie", "log_path": "../x;id", "csrf_token": csrf}
    refused = await client.post("/honeypots", data=data)
    assert refused.status_code == 422
    assert '<option value="cowrie" selected>' in refused.text and "../x;id" in refused.text
    refused = await client.post("/honeypots", data=data | {"mode": "kippo", "log_path": ""})
    assert refused.status_code == 422


async def test_a_new_path_in_the_edit_form_is_read_from_its_beginning(
    client: Any, db_session_factory: Any
) -> None:
    honeypot = await _add(
        db_session_factory, opencanary_log_offset=99, log_inode="7", log_unreadable=True
    )
    url = f"/honeypots/{honeypot.id}/edit"
    page = await client.get(url)
    data = _FORM | {"name": "trap", "is_active": "on", "csrf_token": _csrf_from(page)}
    same = await client.post(url, data=data | {"log_path": honeypot.opencanary_log_path})
    assert same.status_code == 303
    assert (await _stored(db_session_factory, honeypot.id)).opencanary_log_offset == 99

    assert (await client.post(url, data=data | {"log_path": "/srv/c.json"})).status_code == 303
    stored = await _stored(db_session_factory, honeypot.id)
    assert (stored.opencanary_log_path, stored.opencanary_log_offset) == ("/srv/c.json", 0)
    assert stored.log_inode is None and stored.log_unreadable is False


async def test_a_path_taken_over_from_opencanary_never_blocks_the_edit_form(
    client: Any, db_session_factory: Any
) -> None:
    honeypot = await _add(db_session_factory, "opencanary")
    async with db_session_factory() as db:
        row = await db.get(Honeypot, honeypot.id)
        row.opencanary_log_path = "/var/log/my canary.log"
        await db.commit()
    url = f"/honeypots/{honeypot.id}/edit"
    data = _FORM | {"name": "renamed", "csrf_token": _csrf_from(await client.get(url))}
    saved = await client.post(url, data=data | {"log_path": "/var/log/my canary.log"})
    assert saved.status_code == 303
    assert (await _stored(db_session_factory, honeypot.id)).name == "renamed"


async def test_the_api_adds_and_shows_the_mode(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    headers = await _token(client, login_as, db_session_factory, is_superadmin=True)
    body = {**_FORM, "name": "api", "port": 22, "mode": "dionaea"}
    created = await client.post("/api/v1/honeypots", json=body, headers=headers)
    assert created.status_code == 201, created.text
    shown = created.json()
    assert shown["mode"] == "dionaea" and shown["log_unreadable"] is False
    assert shown["log_path"] == "/opt/dionaea/var/lib/dionaea/dionaea.json"
    body = {**_FORM, "name": "api", "port": 22, "log_path": "/srv/d.json"}
    url = f"/api/v1/honeypots/{shown['id']}"
    changed = await client.put(url, json=body, headers=headers)
    assert changed.status_code == 200, changed.text
    assert (changed.json()["mode"], changed.json()["log_path"]) == ("dionaea", "/srv/d.json")


# --- never configured --------------------------------------------------------


async def test_configuration_is_refused_everywhere(
    client: Any, login_as: Any, db_session_factory: Any, celery_calls: Any, monkeypatch: Any
) -> None:
    honeypot = await _add(db_session_factory)
    base = f"/honeypots/{honeypot.id}"
    page = await client.get(base)
    assert f"{base}/config" not in page.text and f"{base}/terminal" in page.text
    assert ">Cowrie</span>" in page.text and "Cowrie: no data yet" in page.text
    csrf = _csrf_from(page)
    assert (await client.get(f"{base}/config")).status_code == 409
    assert (await client.get(f"{base}/config/mac")).status_code == 409
    for path in ("modules", "readonly", "mac", "mac/reset"):
        answer = await client.post(
            f"{base}/config/{path}",
            data={"csrf_token": csrf, "enable": "true", "mac_address": "02:00:00:00:00:01"},
        )
        assert answer.status_code == 409, path

    headers = await _token(client, login_as, db_session_factory, is_superadmin=True)
    api = f"/api/v1/honeypots/{honeypot.id}"
    answer = await client.get(f"{api}/config", headers=headers)
    assert answer.status_code == 409 and answer.json()["detail"] == READ_ONLY_MESSAGE
    assert celery_calls == []

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    key = str(honeypot.id)
    for result in (
        await jobs._read_honeypot_opencanary_config(key),
        await jobs._write_honeypot_opencanary_config(key, {"ftp.enabled": True}),
        await jobs._set_honeypot_readonly(key, enable=True),
    ):
        assert result == {"ok": False, "error": READ_ONLY_MESSAGE}


async def test_an_outsider_gets_404_not_409(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    honeypot = await _add(db_session_factory)
    other = await create_company(db_session_factory, name="Other")
    await login_as(client, company_id=other.id, access_level=AccessLevel.READ_WRITE)
    assert (await client.get(f"/honeypots/{honeypot.id}/config")).status_code == 404


async def test_templates_are_not_offered_or_applied(
    client: Any, db_session_factory: Any, celery_calls: Any
) -> None:
    honeypot = await _add(db_session_factory)
    page = await client.get("/opencanary-templates")
    assert str(honeypot.id) not in page.text
    data = {
        "csrf_token": _csrf_from(await client.get("/honeypots/new")),
        "template": "nas",
        "honeypot_ids": str(honeypot.id),
    }
    done = await client.post("/opencanary-templates", data=data)
    assert done.headers["location"].endswith("started=0&skipped=1")
    assert celery_calls == []


async def test_facts_leave_the_log_path_alone(
    db_session_factory: Any, monkeypatch: Any, celery_calls: Any
) -> None:
    """An opencanary.conf left on the machine says nothing about Cowrie."""
    honeypot = await _add(db_session_factory)
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)

    async def gather(*_args: object) -> Any:
        return _fake_facts(opencanary_log_path="/var/log/opencanary.log")

    monkeypatch.setattr("app.tasks.jobs.gather_facts", gather)
    await jobs._refresh_honeypot_facts(str(honeypot.id))
    stored = await _stored(db_session_factory, honeypot.id)
    assert stored.opencanary_log_path == MODES["cowrie"].default_log_path


def test_monitoring_asks_about_the_honeypots_own_unit() -> None:
    assert build_monitoring_command(Honeypot(mode="opencanary")) == MONITORING_COMMAND
    command = build_monitoring_command(Honeypot(mode="dionaea"))
    assert "systemctl is-active dionaea" in command and "is-active opencanary" not in command


def test_the_own_log_can_be_followed_wherever_it_is() -> None:
    own = "/home/cowrie/cowrie/var/log/cowrie/cowrie.json"
    assert own in build_follow_command(source="file", path=own, search="", own_log=own)
    for path, log in ((own, ""), ("/home/cowrie/.ssh/id", own), ("/a/../b", "/a/../b")):
        with pytest.raises(LogAccessError):
            build_follow_command(source="file", path=path, search="", own_log=log)


# --- reading the log ---------------------------------------------------------


def _line(eventid: str, at: datetime, **more: Any) -> dict[str, Any]:
    return {"eventid": eventid, "timestamp": at.isoformat(), "src_ip": "203.0.113.7", **more}


@pytest.fixture
def poll(db_session_factory: Any, monkeypatch: Any) -> Any:
    """`await poll(honeypot, JsonLogPoll(...))`: one poll that reads that."""
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)

    async def _poll(honeypot: Honeypot, part: JsonLogPoll) -> dict[str, Any]:
        async def read(*_args: object) -> JsonLogPoll:
            return part

        monkeypatch.setattr("app.tasks.jobs.poll_json_log", read)
        return await jobs._poll_honeypot_canary_log(str(honeypot.id))

    return _poll


async def test_every_line_is_stored_and_only_new_ones_are_announced(
    db_session_factory: Any, poll: Any, monkeypatch: Any, celery_calls: Any
) -> None:
    honeypot = await _add(db_session_factory)
    async with db_session_factory() as db:
        user = User(username="watcher", is_superadmin=True, auth_provider="local")
        db.add(NotificationRule(user=user, name="r", scope=NotificationScope.HONEYPOT,
                             honeypots=[await db.get(Honeypot, honeypot.id)]))
        await db.commit()
    announced: list[str] = []
    forwarded: list[str] = []

    async def notify(*_args: object, event_type: str, **_kwargs: object) -> None:
        announced.append(event_type)

    async def forward(_session: object, _honeypot: object, event: HoneypotEvent) -> None:
        forwarded.append(event.event_type)

    monkeypatch.setattr("app.tasks.jobs.notify_alert", notify)
    monkeypatch.setattr("app.tasks.jobs.forward_honeypot_event_to_syslog", forward)
    now = datetime.now(UTC)
    lines = [
        _line("cowrie.login.failed", now - timedelta(days=4000)),  # past the retention
        _line("cowrie.login.failed", now - timedelta(days=2)),  # before it was added
        _line("cowrie.client.version", now + timedelta(seconds=5)),
        _line("cowrie.command.input", now + timedelta(seconds=5), input="uname -a"),
    ]
    result = await poll(honeypot, JsonLogPoll(lines, 500, "42", more=False))

    assert result == {"ok": True, "new_events": 3}
    async with db_session_factory() as db:
        stored = [e.event_type for e in (await db.execute(select(HoneypotEvent))).scalars()]
    assert sorted(stored) == [
        "cowrie.client.version", "cowrie.command.input", "cowrie.login.failed"
    ]
    assert announced == forwarded == ["cowrie.client.version", "cowrie.command.input"]
    after = await _stored(db_session_factory, honeypot.id)
    assert (after.opencanary_log_offset, after.log_inode) == (500, "42")
    assert after.last_seen_at is not None
    assert "app.tasks.jobs.poll_honeypot_canary_log" not in celery_calls.names


async def test_the_next_part_is_read_right_away(
    db_session_factory: Any, poll: Any, celery_calls: Any
) -> None:
    honeypot = await _add(db_session_factory)
    await poll(honeypot, JsonLogPoll([], 10, "42", more=True))
    assert celery_calls.names.count("app.tasks.jobs.poll_honeypot_canary_log") == 1


async def test_a_part_somebody_else_stored_meanwhile_is_not_stored_twice(
    db_session_factory: Any, monkeypatch: Any, celery_calls: Any
) -> None:
    honeypot = await _add(db_session_factory)
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)

    async def read(*_args: object) -> JsonLogPoll:
        async with db_session_factory() as db:
            other = await db.get(Honeypot, honeypot.id)
            other.opencanary_log_offset, other.log_inode = 500, "42"
            await db.commit()
        return JsonLogPoll(
            [_line("cowrie.login.failed", datetime.now(UTC))], 500, "42", more=True
        )

    monkeypatch.setattr("app.tasks.jobs.poll_json_log", read)
    result = await jobs._poll_honeypot_canary_log(str(honeypot.id))
    assert result == {"ok": True, "new_events": 0}
    async with db_session_factory() as db:
        assert (await db.execute(select(HoneypotEvent))).first() is None
    assert "app.tasks.jobs.poll_honeypot_canary_log" not in celery_calls.names


async def test_an_unreadable_log_is_shown_until_it_can_be_read(
    client: Any, db_session_factory: Any, poll: Any
) -> None:
    honeypot = await _add(db_session_factory, "dionaea")
    result = await poll(honeypot, JsonLogPoll([], None, None, more=False, readable=False))
    assert result["ok"] is False and "may not read it" in result["error"]
    stored = await _stored(db_session_factory, honeypot.id)
    # Not a sign of life.
    assert stored.log_unreadable and stored.last_seen_at is None
    for page in ("", "/status"):
        text = (await client.get(f"/honeypots/{honeypot.id}{page}")).text
        assert "No events are being collected" in text and "log_json" in text

    await poll(honeypot, JsonLogPoll([], 0, "1", more=False))
    assert "No events are being" not in (await client.get(f"/honeypots/{honeypot.id}")).text


async def test_events_show_on_every_page(client: Any, db_session_factory: Any, poll: Any) -> None:
    honeypot = await _add(db_session_factory)
    line = _line("cowrie.login.failed", datetime.now(UTC), username="root", password="hunter2")
    await poll(honeypot, JsonLogPoll([line], 5, "1", more=False))
    async with db_session_factory() as db:
        event = (await db.execute(select(HoneypotEvent))).scalar_one()
    for url in ("/dashboard", "/events", f"/honeypots/{honeypot.id}/status"):
        assert "Cowrie: login failed" in (await client.get(url)).text, url
    for url in (f"/events/{event.id}", "/events/source/203.0.113.7"):
        assert "hunter2" in (await client.get(url)).text, url
    for view in ("table", "cards", "list"):
        listed = (await client.get(f"/honeypots?view={view}")).text
        assert ">Cowrie</span>" in listed, view


# --- export and import -------------------------------------------------------


async def test_export_and_import_keep_the_mode_and_old_exports_still_work(
    client: Any, db_session_factory: Any
) -> None:
    await _add(db_session_factory, "dionaea")
    # One path the import would refuse must not stop the whole export.
    odd = await _add(db_session_factory, "opencanary")
    async with db_session_factory() as db:
        (await db.get(Honeypot, odd.id)).opencanary_log_path = "/var/log/my canary.log"
        await db.commit()
    exported = json.loads((await client.get("/honeypots/config/export")).text)
    entry = next(h for h in exported["honeypots"] if h["mode"] == "dionaea")
    assert [h["log_path"] for h in exported["honeypots"] if h["mode"] == "opencanary"] == [None]
    old = {key: value for key, value in entry.items() if key not in ("mode", "log_path")}
    exported["honeypots"] = [
        entry | {"name": "again", "ip_address": "192.0.2.21"},
        old | {"name": "old", "ip_address": "192.0.2.22"},
    ]
    async with db_session_factory() as db:
        await import_honeypot_config(db, HoneypotConfigExport.model_validate(exported))
        await db.commit()
        rows = (await db.execute(select(Honeypot))).scalars().all()
    found = {row.name: (row.mode, row.opencanary_log_path) for row in rows}
    assert found["again"] == ("dionaea", MODES["dionaea"].default_log_path)
    assert found["old"] == ("opencanary", "/mnt/tmpfs/opencanary.log")
