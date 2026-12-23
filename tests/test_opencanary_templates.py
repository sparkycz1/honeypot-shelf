"""OpenCanary templates (`app.services.opencanary_templates`): what they do
to a config, who may apply one, and how the result is recorded."""

from __future__ import annotations

import json
import re
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from app.auth.api_tokens import create_api_token
from app.db.models.company import Company
from app.db.models.company_membership import CompanyMembership
from app.db.models.honeypot import Honeypot
from app.db.models.opencanary_deployment import OpenCanaryDeployment
from app.db.models.user import AccessLevel, User
from app.i18n import get_locale
from app.services import opencanary_templates
from app.services.opencanary_templates import TEMPLATES, merge
from app.ssh.opencanary_config import OPENCANARY_MODULES, build_write_command
from app.ssh.opencanary_skins import WEB_PAGES, skin_name, skin_path
from app.tasks import jobs
from tests.conftest import _create_user, create_company

_CONFIG = {
    "device.node_id": "acme-1",
    "ip.ignorelist": ["10.0.0.5"],
    "logger": {"class": "PyLogger"},
    "portscan.enabled": True,
    "mongodb.enabled": True,
    "ftp.enabled": False,
    "ftp.port": 2121,
}


@pytest.mark.parametrize("template", TEMPLATES.values(), ids=lambda t: t.key)
def test_templates_use_only_settings_the_editor_knows(template: Any) -> None:
    modules = {module.key: module for module in OPENCANARY_MODULES}
    ports = []
    for key, settings in template.services.items():
        known = {field.key for field in modules[key].fields}
        # HTTPS sends HTTP's Server header.
        assert set(settings) - {"http.banner"} <= known
        ports.append(template.port_of(key))
    assert None not in ports
    assert len(set(ports)) == len(ports), "two services on one port"
    for code in ("en", "cs"):
        assert f"canary_templates.name.{template.key}" in get_locale(code).strings


def test_merge_switches_the_rest_off_and_keeps_what_is_not_a_service() -> None:
    merged, left_out = merge(_CONFIG, TEMPLATES["printer"], taken_ports={22222})
    assert left_out == []
    assert merged["ftp.enabled"] is True
    assert merged["ftp.port"] == 21
    assert merged["tcpbanner_1.enabled"] is True
    assert merged["mongodb.enabled"] is False
    for key in ("device.node_id", "ip.ignorelist", "logger", "portscan.enabled"):
        assert merged[key] == _CONFIG[key]
    assert _CONFIG["ftp.port"] == 2121  # the input is not touched


def test_merge_leaves_the_management_port_alone() -> None:
    merged, left_out = merge(_CONFIG, TEMPLATES["nas"], taken_ports={2222, 22})
    assert left_out == ["ssh"]
    assert merged["ssh.enabled"] is False
    assert merged["http.enabled"] is True


def _assert_opencanary_accepts(config: dict[str, Any]) -> None:
    """The rules OpenCanary 0.9.10 itself checks at start (`Config.
    checkValues`, `CanaryMySQL`, `CanaryMSSQL`)."""
    ports = [value for key, value in config.items() if key.endswith(".port")]
    assert len(set(ports)) == len(ports), "the same port twice"
    assert all(1 <= port <= 65535 for port in ports)
    if config.get("mysql.enabled"):
        assert re.search(r"^[3456]\.[-_~.+\w]+$", config["mysql.banner"])
    if config.get("mssql.enabled"):
        assert config["mssql.version"] in ("2008R2", "2012", "2014")
    for service in ("http", "https"):
        if config.get(f"{service}.enabled"):
            key = skin_name(config[f"{service}.skin"])
            assert key in {skin.key for skin in WEB_PAGES}
            assert config[f"{service}.skin"] == skin_path(key)
            # OpenCanary's own page answers "/" with an error.
            assert key != "basicLogin"


@pytest.mark.parametrize("template", TEMPLATES.values(), ids=lambda t: t.key)
def test_opencanary_accepts_the_result(template: Any) -> None:
    # Services switched off, but on the ports the templates want.
    awkward = _CONFIG | {
        "tcpbanner_1.port": 3389,
        "tcpbanner_2.enabled": True,
        "tcpbanner_2.port": 80,
        "vnc.port": 22,
        "https.port": 443,
    }
    merged, _left_out = merge(awkward, template, taken_ports={22222})
    _assert_opencanary_accepts(merged)
    assert merged["tcpbanner_2.enabled"] is ("tcpbanner_2" in template.services)
    assert merged["https.port"] == 443  # in nobody's way
    for key in template.services:
        assert merged[f"{'tcpbanner_1' if key == 'tcpbanner' else key}.enabled"] is True


def test_the_tcp_banner_switch_follows_its_banners() -> None:
    """OpenCanary ignores `tcpbanner_1.enabled` unless `tcpbanner.enabled`
    is on too."""
    on = build_write_command({"tcpbanner.enabled": False, "tcpbanner_1.enabled": True})
    assert '"tcpbanner.enabled": true' in on
    # An alert string's own switch is not a banner.
    off = build_write_command(
        {"tcpbanner_1.enabled": False, "tcpbanner_1.alertstring.enabled": True}
    )
    assert '"tcpbanner.enabled": false' in off


async def _fleet(factory: Any, access: AccessLevel) -> tuple[User, str, list[uuid.UUID]]:
    """A user with `access` at one company and READ at another; honeypots:
    one in each, and one in the first without a confirmed key."""
    first = await create_company(factory, name="First")
    second = await create_company(factory, name="Second")
    user, token = await _create_user(
        factory, username="operator", company_id=first.id, access_level=access
    )
    async with factory() as db:
        db.add(
            CompanyMembership(
                user_id=user.id, company_id=second.id, access_level=AccessLevel.READ
            )
        )
        owner = await db.get(User, user.id)
        owner.api_access_enabled = True
        honeypots = [
            Honeypot(
                name=name,
                port=port,
                ip_address="198.51.100.7",
                companies=[await db.get(Company, company.id)],
                host_key_fingerprint=key,
            )
            for name, company, key, port in (
                ("mine", first, "SHA256:x", 22),
                ("read-only", second, "SHA256:x", 22222),
                ("unconfirmed", first, None, 22222),
            )
        ]
        db.add_all(honeypots)
        await db.commit()
        return user, token, [h.id for h in honeypots]


async def test_api_deploys_only_to_writable_confirmed_honeypots(
    client: Any, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    user, _token, ids = await _fleet(db_session_factory, AccessLevel.READ_WRITE)
    async with db_session_factory() as db:
        owner = await db.get(User, user.id)
        _row, raw = await create_api_token(db, owner, name="t", expires_at=None)
    headers = {"Authorization": f"Bearer {raw}"}
    queued: list[str] = []
    monkeypatch.setattr(jobs.apply_opencanary_template, "delay", queued.append)

    url = "/api/v1/opencanary-templates"
    listed = (await client.get(url, headers=headers)).json()
    assert {row["key"] for row in listed} == set(TEMPLATES)

    body = {"template": "nas", "honeypot_ids": [str(i) for i in ids]}
    answer = await client.post(f"{url}/deployments", json=body, headers=headers)
    assert answer.status_code == 202
    assert answer.json() == {"deployment_ids": queued, "skipped": 2}
    rows = (await client.get(f"{url}/deployments", headers=headers)).json()
    assert [(r["honeypot_name"], r["status"]) for r in rows] == [("mine", "pending")]
    bad = await client.post(
        f"{url}/deployments", json=body | {"template": "toaster"}, headers=headers
    )
    assert bad.status_code == 422


async def test_reader_may_not_open_or_apply(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    await login_as(
        client, username="reader", company_id=company.id, access_level=AccessLevel.READ
    )
    assert (await client.get("/opencanary-templates")).status_code == 403
    assert (await client.get("/opencanary-templates/status")).status_code == 403


async def test_page_applies_and_shows_the_result(
    client: Any, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    _user, _token, ids = await _fleet(db_session_factory, AccessLevel.READ_WRITE)
    queued: list[str] = []
    monkeypatch.setattr(jobs.apply_opencanary_template, "delay", queued.append)
    page = await client.get(f"/opencanary-templates?honeypot={ids[0]}")
    assert page.status_code == 200
    assert f'value="{ids[0]}" checked' in page.text
    assert "unconfirmed" not in page.text
    form = {"csrf_token": client.cookies.get("csrftoken"), "honeypot_ids": [str(ids[0])]}

    missing = await client.post("/opencanary-templates", data=form)
    assert "Choose a template." in missing.text
    done = await client.post("/opencanary-templates", data=form | {"template": "nas"})
    assert done.headers["location"] == "/opencanary-templates?started=1&skipped=0"

    # The job: the config read back is merged, written, tagged, recorded.
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    written: list[dict[str, Any]] = []

    async def read(_honeypot_id: str, **_: Any) -> dict[str, Any]:
        return {"ok": True, "config": dict(_CONFIG)}

    async def write(_honeypot_id: str, config: dict[str, Any]) -> dict[str, Any]:
        written.append(config)
        return {"ok": True}

    monkeypatch.setattr(jobs, "_read_honeypot_opencanary_config", read)
    monkeypatch.setattr(jobs, "_write_honeypot_opencanary_config", write)
    assert await jobs._apply_opencanary_template(queued[0]) is True
    assert await jobs._apply_opencanary_template(queued[0]) is False  # never twice
    assert len(written) == 1
    assert json.loads(json.dumps(written[0]))["smb.enabled"] is True
    async with db_session_factory() as db:
        tagged = await db.get(Honeypot, ids[0], options=[selectinload(Honeypot.tags)])
        assert {tag.name for tag in tagged.tags} == {"ftp", "http", "portscan", "smb"}
    panel = await client.get("/opencanary-templates/status")
    assert "Done" in panel.text
    assert "SSH stays off" in panel.text  # managed over port 22
    assert "hx-trigger" not in panel.text  # nothing to wait for any more


async def test_failure_and_a_lost_job_are_shown(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    user, _token, ids = await _fleet(db_session_factory, AccessLevel.READ_WRITE)

    async def read(_honeypot_id: str, **_: Any) -> dict[str, Any]:
        raise RuntimeError("secret detail")

    monkeypatch.setattr(jobs, "_read_honeypot_opencanary_config", read)
    async with db_session_factory() as db:
        failing = OpenCanaryDeployment(honeypot_id=ids[0], template="nas", created_by="x")
        lost = OpenCanaryDeployment(
            honeypot_id=ids[0],
            template="nas",
            created_by="x",
            created_at=datetime.now(UTC) - timedelta(hours=1),
        )
        db.add_all([failing, lost])
        await db.commit()
        failing_id = str(failing.id)
    assert await jobs._apply_opencanary_template(failing_id) is False
    async with db_session_factory() as db:
        stored = (await db.execute(select(OpenCanaryDeployment))).scalars().all()
        assert all("secret detail" not in (row.error or "") for row in stored)
        owner = await db.get(User, user.id)
        rows = await opencanary_templates.recent(db, owner)
        assert [row.status for row in rows] == ["failed", "failed"]
        assert rows[1].error == opencanary_templates.LOST_ERROR
