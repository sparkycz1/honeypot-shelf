"""Skins (`app.ssh.opencanary_skins`), their way to a honeypot and back, and
the Config tab around them."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import select

from app.auth.api_tokens import create_api_token
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.opencanary_deployment import OpenCanaryDeployment
from app.db.models.user import AccessLevel, User
from app.i18n import get_locale
from app.services.honeypot_status import as_aware_utc
from app.services.opencanary_templates import TEMPLATES, based_on, merge, purge_statement
from app.ssh import opencanary_config
from app.ssh.opencanary_config import (
    OPENCANARY_MODULES,
    TCP_BANNERS,
    apply_form_to_config,
    apply_settings,
    build_write_command,
    differences,
    field_value,
    problems,
    settle,
)
from app.ssh.opencanary_skins import (
    SKINS,
    SKINS_DIR,
    WEB_PAGES,
    page_files,
    preview,
    skin_choices,
    skin_name,
    skin_path,
)
from tests.conftest import _create_user, create_company

_OURS = [skin for skin in WEB_PAGES if skin.has_files]
_JOBS = "app.tasks.jobs."
_PICTURES = Path("app/web/static/img/skins")


@pytest.mark.parametrize("skin", _OURS, ids=lambda skin: skin.key)
def test_a_page_of_ours_is_what_opencanary_needs(skin: Any) -> None:
    files = page_files(skin)
    page = files["index.html"]
    # The two fields OpenCanary reads, sent to the page itself.
    assert re.search(r'<form[^>]*method="post"', page, re.IGNORECASE)
    assert 'name="username"' in page and 'name="password"' in page
    assert page.count("<!--STARTERR-->") == page.count("<!--ENDERR-->") == 1
    assert set(files) == {"index.html", "redirect.html", "403.html", "404.html"}
    for content in files.values():
        content.encode("ascii")
        # Nothing is loaded from anywhere, least of all from us.
        assert "://" not in content.replace("http://www.w3.org/", "")
        assert "<script" not in content.lower()
        assert "honeypot" not in content.lower() and "canary" not in content.lower()
    html, policy = preview(skin)
    assert "ENDERR" not in html
    assert " style=" not in html  # the preview's policy allows the block only
    assert "sandbox" in policy and "form-action 'none'" in policy


def test_the_pictures_are_of_the_pages_as_they_are_now() -> None:
    """If this fails: `python -m e2e.skin_previews`."""
    recorded = json.loads((_PICTURES / "pages.json").read_text())
    assert recorded == {
        skin.key: hashlib.sha256(preview(skin)[0].encode()).hexdigest() for skin in _OURS
    }
    assert {path.stem for path in _PICTURES.glob("*.png")} == set(recorded)


def test_every_skin_is_named_and_sets_what_the_editor_shows() -> None:
    assert len({skin.key for skin in SKINS}) == len(SKINS)
    modules = {module.key: module for module in OPENCANARY_MODULES}
    for skin in SKINS:
        for code in ("en", "cs"):
            assert skin.label or f"canary_skins.name.{skin.key}" in get_locale(code).strings
        for key in skin.modules:
            module = modules[key]
            fields = {f.key: f for f in module.fields} | {"http.banner": None}
            choice = next(
                c for c in skin_choices({}, key, module.prefix) if c.skin.key == skin.key
            )
            assert set(choice.settings) <= set(fields)
            # With exactly these settings on, this skin is the one chosen.
            chosen = [c for c in skin_choices(choice.settings, key, module.prefix) if c.chosen]
            assert [c.settings for c in chosen] == [choice.settings]
            assert problems({f"{module.enabled_key}": True} | choice.settings) == []


def test_a_page_is_stored_by_path_and_shown_by_name() -> None:
    assert skin_path("printerLogin") == f"{SKINS_DIR}/printerLogin"
    assert skin_path("nasLogin") == "nasLogin"  # OpenCanary finds its own
    assert skin_path("somebodysOwn") == "somebodysOwn"
    assert skin_name(f"{SKINS_DIR}/printerLogin") == "printerLogin"
    assert skin_name(f"{SKINS_DIR}/../printerLogin") == f"{SKINS_DIR}/../printerLogin"
    form = {"http.enabled": "true", "http.skin": "printerLogin"}
    before = {"http.skindir": "/opt/mine", "http.skin": "nasLogin"}
    config = apply_form_to_config(before, form)
    assert settle(config)["http.skin"] == skin_path("printerLogin")
    assert "http.skindir" not in config  # it would have won over the choice
    kept = apply_form_to_config(before, {"http.enabled": "true", "http.skin": "nasLogin"})
    assert kept["http.skindir"] == "/opt/mine"


def test_settle_gives_every_service_a_port_of_its_own() -> None:
    config = settle(
        {
            "ftp.enabled": True, "ftp.port": 21,
            "telnet.enabled": False, "telnet.port": 21,
            "tcpbanner_7.enabled": False, "tcpbanner_7.port": 21,
        }
    )
    assert config["ftp.port"] == 21
    ports = [value for key, value in config.items() if key.endswith(".port")]
    assert len(set(ports)) == len(ports)
    telnet = next(m for m in OPENCANARY_MODULES if m.key == "telnet")
    port_field = next(f for f in telnet.fields if f.key == "telnet.port")
    assert field_value(config, port_field) == 23  # not the place it was parked at
    assert settle(config) == config


def test_what_a_switched_off_service_says_never_stops_the_others() -> None:
    config = settle({"ftp.enabled": False, "ftp.port": 0, "ssh.version": "", "vnc.port": "x"})
    ports = [value for key, value in config.items() if key.endswith(".port")]
    assert all(isinstance(port, int) and port > 0 for port in ports)
    assert "ssh.version" not in config


def test_the_api_switches_a_parked_service_on_at_its_usual_port() -> None:
    parked = {"telnet.enabled": False, "telnet.port": 20001}
    assert apply_settings(parked, {"telnet.enabled": True})["telnet.port"] == 23
    own = apply_settings(parked, {"telnet.enabled": True, "telnet.port": 20001})
    assert own["telnet.port"] == 20001
    assert apply_settings(parked, {"ftp.enabled": True})["telnet.port"] == 20001


def test_saving_something_else_keeps_what_was_made_by_hand() -> None:
    config = {
        "http.skindir": "/opt/x",
        "http.skin": "nasLogin",
        "tcpbanner_2.initbanner": "220 mail\r\n",
    }
    form = {
        f.key: str(field_value(config, f))
        for module in OPENCANARY_MODULES
        for f in module.fields
        if f.type != "bool"
    }
    saved = apply_form_to_config(config, form)
    assert saved["http.skindir"] == "/opt/x"
    assert saved["tcpbanner_2.initbanner"] == "220 mail\\r\\n"


def test_the_certificate_does_not_name_the_honeypot() -> None:
    command = build_write_command(
        {
            "https.enabled": True,
            "https.skin": skin_path("routerLogin"),
            "https.certificate": "/etc/ssl/opencanary/opencanary.pem",
            "https.key": "/etc/ssl/opencanary/opencanary.key",
        }
    )
    assert '"/CN=localhost"' in command
    hostile = "/x\nHONEYPOTSHELF_OPENCANARY_APPLY\ntouch /tmp/owned\n"
    for field in ("https.certificate", "https.key"):
        config = {"https.enabled": True, "https.skin": skin_path("routerLogin")}
        config |= {"https.certificate": "/a.pem", "https.key": "/a.key", field: hostile}
        assert "\ntouch /tmp/owned" not in build_write_command(config)
    assert "hostname" not in command


def test_problems_are_found_before_anything_is_written() -> None:
    assert problems({"http.enabled": True, "http.port": 80, "ftp.enabled": False}) == []
    clash = {"http.enabled": True, "http.port": 443, "https.enabled": True, "https.port": 443}
    assert problems(clash) == ["HTTP and HTTPS both use port 443."]
    hidden = {"http.enabled": True, "http.port": 80, "tcpbanner_5.enabled": True}
    assert problems(hidden | {"tcpbanner_5.port": 80}) == ["HTTP and tcpbanner_5 both use port 80."]
    [managed] = problems({"ssh.enabled": True, "ssh.port": 22}, managed_over=22)
    assert "the one this honeypot is managed over" in managed
    assert problems({"ftp.enabled": True, "ftp.port": 70000}) == [
        "FTP: the port must be 1 to 65535."
    ]
    assert problems({"mysql.enabled": True, "mysql.port": 3306, "mysql.banner": "mine"}) == [
        "MySQL: OpenCanary does not accept this version text."
    ]


def test_differences_name_the_service_and_the_setting() -> None:
    before = {"ftp.enabled": True, "ftp.port": 21, "vnc.enabled": True}
    after = {"ftp.enabled": True, "ftp.port": 2121, "redis.enabled": True}
    found = {(module, old, new) for module, _label, old, new in differences(before, after)}
    assert found == {("ftp", 21, 2121), ("vnc", True, False), ("redis", False, True)}


@pytest.mark.skipif(sys.platform == "win32", reason="runs the generated command in a POSIX shell")
def test_the_script_brings_the_pages_in_use_and_takes_the_others_away(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    etc, bin_dir = tmp_path / "etc", tmp_path / "bin"
    etc.mkdir()
    bin_dir.mkdir()
    for name in ("sudo", "systemctl"):
        (bin_dir / name).write_text("#!/bin/sh\nexit 1\n" if name == "sudo" else "#!/bin/sh\n")
        (bin_dir / name).chmod(0o755)
    skins = etc / "skins"
    monkeypatch.setattr(opencanary_config, "OPENCANARY_CONFIG_PATH", str(etc / "opencanary.conf"))
    monkeypatch.setattr(opencanary_config, "SKINS_DIR", str(skins))
    env = os.environ | {"PATH": f"{bin_dir}:{os.environ['PATH']}"}

    def save(page: str) -> None:
        config = {"http.enabled": True, "http.skin": f"{SKINS_DIR}/{page}"}
        command = build_write_command(config)
        assert len(command) < 100_000  # well under what one argument may hold
        done = subprocess.run(  # noqa: S603 - the generated command
            ["/bin/bash", "-c", command], env=env, capture_output=True, text=True, check=False
        )
        assert done.returncode == 0, done.stderr

    save("printerLogin")
    installed = skins / "printerLogin"
    assert {f.name: f.read_text() for f in installed.iterdir()} == page_files(
        next(s for s in _OURS if s.key == "printerLogin")
    )
    (skins / "byHand").mkdir()
    save("cameraLogin")
    assert {d.name for d in skins.iterdir()} == {"cameraLogin", "byHand"}


def test_extras_are_switched_on_and_otherwise_left_alone() -> None:
    config = {"portscan.enabled": False, "llmnr.enabled": True}
    merged, _ = merge(config, TEMPLATES["printer"], taken_ports=set())
    assert merged["portscan.enabled"] is False and merged["llmnr.enabled"] is True
    merged, _ = merge(config, TEMPLATES["printer"], taken_ports=set(), extras=["portscan"])
    assert merged["portscan.enabled"] is True


# --- the pages and the API ---------------------------------------------------


async def _honeypot(factory: Any, company_id: Any) -> Honeypot:
    async with factory() as db:
        honeypot = Honeypot(
            name="canary-1",
            ip_address="198.51.100.7",
            port=22,
            companies=[await db.get(Company, company_id)],
            host_key_fingerprint="SHA256:x",
        )
        db.add(honeypot)
        await db.commit()
        return honeypot


def _written(celery_calls: Any) -> dict[str, Any]:
    """The configuration the last save sent to the honeypot."""
    name = _JOBS + "write_honeypot_opencanary_config"
    config: dict[str, Any] = next(a[1] for n, a, _k in reversed(celery_calls) if n == name)
    return config


async def test_template_then_one_more_service_then_save(
    client: Any, login_as: Any, db_session_factory: Any, celery_calls: Any
) -> None:
    company = await create_company(db_session_factory)
    await login_as(
        client, username="op", company_id=company.id, access_level=AccessLevel.READ_WRITE
    )
    honeypot = await _honeypot(db_session_factory, company.id)
    celery_calls.result_for[_JOBS + "read_honeypot_opencanary_config"] = {
        "ok": True,
        "config": {"device.node_id": "n", "vnc.enabled": True, "vnc.port": 5900},
    }
    url = f"/honeypots/{honeypot.id}/config"

    filled_in = await client.get(f"{url}?template=printer")
    assert "is filled in below, but not saved" in filled_in.text
    assert '<input type="hidden" name="template" value="printer">' in filled_in.text
    assert "/opencanary-templates/skins/printerLogin/preview" in filled_in.text
    assert not any("write_honeypot" in name for name, _a, _k in celery_calls)

    # What a browser sends: the template's services and Redis on top.
    form = {
        "csrf_token": client.cookies.get("csrftoken"),
        "template": "printer",
        "http.enabled": "true", "http.port": "80", "http.skin": "printerLogin",
        "redis.enabled": "true", "redis.port": "6379",
    }  # fmt: skip
    refusal = "HTTP and Redis both use port 80."
    celery_calls.result_for[_JOBS + "write_honeypot_opencanary_config"] = {
        "ok": False, "invalid": True, "error": refusal,
    }  # fmt: skip
    refused = await client.post(f"{url}/modules", data=form | {"redis.port": "80"})
    assert refusal in refused.text
    assert "Nothing was written to the honeypot" in refused.text
    assert '<input type="hidden" name="template" value="printer">' in refused.text
    async with db_session_factory() as db:
        assert await based_on(db, honeypot, {}) is None

    celery_calls.result_for[_JOBS + "write_honeypot_opencanary_config"] = {"ok": True}
    saved = await client.post(f"{url}/modules", data=form)
    assert "Based on the template" in saved.text
    assert "Nothing was written" not in saved.text
    written = _written(celery_calls)
    assert written["http.skin"] == "printerLogin"  # the job turns it into the path
    assert written["redis.enabled"] is True and written["vnc.enabled"] is False
    async with db_session_factory() as db:
        base = await based_on(db, honeypot, written)
        assert base is not None and base.template.key == "printer"
        assert ("redis", "honeypots.config.field.enabled", False, True) in base.changes


async def test_behind_a_port_forward_the_template_leaves_ssh_out(
    client: Any, login_as: Any, db_session_factory: Any, celery_calls: Any
) -> None:
    company = await create_company(db_session_factory)
    await login_as(
        client, username="op", company_id=company.id, access_level=AccessLevel.READ_WRITE
    )
    honeypot = await _honeypot(db_session_factory, company.id)
    async with db_session_factory() as db:
        (await db.get(Honeypot, honeypot.id)).port = 2201
        await db.commit()
    celery_calls.result_for[_JOBS + "read_honeypot_opencanary_config"] = {
        "ok": True, "config": {}, "ssh_port": 22,
    }  # fmt: skip
    page = await client.get(f"/honeypots/{honeypot.id}/config?template=nas")
    assert "SSH stays off" in page.text


async def test_the_last_template_outlives_the_list(db_session_factory: Any) -> None:
    company = await create_company(db_session_factory)
    honeypot = await _honeypot(db_session_factory, company.id)
    async with db_session_factory() as db:
        history = ((300, "succeeded"), (200, "succeeded"), (100, "failed"), (1, "failed"))
        for days, status in history:
            db.add(
                OpenCanaryDeployment(
                    honeypot_id=honeypot.id,
                    template="nas",
                    status=status,
                    created_by="x",
                    created_at=datetime.now(UTC) - timedelta(days=days),
                )
            )
        await db.commit()
        await db.execute(purge_statement())
        await db.commit()
        left = (await db.scalars(select(OpenCanaryDeployment))).all()
        ages = sorted((datetime.now(UTC) - as_aware_utc(row.created_at)).days for row in left)
        assert ages == [1, 200]


async def test_skins_page_and_preview(client: Any, login_as: Any, db_session_factory: Any) -> None:
    company = await create_company(db_session_factory)
    await login_as(
        client, username="op", company_id=company.id, access_level=AccessLevel.READ_WRITE
    )
    page = await client.get("/opencanary-templates/skins")
    assert page.status_code == 200
    for skin in _OURS:
        assert f"/static/img/skins/{skin.key}.png" in page.text
    shown = await client.get("/opencanary-templates/skins/printerLogin/preview")
    assert shown.status_code == 200
    policy = shown.headers["content-security-policy"]
    assert policy == preview(next(s for s in _OURS if s.key == "printerLogin"))[1]
    for key in ("nasLogin", "ssh-default", "..%2f..%2fcore", "nope"):
        missing = await client.get(f"/opencanary-templates/skins/{key}/preview")
        assert missing.status_code == 404


async def test_api_lists_skins_and_takes_a_template_with_changes(
    client: Any, db_session_factory: Any, celery_calls: Any
) -> None:
    company = await create_company(db_session_factory)
    user, _token = await _create_user(
        db_session_factory,
        username="op",
        company_id=company.id,
        access_level=AccessLevel.READ_WRITE,
    )
    async with db_session_factory() as db:
        owner = await db.get(User, user.id)
        owner.api_access_enabled = True
        _row, raw = await create_api_token(db, owner, name="t", expires_at=None)
        await db.commit()
    headers = {"Authorization": f"Bearer {raw}"}
    honeypot = await _honeypot(db_session_factory, company.id)

    skins = (await client.get("/api/v1/opencanary-templates/skins", headers=headers)).json()
    by_key = {(row["module"], row["key"]): row for row in skins}
    assert by_key["http", "nasLogin"]["source"] == "opencanary"
    assert by_key["https", "printerLogin"]["source"] == "honeypotshelf"

    celery_calls.result_for[_JOBS + "read_honeypot_opencanary_config"] = {
        "ok": True, "config": {"ftp.enabled": False},
    }  # fmt: skip
    url = f"/api/v1/honeypots/{honeypot.id}/config/opencanary"
    body = {"template": "router", "settings": {"redis.enabled": True}}
    done = await client.patch(url, json=body, headers=headers)
    assert done.status_code == 200, done.text
    written = _written(celery_calls)
    assert skin_name(written["http.skin"]) == "routerLogin"
    assert written["redis.enabled"] is True
    async with db_session_factory() as db:
        assert (await based_on(db, honeypot, written)) is not None

    for bad in ({}, {"template": "toaster"}):
        assert (await client.patch(url, json=bad, headers=headers)).status_code == 422
    celery_calls.result_for[_JOBS + "write_honeypot_opencanary_config"] = {
        "ok": False, "invalid": True, "error": "HTTP and HTTPS both use port 443.",
    }  # fmt: skip
    refused = await client.patch(url, json=body, headers=headers)
    assert refused.status_code == 422
    assert "both use port 443" in refused.text


async def test_deploying_with_extras_records_them(
    client: Any, login_as: Any, db_session_factory: Any
) -> None:
    company = await create_company(db_session_factory)
    await login_as(
        client, username="op", company_id=company.id, access_level=AccessLevel.READ_WRITE
    )
    honeypot = await _honeypot(db_session_factory, company.id)
    await client.get("/opencanary-templates")
    await client.post(
        "/opencanary-templates",
        data={
            "csrf_token": client.cookies.get("csrftoken"),
            "template": "router",
            "honeypot_ids": [str(honeypot.id)],
            "extras": ["portscan", "nonsense"],
        },
    )
    async with db_session_factory() as db:
        row = (await db.execute(select(OpenCanaryDeployment))).scalar_one()
        assert row.extras == "portscan"
    page = await client.get("/opencanary-templates")
    assert "+ Port scan detection" in page.text


def test_there_are_four_tcp_ports_in_the_editor() -> None:
    keys = [m.key for m in OPENCANARY_MODULES if m.key.startswith("tcpbanner")]
    assert len(keys) == TCP_BANNERS == 4
