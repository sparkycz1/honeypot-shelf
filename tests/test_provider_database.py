"""The optional database of network providers (`app.services.geoip`), next
to the one with locations."""

from __future__ import annotations

from datetime import UTC, datetime
from types import SimpleNamespace
from typing import Any

import geoip2.errors
import pytest

from app.core.app_settings import get_or_create_app_settings
from app.core.security import encrypt_secret
from app.db.models.geoip_database import ASN_ID, SINGLETON_ID, GeoipDatabase
from app.db.models.honeypot_event import HoneypotEvent
from app.services import geoip
from app.tasks import jobs


class _Reader:
    def asn(self, ip: str) -> Any:
        if ip != "45.83.64.1":
            raise geoip2.errors.AddressNotFoundError("no")
        return SimpleNamespace(
            autonomous_system_number=64500, autonomous_system_organization="Example Net"
        )


def test_lookup_provider() -> None:
    reader: Any = _Reader()
    assert geoip.lookup_provider(reader, "45.83.64.1") == geoip.NetworkProvider(
        64500, "Example Net"
    )
    for address in ("45.83.64.2", "10.0.0.1", "nonsense", "", None):
        assert geoip.lookup_provider(reader, address) is None
    assert geoip.lookup_provider(None, "45.83.64.1") is None


async def test_a_new_event_carries_its_provider(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def reader(_db: Any) -> Any:
        return _Reader()

    monkeypatch.setattr(jobs, "get_asn_reader", reader)
    events = [HoneypotEvent(src_ip="45.83.64.1"), HoneypotEvent(src_ip="10.0.0.1")]
    async with db_session_factory() as db:
        await jobs._locate_sources(db, events)
    assert (events[0].src_asn, events[0].src_as_name) == (64500, "Example Net")
    assert events[1].src_asn is None


async def test_the_two_downloads_do_not_hold_each_other_up(
    db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def fetch(url: str, kind: str | None = None) -> bytes:
        if "city" in url:
            raise RuntimeError("unreachable")
        assert kind == "ASN"
        return b"providers"

    monkeypatch.setattr("app.db.session.AsyncSessionLocal", db_session_factory)
    monkeypatch.setattr(geoip, "_fetch_and_validate", fetch)
    async with db_session_factory() as db:
        app_settings = await get_or_create_app_settings(db)
        app_settings.geoip_enabled = True
        app_settings.geoip_primary_url_encrypted = encrypt_secret("https://example.com/city")
        app_settings.geoip_asn_url_encrypted = encrypt_secret("https://example.com/asn")
        await db.commit()
    outcome = await jobs._refresh_geoip_database()
    assert outcome["ok"] is False and "unreachable" in outcome["error"]
    async with db_session_factory() as db:
        providers = await db.get(GeoipDatabase, ASN_ID)
        assert providers.mmdb_data == b"providers" and providers.last_error is None
        assert (await db.get(GeoipDatabase, SINGLETON_ID)).mmdb_data is None


def test_a_location_database_is_refused_as_the_provider_one(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class City:
        def __init__(self, _path: str) -> None:
            """Opens anything."""

        def __enter__(self) -> City:
            return self

        def __exit__(self, *_exc: object) -> None:
            """Nothing to close."""

        def metadata(self) -> Any:
            return SimpleNamespace(database_type="GeoLite2-City")

    monkeypatch.setattr("geoip2.database.Reader", City)
    geoip._validate_mmdb(b"x")
    with pytest.raises(geoip.GeoipDownloadError, match="GeoLite2-City"):
        geoip._validate_mmdb(b"x", "ASN")


async def test_settings_keep_and_remove_the_url(client: Any, db_session_factory: Any) -> None:
    await client.get("/settings?tab=geoip")
    form = {"csrf_token": client.cookies.get("csrftoken"), "geoip_refresh_interval_hours": "168"}

    async def stored() -> bool:
        async with db_session_factory() as db:
            return (await get_or_create_app_settings(db)).geoip_asn_url_encrypted is not None

    await client.post("/settings/geoip", data={**form, "geoip_asn_url": "https://example.com/a"})
    assert await stored()
    assert "geoip_asn_remove" in (await client.get("/settings?tab=geoip")).text
    await client.post("/settings/geoip", data=form)  # blank keeps it
    assert await stored()
    async with db_session_factory() as db:
        db.add(GeoipDatabase(id=ASN_ID, mmdb_data=b"old", updated_at=datetime.now(UTC)))
        await db.commit()
    await client.post("/settings/geoip", data={**form, "geoip_asn_remove": "1"})
    async with db_session_factory() as db:
        assert await db.get(GeoipDatabase, ASN_ID) is None
    assert not await stored()
