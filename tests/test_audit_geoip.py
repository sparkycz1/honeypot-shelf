"""`app.audit.log_event`'s GeoIP enrichment — a written entry's
`source_country_code`/`source_country_name`/`source_city_name` come from
`app.services.geoip.resolve`, best-effort, and are never part of the hash
chain (`entry_hash`) itself — see `app.db.models.audit_log.AuditLogEntry`'s
own comment on why. Monkeypatches `resolve_geoip` directly rather than a
real MaxMind database, same reasoning as `tests/test_geoip.py`."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import delete, select, update

from app.audit import _canonical_payload, _compute_entry_hash, log_event, mark_purge, verify_chain
from app.core.app_settings import get_or_create_app_settings
from app.db.models.audit_log import AuditLogEntry
from app.services.geoip import GeoLocation
from app.tasks.jobs import _purge_old_audit_log_entries


async def test_log_event_stores_the_resolved_country(db_session_factory, monkeypatch):
    async def fake_resolve(db, ip_str):
        assert ip_str == "203.0.113.7"
        return GeoLocation(
            country_code="US",
            country_name="United States",
            city_name="Mountain View",
            latitude=37.4,
            longitude=-122.1,
        )

    monkeypatch.setattr("app.audit.resolve_geoip", fake_resolve)

    async with db_session_factory() as db:
        await log_event(
            db,
            action="test.action",
            summary="A test entry",
            ip_address="203.0.113.7",
            actor="tester",
        )
        entry = (await db.execute(select(AuditLogEntry))).scalars().one()
        assert entry.source_country_code == "US"
        assert entry.source_country_name == "United States"
        assert entry.source_city_name == "Mountain View"


async def test_log_event_leaves_country_fields_none_when_geoip_unconfigured(db_session_factory):
    """The default state in every other test in this suite - no
    GeoipDatabase row exists at all - must never crash or block a write."""
    async with db_session_factory() as db:
        await log_event(
            db,
            action="test.action",
            summary="A test entry",
            ip_address="203.0.113.7",
            actor="tester",
        )
        entry = (await db.execute(select(AuditLogEntry))).scalars().one()
        assert entry.source_country_code is None


async def test_geo_fields_are_excluded_from_the_hash_chain(db_session_factory, monkeypatch):
    """Confirms the design decision directly: recomputing entry_hash from
    only the fields `_canonical_payload` actually takes (never geo data)
    must reproduce the exact hash the write stored - proving geo columns
    played no part in it, not just that verify_chain happens to still
    pass."""

    async def fake_resolve(db, ip_str):
        return GeoLocation(
            country_code="US",
            country_name="United States",
            city_name="Mountain View",
            latitude=37.4,
            longitude=-122.1,
        )

    monkeypatch.setattr("app.audit.resolve_geoip", fake_resolve)
    async with db_session_factory() as db:
        await log_event(
            db, action="test.action", summary="same", ip_address="203.0.113.7", actor="tester"
        )
        entry = (await db.execute(select(AuditLogEntry))).scalars().one()

    assert entry.source_country_code == "US"  # geo really was resolved

    payload = _canonical_payload(
        entry_id=entry.id,
        sequence=entry.sequence,
        created_at=entry.created_at,
        actor=entry.actor,
        ip_address=entry.ip_address,
        action=entry.action,
        outcome=entry.outcome,
        target_type=entry.target_type,
        target_id=entry.target_id,
        target_label=entry.target_label,
        summary=entry.summary,
        details=entry.details,
    )
    recomputed = _compute_entry_hash(entry.prev_hash, payload)
    assert recomputed == entry.entry_hash


async def test_verify_chain_still_passes_with_geo_fields_populated(db_session_factory, monkeypatch):
    async def fake_resolve(db, ip_str):
        return GeoLocation(
            country_code="US", country_name="United States", city_name=None,
            latitude=None, longitude=None,
        )

    monkeypatch.setattr("app.audit.resolve_geoip", fake_resolve)
    async with db_session_factory() as db:
        await log_event(db, action="a", summary="one", ip_address="203.0.113.7")
        await log_event(db, action="b", summary="two", ip_address="203.0.113.7")
        result = await verify_chain(db)
        assert result.ok


async def _entries(db_session_factory, count):
    async with db_session_factory() as db:
        for number in range(count):
            await log_event(db, action="test.event", summary=f"entry {number}")


async def _seven_entries(db_session_factory, monkeypatch, *, retention_days):
    monkeypatch.setattr("app.audit._VERIFY_BATCH_SIZE", 2)
    monkeypatch.setattr("app.tasks.jobs.db_session.AsyncSessionLocal", db_session_factory)
    await _entries(db_session_factory, 7)
    async with db_session_factory() as db:
        (await get_or_create_app_settings(db)).audit_log_retention_days = retention_days
        await db.commit()


async def _delete_up_to(db_session_factory, sequence):
    async with db_session_factory() as db:
        await db.execute(delete(AuditLogEntry).where(AuditLogEntry.sequence <= sequence))
        await db.commit()


async def test_verify_chain_accepts_what_retention_removed_and_nothing_more(
    db_session_factory, monkeypatch
):
    await _seven_entries(db_session_factory, monkeypatch, retention_days=90)
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        written = (
            (await db.execute(select(AuditLogEntry.created_at).order_by(AuditLogEntry.sequence)))
            .scalars()
            .all()
        )
        assert await mark_purge(db, now - timedelta(days=365)) is None
        assert await mark_purge(db, written[3]) == 3
        # Interrupted before anything went: still fine.
        assert (await verify_chain(db)).ok
    await _delete_up_to(db_session_factory, 3)
    async with db_session_factory() as db:
        result = await verify_chain(db)
    assert result.ok, result.message
    assert result.checked == 4
    assert "#4" in result.message
    # Somebody helps themselves to a few more.
    await _delete_up_to(db_session_factory, 5)
    async with db_session_factory() as db:
        result = await verify_chain(db)
    assert not result.ok
    assert result.broken_at_sequence == 4


async def test_the_daily_purge_leaves_a_verifiable_log(db_session_factory, monkeypatch):
    await _seven_entries(db_session_factory, monkeypatch, retention_days=1)

    class _Tomorrow(datetime):
        @classmethod
        def now(cls, tz=None):
            return datetime.now(tz) + timedelta(days=2)

    monkeypatch.setattr("app.tasks.jobs.datetime", _Tomorrow)
    await _purge_old_audit_log_entries()
    async with db_session_factory() as db:
        result = await verify_chain(db)
        assert result.ok, result.message
        assert result.checked == 1  # the note about the purge itself


@pytest.mark.parametrize("retention_days", [None, 90])
async def test_a_missing_beginning_needs_retention_to_explain_it(
    db_session_factory, monkeypatch, retention_days
):
    """A log shortened before 0.88 has no note of where it was cut."""
    await _seven_entries(db_session_factory, monkeypatch, retention_days=retention_days)
    await _delete_up_to(db_session_factory, 3)
    async with db_session_factory() as db:
        assert (await verify_chain(db)).ok is (retention_days is not None)


@pytest.mark.parametrize("sequence", [4, 5, 7])
async def test_verify_chain_finds_a_missing_or_changed_entry_in_any_batch(
    db_session_factory, monkeypatch, sequence
):
    monkeypatch.setattr("app.audit._VERIFY_BATCH_SIZE", 2)
    await _entries(db_session_factory, 7)
    async with db_session_factory() as db:
        await db.execute(
            update(AuditLogEntry).where(AuditLogEntry.sequence == sequence).values(summary="other")
        )
        await db.commit()
        changed = await verify_chain(db)
    assert not changed.ok
    assert changed.broken_at_sequence == sequence
    async with db_session_factory() as db:
        await db.execute(delete(AuditLogEntry).where(AuditLogEntry.sequence == sequence))
        await db.commit()
        assert not (await verify_chain(db)).ok
