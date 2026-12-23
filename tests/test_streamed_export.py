"""Exports are read and sent in batches (`app.web.streamed_export`), and
nothing is lost or repeated where one batch ends."""

from __future__ import annotations

import csv
import io
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select

from app.db.models.audit_log import AuditLogEntry
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent


async def test_events_with_the_same_time_survive_the_batches(
    client: Any, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.web.streamed_export.BATCH_SIZE", 3)
    now = datetime.now(UTC)
    async with db_session_factory() as db:
        pot = Honeypot(name="pot")
        db.add(pot)
        await db.flush()
        db.add_all(
            HoneypotEvent(
                honeypot_id=pot.id,
                event_type="4002",
                # Four at a time share a moment, across the batches of three.
                occurred_at=now - timedelta(minutes=n // 4),
                src_ip=f"203.0.113.{n}",
                raw={},
            )
            for n in range(12)
        )
        await db.commit()
    as_json = (await client.get("/events/export?format=json")).json()
    assert sorted(row["src_ip"] for row in as_json) == sorted(f"203.0.113.{n}" for n in range(12))
    assert [row["occurred_at"] for row in as_json] == sorted(row["occurred_at"] for row in as_json)
    as_csv = await client.get("/events/export")
    assert as_csv.headers["content-type"].startswith("text/csv")
    assert len(list(csv.DictReader(io.StringIO(as_csv.text)))) == 12


async def test_an_empty_export_is_still_a_file(client: Any) -> None:
    assert (await client.get("/events/export?format=json")).json() == []
    assert (await client.get("/events/export")).text.startswith("id,occurred_at")


async def test_the_audit_export_ends_before_its_own_entry(
    client: Any, db_session_factory: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("app.web.streamed_export.BATCH_SIZE", 2)
    await client.get("/events/export")  # audited itself
    await client.get("/events/export?format=json")
    rows = (await client.get("/audit/export?format=json")).json()
    assert [row["action"] for row in rows].count("event.export") == 2
    assert "audit_log.export" not in [row["action"] for row in rows]
    async with db_session_factory() as db:
        entry = (
            await db.execute(
                select(AuditLogEntry).where(AuditLogEntry.action == "audit_log.export")
            )
        ).scalar_one()
        assert entry.details["count"] == len(rows)


async def test_a_formula_in_a_csv_cell_is_text(client: Any, db_session_factory: Any) -> None:
    async with db_session_factory() as db:
        pot = Honeypot(name="pot")
        db.add(pot)
        await db.flush()
        db.add(
            HoneypotEvent(
                honeypot_id=pot.id,
                event_type="=1+1",
                occurred_at=datetime.now(UTC),
                raw={},
            )
        )
        await db.commit()
    row = next(csv.DictReader(io.StringIO((await client.get("/events/export")).text)))
    assert row["event_type"] == "'=1+1"
