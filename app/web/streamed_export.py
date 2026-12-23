"""CSV/JSON downloads of any size (the audit log's and the events' export):
rows are read from the database in batches and sent as they come, so
neither the memory nor the first byte depends on how many there are.

Batches continue after the last row's key instead of using a database
cursor: the connection goes back to the pool in between, and somebody
downloading over a slow line can't hold one for minutes.
"""

from __future__ import annotations

import csv
import io
import json
import re
from collections.abc import AsyncIterator, Callable, Sequence
from datetime import UTC, datetime
from typing import Any

from fastapi.responses import StreamingResponse
from sqlalchemy import Select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import InstrumentedAttribute

BATCH_SIZE = 1000

# Spreadsheet apps (Excel, LibreOffice, Google Sheets) treat a cell starting
# with one of these characters as a formula, not text — a honeypot/company
# name or a username (all attacker-influenceable) crafted like
# `=cmd|'/c calc'!A0` would otherwise execute when an admin opens the CSV.
# A single quote in front makes it plain text; the JSON stays as it is.
_FORMULA_TRIGGER_CHARS = ("=", "+", "-", "@", "\t", "\r")

type ToRow[T] = Callable[[T], dict[str, Any]]


def csv_safe(value: Any) -> Any:
    if isinstance(value, str) and value.startswith(_FORMULA_TRIGGER_CHARS):
        return f"'{value}"
    return value


async def _batches[T](
    db: AsyncSession, query: Select[T], keys: Sequence[InstrumentedAttribute[Any]], to_row: ToRow[T]
) -> AsyncIterator[list[dict[str, Any]]]:
    last: tuple[Any, ...] | None = None
    while True:
        batch = query
        if last is not None:
            # The plain comparison says nothing new, but an index (and
            # TimescaleDB's choice of chunks) can use it.
            batch = query.where(keys[0] >= last[0], tuple_(*keys) > tuple_(*last))
        found = (await db.execute(batch.order_by(*keys).limit(BATCH_SIZE))).scalars().all()
        rows = [to_row(one) for one in found]
        if found:
            last = tuple(getattr(found[-1], key.key) for key in keys)
        # Ends the read and gives the connection back; nothing is written.
        await db.commit()
        db.expunge_all()
        if rows:
            yield rows
        if len(found) < BATCH_SIZE:
            return


async def _as_json(batches: AsyncIterator[list[dict[str, Any]]]) -> AsyncIterator[str]:
    separator = "[\n"
    async for rows in batches:
        yield separator + ",\n".join(json.dumps(row) for row in rows)
        separator = ",\n"
    yield "[]\n" if separator == "[\n" else "\n]\n"


async def _as_csv(
    batches: AsyncIterator[list[dict[str, Any]]], fields: Sequence[str]
) -> AsyncIterator[str]:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=fields)
    writer.writeheader()
    yield buffer.getvalue()
    async for rows in batches:
        buffer.seek(0)
        buffer.truncate()
        writer.writerows({k: csv_safe(v) for k, v in row.items()} for row in rows)
        yield buffer.getvalue()


def export_response[T](
    db: AsyncSession,
    query: Select[T],
    *,
    keys: Sequence[InstrumentedAttribute[Any]],
    to_row: ToRow[T],
    fields: Sequence[str],
    name: str,
    format: str,
) -> StreamingResponse:
    """Every row of `query`, ordered by `keys` (together unique), as a file
    called `<name>-<time>`: JSON when `format` says so, else CSV."""
    kind = "json" if format == "json" else "csv"
    batches = _batches(db, query, keys, to_row)
    timestamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    # A header holds neither a quote nor most letters outside English.
    name = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    return StreamingResponse(
        _as_json(batches) if kind == "json" else _as_csv(batches, fields),
        media_type="application/json" if kind == "json" else "text/csv",
        headers={"Content-Disposition": f'attachment; filename="{name}-{timestamp}.{kind}"'},
    )
