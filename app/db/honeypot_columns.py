"""Loading honeypots without what a list doesn't show.

A `Honeypot` row carries a dozen JSON documents (disks, network
interfaces, every pending package, health findings) and a runbook, each
read and parsed as soon as the row is loaded, and its companies and tags
are two more queries. A page or sweep over many honeypots needs little of
that:

    select(Honeypot).options(*without_details())
    select(Honeypot).options(*without_details(Honeypot.disk_forecast))
    select(Honeypot).options(*names_only())   # a picker

Only for a list. The one honeypot a page is about is loaded whole, and so
is anything handed on to code that may want more. Reading something left
out raises at once (`raiseload`) instead of failing in the middle of a
page. Same idea as debcontrol's `app.db.machine_columns`.
"""

from __future__ import annotations

from functools import cache
from typing import Any

import sqlalchemy as sa
from sqlalchemy.orm import InstrumentedAttribute, defer, joinedload, load_only, raiseload
from sqlalchemy.orm.interfaces import LoaderOption

from app.db.models.honeypot import Honeypot


@cache
def _large_columns() -> tuple[str, ...]:
    """The JSON columns and the runbook. `updates_check_error` is a `Text`
    too, but one line long, and every list shows it."""
    return tuple(
        attribute.key
        for attribute in sa.inspect(Honeypot).column_attrs
        if isinstance(attribute.columns[0].type, sa.JSON) or attribute.key == "runbook"
    )


def without_details(*keep: InstrumentedAttribute[Any]) -> list[LoaderOption]:
    """Options for a `select(Honeypot)`: everything but the JSON columns
    and the runbook, except those in `keep`."""
    kept = {column.key for column in keep}
    return [
        defer(getattr(Honeypot, name), raiseload=True)
        for name in _large_columns()
        if name not in kept
    ]


def honeypot_of(relationship: InstrumentedAttribute[Any]) -> LoaderOption:
    """An option for a select of rows that belong to a honeypot (events,
    packages): bring the honeypot along `without_details`. Without it every
    event of a page carries its honeypot's whole inventory."""
    details: list[Any] = without_details()
    return joinedload(relationship).options(*details)


def names_only() -> list[LoaderOption]:
    """Options for a `select(Honeypot)` that fills a picker: the id, the
    name and the address, no companies and no tags."""
    return [
        load_only(Honeypot.id, Honeypot.name, Honeypot.ip_address, raiseload=True),
        raiseload(Honeypot.companies),
        raiseload(Honeypot.tags),
    ]
