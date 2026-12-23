"""What is wrong with the honeypots, in one place: read by the Dashboard's
"Needs attention" list and tiles, the honeypot list (problems first, the
`status` filter) and `GET /api/v1/attention`. Nothing here is stored.

Every problem comes from columns `Honeypot` already has, so asking costs no
query of its own. The ones a list of any length has to filter or sort by
also exist as SQL (`_sql`); both forms sit next to each other here so they
can't drift apart, and `tests/test_attention.py` compares them.

A honeypot somebody acknowledged ("I know about this one") is not listed.
What is only of use to those who maintain a honeypot (updates, reboot) is
shown only to accounts that may write it, like everywhere else.
"""

from __future__ import annotations

import enum
import uuid
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime

from sqlalchemy import ColumnElement, and_, case, or_

from app.auth.scope import can_write_honeypot, honeypots_writable_by, writable_company_ids
from app.db.models.honeypot import Honeypot
from app.db.models.notification_log import NotificationKind
from app.db.models.notification_rule import HEALTH_DISK_FULL_DAYS
from app.db.models.user import User
from app.services import acknowledgements
from app.services.disk_forecast import soonest_full_days
from app.services.honeypot_status import HoneypotStatus, offline_cutoff, status_of


class Severity(enum.StrEnum):
    ERROR = "error"
    WARN = "warn"


@dataclass(frozen=True)
class Kind:
    key: str
    severity: Severity
    # The part of the honeypot's own pages that deals with it.
    page: str = ""
    # Shown only to accounts that may write the honeypot.
    maintenance: bool = False


# Worst first; the texts are `attention.<key>`.
KINDS = (
    Kind("host_key_changed", Severity.ERROR, "/edit#host-key"),
    Kind("unreachable", Severity.ERROR),
    Kind("silent", Severity.ERROR, "/logs"),
    Kind("host_key_missing", Severity.WARN, "#host-key-panel"),
    Kind("never_reported", Severity.WARN),
    Kind("disk_full", Severity.WARN, "/monitoring"),
    Kind("service_failed", Severity.WARN, "/monitoring"),
    Kind("not_ready", Severity.WARN, "/edit"),
    Kind("security_updates", Severity.WARN, "/updates", maintenance=True),
    Kind("reboot_required", Severity.WARN, "/updates", maintenance=True),
    Kind("update_check_failed", Severity.WARN, "/updates", maintenance=True),
)
_BY_KEY = {kind.key: kind for kind in KINDS}
# The large columns the problems are read from: what `without_details` has
# to keep for honeypots handed to `entries`.
READS = (Honeypot.disk_forecast, Honeypot.health_announced, Honeypot.readiness_missing)


def _keys(honeypot: Honeypot, cutoff: datetime) -> set[str]:
    canary = status_of(honeypot, cutoff=cutoff)
    full_in = soonest_full_days(honeypot.disk_forecast)
    failed_units = (honeypot.health_announced or {}).get(NotificationKind.SERVICE_FAILED.value)
    found = {
        "host_key_changed": honeypot.host_key_changed_fingerprint is not None,
        "unreachable": honeypot.is_reachable is False,
        "silent": canary == HoneypotStatus.OFFLINE,
        "host_key_missing": honeypot.host_key_fingerprint is None,
        # Without a confirmed key nothing can be read yet; that is the news.
        "never_reported": canary == HoneypotStatus.NEVER_SEEN
        and honeypot.host_key_fingerprint is not None,
        "disk_full": full_in is not None and full_in <= HEALTH_DISK_FULL_DAYS,
        "service_failed": bool(failed_units),
        "not_ready": bool(honeypot.readiness_missing),
        "security_updates": bool(honeypot.security_upgradable_count),
        "reboot_required": bool(honeypot.reboot_required),
        "update_check_failed": honeypot.updates_check_error is not None,
    }
    return {key for key, holds in found.items() if holds}


def problems_of(
    honeypot: Honeypot, *, writable: bool, cutoff: datetime | None = None
) -> list[Kind]:
    """Its open problems, worst first."""
    keys = _keys(honeypot, cutoff or offline_cutoff())
    return [kind for kind in KINDS if kind.key in keys and (writable or not kind.maintenance)]


# --- the same as SQL, for a list ------------------------------------------


def _sql(key: str, cutoff: datetime) -> ColumnElement[bool]:
    conditions: dict[str, ColumnElement[bool]] = {
        "host_key_changed": Honeypot.host_key_changed_fingerprint.is_not(None),
        "unreachable": Honeypot.is_reachable.is_(False),
        "silent": Honeypot.last_seen_at < cutoff,
        "host_key_missing": Honeypot.host_key_fingerprint.is_(None),
        "never_reported": and_(
            Honeypot.last_seen_at.is_(None), Honeypot.host_key_fingerprint.is_not(None)
        ),
        "security_updates": Honeypot.security_upgradable_count > 0,
        "reboot_required": Honeypot.reboot_required.is_(True),
        "update_check_failed": Honeypot.updates_check_error.is_not(None),
    }
    return conditions[key]


# What is kept in a JSON column is judged only in Python.
SQL_KEYS = tuple(
    kind.key for kind in KINDS if kind.key not in ("disk_full", "service_failed", "not_ready")
)


def _maintained_by(user: User, condition: ColumnElement[bool]) -> ColumnElement[bool]:
    """`condition`, for honeypots `user` may write: an updates filter must
    not tell a read-only account which honeypots have some."""
    if writable_company_ids(user) is None:
        return condition
    return and_(
        condition,
        Honeypot.id.in_(honeypots_writable_by(user).with_only_columns(Honeypot.id)),
    )


def _any(user: User, severity: Severity, cutoff: datetime) -> ColumnElement[bool]:
    return or_(
        *(
            _maintained_by(user, _sql(key, cutoff)) if _BY_KEY[key].maintenance
            else _sql(key, cutoff)
            for key in SQL_KEYS
            if _BY_KEY[key].severity == severity
        )
    )


def _not_acknowledged() -> ColumnElement[bool]:
    return or_(
        Honeypot.acknowledged_at.is_(None), Honeypot.acknowledged_until <= datetime.now(UTC)
    )


class StatusFilter(enum.StrEnum):
    """The honeypot list's `status` parameter; a Dashboard tile links to
    exactly what it counts. `PROBLEM` covers what `SQL_KEYS` name: a disk
    filling up, a failed service and a missing setting are not filtered."""

    PROBLEM = "problem"
    REPORTING = "reporting"
    SILENT = "silent"
    UNREACHABLE = "unreachable"
    UPDATES = "updates"
    SECURITY = "security"
    REBOOT = "reboot"


def status_filter(value: str) -> StatusFilter | None:
    """None for "no filter", which an unknown value is too."""
    return next((one for one in StatusFilter if one.value == value), None)


def matches_status(user: User, wanted: StatusFilter) -> ColumnElement[bool]:
    cutoff = offline_cutoff()
    match wanted:
        case StatusFilter.REPORTING:
            return Honeypot.last_seen_at >= cutoff
        case StatusFilter.SILENT:
            # Also those that never reported, like the Dashboard's tile.
            return or_(Honeypot.last_seen_at.is_(None), Honeypot.last_seen_at < cutoff)
        case StatusFilter.UNREACHABLE:
            return _sql("unreachable", cutoff)
        case StatusFilter.UPDATES:
            # Flatpak and Snap too, like the list's own badge.
            waiting = or_(
                Honeypot.upgradable_count > 0,
                Honeypot.flatpak_upgradable_count > 0,
                Honeypot.snap_upgradable_count > 0,
            )
            return _maintained_by(user, waiting)
        case StatusFilter.SECURITY:
            return _maintained_by(user, _sql("security_updates", cutoff))
        case StatusFilter.REBOOT:
            return _maintained_by(user, _sql("reboot_required", cutoff))
    return and_(
        _not_acknowledged(),
        or_(_any(user, Severity.ERROR, cutoff), _any(user, Severity.WARN, cutoff)),
    )


def problems_first(user: User) -> ColumnElement[int]:
    """To sort by: 0 = something is broken, 1 = something to look at, 2 =
    fine, or somebody knows about it."""
    cutoff = offline_cutoff()
    known = and_(
        Honeypot.acknowledged_at.is_not(None),
        or_(
            Honeypot.acknowledged_until.is_(None),
            Honeypot.acknowledged_until > datetime.now(UTC),
        ),
    )
    return case(
        (known, 2),
        (_any(user, Severity.ERROR, cutoff), 0),
        (_any(user, Severity.WARN, cutoff), 1),
        else_=2,
    )


# --- one list over many honeypots ------------------------------------------


@dataclass
class Entry:
    """One problem and every honeypot that has it."""

    kind: Kind
    honeypots: list[Honeypot]

    @property
    def shown(self) -> list[Honeypot]:
        """The first few; all of them for a problem the list's `problem`
        filter doesn't cover, where a "more" link would lead nowhere."""
        return self.honeypots[:5] if self.kind.key in SQL_KEYS else self.honeypots


def entries(user: User, honeypots: Iterable[Honeypot]) -> list[Entry]:
    """What needs attention among `honeypots`, worst first; the honeypots
    in the order given."""
    cutoff = offline_cutoff()
    by_kind: dict[str, list[Honeypot]] = {}
    for honeypot in honeypots:
        if acknowledgements.is_active(honeypot):
            continue
        writable = can_write_honeypot(user, honeypot)
        for kind in problems_of(honeypot, writable=writable, cutoff=cutoff):
            by_kind.setdefault(kind.key, []).append(honeypot)
    return [Entry(kind, by_kind[kind.key]) for kind in KINDS if kind.key in by_kind]


def as_dicts(found: list[Entry]) -> list[dict[str, object]]:
    def one(honeypot: Honeypot) -> dict[str, object]:
        honeypot_id: uuid.UUID = honeypot.id
        return {"id": str(honeypot_id), "name": honeypot.name}

    return [
        {
            "problem": entry.kind.key,
            "severity": entry.kind.severity.value,
            "honeypots": [one(honeypot) for honeypot in entry.honeypots],
        }
        for entry in found
    ]
