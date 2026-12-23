"""Noticing attack activity that is out of the ordinary, for the
notification rules that ask for it (all three are off by default):

- **internal source**: an event from inside the network. Sent with high
  priority: an attacker who is already in is the case a honeypot is for.
- **event spike**: a honeypot recorded far more events in the last hour
  than it does in a normal hour of the past week.
- **several honeypots**: one address on `multi_honeypot_count` of the
  *rule's own* honeypots within a day. Another company's honeypots never
  count, so a rule can't tell its owner anything about them.

`app.tasks.jobs.check_unusual_events` runs `check` every few minutes. One
run sends at most one notification per rule, kind and honeypot, naming
everything new; `UnusualNotice` remembers what was announced until it has
been quiet for a day. Events from ignored sources never count.

A maintenance window that mutes alerts mutes these too (the delivery
history says so). What still goes on after the window is news again: the
person who muted it was told nothing.
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.notification_log import NotificationKind
from app.db.models.notification_rule import NotificationRule
from app.db.models.unusual_notice import UnusualNotice
from app.services.geoip_display import is_internal_address
from app.services.honeypot_status import as_aware_utc
from app.services.maintenance_windows import alerts_muted_until
from app.services.opencanary_logtypes import logtype_label

WINDOW = timedelta(hours=24)
# A spike: at least this many events in an hour, and this many times the
# usual number. The floor keeps a quiet honeypot's three events from being
# "five times more than normal".
SPIKE_MIN_EVENTS = 50
SPIKE_FACTOR = 5
SPIKE_BASELINE = timedelta(days=7)
# With less history than this nobody knows what is normal yet.
SPIKE_MIN_HISTORY = timedelta(days=1)
# How many addresses one notification names; the rest is a number.
MAX_NAMED = 10

RulesByHoneypot = dict[uuid.UUID, list[NotificationRule]]


@dataclass
class Finding:
    """One notification to send."""

    kind: NotificationKind
    rule: NotificationRule
    # The honeypot it is filed under; for an address on several of them,
    # the one it reached last.
    honeypot: Honeypot
    details: str
    context: dict[str, object] = field(default_factory=dict)
    # Inside a maintenance window that mutes it.
    muted: bool = False
    # What was remembered for it, to be forgotten if it can't be sent.
    notices: list[UnusualNotice] = field(default_factory=list)


def _listed(lines: list[str]) -> str:
    shown = lines[:MAX_NAMED]
    if len(lines) > MAX_NAMED:
        shown.append(f"… +{len(lines) - MAX_NAMED}")
    return "\n".join(shown)


class _Notices:
    """The remembered notices of the rules being checked. `muted` says until
    when a maintenance window keeps each honeypot quiet."""

    def __init__(
        self, db: AsyncSession, now: datetime, muted: dict[uuid.UUID, datetime]
    ) -> None:
        self._db = db
        self._now = now
        self.muted = muted
        self._known: dict[tuple[uuid.UUID, str, str], UnusualNotice] = {}

    async def load(self, rule_ids: Iterable[uuid.UUID]) -> None:
        await self._db.execute(
            delete(UnusualNotice).where(UnusualNotice.last_seen_at < self._now - WINDOW)
        )
        rows = await self._db.execute(
            select(UnusualNotice).where(UnusualNotice.rule_id.in_(list(rule_ids)))
        )
        self._known = {(n.rule_id, n.kind, n.subject): n for n in rows.scalars()}

    def news(
        self,
        rule: NotificationRule,
        kind: NotificationKind,
        subject: str,
        seen_at: datetime,
        *,
        muted_until: datetime | None,
        began_at: datetime | None = None,
    ) -> UnusualNotice | None:
        """The notice to announce, or None when the rule was told already.
        `began_at` is when what is announced started, if not at `seen_at`."""
        # A honeypot's clock may be ahead; "last seen" is never the future.
        seen_at = min(as_aware_utc(seen_at), self._now)
        key = (rule.id, kind.value, subject)
        known = self._known.get(key)
        if known is not None:
            if as_aware_utc(known.last_seen_at) < seen_at:
                known.last_seen_at = seen_at
            if known.muted_until is None:
                return None
            if muted_until is not None:
                known.muted_until = muted_until
                return None
            quiet_until = as_aware_utc(known.muted_until)
            if quiet_until > self._now:
                # The window was ended early: from here on it counts.
                known.muted_until = self._now
                return None
            if (began_at or seen_at) <= quiet_until:
                return None
            known.muted_until = None
            return known
        notice = UnusualNotice(
            rule_id=rule.id,
            kind=kind.value,
            subject=subject,
            last_seen_at=seen_at,
            muted_until=muted_until,
        )
        self._db.add(notice)
        self._known[key] = notice
        return notice


async def _internal_sources(
    db: AsyncSession, notices: _Notices, rules: RulesByHoneypot, by_id: dict[uuid.UUID, Honeypot],
    now: datetime,
) -> list[Finding]:
    rows = (
        await db.execute(
            select(
                HoneypotEvent.honeypot_id,
                HoneypotEvent.src_ip,
                HoneypotEvent.event_type,
                func.count(),
                func.max(HoneypotEvent.occurred_at),
            )
            .where(
                HoneypotEvent.occurred_at >= now - WINDOW,
                HoneypotEvent.ignored.is_(False),
                HoneypotEvent.honeypot_id.in_([hid for hid, wanted in rules.items() if wanted]),
                HoneypotEvent.src_ip.is_not(None),
                # An internal address never has a location.
                HoneypotEvent.src_country_code.is_(None),
            )
            .group_by(HoneypotEvent.honeypot_id, HoneypotEvent.src_ip, HoneypotEvent.event_type)
        )
    ).all()
    did: dict[tuple[uuid.UUID, str], list[str]] = defaultdict(list)
    last: dict[tuple[uuid.UUID, str], datetime] = {}
    for honeypot_id, src_ip, event_type, count, seen_at in rows:
        if src_ip is None or not is_internal_address(src_ip):
            continue
        key = (honeypot_id, src_ip)
        did[key].append(f"{logtype_label(event_type)}, {count}x")
        last[key] = max(last.get(key, as_aware_utc(seen_at)), as_aware_utc(seen_at))
    # (rule, honeypot) -> what the rule has not heard yet.
    news: dict[tuple[uuid.UUID, uuid.UUID], list[tuple[str, UnusualNotice]]] = defaultdict(list)
    rule_of: dict[uuid.UUID, NotificationRule] = {}
    for (honeypot_id, src_ip), what in sorted(did.items(), key=lambda item: str(item[0])):
        for rule in rules[honeypot_id]:
            subject = f"{honeypot_id}:{src_ip}"
            notice = notices.news(
                rule,
                NotificationKind.INTERNAL_SOURCE,
                subject,
                last[honeypot_id, src_ip],
                muted_until=notices.muted.get(honeypot_id),
            )
            if notice is not None:
                rule_of[rule.id] = rule
                line = f"{src_ip}: {'; '.join(sorted(what))}"
                news[rule.id, honeypot_id].append((line, notice))
    return [
        Finding(
            NotificationKind.INTERNAL_SOURCE,
            rule_of[rule_id],
            by_id[honeypot_id],
            _listed([line for line, _notice in found]),
            muted=honeypot_id in notices.muted,
            notices=[notice for _line, notice in found],
        )
        for (rule_id, honeypot_id), found in news.items()
    ]


@dataclass
class _Reached:
    """One address that is news, and the honeypot it reached last."""

    last_at: datetime
    honeypot: Honeypot
    line: str
    notice: UnusualNotice


async def _several_honeypots(
    db: AsyncSession, notices: _Notices, rules: RulesByHoneypot, by_id: dict[uuid.UUID, Honeypot],
    now: datetime,
) -> list[Finding]:
    honeypots_of: dict[uuid.UUID, set[uuid.UUID]] = defaultdict(set)
    rule_of: dict[uuid.UUID, NotificationRule] = {}
    for honeypot_id, wanted in rules.items():
        for rule in wanted:
            honeypots_of[rule.id].add(honeypot_id)
            rule_of[rule.id] = rule
    recent = (
        HoneypotEvent.occurred_at >= now - WINDOW,
        HoneypotEvent.ignored.is_(False),
        HoneypotEvent.src_ip.is_not(None),
        HoneypotEvent.honeypot_id.in_([hid for hid, wanted in rules.items() if wanted]),
    )
    smallest = min(rule.multi_honeypot_count for rule in rule_of.values())
    candidates = (
        select(HoneypotEvent.src_ip)
        .where(*recent)
        .group_by(HoneypotEvent.src_ip)
        .having(func.count(HoneypotEvent.honeypot_id.distinct()) >= smallest)
    )
    rows = (
        await db.execute(
            select(
                HoneypotEvent.src_ip,
                HoneypotEvent.honeypot_id,
                func.max(HoneypotEvent.occurred_at),
            )
            .where(*recent, HoneypotEvent.src_ip.in_(candidates))
            .group_by(HoneypotEvent.src_ip, HoneypotEvent.honeypot_id)
        )
    ).all()
    reached: dict[str, dict[uuid.UUID, datetime]] = defaultdict(dict)
    for src_ip, honeypot_id, seen_at in rows:
        if src_ip is not None:
            reached[src_ip][honeypot_id] = as_aware_utc(seen_at)
    findings: list[Finding] = []
    for rule_id, rule in rule_of.items():
        # What only touched honeypots in maintenance goes separately, so a
        # window on one of them never mutes what happened on the others.
        by_muted: dict[bool, list[_Reached]] = {False: [], True: []}
        for src_ip, seen in sorted(reached.items()):
            mine = {hid: at for hid, at in seen.items() if hid in honeypots_of[rule_id]}
            if len(mine) < rule.multi_honeypot_count:
                continue
            awake = {hid: at for hid, at in mine.items() if hid not in notices.muted}
            told_of = awake or mine
            last_id = max(told_of, key=lambda hid: told_of[hid])
            notice = notices.news(
                rule,
                NotificationKind.MULTI_HONEYPOT,
                src_ip,
                told_of[last_id],
                muted_until=None if awake else max(notices.muted[hid] for hid in mine),
            )
            if notice is None:
                continue
            names = sorted(by_id[hid].name for hid in mine)
            line = f"{src_ip}: {', '.join(names[:MAX_NAMED])}"
            if len(names) > MAX_NAMED:
                line += f" … +{len(names) - MAX_NAMED}"
            by_muted[not awake].append(_Reached(told_of[last_id], by_id[last_id], line, notice))
        findings += [
            Finding(
                NotificationKind.MULTI_HONEYPOT,
                rule,
                max(found, key=lambda one: one.last_at).honeypot,
                _listed([one.line for one in found]),
                {"count": len(found)},
                muted=muted,
                notices=[one.notice for one in found],
            )
            for muted, found in by_muted.items()
            if found
        ]
    return findings


async def _spikes(
    db: AsyncSession, notices: _Notices, rules: RulesByHoneypot, by_id: dict[uuid.UUID, Honeypot],
    now: datetime,
) -> list[Finding]:
    hour_ago = now - timedelta(hours=1)

    async def counts(
        honeypot_ids: list[uuid.UUID], since: datetime, until: datetime, at_least: int
    ) -> dict[uuid.UUID, int]:
        rows = await db.execute(
            select(HoneypotEvent.honeypot_id, func.count())
            .where(
                HoneypotEvent.occurred_at >= since,
                HoneypotEvent.occurred_at < until,
                HoneypotEvent.ignored.is_(False),
                HoneypotEvent.honeypot_id.in_(honeypot_ids),
            )
            .group_by(HoneypotEvent.honeypot_id)
            .having(func.count() >= at_least)
        )
        return {row[0]: row[1] for row in rows.all()}

    # Up to an hour ahead: a honeypot whose clock runs a little fast.
    busy = await counts(
        [hid for hid, wanted in rules.items() if wanted],
        hour_ago,
        now + timedelta(hours=1),
        SPIKE_MIN_EVENTS,
    )
    if not busy:
        return []
    usual = await counts(list(busy), hour_ago - SPIKE_BASELINE, hour_ago, 1)
    findings: list[Finding] = []
    for honeypot_id, count in busy.items():
        # Since its first event still stored: a honeypot can be registered
        # long before it reports, and old events are deleted.
        first = await db.scalar(
            select(HoneypotEvent.occurred_at)
            .where(HoneypotEvent.honeypot_id == honeypot_id)
            .order_by(HoneypotEvent.occurred_at)
            .limit(1)
        )
        if first is None:
            continue
        history = min(hour_ago - as_aware_utc(first), SPIKE_BASELINE)
        if history < SPIKE_MIN_HISTORY:
            continue
        per_hour = usual.get(honeypot_id, 0) / (history.total_seconds() / 3600)
        if count < per_hour * SPIKE_FACTOR:
            continue
        numbers: dict[str, object] = {"count": count, "usual": round(per_hour, 1)}
        for rule in rules[honeypot_id]:
            notice = notices.news(
                rule,
                NotificationKind.EVENT_SPIKE,
                str(honeypot_id),
                now,
                muted_until=notices.muted.get(honeypot_id),
                # The hour counted must not reach back into the window.
                began_at=hour_ago,
            )
            if notice is not None:
                findings.append(
                    Finding(
                        NotificationKind.EVENT_SPIKE,
                        rule,
                        by_id[honeypot_id],
                        "",
                        numbers,
                        muted=honeypot_id in notices.muted,
                        notices=[notice],
                    )
                )
    return findings


async def check(
    db: AsyncSession,
    honeypots: list[Honeypot],
    rules: dict[NotificationKind, RulesByHoneypot],
    now: datetime | None = None,
) -> list[Finding]:
    """What to send now. `rules` holds, per kind, the rules that want it for
    each honeypot. Commits what was noticed before anything is sent, so a
    failing mail server can't make the same news go out again and again."""
    now = now or datetime.now(UTC)
    by_id = {honeypot.id: honeypot for honeypot in honeypots}
    wanted = {
        kind: by_honeypot
        for kind, by_honeypot in rules.items()
        if any(by_honeypot.values())
    }
    notices = _Notices(db, now, await alerts_muted_until(db, honeypots, now))
    await notices.load(
        {rule.id for by_honeypot in wanted.values() for found in by_honeypot.values()
         for rule in found}
    )
    findings: list[Finding] = []
    for kind, look in (
        (NotificationKind.INTERNAL_SOURCE, _internal_sources),
        (NotificationKind.MULTI_HONEYPOT, _several_honeypots),
        (NotificationKind.EVENT_SPIKE, _spikes),
    ):
        if kind in wanted:
            findings += await look(db, notices, wanted[kind], by_id, now)
    await db.commit()
    return findings


async def forget(db: AsyncSession, finding: Finding) -> None:
    """Nothing could be sent (email is off, the rule has no target): keep it
    as news for when it can."""
    for notice in finding.notices:
        await db.delete(notice)
    await db.commit()
