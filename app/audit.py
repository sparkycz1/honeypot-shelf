"""Audit logging — the single write path for `AuditLogEntry`, and hash-chain
verification.

Every route or background job that mutates something, or that refuses to
because a safeguard tripped (a typed confirmation that didn't match, a
missing pinned host key, a bad self-registration token, a failed login),
calls `log_event` right after. `actor` is filled in automatically from the
logged-in user on the request (see `log_event`'s docstring) — routes don't
need to pass it themselves; a background job (the scheduler, the retention
purge) passes a fixed label instead, since it has no request/user at all.

Every entry is hash-chained: `entry_hash` covers this entry's own fields
plus the previous entry's `entry_hash`, so altering or deleting an entry
breaks the chain from that point on — `verify_chain` below detects that.
Writers (possibly in different processes — the web app and every Celery
worker child both log events) serialize through `AuditChainState`, a one-row table
locked with `SELECT ... FOR UPDATE` for the duration of one entry's write,
so two concurrent entries can never both link to the same previous hash.

`log_event` commits independently of whatever the caller is doing — call it
*after* the caller's own commit (if any), never before, so a failed audit
write can never roll back the action it's describing, and a validation
failure that made nothing else worth committing still gets its own record.
"""

from __future__ import annotations

import hashlib
import json
import logging
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from fastapi import Request
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.audit_log import (
    CHAIN_STATE_SINGLETON_ID,
    AuditChainState,
    AuditLogEntry,
    AuditOutcome,
)
from app.services.geoip import resolve as resolve_geoip

logger = logging.getLogger(__name__)

_VERIFY_BATCH_SIZE = 1000


def client_ip(request: Request | None) -> str | None:
    if request is None or request.client is None:
        return None
    return request.client.host


def _normalized_timestamp(value: datetime) -> str:
    """A stable string for `value` regardless of whether the DB round-trip
    kept its tzinfo (Postgres, via asyncpg) or dropped it (SQLite in
    tests) — every `created_at` this app writes is already UTC, so a naive
    value is assumed to already be UTC rather than treated as local time."""
    if value.tzinfo is not None:
        value = value.astimezone(UTC).replace(tzinfo=None)
    return value.isoformat()


def _canonical_payload(
    *,
    entry_id: uuid.UUID,
    sequence: int,
    created_at: datetime,
    actor: str | None,
    ip_address: str | None,
    action: str,
    outcome: AuditOutcome,
    target_type: str | None,
    target_id: str | None,
    target_label: str | None,
    summary: str,
    details: dict[str, Any] | None,
) -> dict[str, Any]:
    return {
        "id": str(entry_id),
        "sequence": sequence,
        "created_at": _normalized_timestamp(created_at),
        "actor": actor,
        "ip_address": ip_address,
        "action": action,
        "outcome": outcome.value,
        "target_type": target_type,
        "target_id": target_id,
        "target_label": target_label,
        "summary": summary,
        "details": details,
    }


def _compute_entry_hash(prev_hash: str | None, payload: dict[str, Any]) -> str:
    canonical = json.dumps(payload, sort_keys=True, default=str, separators=(",", ":"))
    material = f"{prev_hash or ''}\n{canonical}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


async def _get_locked_chain_state(db: AsyncSession) -> AuditChainState:
    """Fetch (creating on first use) the singleton chain-tip row, locked
    for the rest of this transaction — see the module docstring."""
    result = await db.execute(
        select(AuditChainState)
        .where(AuditChainState.id == CHAIN_STATE_SINGLETON_ID)
        .with_for_update()
    )
    state = result.scalar_one_or_none()
    if state is not None:
        return state

    state = AuditChainState(id=CHAIN_STATE_SINGLETON_ID, last_hash=None, entry_count=0)
    db.add(state)
    try:
        await db.flush()
    except IntegrityError:
        # Another writer created the singleton row concurrently — only
        # possible for the very first audit entry ever recorded. Their
        # commit already happened by the time ours fails, so a locked
        # re-read now finds their row.
        await db.rollback()
        result = await db.execute(
            select(AuditChainState)
            .where(AuditChainState.id == CHAIN_STATE_SINGLETON_ID)
            .with_for_update()
        )
        state = result.scalar_one()
    return state


async def log_event(
    db: AsyncSession,
    *,
    action: str,
    summary: str,
    request: Request | None = None,
    outcome: AuditOutcome = AuditOutcome.SUCCESS,
    target_type: str | None = None,
    target_id: object | None = None,
    target_label: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
    actor: str | None = None,
) -> None:
    """Record one audit entry, chained to the previous one.

    `ip_address` is taken from `request` when given; pass `ip_address=`
    directly for background jobs (a scheduled task firing on its own) that
    have no request to read one from — those are recorded with `actor` set
    to a fixed label like "scheduler (automatic)" instead.

    `actor` is likewise taken from `request.state.user` (set by
    `app.auth.middleware` for every authenticated request) when `request`
    is given and `actor` wasn't passed explicitly — which is every existing
    call site with a `request`, so no route had to be touched individually
    to start recording *who* did something once logins existed. Pass
    `actor=` explicitly only for the pre-login exception (a failed login
    attempt itself has no session to read a user from) or a background
    job's fixed label.
    """
    resolved_ip = client_ip(request) if request is not None else ip_address
    # Best-effort, never blocks/fails the write itself — see
    # app.services.geoip's module docstring for why "not configured"/"not
    # a public address" both just mean every field below stays None.
    geo = await resolve_geoip(db, resolved_ip)
    if actor is None and request is not None:
        request_user = getattr(request.state, "user", None)
        if request_user is not None:
            actor = request_user.username
    target_id_str = str(target_id) if target_id is not None else None
    entry_id = uuid.uuid4()
    created_at = datetime.now(UTC)

    try:
        state = await _get_locked_chain_state(db)
        sequence = state.entry_count + 1
        payload = _canonical_payload(
            entry_id=entry_id,
            sequence=sequence,
            created_at=created_at,
            actor=actor,
            ip_address=resolved_ip,
            action=action,
            outcome=outcome,
            target_type=target_type,
            target_id=target_id_str,
            target_label=target_label,
            summary=summary,
            details=details,
        )
        entry_hash = _compute_entry_hash(state.last_hash, payload)

        entry = AuditLogEntry(
            id=entry_id,
            created_at=created_at,
            actor=actor,
            ip_address=resolved_ip,
            source_country_code=geo.country_code if geo else None,
            source_country_name=geo.country_name if geo else None,
            source_city_name=geo.city_name if geo else None,
            action=action,
            outcome=outcome,
            target_type=target_type,
            target_id=target_id_str,
            target_label=target_label,
            summary=summary,
            details=details,
            sequence=sequence,
            prev_hash=state.last_hash,
            entry_hash=entry_hash,
        )
        state.last_hash = entry_hash
        state.entry_count = sequence
        db.add(entry)
        await db.commit()

        # Best-effort live mirror to an external syslog server/SIEM, if
        # configured — see app.audit_syslog's module docstring for why a
        # delivery failure here is only ever logged, never raised.
        from app.audit_syslog import forward_to_syslog  # local: avoid an import cycle
        from app.core.app_settings import get_or_create_app_settings

        try:
            app_settings = await get_or_create_app_settings(db)
            await forward_to_syslog(app_settings, entry)
        except Exception:
            logger.warning("Failed to forward audit entry to syslog", exc_info=True)

        # Doorbell for the Audit log page and the Companies list (every
        # create/edit/delete there is itself audit-logged) — see
        # app.services.live_updates's module docstring. Already
        # best-effort/exception-swallowing on its own, same as every other
        # publish_*_event call site in this codebase.
        from app.services.live_updates import publish_admin_event  # local: avoid an import cycle

        await publish_admin_event()
    except Exception:
        # An audit trail gap is far better than a broken feature — never let
        # a failure to log take down the action it's describing.
        logger.exception("Failed to record audit log entry for action=%s", action)
        await db.rollback()


@dataclass(frozen=True)
class ChainVerificationResult:
    ok: bool
    checked: int
    broken_at_sequence: int | None
    message: str


async def mark_purge(db: AsyncSession, cutoff: datetime) -> int | None:
    """Record that the retention policy removes everything up to the newest
    hash-chained entry older than `cutoff`, and return that entry's
    sequence number (None: nothing to remove). Called before the entries
    go, so `verify_chain` can tell an expired beginning from a deleted one
    even if the purge is interrupted halfway."""
    state = await _get_locked_chain_state(db)
    newest = (
        await db.execute(
            select(AuditLogEntry.sequence, AuditLogEntry.entry_hash)
            .where(AuditLogEntry.sequence.is_not(None), AuditLogEntry.created_at < cutoff)
            .order_by(AuditLogEntry.sequence.desc())
            .limit(1)
        )
    ).one_or_none()
    if newest is None:
        await db.rollback()
        return None
    state.purged_sequence, state.purged_hash = newest
    await db.commit()
    return state.purged_sequence


async def verify_chain(db: AsyncSession) -> ChainVerificationResult:
    """Recompute every entry's hash from the oldest hash-chained entry
    forward and compare against what's stored — detects any row that was
    edited, deleted, or reordered after the fact, as long as at least one
    later entry remains to break the chain against.

    Entries written before hash chaining existed (`sequence IS NULL`) are
    skipped, not treated as a break — there's nothing to verify them
    against. Retention deletes the oldest entries and notes where it cut
    (`mark_purge`); the first one left has to continue from exactly there.

    Read in batches: the log can hold far more rows than belong in memory
    at once.
    """
    state = await db.get(AuditChainState, CHAIN_STATE_SINGLETON_ID)
    purged = state.purged_sequence if state is not None else None
    expected_sequence = (purged or 0) + 1
    expected_prev = state.purged_hash if state is not None and purged else None
    if not purged:
        # Purged before the cut was noted (up to 0.87), and not since: with
        # retention on, the oldest entry's own link is all there is to go by.
        oldest = (
            await db.execute(
                select(AuditLogEntry.sequence, AuditLogEntry.prev_hash)
                .where(AuditLogEntry.sequence.is_not(None))
                .order_by(AuditLogEntry.sequence)
                .limit(1)
            )
        ).one_or_none()
        if oldest is None:
            return ChainVerificationResult(
                ok=True, checked=0, broken_at_sequence=None, message="No hash-chained entries yet."
            )
        # Imported lazily, as in `log_event`: a real import cycle otherwise.
        from app.core.app_settings import get_or_create_app_settings

        app_settings = await get_or_create_app_settings(db)
        if oldest.sequence and oldest.sequence > 1 and app_settings.audit_log_retention_days:
            expected_sequence, expected_prev = oldest.sequence, oldest.prev_hash

    first_sequence = expected_sequence
    last_seen = 0
    checked = 0
    while True:
        entries = (
            (
                await db.execute(
                    select(AuditLogEntry)
                    .where(AuditLogEntry.sequence >= expected_sequence)
                    .order_by(AuditLogEntry.sequence)
                    .limit(_VERIFY_BATCH_SIZE)
                )
            )
            .scalars()
            .all()
        )
        if not entries:
            # Read only now, and again if it moved on: entries keep being
            # written while a long log is verified.
            tip = await db.get(AuditChainState, CHAIN_STATE_SINGLETON_ID, populate_existing=True)
            if tip is not None and tip.entry_count >= expected_sequence > last_seen:
                last_seen = expected_sequence
                continue
            break
        broken = _first_break(entries, expected_sequence, expected_prev)
        checked += len(entries)
        if broken is not None:
            sequence, message = broken
            return ChainVerificationResult(
                ok=False, checked=checked, broken_at_sequence=sequence, message=message
            )
        expected_prev = entries[-1].entry_hash
        expected_sequence += len(entries)
        for entry in entries:
            db.expunge(entry)

    if tip is not None and tip.last_hash != expected_prev:
        return ChainVerificationResult(
            ok=False,
            checked=checked,
            broken_at_sequence=None,
            message=(
                "The chain's recorded tip doesn't match the newest entry — "
                "the most recent entries may have been deleted."
            ),
        )

    message = f"All {checked} hash-chained entries verified intact."
    if first_sequence > 1:
        message += f" Entries before #{first_sequence} were removed by the retention policy."
    return ChainVerificationResult(
        ok=True, checked=checked, broken_at_sequence=None, message=message
    )


def _first_break(
    entries: Sequence[AuditLogEntry], expected_sequence: int, expected_prev: str | None
) -> tuple[int, str] | None:
    """The first entry in this run that doesn't fit the chain, as (its
    sequence number, what is wrong), or None."""
    for entry in entries:
        if entry.sequence != expected_sequence:
            return (
                expected_sequence,
                f"Entry #{expected_sequence} is missing — the sequence has a gap.",
            )
        if entry.prev_hash != expected_prev:
            return expected_sequence, (
                f"Entry #{entry.sequence} doesn't link to the previous entry's hash — "
                "an entry may have been removed."
            )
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
        recomputed = _compute_entry_hash(expected_prev, payload)
        if recomputed != entry.entry_hash:
            return (
                expected_sequence,
                f"Entry #{entry.sequence}'s content doesn't match its recorded hash.",
            )
        expected_prev = entry.entry_hash
        expected_sequence += 1
    return None
