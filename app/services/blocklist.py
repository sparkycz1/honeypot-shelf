"""Company blocklists: the addresses attacking a company's honeypots, as
plain text a firewall can fetch (`GET /api/blocklist/<token>.txt`, one
address per line).

What gets on a list (`CompanyBlocklist` holds the numbers): a public
address with enough events, on enough honeypots, within the last few days.
It leaves by itself when that stops being true. Never on it:

- an internal or otherwise non-public address,
- an address on the ignore list (the company's own or the global one),
- an address the app reaches a honeypot at (one that hides behind another
  public address belongs on the ignore list),
- by default, an address known only from port scans and one-packet
  services: that sender can be forged, and a forged scan must not be able
  to cut a company off from its own bank or DNS.

A list covers the company's own honeypots. When a superadmin has switched
sharing on (`AppSettings.blocklist_sharing`), addresses that reach the same
numbers across every honeypot are added — the address alone, never whose
honeypot it was.
"""

from __future__ import annotations

import hashlib
import ipaddress
import secrets
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.company import Company
from app.db.models.company_blocklist import CompanyBlocklist
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.ignored_source import IgnoredSource
from app.services import ignored_sources
from app.services.event_severity import SPOOFABLE_TYPES

# Below the entry limit of the common firewalls (FortiGate: 131,072).
MAX_ADDRESSES = 100_000
MAX_WINDOW_DAYS = 90
MAX_MIN_EVENTS = 10_000
MAX_MIN_HONEYPOTS = 1_000


@dataclass(frozen=True)
class ListedAddress:
    address: str
    # False: only other companies' honeypots saw it (sharing).
    own: bool


def new_token() -> tuple[str, str]:
    """(the token, what is stored of it)."""
    token = secrets.token_urlsafe(32)
    return token, hash_token(token)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def feed_path(token: str) -> str:
    return f"/api/blocklist/{token}.txt"


def check_values(min_events: int, min_honeypots: int, window_days: int) -> list[str]:
    """What is wrong with a list's numbers, for the person who typed them."""
    errors: list[str] = []
    if not 1 <= min_events <= MAX_MIN_EVENTS:
        errors.append(f"The number of events must be 1 to {MAX_MIN_EVENTS}.")
    if not 1 <= min_honeypots <= MAX_MIN_HONEYPOTS:
        errors.append(f"The number of honeypots must be 1 to {MAX_MIN_HONEYPOTS}.")
    if not 1 <= window_days <= MAX_WINDOW_DAYS:
        errors.append(f"The number of days must be 1 to {MAX_WINDOW_DAYS}.")
    return errors


def _normal(address: str) -> str:
    """One spelling per address; a host name stays as it is."""
    try:
        return str(ipaddress.ip_address(address.strip()))
    except ValueError:
        return address


async def by_token(db: AsyncSession, token: str) -> CompanyBlocklist | None:
    """The switched-on list this token opens."""
    result = await db.execute(
        select(CompanyBlocklist).where(
            CompanyBlocklist.token_hash == hash_token(token), CompanyBlocklist.enabled
        )
    )
    return result.scalar_one_or_none()


async def _reaching(
    db: AsyncSession, blocklist: CompanyBlocklist, company_id: uuid.UUID | None
) -> list[str]:
    """Addresses that meet the list's numbers on one company's honeypots
    (`None`: on all of them together), latest first."""
    last_seen = func.max(HoneypotEvent.occurred_at)
    query = (
        select(HoneypotEvent.src_ip)
        .where(
            HoneypotEvent.occurred_at
            >= datetime.now(UTC) - timedelta(days=blocklist.window_days),
            HoneypotEvent.ignored.is_(False),
            HoneypotEvent.src_ip.is_not(None),
        )
        .group_by(HoneypotEvent.src_ip)
        .having(
            func.count() >= blocklist.min_events,
            func.count(HoneypotEvent.honeypot_id.distinct()) >= blocklist.min_honeypots,
        )
        .order_by(last_seen.desc(), HoneypotEvent.src_ip)
        .limit(MAX_ADDRESSES)
    )
    if not blocklist.include_scans:
        query = query.where(HoneypotEvent.event_type.not_in(SPOOFABLE_TYPES))
    if company_id is not None:
        query = query.where(
            HoneypotEvent.honeypot_id.in_(
                select(Honeypot.id).where(Honeypot.companies.any(Company.id == company_id))
            )
        )
    return [address for address in (await db.execute(query)).scalars() if address]


async def addresses(
    db: AsyncSession, blocklist: CompanyBlocklist, *, sharing: bool
) -> list[ListedAddress]:
    """What is on the list right now, the company's own attackers first."""
    ignored = ignored_sources.as_networks(
        (
            await db.execute(
                select(IgnoredSource).where(
                    or_(
                        IgnoredSource.company_id.is_(None),
                        IgnoredSource.company_id == blocklist.company_id,
                    )
                )
            )
        ).scalars()
    )
    never = {
        _normal(value)
        for value in (await db.execute(select(Honeypot.ip_address))).scalars()
        if value
    }
    listed: dict[str, ListedAddress] = {}

    def add(found: list[str], *, own: bool) -> None:
        for raw in found:
            try:
                parsed = ipaddress.ip_address(raw.strip())
            except ValueError:
                continue
            address = str(parsed)
            if (
                len(listed) < MAX_ADDRESSES
                and address not in listed
                and parsed.is_global
                and not parsed.is_multicast
                and address not in never
                and not ignored_sources.matches(address, ignored)
            ):
                listed[address] = ListedAddress(address, own)

    add(await _reaching(db, blocklist, blocklist.company_id), own=True)
    if sharing:
        add(await _reaching(db, blocklist, None), own=False)
    return list(listed.values())
