"""Per-company SSH-management-plane honeypot counts — the exact queries the
Dashboard shows live (`app.web.routes.dashboard`), factored out so the
daily snapshot job (`app.tasks.jobs.record_company_snapshots`) records
precisely the same definitions rather than a second, potentially-drifting
copy of them. Direct port of debcontrol's `app.services.fleet_stats`,
scoped to one company instead of the whole (single-tenant) fleet.

`company_id=None` means no scoping at all — every honeypot in every
company (a superadmin's fleet-wide dashboard view).
"""

from __future__ import annotations

import uuid
from typing import TypedDict

from sqlalchemy import ColumnElement, case, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models.company import Company
from app.db.models.company_membership import CompanyMembership
from app.db.models.honeypot import Honeypot
from app.db.models.honeypot_company import honeypot_companies


class CompanyStats(TypedDict):
    total: int
    reachable: int
    unreachable: int
    needs_updates: int
    needs_security_updates: int
    needs_reboot: int


async def compute_company_stats(
    db: AsyncSession, company_id: uuid.UUID | None = None
) -> CompanyStats:
    """Every SSH-management-plane count in one place, in one query."""

    def _where(condition: ColumnElement[bool]) -> ColumnElement[int]:
        return func.count(case((condition, 1)))

    query = select(
        func.count(),
        _where(Honeypot.is_reachable.is_(True)),
        _where(Honeypot.is_reachable.is_(False)),
        _where(
            (Honeypot.upgradable_count > 0)
            | (Honeypot.flatpak_upgradable_count > 0)
            | (Honeypot.snap_upgradable_count > 0)
        ),
        _where(Honeypot.security_upgradable_count > 0),
        _where(Honeypot.reboot_required.is_(True)),
    ).select_from(Honeypot)
    if company_id is not None:
        query = query.where(Honeypot.companies.any(Company.id == company_id))
    row = (await db.execute(query)).one()
    total, reachable, unreachable, needs_updates, needs_security_updates, needs_reboot = row
    return {
        "total": total,
        "reachable": reachable,
        "unreachable": unreachable,
        "needs_updates": needs_updates,
        "needs_security_updates": needs_security_updates,
        "needs_reboot": needs_reboot,
    }


async def honeypot_counts(db: AsyncSession) -> dict[uuid.UUID, int]:
    """How many honeypots each company has, in one query: a list of
    companies never loads the honeypots just to count them. A company with
    none is missing."""
    rows = await db.execute(
        select(honeypot_companies.c.company_id, func.count()).group_by(
            honeypot_companies.c.company_id
        )
    )
    return {company_id: count for company_id, count in rows.all()}  # noqa: C416


async def count_company_links(db: AsyncSession, company_id: uuid.UUID) -> tuple[int, int]:
    """(honeypots, user memberships) of one company."""
    honeypots = select(func.count()).where(honeypot_companies.c.company_id == company_id)
    members = select(func.count()).where(CompanyMembership.company_id == company_id)
    row = (
        await db.execute(select(honeypots.scalar_subquery(), members.scalar_subquery()))
    ).one()
    return row[0], row[1]
