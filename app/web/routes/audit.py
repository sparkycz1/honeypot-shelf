"""Audit log — a read-only view over `AuditLogEntry` (see `app.audit` for
how entries get written), plus a CSV/JSON export for archival/compliance
outside the app and, for a SIEM, live syslog forwarding (see
`app.audit_syslog`, configured on the Settings page)."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, Request, Response
from sqlalchemy import Select, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import require_superadmin
from app.db.models.audit_log import AuditLogEntry, AuditOutcome
from app.db.session import get_db
from app.web import streamed_export
from app.web.audit_search import apply_audit_filters
from app.web.templating import templates

# The audit trail spans every company — same reasoning debcontrol's
# `wiki/Architecture.md` gives for keeping `audit.view` unscoped even under
# machine-group scoping: a security control over the whole deployment, and
# a partial one (per-company) would be worse than none. Superadmin-only.
router = APIRouter(prefix="/audit", dependencies=[Depends(require_superadmin)])

_PAGE_SIZE = 50

_EXPORT_FIELDS = (
    "sequence",
    "created_at",
    "actor",
    "ip_address",
    "action",
    "outcome",
    "summary",
    "target_type",
    "target_id",
    "target_label",
    "details",
    "prev_hash",
    "entry_hash",
)


def _entry_to_export_row(entry: AuditLogEntry) -> dict[str, Any]:
    return {
        "sequence": entry.sequence,
        "created_at": entry.created_at.isoformat(),
        "actor": entry.actor,
        "ip_address": entry.ip_address,
        "action": entry.action,
        "outcome": entry.outcome.value,
        "summary": entry.summary,
        "target_type": entry.target_type,
        "target_id": entry.target_id,
        "target_label": entry.target_label,
        "details": json.dumps(entry.details) if entry.details is not None else None,
        "prev_hash": entry.prev_hash,
        "entry_hash": entry.entry_hash,
    }


async def _build_audit_context(
    db: AsyncSession, *, q: str, outcome: str, target_type: str, target_id: str, page: int
) -> dict[str, object]:
    page = max(page, 1)
    query = apply_audit_filters(
        select(AuditLogEntry), q=q, outcome=outcome, target_type=target_type, target_id=target_id
    )

    # Fetch one extra row to know whether an "Older" page exists, without a
    # separate COUNT(*) query — this table is append-only and can grow large.
    offset = (page - 1) * _PAGE_SIZE
    result = await db.execute(
        query.order_by(AuditLogEntry.created_at.desc()).offset(offset).limit(_PAGE_SIZE + 1)
    )
    entries = list(result.scalars().all())
    has_older = len(entries) > _PAGE_SIZE
    entries = entries[:_PAGE_SIZE]

    # For the "Showing audit history for <label>" banner — the *current*
    # label if there's still an entry to read it from (a renamed/deleted
    # target just doesn't get the banner, no worse than before this existed).
    target_label = entries[0].target_label if entries and target_type and target_id else None

    return {
        "entries": entries,
        "outcomes": list(AuditOutcome),
        "q": q,
        "outcome": outcome,
        "target_type": target_type,
        "target_id": target_id,
        "target_label": target_label,
        "page": page,
        "has_older": has_older,
    }


@router.get("")
async def list_audit_log(
    request: Request,
    db: AsyncSession = Depends(get_db),
    q: str = "",
    outcome: str = "",
    target_type: str = "",
    target_id: str = "",
    page: int = 1,
) -> Response:
    context = await _build_audit_context(
        db, q=q, outcome=outcome, target_type=target_type, target_id=target_id, page=page
    )
    return templates.TemplateResponse(request, "audit/list.html", context)


@router.get("/panel")
async def audit_panel(
    request: Request,
    db: AsyncSession = Depends(get_db),
    q: str = "",
    outcome: str = "",
    target_type: str = "",
    target_id: str = "",
    page: int = 1,
) -> Response:
    """The live-refreshed results table's own fetch target (see
    audit/list.html) — same filters/pagination as the full page, rendering
    just the inner partial."""
    context = await _build_audit_context(
        db, q=q, outcome=outcome, target_type=target_type, target_id=target_id, page=page
    )
    return templates.TemplateResponse(request, "partials/_audit_content.html", context)


@router.get("/export")
async def export_audit_log(
    request: Request,
    db: AsyncSession = Depends(get_db),
    q: str = "",
    outcome: str = "",
    target_type: str = "",
    target_id: str = "",
    format: str = "csv",
) -> Response:
    """Export the audit log — respecting the same filters as the list view —
    as CSV or JSON, for archival/compliance outside the app. A plain
    `<a href>` download link (see `audit/list.html`), not a POST: the only
    side effect is an audit entry for the export itself, not anything worth
    CSRF-protecting."""
    query = apply_audit_filters(
        select(AuditLogEntry), q=q, outcome=outcome, target_type=target_type, target_id=target_id
    )
    return await export_response(
        db, request, query, format=format, details={"q": q, "outcome": outcome}
    )


async def export_response(
    db: AsyncSession,
    request: Request,
    query: Select[AuditLogEntry],
    *,
    format: str,
    details: dict[str, object],
) -> Response:
    """The export itself, oldest entry first, shared with the REST API —
    audited, and streamed however long the log is. It ends where the log
    ended when it was asked for, so it never includes its own entry."""
    query = query.where(AuditLogEntry.created_at <= datetime.now(UTC))
    count = (
        await db.execute(select(func.count()).select_from(query.order_by(None).subquery()))
    ).scalar_one()
    kind = "json" if format == "json" else "csv"
    await log_event(
        db,
        request=request,
        action="audit_log.export",
        summary=f"Exported {count} audit log entry/entries as {kind}",
        details={"count": count, "format": kind, **details},
    )
    return streamed_export.export_response(
        db,
        query,
        keys=(AuditLogEntry.created_at, AuditLogEntry.id),
        to_row=_entry_to_export_row,
        fields=_EXPORT_FIELDS,
        name="audit-log",
        format=kind,
    )
