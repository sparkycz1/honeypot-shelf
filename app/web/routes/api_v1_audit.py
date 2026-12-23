"""REST API for the audit log — mirrors `app/web/routes/audit.py` (list/
filter, CSV/JSON export)."""

from __future__ import annotations

import uuid
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import log_event
from app.auth.dependencies import require_api_superadmin
from app.db.models.audit_log import AuditLogEntry
from app.db.models.terminal_recording import TerminalRecording
from app.db.session import get_db
from app.services import terminal_recording
from app.web.audit_search import apply_audit_filters
from app.web.routes.audit import export_response

router = APIRouter(prefix="/api/v1/audit")

_view = Depends(require_api_superadmin)

_PAGE_SIZE = 50


def _entry_to_dict(entry: AuditLogEntry) -> dict[str, Any]:
    return {
        "id": str(entry.id),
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
        "details": entry.details,
    }


@router.get("", dependencies=[_view])
async def list_audit_log_api(
    db: AsyncSession = Depends(get_db),
    q: str = "",
    outcome: str = "",
    target_type: str = "",
    target_id: str = "",
    page: int = 1,
) -> dict[str, object]:
    page = max(page, 1)
    query = apply_audit_filters(
        select(AuditLogEntry), q=q, outcome=outcome, target_type=target_type, target_id=target_id
    )

    offset = (page - 1) * _PAGE_SIZE
    result = await db.execute(
        query.order_by(AuditLogEntry.created_at.desc()).offset(offset).limit(_PAGE_SIZE + 1)
    )
    entries = list(result.scalars().all())
    has_older = len(entries) > _PAGE_SIZE
    entries = entries[:_PAGE_SIZE]
    return {
        "entries": [_entry_to_dict(e) for e in entries],
        "page": page,
        "has_older": has_older,
    }


@router.get("/export", dependencies=[_view])
async def export_audit_log_api(
    request: Request,
    db: AsyncSession = Depends(get_db),
    q: str = "",
    outcome: str = "",
    target_type: str = "",
    target_id: str = "",
    format: str = "csv",
) -> Response:
    query = apply_audit_filters(
        select(AuditLogEntry), q=q, outcome=outcome, target_type=target_type, target_id=target_id
    )
    return await export_response(
        db, request, query, format=format, details={"q": q, "outcome": outcome}
    )


# --- Terminal recordings (app.services.terminal_recording) -----------------

recordings_router = APIRouter(prefix="/api/v1/terminal-recordings")


@recordings_router.get("", dependencies=[_view])
async def list_terminal_recordings_api(
    db: AsyncSession = Depends(get_db),
    honeypot_id: uuid.UUID | None = None,
    page: int = 1,
) -> dict[str, Any]:
    """Recorded browser terminal sessions, newest first, 50 per page —
    who, on which honeypot, when and for how long. Superadmin only, like
    the audit log."""
    recordings, has_older = await terminal_recording.list_recordings(
        db, honeypot_id=honeypot_id, page=page
    )
    return {
        "recordings": [terminal_recording.as_dict(r) for r in recordings],
        "page": max(page, 1),
        "has_older": has_older,
    }


@recordings_router.get("/{recording_id}", dependencies=[_view])
async def get_terminal_recording_api(
    recording_id: uuid.UUID, request: Request, db: AsyncSession = Depends(get_db)
) -> dict[str, Any]:
    """One recording with its content: `cols`, `rows` and `events`, each
    `[seconds, "o" | "r", text]` (output, or a resize as "COLSxROWS").
    Reading it is audited as `terminal.recording.view`, like watching it."""
    recording = await db.get(TerminalRecording, recording_id)
    if recording is None:
        raise HTTPException(status_code=404, detail="Recording not found.")
    cast = terminal_recording.parse_cast(terminal_recording.unpack(recording.data_encrypted))
    await log_event(
        db,
        request=request,
        action="terminal.recording.view",
        summary=(
            f'Read the recording of "{recording.username}"\'s terminal session '
            f'on "{recording.honeypot_name}"'
        ),
        target_type="honeypot" if recording.honeypot_id else None,
        target_id=recording.honeypot_id,
        target_label=recording.honeypot_name,
        details={"recording_id": str(recording.id)},
    )
    return {**terminal_recording.as_dict(recording), **cast}
