"""Self-registration endpoint: a not-yet-known honeypot announces itself
for review — see `app/db/models/pending_honeypot.py`'s module docstring.
An already-registered honeypot's own OpenCanary events, by contrast,
never need announcing at all — this app reads them straight off the
honeypot over SSH (see `app.services.honeypot_events`).

This is a honeypot-to-server JSON API, not a browser form — there's no
cookie involved, so CSRF protection doesn't apply here (CSRF exploits a
browser automatically attaching cookies to a cross-site request; nothing
here relies on cookies). Two kinds of bearer token are accepted:

- The shared `INFORM_TOKEN` from the environment — the original mechanism.
- A per-user API token (`app.auth.api_tokens`) belonging to a user with
  write access — lets self-registration be attributed to (and revoked
  for) a specific person/script instead of one token shared by every
  honeypot.

Nothing submitted here is trusted for connecting to the honeypot — it just
creates a `PendingHoneypot` row for a superadmin to review. Turning it into
a real, manageable `Honeypot` still goes through the normal add-honeypot
form (which also requires picking a `Company`) and the mandatory host-key
discovery/confirmation flow.
"""

from __future__ import annotations

import secrets

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit import client_ip, log_event
from app.auth import second_factor
from app.auth.api_tokens import get_valid_api_token
from app.auth.rate_limit import check_rate_limit
from app.core.config import get_settings
from app.db.models.audit_log import AuditOutcome
from app.db.models.pending_honeypot import PendingHoneypot
from app.db.session import get_db
from app.schemas.inform import InformPayload

router = APIRouter(prefix="/api")

# Far more than anyone sets up at once; a leaked token can't fill the table.
# Announcements nobody acted on are deleted after 30 days
# (`app.tasks.jobs.purge_old_pending_honeypots`).
MAX_PENDING_HONEYPOTS = 200

_REJECTED_LIMIT = 30
_REJECTED_WINDOW_SECONDS = 300


async def _verify_inform_token(request: Request, db: AsyncSession = Depends(get_db)) -> None:
    provided = request.headers.get("Authorization", "")
    expected = f"Bearer {get_settings().inform_token.get_secret_value()}"
    # Bytes, not str: `compare_digest` raises on non-ASCII text.
    if secrets.compare_digest(provided.encode(), expected.encode()):
        return

    if provided.startswith("Bearer "):
        token = await get_valid_api_token(db, provided.removeprefix("Bearer ").strip())
        # A read-only token can't add a honeypot, and a company-limited one
        # can't either: a new honeypot belongs to no company yet.
        if (
            token is not None
            and not token.read_only
            and token.company_ids is None
            and token.user.can_write()
            and not await second_factor.is_missing(db, token.user)
        ):
            return

    # Anyone can reach this endpoint, and every refusal is an audit entry:
    # past the limit, refuse without writing one, so a flood of bad tokens
    # can't bury the audit log.
    if not await check_rate_limit(
        request.app.state.redis,
        f"rate_limit:inform:{client_ip(request) or 'unknown'}",
        limit=_REJECTED_LIMIT,
        window_seconds=_REJECTED_WINDOW_SECONDS,
    ):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail="Too many attempts."
        )

    await log_event(
        db,
        request=request,
        action="honeypot.self_register",
        summary="Blocked self-registration: invalid or missing bearer token",
        outcome=AuditOutcome.DENIED,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or missing bearer token."
    )


@router.post(
    "/inform",
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(_verify_inform_token)],
)
async def inform(
    request: Request, payload: InformPayload, db: AsyncSession = Depends(get_db)
) -> dict[str, str]:
    source_ip = request.client.host if request.client else None
    pending = PendingHoneypot(
        ip_address=payload.ip_address or source_ip or "unknown",
        reported_hostname=payload.hostname,
        os_version=payload.os_version,
        kernel_version=payload.kernel_version,
        cpu_cores=payload.cpu_cores,
        ram_bytes=payload.ram_bytes,
        disks=payload.disks,
        source_ip=source_ip,
    )
    # Announcing itself again (a script run at every boot, say) replaces the
    # earlier announcement instead of piling up another one.
    await db.execute(
        delete(PendingHoneypot).where(
            PendingHoneypot.ip_address == pending.ip_address,
            # Fresh Pis at two sites often share both the name and the
            # private address; where the request came from tells them apart.
            PendingHoneypot.source_ip.is_not_distinct_from(source_ip),
            PendingHoneypot.reported_hostname.is_not_distinct_from(pending.reported_hostname),
        )
    )
    waiting = await db.scalar(select(func.count()).select_from(PendingHoneypot)) or 0
    if waiting >= MAX_PENDING_HONEYPOTS:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many devices are already waiting to be added.",
        )
    db.add(pending)
    await db.commit()
    await db.refresh(pending)

    await log_event(
        db,
        request=request,
        action="honeypot.self_register",
        summary=f"Honeypot self-registered as pending ({pending.ip_address})",
        target_type="pending_honeypot",
        target_id=pending.id,
        target_label=pending.ip_address,
    )

    return {"status": "received"}
