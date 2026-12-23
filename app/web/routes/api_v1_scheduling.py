"""REST API for scheduled tasks — mirrors `app/web/routes/scheduling.py`.

See `app.web.routes.api_v1`'s module docstring for the general design
(same write/company-scope rules as the equivalent web route, same
underlying service calls, mounted under the same `/api/v1` prefix).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.audit import log_event
from app.auth.dependencies import get_api_token_user, require_api_write
from app.auth.scope import companies_shown, has_company_access, honeypots_visible_to
from app.core.config import get_settings
from app.core.timezones import is_valid_timezone, zone
from app.db.models.honeypot import Honeypot
from app.db.models.scheduled_task import ScheduledTask
from app.db.models.user import User
from app.db.session import get_db
from app.scheduling.cron import compute_next_run, next_runs
from app.scheduling.jobs import run_scheduled_task
from app.scheduling.targets import task_within_scope
from app.schemas.scheduled_task import ScheduledTaskCreate
from app.services import month_calendar

router = APIRouter(prefix="/api/v1/scheduling")

_view = Depends(get_api_token_user)
_manage = Depends(require_api_write)


def _isoformat(value: datetime | None) -> str | None:
    return value.isoformat() if value is not None else None


def _task_to_dict(task: ScheduledTask) -> dict[str, object]:
    return {
        "id": str(task.id),
        "name": task.name,
        "action": task.action,
        "action_params": task.action_params,
        "target_type": task.target_type.value,
        "target_honeypot_id": str(task.target_honeypot_id) if task.target_honeypot_id else None,
        "owner_company_id": str(task.owner_company_id),
        "cron_expression": task.cron_expression,
        "timezone": task.timezone or "UTC",
        "is_enabled": task.is_enabled,
        "next_run_at": _isoformat(task.next_run_at),
        "last_run_at": _isoformat(task.last_run_at),
        "last_run_summary": task.last_run_summary,
    }


async def _get_task_or_404(task_id: uuid.UUID, db: AsyncSession, user: User) -> ScheduledTask:
    """Scoped like the web UI's equivalent: a task owned by a company
    outside this account's scope is a 404 here too. See
    `app/web/routes/scheduling.py`."""
    result = await db.execute(
        select(ScheduledTask)
        .options(selectinload(ScheduledTask.target_honeypot))
        .where(ScheduledTask.id == task_id)
    )
    task = result.scalar_one_or_none()
    if task is None or not task_within_scope(user, task):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="Scheduled task not found."
        )
    return task


async def _resolve_owner_company_id(
    db: AsyncSession, user: User, payload: ScheduledTaskCreate
) -> uuid.UUID:
    """The company a schedule belongs to: a honeypot-targeted schedule
    inherits its honeypot's company when it has exactly one the account
    belongs to
    (`payload.owner_company_id` ignored in that case — never trust the
    client to have kept it in sync with the honeypot); with zero or
    several, `payload.owner_company_id` is required and validated against
    that honeypot's actual companies. An ALL_HONEYPOTS schedule uses
    `payload.owner_company_id` as submitted."""
    if payload.target_honeypot_id is not None:
        # One the account can't see gets the same answer as one that isn't there.
        honeypot = await db.scalar(
            honeypots_visible_to(user).where(Honeypot.id == payload.target_honeypot_id)
        )
        if honeypot is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown honeypot.")
        honeypot_company_ids = {c.id for c in companies_shown(user, honeypot)}
        if len(honeypot_company_ids) == 1:
            return next(iter(honeypot_company_ids))
        if payload.owner_company_id not in honeypot_company_ids:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    '"owner_company_id" must name one of this honeypot\'s companies '
                    "(it belongs to none or several, so it can't be inferred)."
                ),
            )
        return payload.owner_company_id
    # Guaranteed non-None here by ScheduledTaskCreate's own model_validator
    # (raises "Pick a company..." during request-body parsing otherwise) —
    # the field itself stays Optional in the schema only because the
    # honeypot-targeted branch above legitimately never sets it.
    assert payload.owner_company_id is not None
    return payload.owner_company_id


async def _require_target_in_scope(
    db: AsyncSession, user: User, payload: ScheduledTaskCreate
) -> uuid.UUID:
    """Resolves and validates the schedule's owning company — rejects a
    company this account may not write to. Enforced at create/edit time
    only: a stored schedule fires with no current user to scope to."""
    owner_company_id = await _resolve_owner_company_id(db, user, payload)
    if not has_company_access(user, owner_company_id, write=True):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail='"owner_company_id" must name a company this account has write access to.',
        )
    return owner_company_id


@router.get("", dependencies=[_view])
async def list_scheduled_tasks_api(
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> list[dict[str, object]]:
    result = await db.execute(select(ScheduledTask).order_by(ScheduledTask.name))
    return [_task_to_dict(t) for t in result.scalars().all() if task_within_scope(user, t)]


@router.get("/calendar", dependencies=[_view])
async def scheduling_calendar_api(
    month: str = "",
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """One month (`YYYY-MM`, default the current one) of what is planned
    and what happened, per day of the instance's time zone: `task` entries
    (a scheduled task due; `count` > 1 when it runs many times that day,
    `flag` when it is disabled), `window` entries (a maintenance window
    covering the day; `flag` when it pauses scheduled tasks) and `batch`
    entries (an update batch started that day; `label` is the number of
    honeypots, `count` how many failed). Limited to what the account may
    see: maintenance windows and batches need write access, like their own
    pages."""
    today = datetime.now(zone(get_settings().tz)).date()
    year, month_number = month_calendar.parse_month(month, today)
    built = await month_calendar.build(db, user, year, month_number)
    return {"month": built.key, "days": [day.as_dict() for day in built.days]}


@router.get("/cron-preview", dependencies=[_view])
async def cron_preview_api(cron_expression: str, timezone: str = "UTC") -> dict[str, object]:
    """The next runs of `cron_expression` read in `timezone` (an IANA name,
    default UTC) — the API twin of the schedule form's live preview. A
    400 for an invalid expression or zone. Registered before
    `/{task_id}` so "cron-preview" is never read as a task id."""
    zone_name = timezone.strip() or "UTC"
    if not is_valid_timezone(zone_name):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Unknown time zone.")
    try:
        runs = next_runs(cron_expression.strip(), timezone=zone_name)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return {
        "cron_expression": cron_expression.strip(),
        "timezone": zone_name,
        "next_runs": [run.isoformat() for run in runs],
    }


@router.get("/{task_id}", dependencies=[_view])
async def get_scheduled_task_api(
    task_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    return _task_to_dict(await _get_task_or_404(task_id, db, user))


@router.post("", dependencies=[_manage], status_code=status.HTTP_201_CREATED)
async def create_scheduled_task_api(
    request: Request,
    payload: ScheduledTaskCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    owner_company_id = await _require_target_in_scope(db, user, payload)
    task = ScheduledTask(
        name=payload.name,
        action=payload.action,
        action_params=payload.action_params,
        target_type=payload.target_type,
        target_honeypot_id=payload.target_honeypot_id,
        owner_company_id=owner_company_id,
        cron_expression=payload.cron_expression,
        timezone=payload.timezone,
        is_enabled=payload.is_enabled,
        next_run_at=(
            compute_next_run(payload.cron_expression, timezone=payload.timezone)
            if payload.is_enabled
            else None
        ),
    )
    db.add(task)
    await db.commit()
    await db.refresh(task)
    await log_event(
        db,
        request=request,
        action="scheduled_task.create",
        summary=f'Created scheduled task "{task.name}" ({task.action}, {task.cron_expression})',
        target_type="scheduled_task",
        target_id=task.id,
        target_label=task.name,
    )
    return _task_to_dict(task)


@router.put("/{task_id}", dependencies=[_manage])
async def update_scheduled_task_api(
    request: Request,
    task_id: uuid.UUID,
    payload: ScheduledTaskCreate,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    task = await _get_task_or_404(task_id, db, user)
    owner_company_id = await _require_target_in_scope(db, user, payload)
    task.name = payload.name
    task.action = payload.action
    task.action_params = payload.action_params
    task.target_type = payload.target_type
    task.target_honeypot_id = payload.target_honeypot_id
    task.owner_company_id = owner_company_id
    task.cron_expression = payload.cron_expression
    task.timezone = payload.timezone
    task.is_enabled = payload.is_enabled
    task.next_run_at = (
        compute_next_run(payload.cron_expression, timezone=payload.timezone)
        if payload.is_enabled
        else None
    )
    await db.commit()
    await log_event(
        db,
        request=request,
        action="scheduled_task.update",
        summary=f'Updated scheduled task "{task.name}"',
        target_type="scheduled_task",
        target_id=task.id,
        target_label=task.name,
    )
    return _task_to_dict(task)


@router.post("/{task_id}/enable", dependencies=[_manage])
async def enable_scheduled_task_api(
    request: Request,
    task_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    task = await _get_task_or_404(task_id, db, user)
    task.is_enabled = True
    task.next_run_at = compute_next_run(task.cron_expression, timezone=task.timezone)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="scheduled_task.enable",
        summary=f'Enabled scheduled task "{task.name}"',
        target_type="scheduled_task",
        target_id=task.id,
        target_label=task.name,
    )
    return _task_to_dict(task)


@router.post("/{task_id}/disable", dependencies=[_manage])
async def disable_scheduled_task_api(
    request: Request,
    task_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    task = await _get_task_or_404(task_id, db, user)
    task.is_enabled = False
    task.next_run_at = None
    await db.commit()
    await log_event(
        db,
        request=request,
        action="scheduled_task.disable",
        summary=f'Disabled scheduled task "{task.name}"',
        target_type="scheduled_task",
        target_id=task.id,
        target_label=task.name,
    )
    return _task_to_dict(task)


@router.post("/{task_id}/run-now", dependencies=[_manage])
async def run_scheduled_task_now_api(
    request: Request,
    task_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    task = await _get_task_or_404(task_id, db, user)
    run_scheduled_task.delay(str(task.id))
    await log_event(
        db,
        request=request,
        action="scheduled_task.run_now",
        summary=f'Manually ran scheduled task "{task.name}" now',
        target_type="scheduled_task",
        target_id=task.id,
        target_label=task.name,
    )
    return {"ok": True}


@router.delete("/{task_id}", dependencies=[_manage])
async def delete_scheduled_task_api(
    request: Request,
    task_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    task = await _get_task_or_404(task_id, db, user)
    task_name = task.name
    await db.delete(task)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="scheduled_task.delete",
        summary=f'Deleted scheduled task "{task_name}"',
        target_type="scheduled_task",
        target_id=task_id,
        target_label=task_name,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)
