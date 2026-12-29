"""REST API for the token owner's own regular reports — mirrors
`app/web/routes/notification_reports.py`, and validates through the same
form parser, so the two agree on what a valid report is.

A company-limited token sees only the reports that name companies or
honeypots inside its companies. One that covers "everything I can see"
reaches past them, so such a token neither sees nor creates one.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import FormData, UploadFile

from app.auth.dependencies import get_api_token_user
from app.auth.scope import can_see_honeypot
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.notification_report import (
    NotificationReport,
    ReportFrequency,
    ReportScope,
    ReportSection,
)
from app.db.models.user import User
from app.db.session import get_db
from app.services import reports
from app.web.routes.notification_reports import (
    SEND_ERRORS,
    apply_values,
    get_own_report,
    log_change,
    parse_report_form,
    queue_now,
    too_many_reports,
)
from app.web.routes.notifications import _authorize_scope, _own_reports

router = APIRouter(prefix="/api/v1/notifications/reports")


class ReportSave(BaseModel):
    """`scope` picks what counts: nothing more for `all`, `company_ids` for
    `company`, `honeypot_ids` for `honeypot`. `weekday` (0 = Monday) is for
    a weekly report, `day_of_month` for a monthly one. No `recipients`
    means the owner's own e-mail address."""

    name: str = Field(min_length=1, max_length=255)
    is_enabled: bool = True
    scope: ReportScope = ReportScope.ALL
    company_ids: list[uuid.UUID] = Field(default_factory=list)
    honeypot_ids: list[uuid.UUID] = Field(default_factory=list)
    frequency: ReportFrequency = ReportFrequency.MONTHLY
    weekday: int = 0
    day_of_month: int = 1
    hour: int = 7
    timezone: str = "UTC"
    recipients: list[str] = Field(default_factory=list)
    sections: list[ReportSection] = Field(default_factory=lambda: list(ReportSection))
    skip_if_quiet: bool = False


def _as_form(payload: ReportSave) -> FormData:
    items: list[tuple[str, str | UploadFile]] = [
        (field, str(getattr(payload, field)))
        for field in ("name", "scope", "frequency", "weekday", "day_of_month", "hour", "timezone")
    ]
    items.append(("recipients", " ".join(payload.recipients)))
    items += [(f, "on") for f in ("is_enabled", "skip_if_quiet") if getattr(payload, f)]
    items += [("sections", section.value) for section in payload.sections]
    items += [("company_ids", str(i)) for i in payload.company_ids]
    items += [("honeypot_ids", str(i)) for i in payload.honeypot_ids]
    return FormData(items)


def _within_token_scope(user: User, report: NotificationReport) -> bool:
    if user.token_company_scope is None:
        return True
    companies = user.company_ids()
    return (
        report.scope != ReportScope.ALL
        and all(c.id in companies for c in report.companies)
        and all(can_see_honeypot(user, h) for h in report.honeypots)
    )


async def _get_report(db: AsyncSession, user: User, report_id: uuid.UUID) -> NotificationReport:
    report = await get_own_report(db, user, report_id)
    if not _within_token_scope(user, report):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return report


def _report_to_dict(report: NotificationReport) -> dict[str, object]:
    return {
        "id": str(report.id),
        "name": report.name,
        "is_enabled": report.is_enabled,
        "scope": report.scope,
        "company_ids": [str(c.id) for c in report.companies],
        "honeypot_ids": [str(h.id) for h in report.honeypots],
        "frequency": report.frequency,
        "weekday": report.weekday,
        "day_of_month": report.day_of_month,
        "hour": report.hour,
        "timezone": report.timezone,
        "recipients": report.recipients,
        "sections": report.sections,
        "skip_if_quiet": report.skip_if_quiet,
        "next_run_at": report.next_run_at.isoformat() if report.next_run_at else None,
        "last_sent_at": report.last_sent_at.isoformat() if report.last_sent_at else None,
    }


async def _validated(
    db: AsyncSession, user: User, payload: ReportSave
) -> tuple[dict[str, object], list[Company], list[Honeypot]]:
    values, company_ids, honeypot_ids, errors = parse_report_form(_as_form(payload), user)
    if user.token_company_scope is not None and payload.scope == ReportScope.ALL:
        errors.append("A company-limited token can't set up a report about everything.")
    if errors:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, detail=errors)
    companies, honeypots, errors = await _authorize_scope(db, user, company_ids, honeypot_ids)
    if errors:
        raise HTTPException(status.HTTP_404_NOT_FOUND, detail=errors)
    return values, companies, honeypots


@router.get("")
async def list_reports_api(
    db: AsyncSession = Depends(get_db), user: User = Depends(get_api_token_user)
) -> list[dict[str, object]]:
    return [
        _report_to_dict(report)
        for report in await _own_reports(db, user.id)
        if _within_token_scope(user, report)
    ]


@router.post("", status_code=status.HTTP_201_CREATED)
async def create_report_api(
    request: Request,
    payload: ReportSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    values, companies, honeypots = await _validated(db, user, payload)
    if full := await too_many_reports(db, user):
        raise HTTPException(status.HTTP_409_CONFLICT, detail=full)
    report = NotificationReport(user_id=user.id)
    apply_values(report, values, companies, honeypots)
    db.add(report)
    await db.commit()
    await log_change(db, request, user, "create", report.id, report.name)
    return _report_to_dict(report)


@router.get("/{report_id}")
async def get_report_api(
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    return _report_to_dict(await _get_report(db, user, report_id))


@router.put("/{report_id}")
async def update_report_api(
    request: Request,
    report_id: uuid.UUID,
    payload: ReportSave,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Replaces the whole report: a field left out takes its default."""
    report = await _get_report(db, user, report_id)
    values, companies, honeypots = await _validated(db, user, payload)
    apply_values(report, values, companies, honeypots)
    await db.commit()
    await log_change(db, request, user, "update", report.id, report.name)
    return _report_to_dict(report)


@router.delete("/{report_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_report_api(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> Response:
    report = await _get_report(db, user, report_id)
    name = report.name
    await db.delete(report)
    await db.commit()
    await log_change(db, request, user, "delete", report_id, name)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{report_id}/data")
async def report_data_api(
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, Any]:
    """The figures of the report as it would go out now, as JSON."""
    report = await _get_report(db, user, report_id)
    return reports.as_dict(await reports.build(db, user, report, datetime.now(UTC)))


@router.post("/{report_id}/send", status_code=status.HTTP_202_ACCEPTED)
async def send_report_api(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_api_token_user),
) -> dict[str, object]:
    """Send it right away; the outcome is in `GET /notifications/history`."""
    report = await _get_report(db, user, report_id)
    if error := await queue_now(request, db, user, report):
        code = (
            status.HTTP_429_TOO_MANY_REQUESTS if error == "limit" else status.HTTP_409_CONFLICT
        )
        raise HTTPException(code, detail=SEND_ERRORS[error])
    return {"queued": True}
