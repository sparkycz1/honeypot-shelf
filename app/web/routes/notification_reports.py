"""Regular reports: the part of Notifications where a user sets up a weekly
or monthly summary of their honeypots by e-mail (`app.services.reports`).

Open to every account whatever its access level, like the notification
rules: a report belongs to the one who made it and covers only what they
can see. The REST API twin is `api_v1_notification_reports.py`, which
validates through the same `parse_report_form`.
"""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import HTMLResponse, RedirectResponse
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.datastructures import FormData

from app.audit import log_event
from app.auth.dependencies import get_current_user
from app.auth.rate_limit import SENDS_LIMIT_MESSAGE, may_send_by_hand
from app.core.app_settings import get_or_create_app_settings
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.core.timezones import is_valid_timezone, timezone_names
from app.db.models.company import Company
from app.db.models.honeypot import Honeypot
from app.db.models.notification_report import (
    MAX_REPORT_RECIPIENTS,
    MAX_REPORTS_PER_USER,
    NotificationReport,
    ReportFrequency,
    ReportScope,
    ReportSection,
)
from app.db.models.user import User
from app.db.session import get_db
from app.schemas.user import looks_like_email
from app.services import reports
from app.tasks import jobs as tasks
from app.web.routes.notifications import (
    _authorize_scope,
    _parse_ids,
    _visible_companies,
    _visible_honeypots,
)
from app.web.routes.scheduling import _default_timezone
from app.web.templating import templates

router = APIRouter(prefix="/account/notifications/reports")

_LIST_URL = "/account/notifications"


async def get_own_report(
    db: AsyncSession, user: User, report_id: uuid.UUID
) -> NotificationReport:
    """A 404 for someone else's, like a notification rule."""
    report = await db.get(NotificationReport, report_id)
    if report is None or report.user_id != user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)
    return report


def _whole_number(raw: str, low: int, high: int) -> int | None:
    text = raw.strip()
    if not (text.isascii() and text.isdigit()) or len(text) > 3:
        return None
    return int(text) if low <= int(text) <= high else None


def _parse_when(form: FormData, errors: list[str]) -> dict[str, object]:
    def text(field: str, default: str) -> str:
        return str(form.get(field) or default).strip()

    frequency = text("frequency", "")
    if frequency not in set(ReportFrequency):
        errors.append("Choose how often the report comes.")
    weekday = _whole_number(text("weekday", "0"), 0, 6)
    if weekday is None:
        errors.append("Choose a day of the week.")
    day_of_month = _whole_number(text("day_of_month", "1"), 1, 31)
    if day_of_month is None:
        errors.append("The day of the month must be 1 to 31.")
    hour = _whole_number(text("hour", "7"), 0, 23)
    if hour is None:
        errors.append("The hour must be 0 to 23.")
    timezone = text("timezone", "UTC")
    if not is_valid_timezone(timezone):
        errors.append("Unknown time zone.")
    return {
        "frequency": frequency,
        "weekday": weekday,
        "day_of_month": day_of_month,
        "hour": hour,
        "timezone": timezone,
    }


def _parse_recipients(raw: str, errors: list[str]) -> list[str]:
    addresses = list(dict.fromkeys(raw.replace(",", " ").replace(";", " ").split()))
    if any(len(a) > 255 or not looks_like_email(a) for a in addresses):
        errors.append("That doesn't look like a valid email address.")
    if len(addresses) > MAX_REPORT_RECIPIENTS:
        errors.append(f"A report can go to {MAX_REPORT_RECIPIENTS} addresses at most.")
    return addresses


def parse_report_form(
    form: FormData, user: User
) -> tuple[dict[str, object], list[uuid.UUID], list[uuid.UUID], list[str]]:
    """(column values, company ids, honeypot ids, errors) — the ids still
    have to pass `_authorize_scope`."""
    errors: list[str] = []
    name = str(form.get("name") or "").strip()
    if not name:
        errors.append("Name is required.")
    elif len(name) > 255:
        errors.append("The name is too long.")

    scope = str(form.get("scope") or "").strip()
    company_ids, companies_valid = _parse_ids(form, "company_ids")
    honeypot_ids, honeypots_valid = _parse_ids(form, "honeypot_ids")
    if scope not in set(ReportScope):
        errors.append("Choose what the report covers.")
    if scope != ReportScope.COMPANY:
        company_ids = []
    elif not companies_valid:
        errors.append("Invalid company.")
    elif not company_ids:
        errors.append("Choose at least one company.")
    if scope != ReportScope.HONEYPOT:
        honeypot_ids = []
    elif not honeypots_valid:
        errors.append("Invalid honeypot.")
    elif not honeypot_ids:
        errors.append("Choose at least one honeypot.")

    when = _parse_when(form, errors)
    recipients = _parse_recipients(str(form.get("recipients") or ""), errors)
    if not recipients and not user.email:
        errors.append("Your account has no e-mail address, so enter where to send the report.")
    chosen = set(form.getlist("sections"))
    values: dict[str, object] = {
        "name": name,
        "scope": scope,
        **when,
        "recipients": recipients,
        "sections": [section.value for section in ReportSection if section.value in chosen],
        "is_enabled": form.get("is_enabled") == "on",
        "skip_if_quiet": form.get("skip_if_quiet") == "on",
    }
    return values, company_ids, honeypot_ids, errors


def apply_values(
    report: NotificationReport,
    values: dict[str, object],
    companies: list[Company],
    honeypots: list[Honeypot],
) -> None:
    for key, value in values.items():
        setattr(report, key, value)
    report.companies = companies
    report.honeypots = honeypots
    report.next_run_at = (
        reports.next_run(report, datetime.now(UTC)) if report.is_enabled else None
    )


async def too_many_reports(db: AsyncSession, user: User) -> str | None:
    count = (
        await db.execute(
            select(func.count())
            .select_from(NotificationReport)
            .where(NotificationReport.user_id == user.id)
        )
    ).scalar_one()
    if count >= MAX_REPORTS_PER_USER:
        return f"You can have {MAX_REPORTS_PER_USER} reports at most."
    return None


_ACTIONS = {
    "create": "user.notifications.report.create",
    "update": "user.notifications.report.update",
    "delete": "user.notifications.report.delete",
}


async def log_change(
    db: AsyncSession, request: Request, user: User, verb: str, report_id: uuid.UUID, name: str
) -> None:
    await log_event(
        db,
        request=request,
        action=_ACTIONS[verb],
        summary=f'"{user.username}" {verb}d the regular report "{name}"',
        target_type="notification_report",
        target_id=report_id,
        target_label=name,
    )


async def _fresh_user(db: AsyncSession, current_user: User) -> User:
    user = await db.get(User, current_user.id)
    assert user is not None
    return user


async def _render_form(
    request: Request,
    db: AsyncSession,
    user: User,
    *,
    report: NotificationReport | None,
    form: FormData | None = None,
    errors: list[str] | None = None,
) -> Response:
    """New and edit share one page. After an error it shows what was
    typed, not what is stored."""
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    if form is not None:
        shown: dict[str, object] = {
            **{key: str(value) for key, value in form.items()},
            "is_enabled": form.get("is_enabled") == "on",
            "skip_if_quiet": form.get("skip_if_quiet") == "on",
            "sections": form.getlist("sections"),
            "company_ids": form.getlist("company_ids"),
            "honeypot_ids": form.getlist("honeypot_ids"),
        }
    elif report is not None:
        shown = {
            "name": report.name,
            "scope": report.scope,
            "frequency": report.frequency,
            "weekday": str(report.weekday),
            "day_of_month": str(report.day_of_month),
            "hour": str(report.hour),
            "timezone": report.timezone,
            "recipients": ", ".join(report.recipients),
            "is_enabled": report.is_enabled,
            "skip_if_quiet": report.skip_if_quiet,
            "sections": report.sections,
            "company_ids": [str(c.id) for c in report.companies],
            "honeypot_ids": [str(h.id) for h in report.honeypots],
        }
    else:
        shown = {
            "scope": ReportScope.ALL.value,
            "frequency": ReportFrequency.MONTHLY.value,
            "weekday": "0",
            "day_of_month": "1",
            "hour": "7",
            "timezone": _default_timezone(),
            "is_enabled": True,
            "sections": [section.value for section in ReportSection],
            "company_ids": [],
            "honeypot_ids": [],
        }
    response = templates.TemplateResponse(
        request,
        "notifications/report_form.html",
        {
            "user": user,
            "report": report,
            "form": shown,
            "companies": await _visible_companies(db, user),
            "honeypots": await _visible_honeypots(db, user),
            "all_sections": [section.value for section in ReportSection],
            "timezones": timezone_names(),
            "csrf_token": csrf_token,
            "errors": errors or [],
        },
    )
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.get("/new")
async def new_report_form(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    return await _render_form(request, db, await _fresh_user(db, current_user), report=None)


@router.post("", dependencies=[Depends(verify_csrf)])
async def create_report(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    user = await _fresh_user(db, current_user)
    form = await request.form()
    values, company_ids, honeypot_ids, errors = parse_report_form(form, user)
    companies: list[Company] = []
    honeypots: list[Honeypot] = []
    if not errors and (full := await too_many_reports(db, user)):
        errors = [full]
    if not errors:
        companies, honeypots, errors = await _authorize_scope(db, user, company_ids, honeypot_ids)
    if errors:
        return await _render_form(request, db, user, report=None, form=form, errors=errors)
    report = NotificationReport(user_id=user.id)
    apply_values(report, values, companies, honeypots)
    db.add(report)
    await db.commit()
    await log_change(db, request, user, "create", report.id, report.name)
    return RedirectResponse(f"{_LIST_URL}?saved=1", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/{report_id}/edit")
async def edit_report_form(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    user = await _fresh_user(db, current_user)
    return await _render_form(request, db, user, report=await get_own_report(db, user, report_id))


@router.post("/{report_id}/edit", dependencies=[Depends(verify_csrf)])
async def update_report(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    user = await _fresh_user(db, current_user)
    report = await get_own_report(db, user, report_id)
    form = await request.form()
    values, company_ids, honeypot_ids, errors = parse_report_form(form, user)
    companies: list[Company] = []
    honeypots: list[Honeypot] = []
    if not errors:
        companies, honeypots, errors = await _authorize_scope(db, user, company_ids, honeypot_ids)
    if errors:
        return await _render_form(request, db, user, report=report, form=form, errors=errors)
    apply_values(report, values, companies, honeypots)
    await db.commit()
    await log_change(db, request, user, "update", report.id, report.name)
    return RedirectResponse(f"{_LIST_URL}?saved=1", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/{report_id}/delete", dependencies=[Depends(verify_csrf)])
async def delete_report(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    user = await _fresh_user(db, current_user)
    report = await get_own_report(db, user, report_id)
    name = report.name
    await db.delete(report)
    await db.commit()
    await log_change(db, request, user, "delete", report_id, name)
    return RedirectResponse(f"{_LIST_URL}?saved=1", status_code=status.HTTP_303_SEE_OTHER)


# Why a report can't be sent now; the page has a translated text for each
# (`notifications.reports.error.<code>`).
SEND_ERRORS = {
    "smtp": "E-mail is not set up on this instance.",
    "address": "Your account has no e-mail address, so enter where to send the report.",
    "empty": "The report covers no honeypot you can see.",
    "limit": SENDS_LIMIT_MESSAGE,
}


async def queue_now(
    request: Request, db: AsyncSession, user: User, report: NotificationReport
) -> str | None:
    """Send the report right away, whatever its schedule. The `SEND_ERRORS`
    code of what stops it, or None once it is queued."""
    app_settings = await get_or_create_app_settings(db)
    if not app_settings.smtp_enabled:
        return "smtp"
    if not reports.recipients_of(report, user):
        return "address"
    if not await reports.covered_honeypots(db, user, report):
        return "empty"
    if not await may_send_by_hand(request.app.state.redis, user.id):
        return "limit"
    tasks.send_report.delay(str(report.id), datetime.now(UTC).isoformat(), manual=True)
    return None


@router.post("/{report_id}/send", dependencies=[Depends(verify_csrf)])
async def send_report_now(
    request: Request,
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    user = await _fresh_user(db, current_user)
    report = await get_own_report(db, user, report_id)
    error = await queue_now(request, db, user, report)
    query = f"report_error={error}" if error else "report_sent=1"
    return RedirectResponse(f"{_LIST_URL}?{query}", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/{report_id}/preview")
async def preview_report(
    report_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """The e-mail as it would go out now, as a page of its own."""
    user = await _fresh_user(db, current_user)
    report = await get_own_report(db, user, report_id)
    data = await reports.build(db, user, report, datetime.now(UTC))
    _subject, _text, html = reports.render(data, reports.owner_locale(user))
    return HTMLResponse(html, headers={"Content-Security-Policy": reports.preview_csp()})
