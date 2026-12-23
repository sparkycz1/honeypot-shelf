"""Settings — the app's SSH identity, Checks & retention (background-check
timeouts/intervals plus every retention policy, all database-backed), the
audit log hash-chain verification, and the LDAP/OIDC/syslog-forwarding
configuration (see `app/db/models/app_settings.py` for why these are
Settings-page config rather than environment variables). Superadmin-only.
"""

from __future__ import annotations

import asyncio
import contextlib
import shutil

from celery.exceptions import TimeoutError as CeleryTimeoutError
from fastapi import (
    APIRouter,
    Depends,
    File,
    Form,
    HTTPException,
    Request,
    Response,
    UploadFile,
    status,
)
from fastapi.responses import FileResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from starlette.background import BackgroundTask

from app.audit import client_ip, log_event, verify_chain
from app.auth import session_policy
from app.auth.dependencies import require_superadmin
from app.auth.reauth import ensure_recent_for_policy, recent_auth_or_back_to, require_recent_auth
from app.auth.second_factor import users_without_second_factor
from app.auth.session_policy import SecondFactorRule
from app.auth.sessions import clear_session_cookie, revoke_idle_sessions
from app.core.app_settings import get_or_create_app_settings
from app.core.config import get_settings
from app.core.csrf import get_or_create_csrf_token, set_csrf_cookie, verify_csrf
from app.core.security import decrypt_secret, encrypt_secret
from app.core.version import APP_VERSION
from app.db import timescale
from app.db.models.app_settings import (
    DEFAULT_LDAP_USER_SEARCH_FILTER,
    DEFAULT_OIDC_SCOPES,
    DEFAULT_OIDC_USERNAME_CLAIM,
    DEFAULT_SMTP_PORT,
    AppSettings,
    SmtpEncryption,
    VpnProvider,
)
from app.db.models.audit_log import AuditOutcome
from app.db.models.geoip_database import ASN_ID as GEOIP_ASN_ID
from app.db.models.geoip_database import SINGLETON_ID as GEOIP_SINGLETON_ID
from app.db.models.geoip_database import GeoipDatabase
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.session import get_db
from app.services import (
    app_update,
    auto_backup,
    full_backup,
    geoip,
    mac_vendors,
    netbird,
    wireguard,
)
from app.services.syslog_transport import DEFAULT_SYSLOG_PORT, SyslogProtocol
from app.ssh.identity import (
    activate_pending_identity,
    discard_pending_identity,
    generate_pending_identity,
    get_or_create_identity,
)
from app.tasks.jobs import push_pending_ssh_key, refresh_geoip_database, run_due_app_backup
from app.web.templating import t, templates

router = APIRouter(prefix="/settings", dependencies=[Depends(require_superadmin)])

# Settings has several sections on one long page — a `tab` query string
# param (see wiki/Architecture.md's "Server-rendered + htmx" section for
# why: there's only ever one GET route here, not one per tab, since every
# POST handler below redirects back to /settings regardless of which tab
# it belongs to).
_TAB_KEYS = (
    "general",
    "checks",
    "security",
    "integrations",
    "vpn",
    "geoip",
    "backup",
    "update",
)
_VALID_TABS = set(_TAB_KEYS)
_DEFAULT_TAB = "general"


def _tabs(request: Request) -> list[tuple[str, str, str]]:
    return [
        (key, t(request, f"settings.tabs.{key}"), f"/settings?tab={key}") for key in _TAB_KEYS
    ]


def _normalize_tab(tab: str) -> str:
    """An unrecognized/missing `tab` value (a stale bookmark, a typo'd URL)
    falls back to the first tab rather than 404ing or rendering no tab's
    content at all."""
    return tab if tab in _VALID_TABS else _DEFAULT_TAB


async def _render_settings(
    request: Request,
    db: AsyncSession,
    errors: list[str],
    *,
    tab: str = _DEFAULT_TAB,
    **extra: object,
) -> Response:
    identity = await get_or_create_identity(db)
    app_settings = await get_or_create_app_settings(db)
    csrf_token, new_cookie = get_or_create_csrf_token(request)
    context: dict[str, object] = {
        "identity": identity,
        "settings": get_settings(),
        "app_settings": app_settings,
        "timescaledb": await timescale.describe(db),
        "csrf_token": csrf_token,
        "errors": errors,
        "syslog_protocols": list(SyslogProtocol),
        "smtp_encryptions": list(SmtpEncryption),
        "tabs": _tabs(request),
        "active_tab": tab,
        "sign_in_limits": SIGN_IN_POLICY_LIMITS,
        "min_passphrase": full_backup.MIN_PASSPHRASE_LENGTH,
        "client_ip": client_ip(request),
        **extra,
    }
    # Only fetched for the tab that actually shows it — this is a
    # subprocess round trip (app.services.netbird), not worth paying on
    # every other tab's page load/redirect.
    if tab == "vpn" and "netbird_status" not in context:
        # Concurrently, not sequentially — each is an independent
        # subprocess/socket round trip (app.services.netbird/wireguard),
        # so there's no reason to pay the sum of their two timeouts should
        # either one ever hang instead of failing fast.
        context["netbird_status"], context["wireguard_status"] = await asyncio.gather(
            netbird.status(), wireguard.status()
        )
        context["netbird_log"] = netbird.tail_log()
        context["wireguard_log"] = wireguard.tail_log()
    if tab == "security":
        context["second_factor_rules"] = list(SecondFactorRule)
        context["users_without_second_factor"] = await users_without_second_factor(db)
    if tab == "backup":
        context["stored_backups"] = auto_backup.list_backups()
        context["auto_backup_limits"] = auto_backup
        context["notice"] = request.query_params.get("notice", "")
    if tab == "integrations":
        context["mac_vendor_count"] = await mac_vendors.vendor_count(db)
    if tab == "update":
        # Settings -> Update: what the host watcher last reported.
        context["app_update"] = app_update.read_status()
    if tab == "geoip" and "geoip_status" not in context:
        context["geoip_status"] = await db.get(GeoipDatabase, GEOIP_SINGLETON_ID)
        context["asn_status"] = await db.get(GeoipDatabase, GEOIP_ASN_ID)
    response = templates.TemplateResponse(request, "settings/index.html", context)
    if new_cookie:
        set_csrf_cookie(response, new_cookie)
    return response


@router.get("")
async def show_settings(
    request: Request, db: AsyncSession = Depends(get_db), tab: str = _DEFAULT_TAB
) -> Response:
    return await _render_settings(request, db, [], tab=_normalize_tab(tab))


# Ten years: far beyond any sensible setting, small enough to rule out a typo.
MAX_EVENT_RETENTION_DAYS = 3650


def _parse_retention_days(raw: str) -> tuple[int | None, str | None]:
    """Shared by every `update_*_retention` handler below — all four fields
    mean the same thing (empty = keep forever, otherwise a non-negative
    whole number of days). Returns `(days, error_message)`; exactly one is
    `None`."""
    stripped = raw.strip()
    if stripped == "":
        return None, None
    try:
        value = int(stripped)
        if value < 0:
            raise ValueError("must not be negative")
    except ValueError:
        return None, f'"{stripped}" isn\'t a whole number of days (0 or more).'
    return value, None


def _parse_bounded_int(
    raw: str, *, label: str, minimum: int, maximum: int
) -> tuple[int | None, str | None]:
    """Shared by `update_checks_settings` below — every field there is a
    whole number of seconds (or a concurrency count) with a sane range,
    unlike the retention fields above (which allow an empty "forever").
    Returns `(value, error_message)`; exactly one is `None`. Ported from an
    identical debcontrol change."""
    stripped = raw.strip()
    try:
        value = int(stripped)
    except ValueError:
        return None, f'"{stripped}" isn\'t a whole number for {label}.'
    if not (minimum <= value <= maximum):
        return None, f"{label} must be between {minimum} and {maximum}."
    return value, None


@router.post("/checks", dependencies=[Depends(verify_csrf)])
async def update_checks_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    ssh_connect_timeout: str = Form(""),
    update_timeout_seconds: str = Form(""),
    facts_refresh_interval_seconds: str = Form(""),
    reachability_check_interval_seconds: str = Form(""),
    reachability_check_concurrency: str = Form(""),
    monitoring_interval_seconds: str = Form(""),
    opencanary_log_poll_interval_seconds: str = Form(""),
) -> Response:
    """The SSH connect/update-run timeouts, every background-check
    interval, and the reachability sweep's concurrency cap — moved here
    from environment variables (see `app/db/models/app_settings.py`'s new
    fields and `app.core.config`'s module docstring). Ported from an
    identical debcontrol change.

    The two timeouts and the concurrency cap are read fresh from the
    database by every task/route that uses them (see `app/tasks/jobs.py`
    and the various `app_settings = await get_or_create_app_settings(db)`
    call sites in `app/web/routes/`), so a change here takes effect on the
    very next check — no restart needed. The four intervals are only read
    by Celery Beat at its own process start
    (`app.tasks.celery_app._bootstrap_interval_settings`), so a change to
    one of those needs a restart of the `worker`/`beat` services, same as
    when they were `.env` values — see `settings.checks.hint` in the
    template.

    Bounds below exist for two reasons: a sane range for the setting
    itself, and — for the two timeouts specifically — staying safely under
    Celery's own hard per-task time limit (`app.tasks.jobs.
    _SSH_TASK_TIME_LIMIT_SECONDS`/`_UPDATE_TASK_TIME_LIMIT_SECONDS`), which
    is a fixed constant sized to comfortably exceed these maximums and is
    not itself configurable (a Celery task decorator argument can't read
    the database — see that module's own comment).
    """
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    def _field(raw: str, *, label: str, minimum: int, maximum: int) -> int | None:
        value, error = _parse_bounded_int(raw, label=label, minimum=minimum, maximum=maximum)
        if error:
            errors.append(error)
        return value

    ssh_timeout = _field(ssh_connect_timeout, label="SSH connect timeout", minimum=1, maximum=300)
    update_timeout = _field(
        update_timeout_seconds, label="Update run timeout", minimum=60, maximum=14400
    )
    facts_interval = _field(
        facts_refresh_interval_seconds, label="Facts refresh interval", minimum=60, maximum=604800
    )
    reachability_interval = _field(
        reachability_check_interval_seconds,
        label="Reachability check interval",
        minimum=5,
        maximum=86400,
    )
    concurrency = _field(
        reachability_check_concurrency,
        label="Reachability sweep concurrency",
        minimum=1,
        maximum=1000,
    )
    monitoring_interval = _field(
        monitoring_interval_seconds, label="Monitoring sample interval", minimum=10, maximum=86400
    )
    opencanary_poll_interval = _field(
        opencanary_log_poll_interval_seconds,
        label="OpenCanary log poll interval",
        minimum=10,
        maximum=86400,
    )

    if errors:
        return await _render_settings(request, db, errors, tab="checks")

    assert ssh_timeout is not None
    assert update_timeout is not None
    assert facts_interval is not None
    assert reachability_interval is not None
    assert concurrency is not None
    assert monitoring_interval is not None
    assert opencanary_poll_interval is not None

    app_settings.ssh_connect_timeout = ssh_timeout
    app_settings.update_timeout_seconds = update_timeout
    app_settings.facts_refresh_interval_seconds = facts_interval
    app_settings.reachability_check_interval_seconds = reachability_interval
    app_settings.reachability_check_concurrency = concurrency
    app_settings.monitoring_interval_seconds = monitoring_interval
    app_settings.opencanary_log_poll_interval_seconds = opencanary_poll_interval
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.checks.update",
        summary="Updated background-check settings",
        details={
            "ssh_connect_timeout": ssh_timeout,
            "update_timeout_seconds": update_timeout,
            "facts_refresh_interval_seconds": facts_interval,
            "reachability_check_interval_seconds": reachability_interval,
            "reachability_check_concurrency": concurrency,
            "monitoring_interval_seconds": monitoring_interval,
            "opencanary_log_poll_interval_seconds": opencanary_poll_interval,
        },
    )
    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


# Settings -> Security's sign-in policy (app.auth.session_policy): the
# allowed range of each number, used by the form's min/max and the handler.
SIGN_IN_POLICY_LIMITS: dict[str, tuple[int, int]] = {
    "session_idle_timeout_minutes": (5, 43200),
    "session_absolute_max_hours": (1, 8760),
    "login_max_failed_attempts": (1, 100),
    "login_lockout_minutes": (1, 1440),
    "reauth_minutes": (1, 1440),
}


@router.post(
    "/sign-in-policy",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=security")],
)
async def update_sign_in_policy(
    request: Request,
    db: AsyncSession = Depends(get_db),
    session_idle_timeout_minutes: str = Form(""),
    session_absolute_max_hours: str = Form(""),
    login_max_failed_attempts: str = Form(""),
    login_lockout_minutes: str = Form(""),
    login_allowed_networks: str = Form(""),
    session_idle_timeout_enabled: bool = Form(False),
    second_factor_required: SecondFactorRule = Form(SecondFactorRule.OFF),
    reauth_enabled: bool = Form(False),
    reauth_minutes: str = Form(""),
) -> Response:
    """Settings -> Security's sign-in policy (`app.auth.session_policy`).

    The network allowlist is refused when it would exclude the address
    saving it — the one mistake here that would lock the operator out of
    the instance with no way back in short of editing the database."""
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []
    values: dict[str, int] = {}
    for name, raw, label_key in (
        ("session_idle_timeout_minutes", session_idle_timeout_minutes,
         "settings.security.idle_timeout"),
        ("session_absolute_max_hours", session_absolute_max_hours,
         "settings.security.absolute_max"),
        ("login_max_failed_attempts", login_max_failed_attempts,
         "settings.security.max_failed_attempts"),
        ("login_lockout_minutes", login_lockout_minutes, "settings.security.lockout_minutes"),
        ("reauth_minutes", reauth_minutes, "settings.security.reauth_minutes"),
    ):
        minimum, maximum = SIGN_IN_POLICY_LIMITS[name]
        value, error = _parse_bounded_int(
            raw, label=t(request, label_key), minimum=minimum, maximum=maximum
        )
        if error:
            errors.append(error)
        elif value is not None:
            values[name] = value

    networks, invalid = session_policy.parse_networks(login_allowed_networks)
    if invalid:
        errors.append(
            t(request, "settings.security.invalid_networks", entries=", ".join(invalid[:5]))
        )
    elif networks and not session_policy.ip_allowed(client_ip(request), networks):
        errors.append(
            t(request, "settings.security.networks_exclude_you", ip=client_ip(request) or "?")
        )
    if errors:
        return await _render_settings(request, db, errors, tab="security")

    if reauth_enabled and not app_settings.reauth_enabled:
        # Whoever switches it on proves first that they can pass it, so an
        # account whose provider can't confirm anything isn't locked out.
        ensure_recent_for_policy(
            request, minutes=values["reauth_minutes"], back="/settings?tab=security"
        )
    await revoke_idle_sessions(db)
    for name, value in values.items():
        setattr(app_settings, name, value)
    switches = {
        "session_idle_timeout_enabled": session_idle_timeout_enabled,
        "second_factor_required": second_factor_required.value,
        "reauth_enabled": reauth_enabled,
    }
    for name, switch in switches.items():
        setattr(app_settings, name, switch)
    app_settings.login_allowed_networks = "\n".join(str(n) for n in networks) or None
    await db.commit()
    session_policy.invalidate()

    await log_event(
        db,
        request=request,
        action="settings.sign_in_policy.update",
        summary="Updated the sign-in policy",
        details={**values, **switches, "login_allowed_networks": [str(n) for n in networks]},
    )
    return RedirectResponse(url="/settings?tab=security", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/audit-retention", dependencies=[Depends(verify_csrf)])
async def update_audit_retention(
    request: Request,
    db: AsyncSession = Depends(get_db),
    retention_days: str = Form(""),
) -> Response:
    app_settings = await get_or_create_app_settings(db)
    new_value, error = _parse_retention_days(retention_days)
    if error:
        return await _render_settings(request, db, [error], tab="checks")

    app_settings.audit_log_retention_days = new_value
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.audit_retention.update",
        summary=(
            f"Set audit log retention to {new_value} day(s)"
            if new_value is not None
            else "Set audit log retention to keep forever"
        ),
    )

    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/terminal-recording", dependencies=[Depends(verify_csrf)])
async def update_terminal_recording(
    request: Request,
    db: AsyncSession = Depends(get_db),
    enabled: str = Form(""),
    retention_days: str = Form(""),
) -> Response:
    """Settings -> Security: whether browser terminal sessions are recorded
    and for how long the recordings are kept (empty = forever). See
    `app.db.models.terminal_recording`."""
    app_settings = await get_or_create_app_settings(db)
    new_retention, error = _parse_retention_days(retention_days)
    if error:
        return await _render_settings(request, db, [error], tab="security")
    was_enabled = app_settings.terminal_recording_enabled
    app_settings.terminal_recording_enabled = bool(enabled)
    app_settings.terminal_recording_retention_days = new_retention
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.terminal_recording.update",
        summary=(
            "Terminal session recording "
            + ("on" if app_settings.terminal_recording_enabled else "off")
            + (
                f", recordings kept {new_retention} day(s)"
                if new_retention is not None
                else ", recordings kept forever"
            )
        ),
        details={
            "enabled": app_settings.terminal_recording_enabled,
            "was_enabled": was_enabled,
            "retention_days": new_retention,
        },
    )
    return RedirectResponse(url="/settings?tab=security", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/dashboard-trends-retention", dependencies=[Depends(verify_csrf)])
async def update_dashboard_trends_retention(
    request: Request,
    db: AsyncSession = Depends(get_db),
    retention_days: str = Form(""),
) -> Response:
    """Same shape as `update_audit_retention` above, for the daily
    per-company snapshots behind the Dashboard's trend chart — see
    `app.db.models.company_snapshot.CompanySnapshot` and
    `app.tasks.jobs.purge_old_company_snapshots`."""
    app_settings = await get_or_create_app_settings(db)
    new_value, error = _parse_retention_days(retention_days)
    if error:
        return await _render_settings(request, db, [error], tab="checks")

    app_settings.dashboard_trends_retention_days = new_value
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.dashboard_trends_retention.update",
        summary=(
            f"Set dashboard trends retention to {new_value} day(s)"
            if new_value is not None
            else "Set dashboard trends retention to keep forever"
        ),
    )

    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/update-run-retention", dependencies=[Depends(verify_csrf)])
async def update_honeypot_update_run_retention(
    request: Request,
    db: AsyncSession = Depends(get_db),
    retention_days: str = Form(""),
) -> Response:
    """Same shape as the other retention handlers, for the stored
    `HoneypotUpdateRun` rows (apt/flatpak/snap output per run) — see
    `app.tasks.jobs.purge_old_honeypot_update_runs`."""
    app_settings = await get_or_create_app_settings(db)
    new_value, error = _parse_retention_days(retention_days)
    if error:
        return await _render_settings(request, db, [error], tab="checks")

    app_settings.honeypot_update_run_retention_days = new_value
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.honeypot_update_run_retention.update",
        summary=(
            f"Set update run history retention to {new_value} day(s)"
            if new_value is not None
            else "Set update run history retention to keep forever"
        ),
    )

    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/monitoring-retention", dependencies=[Depends(verify_csrf)])
async def update_monitoring_retention(
    request: Request,
    db: AsyncSession = Depends(get_db),
    retention_days: str = Form(""),
) -> Response:
    """Same shape as the other retention handlers, for
    `HoneypotMonitoringSample`/`HoneypotReachabilitySample` rows — see
    `app.tasks.jobs.purge_old_monitoring_samples`. This is the
    *instance-wide* default; a honeypot can override it (see `Honeypot.
    monitoring_history_retention_days` on that honeypot's own Settings tab)."""
    app_settings = await get_or_create_app_settings(db)
    new_value, error = _parse_retention_days(retention_days)
    if error:
        return await _render_settings(request, db, [error], tab="checks")

    app_settings.monitoring_history_retention_days = new_value
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.monitoring_retention.update",
        summary=(
            f"Set monitoring history retention to {new_value} day(s)"
            if new_value is not None
            else "Set monitoring history retention to keep forever"
        ),
    )

    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/event-retention", dependencies=[Depends(verify_csrf)])
async def update_event_retention(
    request: Request,
    db: AsyncSession = Depends(get_db),
    retention_days: str = Form(""),
) -> Response:
    """How long OpenCanary events are kept — see
    `app.tasks.jobs.purge_old_events`. Unlike the other retention fields
    there is no "forever": empty goes back to `EVENT_RETENTION_DAYS` from
    `.env`, and a number must be at least one day."""
    app_settings = await get_or_create_app_settings(db)
    new_value, error = _parse_retention_days(retention_days)
    if error is None and new_value is not None and not 1 <= new_value <= MAX_EVENT_RETENTION_DAYS:
        error = f"Event retention must be 1 to {MAX_EVENT_RETENTION_DAYS} days."
    if error:
        return await _render_settings(request, db, [error], tab="checks")

    app_settings.event_retention_days = new_value
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.event_retention.update",
        summary=(
            f"Set event retention to {new_value} day(s)"
            if new_value is not None
            else "Set event retention back to the EVENT_RETENTION_DAYS default"
        ),
    )

    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/notification-log-retention", dependencies=[Depends(verify_csrf)])
async def update_notification_log_retention(
    request: Request,
    db: AsyncSession = Depends(get_db),
    retention_days: str = Form(""),
) -> Response:
    """Same shape as the other retention handlers, for `NotificationLog`
    rows (every Notifications send attempt, real or test) — see
    `app.tasks.jobs.purge_old_notification_logs`."""
    app_settings = await get_or_create_app_settings(db)
    new_value, error = _parse_retention_days(retention_days)
    if error:
        return await _render_settings(request, db, [error], tab="checks")

    app_settings.notification_log_retention_days = new_value
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.notification_log_retention.update",
        summary=(
            f"Set notification history retention to {new_value} day(s)"
            if new_value is not None
            else "Set notification history retention to keep forever"
        ),
    )

    return RedirectResponse(url="/settings?tab=checks", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/audit-verify", dependencies=[Depends(verify_csrf)])
async def verify_audit_chain(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    """Recompute the audit log's hash chain on demand — see
    `app.audit.verify_chain`. Result isn't stored anywhere; it's only ever
    the answer to "is the trail intact right now."""
    result = await verify_chain(db)
    await log_event(
        db,
        request=request,
        action="audit_log.verify",
        summary=f"Verified audit log hash chain: {result.message}",
        outcome=AuditOutcome.SUCCESS if result.ok else AuditOutcome.FAILURE,
        details={"checked": result.checked, "broken_at_sequence": result.broken_at_sequence},
    )
    return await _render_settings(request, db, [], tab="security", verify_result=result)


@router.post(
    "/ssh-key/generate",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=general")],
)
async def generate_ssh_key(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    identity = await generate_pending_identity(db)
    await log_event(
        db,
        request=request,
        action="settings.ssh_key.generate",
        summary=f"Generated a replacement SSH key ({identity.pending_fingerprint})",
    )
    return RedirectResponse(url="/settings?tab=general", status_code=status.HTTP_303_SEE_OTHER)


@router.post(
    "/ssh-key/activate",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=general")],
)
async def activate_ssh_key(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    try:
        identity = await activate_pending_identity(db)
    except ValueError:
        return await _render_settings(
            request, db, ["No pending SSH key to activate."], tab="general"
        )
    await log_event(
        db,
        request=request,
        action="settings.ssh_key.activate",
        summary=f"Activated new SSH key ({identity.fingerprint})",
    )
    return RedirectResponse(url="/settings?tab=general", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/ssh-key/discard", dependencies=[Depends(verify_csrf)])
async def discard_ssh_key(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    await discard_pending_identity(db)
    await log_event(
        db,
        request=request,
        action="settings.ssh_key.discard",
        summary="Discarded the pending (not-yet-activated) SSH key",
    )
    return RedirectResponse(url="/settings?tab=general", status_code=status.HTTP_303_SEE_OTHER)


# How long the web request waits for one honeypot's push to finish. Every
# honeypot is dispatched first and awaited concurrently (asyncio.gather) —
# a large fleet fans out in parallel instead of one slow/unreachable
# honeypot stacking its timeout onto every honeypot after it.
_PUSH_WAIT_SECONDS = 60


@router.post(
    "/ssh-key/push",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=general")],
)
async def push_ssh_key(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    """Assisted alternative to copying the pending public key onto every
    honeypot by hand: run the append-to-authorized_keys command over SSH,
    using each honeypot's *currently active* credential, on every
    `AuthMethod.SSH_KEY` honeypot with a pinned host key — across every
    company, since the shared SSH identity is fleet-wide, not
    per-company. A `PASSWORD`-auth honeypot never uses the app's shared
    identity, so it's not a candidate and isn't counted as skipped or
    failed — it's simply not in scope.

    This never touches the active key or activates anything — it only adds
    the new public key line alongside the current one, exactly like the
    manual instructions above it on this page. "Activate new key" is still
    a separate, deliberate click.
    """
    identity = await get_or_create_identity(db)
    if identity.pending_public_key is None:
        return await _render_settings(request, db, ["No pending SSH key to push."], tab="general")

    result = await db.execute(
        select(Honeypot).where(
            Honeypot.auth_method == AuthMethod.SSH_KEY,
            Honeypot.host_key_fingerprint.is_not(None),
        )
    )
    honeypots = list(result.scalars().all())
    if not honeypots:
        return await _render_settings(
            request,
            db,
            ["No honeypots use the app's shared SSH key with a pinned host key yet."],
            tab="general",
        )

    dispatched = [(h, push_pending_ssh_key.delay(str(h.id))) for h in honeypots]

    async def _await_one(honeypot: Honeypot, async_result: object) -> tuple[str, str | None]:
        try:
            outcome = await asyncio.to_thread(async_result.get, timeout=_PUSH_WAIT_SECONDS)  # type: ignore[attr-defined]
        except CeleryTimeoutError:
            return honeypot.name, "Timed out."
        except Exception as exc:
            return honeypot.name, str(exc)
        if isinstance(outcome, dict) and outcome.get("ok"):
            return honeypot.name, None
        reason = str(outcome.get("error")) if isinstance(outcome, dict) else "Unknown error."
        return honeypot.name, reason

    outcomes = await asyncio.gather(
        *(_await_one(honeypot, async_result) for honeypot, async_result in dispatched)
    )
    failed = [(name, reason) for name, reason in outcomes if reason is not None]
    succeeded_count = len(outcomes) - len(failed)

    await log_event(
        db,
        request=request,
        action="settings.ssh_key.push",
        summary=f"Pushed pending SSH key to {succeeded_count}/{len(outcomes)} honeypot(s)",
        outcome=AuditOutcome.FAILURE if failed else AuditOutcome.SUCCESS,
        details={
            "fingerprint": identity.pending_fingerprint,
            "succeeded": [name for name, reason in outcomes if reason is None],
            "failed": dict(failed),
        },
    )

    errors = [f"{name}: {reason}" for name, reason in failed]
    return await _render_settings(
        request,
        db,
        errors,
        tab="general",
        push_result={"succeeded": succeeded_count, "total": len(outcomes)},
    )


@router.post(
    "/ldap",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=integrations")],
)
async def update_ldap_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    ldap_enabled: str = Form(""),
    ldap_server_uri: str = Form(""),
    ldap_use_starttls: str = Form(""),
    ldap_tls_verify: str = Form(""),
    ldap_bind_dn: str = Form(""),
    # Blank = keep the existing bind password unchanged — same convention as
    # Honeypot.secret_encrypted (app/schemas/honeypot.py).
    ldap_bind_password: str = Form(""),
    ldap_user_search_base: str = Form(""),
    ldap_user_search_filter: str = Form(""),
    ldap_connect_timeout_seconds: str = Form("5"),
) -> Response:
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    server_uri = ldap_server_uri.strip()
    if server_uri and not server_uri.startswith(("ldap://", "ldaps://")):
        errors.append('Server URI must start with "ldap://" or "ldaps://".')

    try:
        timeout = int(ldap_connect_timeout_seconds.strip() or "5")
        if timeout <= 0:
            raise ValueError
    except ValueError:
        errors.append("Connect timeout must be a positive whole number of seconds.")
        timeout = app_settings.ldap_connect_timeout_seconds

    search_filter = ldap_user_search_filter.strip() or DEFAULT_LDAP_USER_SEARCH_FILTER
    if "{username}" not in search_filter:
        errors.append('Search filter must contain "{username}".')

    if bool(ldap_enabled) and not (
        server_uri and ldap_bind_dn.strip() and ldap_user_search_base.strip()
    ):
        errors.append("Enabling LDAP needs at least a server URI, bind DN, and search base.")

    if errors:
        return await _render_settings(request, db, errors, tab="integrations")

    app_settings.ldap_enabled = bool(ldap_enabled)
    app_settings.ldap_server_uri = server_uri or None
    app_settings.ldap_use_starttls = bool(ldap_use_starttls)
    app_settings.ldap_tls_verify = bool(ldap_tls_verify)
    app_settings.ldap_bind_dn = ldap_bind_dn.strip() or None
    if ldap_bind_password:
        app_settings.ldap_bind_password_encrypted = encrypt_secret(ldap_bind_password)
    app_settings.ldap_user_search_base = ldap_user_search_base.strip() or None
    app_settings.ldap_user_search_filter = search_filter
    app_settings.ldap_connect_timeout_seconds = timeout
    await db.commit()

    summary = f"Updated LDAP settings ({'enabled' if app_settings.ldap_enabled else 'disabled'})"
    if not app_settings.ldap_tls_verify:
        summary += " — certificate verification is OFF"
    await log_event(db, request=request, action="settings.ldap.update", summary=summary)
    return RedirectResponse(url="/settings?tab=integrations", status_code=status.HTTP_303_SEE_OTHER)


@router.post(
    "/oidc",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=integrations")],
)
async def update_oidc_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    oidc_enabled: str = Form(""),
    oidc_provider_name: str = Form(""),
    oidc_issuer_url: str = Form(""),
    oidc_client_id: str = Form(""),
    # Blank = keep the existing client secret unchanged.
    oidc_client_secret: str = Form(""),
    oidc_username_claim: str = Form(""),
    oidc_scopes: str = Form(""),
) -> Response:
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    issuer_url = oidc_issuer_url.strip()
    if issuer_url and not issuer_url.startswith(("http://", "https://")):
        errors.append('Issuer URL must start with "http://" or "https://".')

    claim = oidc_username_claim.strip() or DEFAULT_OIDC_USERNAME_CLAIM
    scopes = oidc_scopes.strip() or DEFAULT_OIDC_SCOPES
    if "openid" not in scopes.split():
        errors.append('Scopes must include "openid".')

    if bool(oidc_enabled) and not (issuer_url and oidc_client_id.strip()):
        errors.append("Enabling OIDC needs at least an issuer URL and client ID.")

    if errors:
        return await _render_settings(request, db, errors, tab="integrations")

    app_settings.oidc_enabled = bool(oidc_enabled)
    app_settings.oidc_provider_name = oidc_provider_name.strip() or None
    app_settings.oidc_issuer_url = issuer_url or None
    app_settings.oidc_client_id = oidc_client_id.strip() or None
    if oidc_client_secret:
        app_settings.oidc_client_secret_encrypted = encrypt_secret(oidc_client_secret)
    app_settings.oidc_username_claim = claim
    app_settings.oidc_scopes = scopes
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.oidc.update",
        summary=f"Updated OIDC settings ({'enabled' if app_settings.oidc_enabled else 'disabled'})",
    )
    return RedirectResponse(url="/settings?tab=integrations", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/syslog", dependencies=[Depends(verify_csrf)])
async def update_syslog_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    syslog_enabled: str = Form(""),
    syslog_host: str = Form(""),
    syslog_port: str = Form(str(DEFAULT_SYSLOG_PORT)),
    syslog_protocol: str = Form(SyslogProtocol.UDP.value),
) -> Response:
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    host = syslog_host.strip()
    try:
        protocol = SyslogProtocol(syslog_protocol)
    except ValueError:
        errors.append("Unknown syslog protocol.")
        protocol = app_settings.syslog_protocol

    try:
        port = int(syslog_port.strip() or str(DEFAULT_SYSLOG_PORT))
        if not (0 < port <= 65535):
            raise ValueError
    except ValueError:
        errors.append("Port must be a whole number between 1 and 65535.")
        port = app_settings.syslog_port

    if bool(syslog_enabled) and not host:
        errors.append("Enabling syslog forwarding needs a server host/IP.")

    if errors:
        return await _render_settings(request, db, errors, tab="integrations")

    app_settings.syslog_enabled = bool(syslog_enabled)
    app_settings.syslog_host = host or None
    app_settings.syslog_port = port
    app_settings.syslog_protocol = protocol
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.syslog.update",
        summary=(
            f"Updated syslog forwarding settings "
            f"({'enabled, ' + protocol.value if app_settings.syslog_enabled else 'disabled'})"
        ),
    )
    return RedirectResponse(url="/settings?tab=integrations", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/smtp", dependencies=[Depends(verify_csrf)])
async def update_smtp_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    smtp_enabled: str = Form(""),
    smtp_host: str = Form(""),
    smtp_port: str = Form(str(DEFAULT_SMTP_PORT)),
    smtp_encryption: str = Form(SmtpEncryption.STARTTLS.value),
    smtp_username: str = Form(""),
    # Blank = keep the existing password unchanged — same convention as
    # ldap_bind_password/oidc_client_secret above.
    smtp_password: str = Form(""),
    smtp_from_address: str = Form(""),
    smtp_from_name: str = Form(""),
) -> Response:
    """Saves the SMTP relay's connection details — see
    `app.services.smtp`/`app.services.notifications` for what actually
    sends through this (Notifications: per-user, per-honeypot honeypot-
    alert/unavailability email)."""
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    host = smtp_host.strip()
    try:
        encryption = SmtpEncryption(smtp_encryption)
    except ValueError:
        errors.append("Unknown SMTP encryption mode.")
        encryption = app_settings.smtp_encryption

    try:
        port = int(smtp_port.strip() or str(DEFAULT_SMTP_PORT))
        if not (0 < port <= 65535):
            raise ValueError
    except ValueError:
        errors.append("Port must be a whole number between 1 and 65535.")
        port = app_settings.smtp_port

    from_address = smtp_from_address.strip()
    if from_address and "@" not in from_address:
        errors.append('"From" address must be a full email address.')

    if bool(smtp_enabled) and not (host and from_address):
        errors.append('Enabling SMTP needs at least a server host and a "From" address.')

    if errors:
        return await _render_settings(request, db, errors, tab="integrations")

    app_settings.smtp_enabled = bool(smtp_enabled)
    app_settings.smtp_host = host or None
    app_settings.smtp_port = port
    app_settings.smtp_encryption = encryption
    app_settings.smtp_username = smtp_username.strip() or None
    if smtp_password:
        app_settings.smtp_password_encrypted = encrypt_secret(smtp_password)
    app_settings.smtp_from_address = from_address or None
    app_settings.smtp_from_name = smtp_from_name.strip() or None
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.smtp.update",
        summary=f"Updated SMTP settings ({'enabled' if app_settings.smtp_enabled else 'disabled'})",
    )
    return RedirectResponse(url="/settings?tab=integrations", status_code=status.HTTP_303_SEE_OTHER)


_GEOIP_REFRESH_WAIT_SECONDS = 90


@router.post("/mac-vendors", dependencies=[Depends(verify_csrf)])
async def update_mac_vendor_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    mac_vendor_list_url: str = Form(""),
    mac_vendor_refresh_interval_hours: str = Form(str(mac_vendors.DEFAULT_REFRESH_INTERVAL_HOURS)),
) -> Response:
    """Where the MAC manufacturer list comes from and how often it is
    fetched again (`app.services.mac_vendors`). Saving downloads nothing —
    "Download now" below, or the hourly job once the interval has passed.
    An empty address turns the periodic download off; the list already
    stored stays."""
    app_settings = await get_or_create_app_settings(db)
    url = mac_vendor_list_url.strip()
    errors: list[str] = []
    try:
        interval_hours = int(mac_vendor_refresh_interval_hours.strip() or "0")
    except ValueError:
        interval_hours = 0
    if not 1 <= interval_hours <= 24 * 365:
        errors.append(t(request, "settings.mac_vendors.error.interval"))
    if url:
        try:
            mac_vendors.validate_list_url(url)
        except mac_vendors.MacVendorListError as exc:
            errors.append(str(exc))
    if errors:
        return await _render_settings(request, db, errors, tab="integrations")

    app_settings.mac_vendor_list_url = url or None
    app_settings.mac_vendor_refresh_interval_hours = interval_hours
    await db.commit()
    await log_event(
        db,
        request=request,
        action="settings.mac_vendors.update",
        summary="Updated the MAC manufacturer list source",
        details={"url": url or None, "refresh_interval_hours": interval_hours},
    )
    return RedirectResponse(
        url="/settings?tab=integrations#mac-vendors", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/mac-vendors/refresh", dependencies=[Depends(verify_csrf)])
async def refresh_mac_vendors_now(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    """"Download now" — the same function the hourly job calls, run here
    directly: one small text file, done in a second or two."""
    app_settings = await get_or_create_app_settings(db)
    error: str | None = None
    count = 0
    try:
        count = await mac_vendors.refresh_vendor_list(db, app_settings)
    except mac_vendors.MacVendorListError as exc:
        error = str(exc)
    await log_event(
        db,
        request=request,
        action="settings.mac_vendors.refresh",
        summary="Downloaded the MAC manufacturer list",
        outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
        details={"error": error} if error else {"prefixes": count},
    )
    if error:
        return await _render_settings(request, db, [error], tab="integrations")
    return RedirectResponse(
        url="/settings?tab=integrations#mac-vendors", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post("/geoip", dependencies=[Depends(verify_csrf)])
async def update_geoip_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    geoip_enabled: str = Form(""),
    # Blank = keep the existing URL unchanged — same "leave blank" secret
    # convention as smtp_password/ldap_bind_password/oidc_client_secret
    # above (a MaxMind permalink embeds a license key, so this is stored
    # encrypted the same way).
    geoip_primary_url: str = Form(""),
    geoip_backup_url: str = Form(""),
    geoip_asn_url: str = Form(""),
    geoip_asn_remove: str = Form(""),
    geoip_refresh_interval_hours: str = Form("168"),
) -> Response:
    """Saves the GeoIP database source(s) — see `app.services.geoip` for
    what actually downloads/parses them, and the Map page
    (`app.web.routes.map`) plus the audit log for what uses the result.
    Doesn't itself trigger a download — see `refresh_geoip_now` below for
    the separate "Download now" button, and `app.tasks.celery_app` for the
    periodic one."""
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    try:
        interval_hours = int(geoip_refresh_interval_hours.strip() or "168")
        if interval_hours < 1:
            raise ValueError
    except ValueError:
        errors.append("Refresh interval must be a whole number of hours, at least 1.")
        interval_hours = app_settings.geoip_refresh_interval_hours

    enabled = bool(geoip_enabled)
    has_primary = bool(geoip_primary_url.strip() or app_settings.geoip_primary_url_encrypted)
    if enabled and not has_primary:
        errors.append("Enabling GeoIP needs at least a primary database URL.")

    if errors:
        return await _render_settings(request, db, errors, tab="geoip")

    app_settings.geoip_enabled = enabled
    if geoip_primary_url.strip():
        app_settings.geoip_primary_url_encrypted = encrypt_secret(geoip_primary_url.strip())
    if geoip_backup_url.strip():
        app_settings.geoip_backup_url_encrypted = encrypt_secret(geoip_backup_url.strip())
    if geoip_asn_url.strip():
        app_settings.geoip_asn_url_encrypted = encrypt_secret(geoip_asn_url.strip())
    elif geoip_asn_remove:
        app_settings.geoip_asn_url_encrypted = None
        await geoip.remove_asn_database(db)
    app_settings.geoip_refresh_interval_hours = interval_hours
    await db.commit()

    await log_event(
        db,
        request=request,
        action="settings.geoip.update",
        summary=f"Updated GeoIP settings ({'enabled' if enabled else 'disabled'})",
    )
    return RedirectResponse(url="/settings?tab=geoip", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/geoip/refresh", dependencies=[Depends(verify_csrf)])
async def refresh_geoip_now(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    """"Download now" — runs regardless of `geoip_enabled` (an admin
    testing a URL before flipping it on shouldn't have to enable it
    first), on the same Celery task the periodic Beat schedule uses, so
    the two paths can never disagree on what "downloading" means. Waits
    for the result (same `.delay()` + `asyncio.to_thread(...get, timeout=
    ...)` pattern as "Push to every honeypot" above) since a download can
    take up to a minute or so and the admin needs to know whether it
    actually worked, not just that a background job was queued."""
    app_settings = await get_or_create_app_settings(db)
    if not (app_settings.geoip_primary_url_encrypted or app_settings.geoip_backup_url_encrypted):
        return await _render_settings(
            request, db, ["Set a primary (or backup) database URL first."], tab="geoip"
        )

    async_result = refresh_geoip_database.delay()
    try:
        outcome = await asyncio.to_thread(async_result.get, timeout=_GEOIP_REFRESH_WAIT_SECONDS)
    except CeleryTimeoutError:
        return await _render_settings(
            request, db, ["Download timed out — it may still complete in the background."],
            tab="geoip",
        )
    except Exception as exc:
        return await _render_settings(request, db, [str(exc)], tab="geoip")

    if isinstance(outcome, dict) and outcome.get("ok"):
        await log_event(
            db,
            request=request,
            action="settings.geoip.refresh",
            summary="Downloaded GeoIP database",
        )
        return RedirectResponse(url="/settings?tab=geoip", status_code=status.HTTP_303_SEE_OTHER)

    reason = str(outcome.get("error")) if isinstance(outcome, dict) else "Unknown error."
    await log_event(
        db,
        request=request,
        action="settings.geoip.refresh",
        summary=f"Failed to download GeoIP database: {reason}",
        outcome=AuditOutcome.FAILURE,
    )
    return await _render_settings(request, db, [reason], tab="geoip")


async def _deactivate_other_provider(
    db: AsyncSession, app_settings: AppSettings, *, keep: VpnProvider
) -> None:
    """Enforces mutual exclusivity (see `VpnProvider`'s docstring): when
    one provider successfully connects, best-effort disconnect whichever
    other one was active. Best-effort on purpose — the old provider being
    unreachable (sidecar restarted, etc.) must never block switching to
    the new one; `vpn_provider` is set to `keep` regardless."""
    if app_settings.vpn_provider == VpnProvider.NETBIRD and keep != VpnProvider.NETBIRD:
        with contextlib.suppress(netbird.NetbirdUnavailableError, netbird.NetbirdCommandError):
            await netbird.disconnect()
    elif app_settings.vpn_provider == VpnProvider.WIREGUARD and keep != VpnProvider.WIREGUARD:
        with contextlib.suppress(
            wireguard.WireguardUnavailableError, wireguard.WireguardCommandError
        ):
            await wireguard.disconnect()


@router.post("/netbird", dependencies=[Depends(verify_csrf)])
async def update_netbird_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    netbird_management_url: str = Form(""),
    # Blank = keep the existing setup key unchanged — same convention as
    # every other stored secret in this app (LDAP bind password, a
    # honeypot's own password).
    netbird_setup_key: str = Form(""),
    netbird_hostname: str = Form(""),
) -> Response:
    """Saves the setup key/management URL (if given) and connects — one
    action, not "save" then a separate "connect" click, since a setup key
    is single-use on NetBird's side anyway (see the wiki): there's rarely
    a reason to save one without immediately using it. Connecting here
    disconnects WireGuard first if that was active — see `VpnProvider`."""
    app_settings = await get_or_create_app_settings(db)
    errors: list[str] = []

    management_url = netbird_management_url.strip()
    if management_url and not management_url.startswith(("http://", "https://")):
        errors.append('Management URL must start with "http://" or "https://".')

    setup_key = netbird_setup_key.strip()
    if not setup_key and app_settings.netbird_setup_key_encrypted is None:
        errors.append("A setup key is required to connect.")

    if errors:
        return await _render_settings(request, db, errors, tab="vpn")

    hostname = netbird_hostname.strip()
    app_settings.netbird_management_url = management_url or None
    app_settings.netbird_hostname = hostname or None
    if setup_key:
        app_settings.netbird_setup_key_encrypted = encrypt_secret(setup_key)
    else:
        # Guaranteed non-None here — the `errors.append(...)` above would
        # otherwise have already returned when both are unset.
        assert app_settings.netbird_setup_key_encrypted is not None
        setup_key = decrypt_secret(app_settings.netbird_setup_key_encrypted)

    try:
        await netbird.connect(
            setup_key=setup_key, management_url=management_url or None, hostname=hostname or None
        )
    except (netbird.NetbirdUnavailableError, netbird.NetbirdCommandError) as exc:
        await log_event(
            db,
            request=request,
            action="settings.netbird.connect",
            summary=f"Failed to connect to NetBird: {exc}",
            outcome=AuditOutcome.FAILURE,
        )
        await db.commit()
        return await _render_settings(request, db, [str(exc)], tab="vpn")

    await _deactivate_other_provider(db, app_settings, keep=VpnProvider.NETBIRD)
    app_settings.vpn_provider = VpnProvider.NETBIRD
    await db.commit()
    await log_event(
        db, request=request, action="settings.netbird.connect", summary="Connected to NetBird"
    )
    return RedirectResponse(url="/settings?tab=vpn", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/netbird/disconnect", dependencies=[Depends(verify_csrf)])
async def disconnect_netbird(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    app_settings = await get_or_create_app_settings(db)
    try:
        await netbird.disconnect()
    except (netbird.NetbirdUnavailableError, netbird.NetbirdCommandError) as exc:
        await log_event(
            db,
            request=request,
            action="settings.netbird.disconnect",
            summary=f"Failed to disconnect from NetBird: {exc}",
            outcome=AuditOutcome.FAILURE,
        )
        await db.commit()
        return await _render_settings(request, db, [str(exc)], tab="vpn")

    if app_settings.vpn_provider == VpnProvider.NETBIRD:
        app_settings.vpn_provider = VpnProvider.NONE
    await db.commit()
    await log_event(
        db,
        request=request,
        action="settings.netbird.disconnect",
        summary="Disconnected from NetBird",
    )
    return RedirectResponse(url="/settings?tab=vpn", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/netbird/restart", dependencies=[Depends(verify_csrf)])
async def restart_netbird(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    app_settings = await get_or_create_app_settings(db)
    if app_settings.netbird_setup_key_encrypted is None:
        return await _render_settings(
            request, db, ["Connect NetBird at least once before restarting it."], tab="vpn"
        )
    setup_key = decrypt_secret(app_settings.netbird_setup_key_encrypted)

    try:
        await netbird.restart(
            setup_key=setup_key,
            management_url=app_settings.netbird_management_url,
            hostname=app_settings.netbird_hostname,
        )
    except (netbird.NetbirdUnavailableError, netbird.NetbirdCommandError) as exc:
        await log_event(
            db,
            request=request,
            action="settings.netbird.restart",
            summary=f"Failed to restart NetBird: {exc}",
            outcome=AuditOutcome.FAILURE,
        )
        await db.commit()
        return await _render_settings(request, db, [str(exc)], tab="vpn")

    app_settings.vpn_provider = VpnProvider.NETBIRD
    await db.commit()
    await log_event(
        db, request=request, action="settings.netbird.restart", summary="Restarted NetBird"
    )
    return RedirectResponse(url="/settings?tab=vpn", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/netbird/status-panel")
async def netbird_status_panel(request: Request) -> Response:
    return templates.TemplateResponse(
        request, "partials/netbird_status.html", {"netbird_status": await netbird.status()}
    )


@router.get("/netbird/log")
async def netbird_log_panel(request: Request) -> Response:
    return templates.TemplateResponse(
        request, "partials/netbird_log.html", {"netbird_log": netbird.tail_log()}
    )


@router.get("/wireguard/log")
async def wireguard_log_panel(request: Request) -> Response:
    return templates.TemplateResponse(
        request, "partials/wireguard_log.html", {"wireguard_log": wireguard.tail_log()}
    )


@router.post("/wireguard", dependencies=[Depends(verify_csrf)])
async def update_wireguard_settings(
    request: Request,
    db: AsyncSession = Depends(get_db),
    # Blank = keep the existing config unchanged, just reconnect — same
    # convention as NetBird's setup key above.
    wireguard_config: str = Form(""),
) -> Response:
    """Saves the pasted wg-quick config (if given) and connects — see
    `update_netbird_settings` for why this is one action, not two.
    Connecting here disconnects NetBird first if that was active."""
    app_settings = await get_or_create_app_settings(db)
    config = wireguard_config.strip()
    if not config and app_settings.wireguard_config_encrypted is None:
        return await _render_settings(
            request, db, ["A WireGuard config is required to connect."], tab="vpn"
        )

    if config:
        app_settings.wireguard_config_encrypted = encrypt_secret(config)
    else:
        assert app_settings.wireguard_config_encrypted is not None
        config = decrypt_secret(app_settings.wireguard_config_encrypted)

    try:
        await wireguard.connect(config=config)
    except (wireguard.WireguardUnavailableError, wireguard.WireguardCommandError) as exc:
        await log_event(
            db,
            request=request,
            action="settings.wireguard.connect",
            summary=f"Failed to connect WireGuard: {exc}",
            outcome=AuditOutcome.FAILURE,
        )
        await db.commit()
        return await _render_settings(request, db, [str(exc)], tab="vpn")

    await _deactivate_other_provider(db, app_settings, keep=VpnProvider.WIREGUARD)
    app_settings.vpn_provider = VpnProvider.WIREGUARD
    await db.commit()
    await log_event(
        db, request=request, action="settings.wireguard.connect", summary="Connected WireGuard"
    )
    return RedirectResponse(url="/settings?tab=vpn", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/wireguard/disconnect", dependencies=[Depends(verify_csrf)])
async def disconnect_wireguard(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    app_settings = await get_or_create_app_settings(db)
    try:
        await wireguard.disconnect()
    except (wireguard.WireguardUnavailableError, wireguard.WireguardCommandError) as exc:
        await log_event(
            db,
            request=request,
            action="settings.wireguard.disconnect",
            summary=f"Failed to disconnect WireGuard: {exc}",
            outcome=AuditOutcome.FAILURE,
        )
        await db.commit()
        return await _render_settings(request, db, [str(exc)], tab="vpn")

    if app_settings.vpn_provider == VpnProvider.WIREGUARD:
        app_settings.vpn_provider = VpnProvider.NONE
    await db.commit()
    await log_event(
        db,
        request=request,
        action="settings.wireguard.disconnect",
        summary="Disconnected WireGuard",
    )
    return RedirectResponse(url="/settings?tab=vpn", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/wireguard/restart", dependencies=[Depends(verify_csrf)])
async def restart_wireguard(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    app_settings = await get_or_create_app_settings(db)
    if app_settings.wireguard_config_encrypted is None:
        return await _render_settings(
            request, db, ["Connect WireGuard at least once before restarting it."], tab="vpn"
        )
    config = decrypt_secret(app_settings.wireguard_config_encrypted)

    try:
        await wireguard.restart(config=config)
    except (wireguard.WireguardUnavailableError, wireguard.WireguardCommandError) as exc:
        await log_event(
            db,
            request=request,
            action="settings.wireguard.restart",
            summary=f"Failed to restart WireGuard: {exc}",
            outcome=AuditOutcome.FAILURE,
        )
        await db.commit()
        return await _render_settings(request, db, [str(exc)], tab="vpn")

    app_settings.vpn_provider = VpnProvider.WIREGUARD
    await db.commit()
    await log_event(
        db, request=request, action="settings.wireguard.restart", summary="Restarted WireGuard"
    )
    return RedirectResponse(url="/settings?tab=vpn", status_code=status.HTTP_303_SEE_OTHER)


@router.get("/wireguard/status-panel")
async def wireguard_status_panel(request: Request) -> Response:
    return templates.TemplateResponse(
        request, "partials/wireguard_status.html", {"wireguard_status": await wireguard.status()}
    )


# --- Settings -> Backup & restore: the whole application
# (app.services.full_backup). Superadmin-only like every route here. ---


@router.post(
    "/backup/full",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=backup")],
)
async def download_full_backup(
    request: Request,
    db: AsyncSession = Depends(get_db),
    passphrase: str = Form(""),
    passphrase_confirm: str = Form(""),
) -> Response:
    """The whole application as one passphrase-encrypted file."""
    if passphrase != passphrase_confirm:
        return await _render_settings(
            request, db, [t(request, "backup.full.mismatch")], tab="backup"
        )
    if len(passphrase) < full_backup.MIN_PASSPHRASE_LENGTH:
        return await _render_settings(
            request,
            db,
            [t(request, "backup.full.too_short", count=full_backup.MIN_PASSPHRASE_LENGTH)],
            tab="backup",
        )
    path = full_backup.temporary_path()
    with path.open("wb") as destination:
        manifest = await full_backup.write_backup(db, destination, passphrase)
    await log_event(
        db,
        request=request,
        action="backup.full.export",
        summary="Downloaded a full backup of the application",
        details={"tables": len(manifest["tables"]), "rows": sum(manifest["tables"].values())},
    )
    return FileResponse(
        path,
        media_type="application/octet-stream",
        filename=full_backup.backup_filename(),
        background=BackgroundTask(path.unlink, missing_ok=True),
    )


@router.post(
    "/backup/full/restore",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=backup")],
)
async def restore_full_backup(
    request: Request,
    db: AsyncSession = Depends(get_db),
    backup_file: UploadFile = File(...),
    passphrase: str = Form(""),
    confirm: str = Form(""),
) -> Response:
    """Replaces the whole application with an uploaded full backup, then
    signs everyone out (every account and session comes from the backup)."""
    if confirm.strip() != "RESTORE":
        return await _render_settings(
            request, db, [t(request, "backup.full.confirm_needed")], tab="backup"
        )
    path = full_backup.temporary_path()
    try:
        with path.open("wb") as copy:
            shutil.copyfileobj(backup_file.file, copy)
        with path.open("rb") as source:
            manifest = await full_backup.restore_backup(db, source, passphrase)
    except full_backup.BackupError as exc:
        return await _render_settings(
            request, db, [t(request, "backup.full.restore_failed", reason=str(exc))], tab="backup"
        )
    finally:
        path.unlink(missing_ok=True)

    session_policy.invalidate()
    await log_event(
        db,
        request=request,
        action="backup.full.restore",
        summary=f"Restored the application from a full backup made {manifest.get('created_at')}",
        details={
            "backup_app_version": manifest.get("app_version"),
            "backup_created_at": manifest.get("created_at"),
            "rows": sum(manifest.get("tables", {}).values()),
        },
    )
    response = RedirectResponse(url="/login?restored=1", status_code=status.HTTP_303_SEE_OTHER)
    clear_session_cookie(response)
    return response


# --- Settings -> Backup & restore: automatic backups
# (app.services.auto_backup) ---

_BACKUP_TAB = "/settings?tab=backup"


def parse_auto_backup_numbers(interval_hours: str, keep: str) -> tuple[int, int]:
    """The two numbers of the automatic-backup form, range-checked. Raises
    ValueError with a message for the user."""
    try:
        interval, kept = int(interval_hours), int(keep)
    except ValueError:
        raise ValueError("The interval and the number of backups must be whole numbers.") from None
    if not auto_backup.MIN_INTERVAL_HOURS <= interval <= auto_backup.MAX_INTERVAL_HOURS:
        raise ValueError(
            f"The interval must be {auto_backup.MIN_INTERVAL_HOURS} to "
            f"{auto_backup.MAX_INTERVAL_HOURS} hours."
        )
    if not auto_backup.MIN_KEEP <= kept <= auto_backup.MAX_KEEP:
        raise ValueError(
            f"The number of backups to keep must be {auto_backup.MIN_KEEP} to "
            f"{auto_backup.MAX_KEEP}."
        )
    return interval, kept


@router.post(
    "/backup/auto",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=backup")],
)
async def save_auto_backup(
    request: Request,
    db: AsyncSession = Depends(get_db),
    enabled: str = Form(""),
    interval_hours: str = Form("24"),
    keep: str = Form("7"),
    passphrase: str = Form(""),
) -> Response:
    app_settings = await get_or_create_app_settings(db)
    try:
        interval, kept = parse_auto_backup_numbers(interval_hours, keep)
    except ValueError as exc:
        return await _render_settings(request, db, [str(exc)], tab="backup")
    if passphrase and len(passphrase) < full_backup.MIN_PASSPHRASE_LENGTH:
        return await _render_settings(
            request,
            db,
            [t(request, "backup.full.too_short", count=full_backup.MIN_PASSPHRASE_LENGTH)],
            tab="backup",
        )
    if enabled and not passphrase and not app_settings.auto_backup_passphrase_encrypted:
        return await _render_settings(
            request, db, [t(request, "backup.auto.passphrase_needed")], tab="backup"
        )
    app_settings.auto_backup_enabled = bool(enabled)
    app_settings.auto_backup_interval_hours = interval
    app_settings.auto_backup_keep = kept
    if passphrase:
        app_settings.auto_backup_passphrase_encrypted = encrypt_secret(passphrase)
    await db.commit()
    await log_event(
        db,
        request=request,
        action="backup.auto.update",
        summary="Changed the automatic backup settings",
        details={
            "enabled": bool(enabled),
            "interval_hours": interval,
            "keep": kept,
            "passphrase_changed": bool(passphrase),
        },
    )
    return RedirectResponse(
        url=f"{_BACKUP_TAB}&notice=saved", status_code=status.HTTP_303_SEE_OTHER
    )


@router.post(
    "/backup/auto/run",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=backup")],
)
async def run_auto_backup_now(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    """Queue a backup now; the page shows it once the worker has written it."""
    app_settings = await get_or_create_app_settings(db)
    if not app_settings.auto_backup_passphrase_encrypted:
        return await _render_settings(
            request, db, [t(request, "backup.auto.passphrase_needed")], tab="backup"
        )
    run_due_app_backup.delay(True)
    return RedirectResponse(
        url=f"{_BACKUP_TAB}&notice=started", status_code=status.HTTP_303_SEE_OTHER
    )


@router.get("/backup/auto/files/{name}", dependencies=[Depends(require_recent_auth)])
async def download_stored_backup(
    name: str, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    path = auto_backup.backup_path(name)
    if path is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such backup.")
    await log_event(
        db,
        request=request,
        action="backup.auto.download",
        summary=f"Downloaded the stored backup {name}",
        details={"file": name},
    )
    return FileResponse(path, media_type="application/octet-stream", filename=name)


@router.post(
    "/backup/auto/files/{name}/delete",
    dependencies=[Depends(verify_csrf), recent_auth_or_back_to("/settings?tab=backup")],
)
async def delete_stored_backup(
    name: str, request: Request, db: AsyncSession = Depends(get_db)
) -> Response:
    if not auto_backup.delete_backup(name):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No such backup.")
    await log_event(
        db,
        request=request,
        action="backup.auto.delete",
        summary=f"Deleted the stored backup {name}",
        details={"file": name},
    )
    return RedirectResponse(
        url=f"{_BACKUP_TAB}&notice=deleted", status_code=status.HTTP_303_SEE_OTHER
    )


# Settings -> Update: updating Honeypot Shelf itself. The app only asks; a
# watcher on the host does the work — see app/services/app_update.py and
# scripts/self_update.py.


@router.get("/update/status")
async def app_update_status(request: Request) -> Response:
    """The status panel on its own, polled while a check or an upgrade
    is under way (and while the app restarts in the middle of one)."""
    return templates.TemplateResponse(
        request,
        "partials/app_update_status.html",
        {"app_update": app_update.read_status()},
    )


async def _request_app_update(request: Request, db: AsyncSession, kind: str) -> Response:
    try:
        app_update.request(kind)
    except app_update.WatcherNotInstalledError:
        return await _render_settings(
            request, db, [t(request, "settings.update.error.not_installed")], tab="update"
        )
    except app_update.UpgradeInProgressError:
        return await _render_settings(
            request, db, [t(request, "settings.update.error.in_progress")], tab="update"
        )
    if kind == app_update.UPGRADE:
        await log_event(
            db,
            request=request,
            action="settings.app_update.upgrade",
            summary=f"Requested an update of Honeypot Shelf (running {APP_VERSION})",
            details={"from_version": APP_VERSION},
        )
    else:
        await log_event(
            db,
            request=request,
            action="settings.app_update.check",
            summary="Requested a check for a Honeypot Shelf update",
        )
    return RedirectResponse(url="/settings?tab=update", status_code=status.HTTP_303_SEE_OTHER)


@router.post("/update/check", dependencies=[Depends(verify_csrf)])
async def check_app_update(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    return await _request_app_update(request, db, app_update.CHECK)


@router.post("/update/upgrade", dependencies=[Depends(verify_csrf)])
async def upgrade_app(request: Request, db: AsyncSession = Depends(get_db)) -> Response:
    return await _request_app_update(request, db, app_update.UPGRADE)
