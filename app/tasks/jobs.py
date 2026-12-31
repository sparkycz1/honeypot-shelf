"""Background jobs processed by Celery (broker + result backend in Redis).

Every job in here follows the same two-part shape:

- `async def _do_the_thing(...)` — the real work. This app's logic is async
  all the way down (SQLAlchemy's async sessions, asyncssh), so that is where
  it lives.
- `@celery_app.task(name="...") def do_the_thing(...)` — a thin synchronous
  Celery task that does nothing but `asyncio.run(...)` the coroutine above.
  Celery tasks are synchronous; this is the seam between the two worlds, and
  it is deliberately kept to one line so there is never any logic that only
  exists on the sync side.

Task names are given explicitly and are a stable contract — see
`app.tasks.celery_app`'s module docstring.

DB sessions are always opened as `db_session.AsyncSessionLocal(...)` through
the module, never via a `from app.db.session import AsyncSessionLocal`
binding: each forked Celery worker child rebuilds that factory after the fork
(again, see `app.tasks.celery_app`), and a name captured at import time would
keep pointing at the parent's connection pool.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shlex
import time
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta, tzinfo
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import asyncssh
from sqlalchemy import and_, delete, func, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.audit import log_event, mark_purge
from app.auth.scope import can_see_honeypot, can_write_honeypot
from app.core.app_settings import effective_event_retention_days, get_or_create_app_settings
from app.core.config import get_settings
from app.db import session as db_session
from app.db import timescale
from app.db.honeypot_columns import without_details
from app.db.models.app_settings import AppSettings
from app.db.models.audit_log import AuditLogEntry, AuditOutcome
from app.db.models.company import Company
from app.db.models.company_snapshot import CompanySnapshot
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.honeypot_event import HoneypotEvent
from app.db.models.honeypot_monitoring_sample import HoneypotMonitoringSample
from app.db.models.honeypot_package import HoneypotPackage
from app.db.models.honeypot_reachability_sample import HoneypotReachabilitySample
from app.db.models.honeypot_service import HoneypotService
from app.db.models.honeypot_update_run import HoneypotUpdateRun, UpdateRunStatus, UpgradeStrategy
from app.db.models.honeypot_watched_file import HoneypotWatchedFile
from app.db.models.notification_log import NotificationChannel, NotificationKind, NotificationLog
from app.db.models.notification_report import NotificationReport
from app.db.models.notification_rule import (
    HEALTH_DISK_FULL_DAYS,
    NotificationRule,
    NotificationScope,
)
from app.db.models.notification_rule_state import NotificationRuleState
from app.db.models.opencanary_deployment import DeploymentStatus, OpenCanaryDeployment
from app.db.models.pending_honeypot import PendingHoneypot
from app.db.models.terminal_recording import TerminalRecording
from app.db.models.user import User
from app.services import (
    acknowledgements,
    auto_backup,
    disk_forecast,
    hardware_inventory,
    ignored_sources,
    mac_vendors,
    opencanary_templates,
    reports,
    unusual_events,
    watched_files,
)
from app.services.company_stats import compute_company_stats
from app.services.geoip import (
    GeoipDownloadError,
    get_asn_reader,
    lookup_provider,
    refresh_asn_database,
)
from app.services.geoip import get_reader as get_geoip_reader
from app.services.geoip import lookup as geoip_lookup
from app.services.geoip import refresh_geoip_database as run_geoip_download
from app.services.honeypot_event_syslog import forward_honeypot_event_to_syslog
from app.services.honeypot_events import build_event, build_foreign_event
from app.services.honeypot_modes import READ_ONLY_MESSAGE, is_configurable
from app.services.honeypot_status import as_aware_utc, offline_cutoff
from app.services.honeypot_tags import sync_module_tags
from app.services.live_updates import (
    KIND_ACTIVITY,
    KIND_FACTS,
    KIND_MONITORING,
    KIND_PACKAGES,
    KIND_SERVICES,
    KIND_STATUS,
    KIND_UPDATES,
    publish_fleet_event,
    publish_honeypot_event,
)
from app.services.notifications import (
    notify_alert,
    notify_health,
    notify_recovered,
    notify_unavailable,
    notify_unusual,
)
from app.services.opencanary_logtypes import is_internal_logtype, logtype_label
from app.ssh.authorized_keys import build_authorized_keys_append_command
from app.ssh.canary_activity import poll_log
from app.ssh.client import open_connection, test_connection
from app.ssh.credentials import resolve_honeypot_credential
from app.ssh.exceptions import HostKeyMismatchError, SSHConnectionError
from app.ssh.exec import run_command
from app.ssh.facts import check_reboot_required, gather_facts
from app.ssh.identity import get_or_create_identity
from app.ssh.json_log import poll_json_log
from app.ssh.logs import (
    LogAccessError,
    filter_own_sessions,
    format_journal_entry,
    list_directory,
    view_file,
    view_journal,
)
from app.ssh.mac_address import (
    MacAddressError,
    read_mac_status,
    reset_mac_address,
    set_mac_address,
)
from app.ssh.monitoring import gather_monitoring_sample
from app.ssh.onboarding import ONBOARD_SUCCESS_MARKER, ONBOARD_USERNAME, build_onboarding_command
from app.ssh.opencanary_config import (
    build_read_command as opencanary_build_read_command,
)
from app.ssh.opencanary_config import (
    build_write_command as opencanary_build_write_command,
)
from app.ssh.opencanary_config import (
    parse_config as opencanary_parse_config,
)
from app.ssh.opencanary_config import (
    problems as opencanary_problems,
)
from app.ssh.opencanary_config import (
    settle as opencanary_settle,
)
from app.ssh.packages import gather_packages
from app.ssh.power import PowerAction, send_power_command
from app.ssh.reachability import ReachabilityResult, check_reachable
from app.ssh.readiness import DIRECT_FIX_COMMAND, missing_requirements
from app.ssh.readiness import check_honeypot_readiness as run_readiness_probes
from app.ssh.readonly import ReadonlyToggleError, check_readonly_status, set_readonly
from app.ssh.services import gather_services
from app.ssh.updates import (
    apt_refresh_error,
    capture_package_snapshot,
    check_updates,
    fetch_changelog,
    preview_update,
    run_rollback,
    run_system_update,
    set_package_hold,
)
from app.tasks.celery_app import celery_app

logger = logging.getLogger(__name__)


def _display_zone() -> tzinfo:
    """The instance's display zone (`TZ`, see `Settings.tz`) — UTC when
    unset or unknown, the same fallback `app.web.templating.local_time`
    uses."""
    try:
        return ZoneInfo(get_settings().tz or "UTC")
    except (ZoneInfoNotFoundError, ValueError):
        return UTC


# Keep stored update output from growing unreasonably large for a very
# chatty apt run — keep the tail, since that's where errors/summaries land.
_MAX_STORED_OUTPUT_CHARS = 200_000

# How often `_run_honeypot_update` is allowed to write apt's in-progress
# output to the DB — see `_persist_partial_output` inside it. Comfortably
# under the update-run page's 3s poll interval (`partials/
# update_run_status.html`) so a poll never has to wait an extra round trip
# to see the latest output.
_PROGRESS_COMMIT_INTERVAL_SECONDS = 2.0

# How long a one-shot `run_remote_ssh_command` may run for, on top of the
# connect timeout.
_SSH_COMMAND_EXTRA_SECONDS = 60

# Celery's own hard per-task time limit (a process-safety kill switch, not
# the operator-facing timeout an SSH/update task actually uses — that one
# is `AppSettings.ssh_connect_timeout`/`update_timeout_seconds`, read fresh
# from the database inside each task body below). A `@celery_app.task(...)`
# decorator argument is evaluated once at import time, so it can't read a
# now-database-configurable value the way the task's own body can — these
# two fixed constants are sized comfortably above the maximum either
# setting can validate to from Settings → Checks & retention (300s for the
# SSH timeout, 4h/14400s for the update timeout), so a task is only ever
# killed by this limit if something has gone genuinely wrong, never because
# an operator configured a long-but-legitimate timeout. Ported from an
# identical debcontrol change.
_SSH_TASK_TIME_LIMIT_SECONDS = 600
_UPDATE_TASK_TIME_LIMIT_SECONDS = 4 * 60 * 60 + 600


async def _test_honeypot_connection(honeypot_id: str) -> dict[str, Any]:
    """Full SSH connection test for the "Test connection" button: connect
    (with strict pinned host-key verification) and run `uname -a`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            output = await test_connection(honeypot, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("test_honeypot_connection failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(name="app.tasks.jobs.test_honeypot_connection")
def test_honeypot_connection(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_test_honeypot_connection(honeypot_id))


async def _run_remote_ssh_command(honeypot_id: str, command: str) -> dict[str, Any]:
    """Run one arbitrary command on one honeypot and return its exit status
    and output — the execution half of the interactive terminal's
    "run once and log" form, and of the `run_command` scheduled action
    (`app.scheduling.builtin_actions`, via
    `app.services.honeypot_actions.run_custom_command_on_honeypots`).

    **This task performs no authorization of its own, and must never be
    enqueued from anywhere that hasn't done it.** Two call sites, two
    different points in time where that authorization happens:
    - The confirm route in `app.web.routes.honeypots`, which re-checks
      `require_write` + company scope on the confirming user immediately
      before enqueueing, after that user has seen the literal command
      string — the same trust boundary the interactive terminal has:
      reaching this point means a human with write access asked for this
      exact command, right now.
    - A `run_command` scheduled task, authorized once at creation/edit
      time (`app.web.routes.scheduling` requires write access + company
      scope on `owner_company_id`) rather than at every fire — the same
      "authorized when set up, then runs unattended" shape
      `reboot`/`shutdown`/`system_update` scheduled actions already have.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            result = await run_command(
                honeypot,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("run_remote_ssh_command failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {
            "ok": True,
            "honeypot": honeypot.name,
            "exit_status": result.exit_status,
            "output": result.output,
        }


@celery_app.task(
    name="app.tasks.jobs.run_remote_ssh_command",
    # Deliberately far shorter than the apt tasks' `UPDATE_TIMEOUT_SECONDS`:
    # an ad-hoc command isn't expected to run for half an hour, and a
    # runaway one shouldn't tie up a worker child as if it were a
    # dist-upgrade. Long enough to connect plus a minute of work.
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_remote_ssh_command(honeypot_id: str, command: str) -> dict[str, Any]:
    return asyncio.run(_run_remote_ssh_command(honeypot_id, command))


async def _view_honeypot_journal(
    honeypot_id: str,
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
) -> dict[str, Any]:
    """The Logs tab's default view — no persistence, a fresh read-only SSH
    round trip every time (see `app.ssh.logs`'s module docstring for the
    permission-tier reasoning).

    Returns `output` (the lines as text, times in the instance's `TZ`),
    `entries` (the same lines with their journal priority, for coloring)
    and `hidden` — how many lines `hide_own` dropped as this app's own SSH
    logins (`app.ssh.logs.filter_own_sessions`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            entries, own_uid, own_address = await view_journal(
                honeypot,
                secret,
                app_settings.ssh_connect_timeout,
                lines=lines,
                search=search,
                since=since,
                until=until,
                priority=priority,
                unit=unit,
                boot=boot,
            )
        except SSHConnectionError as exc:
            logger.warning("view_honeypot_journal failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        hidden = 0
        if hide_own:
            entries, hidden = filter_own_sessions(
                entries, own_uid=own_uid, own_address=own_address, username=honeypot.username or ""
            )
        zone = _display_zone()
        rendered = [
            {"text": format_journal_entry(entry, zone), "priority": entry.priority}
            for entry in entries
        ]
        return {
            "ok": True,
            "output": "\n".join(str(row["text"]) for row in rendered),
            "entries": rendered,
            "hidden": hidden,
        }


@celery_app.task(
    name="app.tasks.jobs.view_honeypot_journal",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_honeypot_journal(
    honeypot_id: str,
    *,
    lines: int,
    search: str,
    since: str,
    until: str,
    priority: str = "",
    unit: str = "",
    boot: str = "",
    hide_own: bool = False,
) -> dict[str, Any]:
    return asyncio.run(
        _view_honeypot_journal(
            honeypot_id,
            lines=lines,
            search=search,
            since=since,
            until=until,
            priority=priority,
            unit=unit,
            boot=boot,
            hide_own=hide_own,
        )
    )


async def _view_honeypot_log_file(
    honeypot_id: str, *, path: str, lines: int, search: str
) -> dict[str, Any]:
    """The Logs tab's "view a file" mode — restricted to `LOG_FILE_ALLOWED_
    PATHS`, checked inside `view_file` itself (never reaches the honeypot at
    all for a disallowed path)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            output = await view_file(
                honeypot,
                secret,
                app_settings.ssh_connect_timeout,
                path=path,
                lines=lines,
                search=search,
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("view_honeypot_log_file failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "output": output}


@celery_app.task(
    name="app.tasks.jobs.view_honeypot_log_file",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_honeypot_log_file(
    honeypot_id: str, *, path: str, lines: int, search: str
) -> dict[str, Any]:
    return asyncio.run(_view_honeypot_log_file(honeypot_id, path=path, lines=lines, search=search))


async def _list_honeypot_log_directory(honeypot_id: str, *, path: str) -> dict[str, Any]:
    """The Logs tab's "browse" picker — one `ls` round trip, same
    permission tier and `LOG_FILE_ALLOWED_PATHS` restriction as viewing a
    file itself (see `app.ssh.logs.list_directory`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            entries = await list_directory(
                honeypot, secret, app_settings.ssh_connect_timeout, path=path
            )
        except LogAccessError as exc:
            return {"ok": False, "error": str(exc)}
        except SSHConnectionError as exc:
            logger.warning("list_honeypot_log_directory failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "entries": entries}


@celery_app.task(
    name="app.tasks.jobs.list_honeypot_log_directory",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def list_honeypot_log_directory(honeypot_id: str, *, path: str) -> dict[str, Any]:
    return asyncio.run(_list_honeypot_log_directory(honeypot_id, path=path))


async def _check_honeypot_readonly_status(honeypot_id: str) -> dict[str, Any]:
    """The Honeypot Status tab's own load — see `app.ssh.readonly` for what
    "enabled"/"disabled" mean and why this reflects the currently *booted*
    state, not a pending-until-reboot toggle."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            state = await check_readonly_status(honeypot, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("check_honeypot_readonly_status failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True, "state": state}


@celery_app.task(
    name="app.tasks.jobs.check_honeypot_readonly_status",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_honeypot_readonly_status(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_check_honeypot_readonly_status(honeypot_id))


async def _set_honeypot_readonly(honeypot_id: str, *, enable: bool) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not is_configurable(honeypot):
            return {"ok": False, "error": READ_ONLY_MESSAGE}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            await set_readonly(honeypot, secret, enable=enable)
        except (SSHConnectionError, ReadonlyToggleError) as exc:
            logger.warning("set_honeypot_readonly failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {"ok": True}


@celery_app.task(
    name="app.tasks.jobs.set_honeypot_readonly",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def set_honeypot_readonly(honeypot_id: str, *, enable: bool) -> dict[str, Any]:
    return asyncio.run(_set_honeypot_readonly(honeypot_id, enable=enable))


async def _honeypot_mac_address(
    honeypot_id: str, *, mac: str | None = None, vendor: str | None = None, reset: bool = False
) -> dict[str, Any]:
    """The Config tab's MAC address section (see `app.ssh.mac_address`):
    read what the honeypot has and is set to use, and — with `mac` or
    `reset` — first write or remove the unit that changes it at the next
    boot. Always answers with the state read afterwards."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not is_configurable(honeypot):
            return {"ok": False, "error": READ_ONLY_MESSAGE}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)
        timeout = app_settings.ssh_connect_timeout
        try:
            if reset:
                await reset_mac_address(honeypot, secret, timeout)
                honeypot.mac_address_override = None
                honeypot.mac_address_vendor = None
                await session.commit()
            elif mac is not None:
                await set_mac_address(honeypot, secret, mac, timeout)
                honeypot.mac_address_override = mac
                honeypot.mac_address_vendor = vendor
                await session.commit()
            state = await read_mac_status(honeypot, secret, timeout)
        except (SSHConnectionError, MacAddressError) as exc:
            logger.warning("honeypot_mac_address failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        return {
            "ok": True,
            "interface": state.interface,
            "current": state.current,
            "configured": state.configured,
            "pending": state.pending,
            "readonly_root": state.readonly_root,
        }


@celery_app.task(
    name="app.tasks.jobs.honeypot_mac_address",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def honeypot_mac_address(
    honeypot_id: str, *, mac: str | None = None, vendor: str | None = None, reset: bool = False
) -> dict[str, Any]:
    return asyncio.run(_honeypot_mac_address(honeypot_id, mac=mac, vendor=vendor, reset=reset))


async def _refresh_mac_vendor_list(*, only_if_due: bool) -> dict[str, Any]:
    """Download the MAC manufacturer list (Settings -> Integrations). The
    hourly Beat entry passes `only_if_due`, so the interval set there needs
    no Beat restart to take effect; "Download now" does not."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        if only_if_due and not mac_vendors.is_due(app_settings):
            return {"ok": True, "skipped": True}
        try:
            count = await mac_vendors.refresh_vendor_list(session, app_settings)
        except mac_vendors.MacVendorListError as exc:
            logger.warning("refresh_mac_vendor_list failed: %s", exc)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "count": count}


@celery_app.task(name="app.tasks.jobs.refresh_mac_vendor_list")
def refresh_mac_vendor_list(*, only_if_due: bool = True) -> dict[str, Any]:
    return asyncio.run(_refresh_mac_vendor_list(only_if_due=only_if_due))


async def _port_arrived_at(
    conn: asyncssh.SSHClientConnection, seconds: float
) -> int | None:
    """The port of the honeypot's own SSH server, as it sees this
    connection: behind a port forward, `Honeypot.port` is another."""
    reply = await conn.run('echo "${SSH_CONNECTION##* }"', check=False, timeout=seconds)
    text = str(reply.stdout or "").strip()
    return int(text) if text.isascii() and text.isdigit() else None


async def _read_honeypot_opencanary_config(honeypot_id: str) -> dict[str, Any]:
    """The Honeypot Config tab's module editor — a fresh `cat` of
    `opencanary.conf` on every load, see `app.ssh.opencanary_config`'s
    module docstring for why this is never cached in Honeypot Shelf's own DB.

    `ssh_port` in the answer is the port this connection arrived at on the
    honeypot itself: behind a port forward, `Honeypot.port` is another."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not is_configurable(honeypot):
            return {"ok": False, "error": READ_ONLY_MESSAGE}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            async with await open_connection(
                honeypot, secret, app_settings.ssh_connect_timeout
            ) as conn:
                result = await conn.run(
                    opencanary_build_read_command(),
                    check=False,
                    timeout=app_settings.ssh_connect_timeout,
                )
                arrived_at = await _port_arrived_at(conn, app_settings.ssh_connect_timeout)
        except (SSHConnectionError, OSError) as exc:
            logger.warning(
                "read_honeypot_opencanary_config failed for %s: %s", honeypot.name, exc
            )
            return {"ok": False, "error": str(exc)}

        stdout = result.stdout or ""
        raw = stdout if isinstance(stdout, str) else stdout.decode()
        if result.exit_status != 0 or not raw.strip():
            return {
                "ok": False,
                "error": "No opencanary.conf found — run Initialize, or generate one "
                "manually with `opencanaryd --copyconfig`.",
            }
        try:
            config = opencanary_parse_config(raw)
        except ValueError as exc:
            return {"ok": False, "error": f"opencanary.conf isn't valid JSON: {exc}"}

        answer: dict[str, Any] = {"ok": True, "config": config}
        if arrived_at is not None:
            answer["ssh_port"] = arrived_at
        return answer


@celery_app.task(
    name="app.tasks.jobs.read_honeypot_opencanary_config",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def read_honeypot_opencanary_config(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_read_honeypot_opencanary_config(honeypot_id))


# Restarting opencanary + toggling smbd/nmbd is a handful of local systemctl
# calls, not an apt run — same reasoning _SSH_COMMAND_EXTRA_SECONDS
# documents for the other one-shot commands in this module.
async def _write_honeypot_opencanary_config(
    honeypot_id: str, config: dict[str, Any]
) -> dict[str, Any]:
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not is_configurable(honeypot):
            return {"ok": False, "error": READ_ONLY_MESSAGE}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)
        config = opencanary_settle(config)

        try:
            async with await open_connection(
                honeypot, secret, app_settings.ssh_connect_timeout
            ) as conn:
                arrived_at = await _port_arrived_at(conn, app_settings.ssh_connect_timeout)
                if errors := opencanary_problems(config, managed_over=arrived_at):
                    return {"ok": False, "error": errors[0], "invalid": True}
                result = await conn.run(
                    opencanary_build_write_command(config),
                    check=False,
                    timeout=app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
                    stderr=asyncssh.STDOUT,
                )
        except (SSHConnectionError, OSError) as exc:
            logger.warning(
                "write_honeypot_opencanary_config failed for %s: %s", honeypot.name, exc
            )
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0:
            stdout = result.stdout or ""
            text = stdout if isinstance(stdout, str) else stdout.decode()
            return {
                "ok": False,
                "error": f"Applying the config exited {result.exit_status}: "
                f"{text.strip() or '(no output)'}",
            }

        return {"ok": True}


@celery_app.task(
    name="app.tasks.jobs.write_honeypot_opencanary_config",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def write_honeypot_opencanary_config(honeypot_id: str, config: dict[str, Any]) -> dict[str, Any]:
    return asyncio.run(_write_honeypot_opencanary_config(honeypot_id, config))


async def _apply_opencanary_template(deployment_id: str) -> bool:
    """Run one `OpenCanaryDeployment`: read the honeypot's config, merge the
    template in, write it back, and record how it went."""
    async with db_session.AsyncSessionLocal() as session:
        deployment = await session.get(OpenCanaryDeployment, uuid.UUID(deployment_id))
        if deployment is None or deployment.status != DeploymentStatus.PENDING:
            return False
        honeypot = await session.get(Honeypot, deployment.honeypot_id)
        template = opencanary_templates.TEMPLATES.get(deployment.template)
        honeypot_id = str(deployment.honeypot_id)
        port = honeypot.port if honeypot is not None else 0
        extras = deployment.extras.split(",") if deployment.extras else []

    left_out: list[str] = []
    merged: dict[str, Any] = {}
    if template is None:
        result: dict[str, Any] = {"ok": False, "error": "Unknown template."}
    else:
        try:
            result = await _read_honeypot_opencanary_config(honeypot_id)
            if result["ok"]:
                merged, left_out = opencanary_templates.merge(
                    result["config"],
                    template,
                    taken_ports={port, result.get("ssh_port", port)},
                    extras=extras,
                )
                result = await _write_honeypot_opencanary_config(honeypot_id, merged)
        except Exception:
            # The row must not stay "pending"; the reason is in the log.
            logger.exception("Applying an OpenCanary template failed")
            result = {
                "ok": False,
                "error": "The background job failed — see the worker log for details.",
            }

    async with db_session.AsyncSessionLocal() as session:
        deployment = await session.get(OpenCanaryDeployment, uuid.UUID(deployment_id))
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if deployment is None or honeypot is None:
            return False
        deployment.status = (
            DeploymentStatus.SUCCEEDED.value if result["ok"] else DeploymentStatus.FAILED.value
        )
        deployment.error = None if result["ok"] else str(result.get("error") or "Unknown error.")
        deployment.left_out = ",".join(left_out) or None
        deployment.finished_at = datetime.now(UTC)
        await session.commit()
        if result["ok"]:
            await sync_module_tags(session, honeypot, merged)
            await session.commit()
    return bool(result["ok"])


@celery_app.task(
    name="app.tasks.jobs.apply_opencanary_template",
    time_limit=2 * _SSH_TASK_TIME_LIMIT_SECONDS,
)
def apply_opencanary_template(deployment_id: str) -> bool:
    return asyncio.run(_apply_opencanary_template(deployment_id))


async def _push_pending_ssh_key(honeypot_id: str) -> dict[str, Any]:
    """Append the app's *pending* (not yet activated) SSH public key to one
    honeypot's `~/.ssh/authorized_keys`, alongside the current one — the
    assisted alternative to copying it there by hand during key rotation
    (`app.ssh.identity`, `app/web/routes/settings.py`'s `/ssh-key/*`
    routes).

    Connects using the *currently active* credential
    (`resolve_honeypot_credential`) — that is what is already authorized on
    the honeypot; the point of this task is to add the new key next to it,
    not to switch to it. Only ever called for `AuthMethod.SSH_KEY`
    honeypots: a `PASSWORD`-auth honeypot doesn't use the app's shared
    identity at all, so there is nothing to push there.

    Idempotent: `grep -qxF` first, so running this again (e.g. retrying a
    partially-failed push) never duplicates the line.
    """
    async with db_session.AsyncSessionLocal() as session:
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if honeypot.auth_method != AuthMethod.SSH_KEY:
            return {"ok": False, "error": "Honeypot does not use the app's shared SSH key."}

        identity = await get_or_create_identity(session)
        pending_key = identity.pending_public_key
        if pending_key is None:
            return {"ok": False, "error": "No pending SSH key to push."}

        secret = await resolve_honeypot_credential(honeypot, session)
        app_settings = await get_or_create_app_settings(session)
        quoted_key = shlex.quote(pending_key)
        command = (
            "mkdir -p ~/.ssh && chmod 700 ~/.ssh && "
            f"(grep -qxF {quoted_key} ~/.ssh/authorized_keys 2>/dev/null || "
            f"echo {quoted_key} >> ~/.ssh/authorized_keys) && "
            "chmod 600 ~/.ssh/authorized_keys"
        )

        try:
            result = await run_command(
                honeypot,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("push_pending_ssh_key failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0:
            return {
                "ok": False,
                "error": f"Command exited {result.exit_status}: {result.output or '(no output)'}",
            }
        return {"ok": True, "honeypot": honeypot.name}


@celery_app.task(
    name="app.tasks.jobs.push_pending_ssh_key",
    # Same reasoning as run_remote_ssh_command above — a short, fixed
    # sequence of commands, not an apt run.
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def push_pending_ssh_key(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_push_pending_ssh_key(honeypot_id))


async def _push_superadmin_ssh_keys(honeypot_id: str, keys: list[str]) -> dict[str, Any]:
    """Append every key in `keys` to one honeypot's `authorized_keys`, for
    whichever account `Honeypot.username` already is — the "Push to every
    honeypot" button on My account → SSH public keys
    (`app/web/routes/auth.py`'s `push_own_ssh_keys`). `keys` is the caller's
    already-parsed, already-validated set (every superadmin's personal
    key(s) plus the app's own shared identity key) — this function just
    deploys it.

    Unlike `_push_pending_ssh_key` (which only ever targets an
    `AuthMethod.SSH_KEY` honeypot, since its whole point is rotating the
    app's *own* connection credential), this runs against any honeypot
    with a pinned host key regardless of auth method — a personal SSH key
    grants direct, independent access; it isn't tied to whatever the app
    itself currently authenticates with.

    Idempotent and strictly additive — `build_authorized_keys_append_command`
    only ever appends a key that isn't already present, never removing or
    rewriting a line, so a key added by hand is never at risk from this."""
    async with db_session.AsyncSessionLocal() as session:
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        if not honeypot.username:
            return {"ok": False, "error": "Honeypot has no configured username."}

        secret = await resolve_honeypot_credential(honeypot, session)
        app_settings = await get_or_create_app_settings(session)
        command = build_authorized_keys_append_command(honeypot.username, keys)

        try:
            result = await run_command(
                honeypot,
                secret,
                command,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("push_superadmin_ssh_keys failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0:
            return {
                "ok": False,
                "error": f"Command exited {result.exit_status}: {result.output or '(no output)'}",
            }
        return {"ok": True, "honeypot": honeypot.name}


@celery_app.task(
    name="app.tasks.jobs.push_superadmin_ssh_keys",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def push_superadmin_ssh_keys(honeypot_id: str, keys: list[str]) -> dict[str, Any]:
    return asyncio.run(_push_superadmin_ssh_keys(honeypot_id, keys))


# The onboarding script does a handful of local operations (useradd, a few
# file writes) plus one `apt-get update && apt-get install` — give it more
# headroom than the plain-local-commands push above.
_ONBOARDING_EXTRA_SECONDS = 90


async def _run_honeypot_onboarding(honeypot_id: str) -> dict[str, Any]:
    """Prepares a freshly-added, not-yet-managed honeypot for Honeypot Shelf —
    see `app.ssh.onboarding` for exactly what the script does and why this
    isn't a real `ansible-playbook` invocation.

    Connects using the *currently stored* credential — the one-time root
    (or root-equivalent) login the operator entered when adding this
    honeypot (`POST /honeypots`, same as any other honeypot — see
    `app.web.routes.honeypots.run_onboarding_endpoint`), since the whole
    point is to bootstrap a honeypot that has nothing configured for
    Honeypot Shelf's own shared identity yet. On success, switches the honeypot
    over to that identity (`username="honeypotshelf"`, `auth_method=SSH_KEY`,
    clearing the stored one-time secret) so every other feature (updates,
    terminal, power, ...) treats it exactly like any other SSH_KEY honeypot
    from then on — there is no separate "onboarded" flag to track.

    Requires a pinned host key fingerprint first, same as every other
    real connection this app makes — onboarding a honeypot is not an
    exception to "no trust on first use."
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)
        identity = await get_or_create_identity(session)
        script = build_onboarding_command(identity.public_key)

        try:
            result = await run_command(
                honeypot,
                secret,
                script,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _ONBOARDING_EXTRA_SECONDS,
            )
        except SSHConnectionError as exc:
            logger.warning("run_honeypot_onboarding failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        if result.exit_status != 0 or ONBOARD_SUCCESS_MARKER not in result.output:
            return {
                "ok": False,
                "error": (
                    f"Setup script exited {result.exit_status}: "
                    f"{result.output or '(no output)'}"
                ),
            }

        honeypot.username = ONBOARD_USERNAME
        honeypot.auth_method = AuthMethod.SSH_KEY
        honeypot.secret_encrypted = None
        await session.commit()

        return {"ok": True, "output": result.output}


@celery_app.task(
    name="app.tasks.jobs.run_honeypot_onboarding",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def run_honeypot_onboarding(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_run_honeypot_onboarding(honeypot_id))


async def _check_honeypot_readiness(honeypot_id: str) -> dict[str, Any]:
    """Runs `app.ssh.readiness`'s probes against one honeypot and stores the
    result on it (`Honeypot.readiness_checked_at`/`readiness_missing`) —
    not returned for its own sake to a caller blocking on this task's
    result the way most other tasks here are; every caller either fires
    this and forgets it (right after a host key is confirmed) or reloads
    the honeypot from the DB afterward (the "Re-check" button, the
    onboarding-with-credential route)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            result = await run_readiness_probes(honeypot, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("check_honeypot_readiness failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        honeypot.readiness_missing = missing_requirements(result)
        honeypot.readiness_checked_at = datetime.now(UTC)
        await session.commit()

        return {"ok": True, "missing": honeypot.readiness_missing}


@celery_app.task(
    name="app.tasks.jobs.check_honeypot_readiness",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_honeypot_readiness(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_check_honeypot_readiness(honeypot_id))


async def _fix_root_readiness(honeypot_id: str) -> dict[str, Any]:
    """Installs `ncurses-term` directly, using the honeypot's own
    already-configured credential — the readiness banner's "Install now"
    button for a honeypot that's connected as root (see
    `app.web.routes.honeypots.fix_readiness_directly_endpoint`, the only
    caller). No fresh credential, no sudoers file, no new user: every
    *other* readiness requirement is a sudo grant a root account never
    needs (`app.ssh.readiness`'s module docstring), so this is the only
    thing left for a root-connected honeypot to actually fix. Re-runs the
    readiness probes afterward either way, so the banner reflects reality
    even if the install itself failed (no network, no matching package)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)
        try:
            await run_command(
                honeypot,
                secret,
                DIRECT_FIX_COMMAND,
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + 30,
            )
        except SSHConnectionError as exc:
            logger.warning("fix_root_readiness failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

    return await _check_honeypot_readiness(honeypot_id)


@celery_app.task(
    name="app.tasks.jobs.fix_root_readiness",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def fix_root_readiness(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_fix_root_readiness(honeypot_id))


async def _refresh_all_honeypot_readiness() -> None:
    """Periodic sweep re-running the post-onboarding readiness check
    (`app.ssh.readiness`) for every honeypot with a pinned host key — same
    fan-out pattern and cadence (`FACTS_REFRESH_INTERVAL_SECONDS`) as
    `_refresh_all_honeypot_services`.

    Before this existed, `check_honeypot_readiness` only ever ran once,
    right after a host key was first trusted (or on an explicit "Re-check"/
    "Run initial setup" click) — so `Honeypot.readiness_missing` could go
    stale forever: ncurses-term or a sudoers grant removed by a later
    `apt-get autoremove` or a hand-edited sudoers file would never be
    reflected in the Overview banner unless someone happened to click
    "Re-check" again. This closes that gap the same way facts/packages/
    services already avoid it — a periodic sweep, not just an on-demand
    action.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Honeypot.id).where(
                Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None)
            )
        )
        honeypot_ids = [row[0] for row in result.all()]

    for honeypot_id in honeypot_ids:
        check_honeypot_readiness.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.refresh_all_honeypot_readiness")
def refresh_all_honeypot_readiness() -> None:
    asyncio.run(_refresh_all_honeypot_readiness())


def _due_honeypots[M](
    honeypots: list[M],
    *,
    last_checked_at: Callable[[M], datetime | None],
    override_seconds: Callable[[M], int | None],
    global_default_seconds: int,
    now: datetime,
) -> list[M]:
    """Filters a sweep's candidate honeypots down to the ones actually due,
    honoring each honeypot's own interval override (see `Honeypot.
    reachability_check_interval_seconds`/`facts_refresh_interval_seconds`)
    on top of the sweep's fixed Celery Beat tick rate. A honeypot never
    checked yet is always due.

    Generic over `_M` (rather than fixed to `Honeypot`) purely so
    `tests/test_due_honeypots.py` can exercise the interval math against a
    plain dataclass, no DB/ORM involved."""
    due: list[M] = []
    for honeypot in honeypots:
        last = last_checked_at(honeypot)
        if last is None:
            due.append(honeypot)
            continue
        effective_seconds = override_seconds(honeypot) or global_default_seconds
        if (now - last).total_seconds() >= effective_seconds:
            due.append(honeypot)
    return due


async def _ping_all_honeypots() -> None:
    """Cheap reachability sweep (TCP connect only, no auth) for the status
    badge shown in the UI, and — appending one `HoneypotReachabilitySample`
    row per honeypot actually checked — the Monitoring tab's "Availability"
    history. No new probe: this is the exact same check that already ran
    every tick to update `Honeypot.is_reachable`, just also kept instead of
    only ever overwriting those two columns with the latest value. Cadence
    is owned by Celery Beat (`REACHABILITY_CHECK_INTERVAL_SECONDS`, see
    `app.tasks.celery_app`), and a honeypot may additionally raise its own
    interval (never lower it below the tick rate) via
    `Honeypot.reachability_check_interval_seconds` — this job does the
    sweep, minus whichever honeypots aren't due yet, and returns."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Honeypot)
            .options(*without_details())
            .where(Honeypot.is_active, Honeypot.ip_address.is_not(None))
        )
        honeypots = _due_honeypots(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.last_ping_at,
            override_seconds=lambda m: m.reachability_check_interval_seconds,
            global_default_seconds=app_settings.reachability_check_interval_seconds,
            now=datetime.now(UTC),
        )
        if honeypots:
            # Configurable (Settings → Checks & retention) — see that
            # setting's own docstring for how this interacts with a large
            # fleet and the sweep interval.
            semaphore = asyncio.Semaphore(app_settings.reachability_check_concurrency)

            async def _check(honeypot: Honeypot) -> tuple[Honeypot, ReachabilityResult]:
                # ip_address can't be None here — filtered by the query above
                # — but the column stays nullable on Honeypot itself, so
                # mypy still sees `str | None` without this assert.
                assert honeypot.ip_address is not None
                async with semaphore:
                    outcome = await check_reachable(honeypot.ip_address, honeypot.port)
                    return honeypot, outcome

            results = await asyncio.gather(*(_check(m) for m in honeypots))

            now = datetime.now(UTC)
            for honeypot, outcome in results:
                was_reachable = honeypot.is_reachable
                honeypot.is_reachable = outcome.reachable
                honeypot.last_ping_at = now
                if outcome.reachable:
                    honeypot.unreachable_since = None
                    if was_reachable is False:
                        # Back again: whatever was acknowledged is over.
                        acknowledgements.clear(honeypot)
                    if was_reachable is not True or honeypot.reachable_since is None:
                        # Either the first successful check ever, or a
                        # fresh transition from unreachable — start (or
                        # restart) the clock, mirroring the
                        # `unreachable_since` logic below.
                        honeypot.reachable_since = now
                else:
                    honeypot.reachable_since = None
                    if was_reachable is not False or honeypot.unreachable_since is None:
                        # Either the first failing check ever, or a fresh
                        # transition from reachable — start (or restart) the
                        # clock. `was_reachable is not False` also covers
                        # `None` (never checked before), same as a brand-new
                        # outage.
                        honeypot.unreachable_since = now
                session.add(
                    HoneypotReachabilitySample(
                        honeypot_id=honeypot.id,
                        checked_at=now,
                        reachable=outcome.reachable,
                        latency_ms=outcome.latency_ms,
                    )
                )
            await session.commit()
            for honeypot, _outcome in results:
                await publish_honeypot_event(str(honeypot.id), KIND_STATUS)
            # One fleet-wide doorbell per sweep, not per honeypot — the
            # Dashboard/Map's live refresh only needs to know "something's
            # reachability changed somewhere", not how many times.
            await publish_fleet_event(KIND_STATUS)

            # Not gated on `app_settings.smtp_enabled` here — a webhook
            # rule fires regardless (see `_evaluate_unavailability_notifications`
            # / `notify_unavailable`/`notify_recovered`); each rule's own
            # delivery channel decides whether SMTP being off should skip it.
            await _evaluate_unavailability_notifications(session, app_settings, results, now)


async def _announce_health(
    session: AsyncSession,
    honeypot: Honeypot,
    *,
    kind: NotificationKind,
    rule_column: Any,
    current: list[str],
) -> None:
    """Send `kind` to the rules that asked for it when something in
    `current` (mount points, unit names) was not there last time, then
    remember `current`. A problem is therefore announced once when it
    appears, and again only after it went away and came back. Nothing is
    sent for the items already known — including when a rule is switched
    on while the problem is ongoing."""
    announced = dict(honeypot.health_announced or {})
    known = set(announced.get(kind.value, []))
    fresh = [item for item in current if item not in known]
    if sorted(known) != sorted(current):
        announced[kind.value] = sorted(current)
        honeypot.health_announced = announced
        await session.commit()
    if not fresh:
        return
    await session.refresh(honeypot, attribute_names=["companies"])
    rules = (await _matching_notification_rules(session, [honeypot], rule_column)).get(
        honeypot.id, []
    )
    if kind == NotificationKind.REBOOT_REQUIRED:
        # A pending reboot is about maintaining the honeypot: only for rule
        # owners who may write it, like everything else about updates.
        rules = [rule for rule in rules if can_write_honeypot(rule.user, honeypot)]
    if rules:
        await notify_health(
            await get_or_create_app_settings(session),
            rules=rules,
            honeypot=honeypot,
            kind=kind,
            details=", ".join(fresh),
            db=session,
        )


async def _matching_notification_rules(
    session: AsyncSession, honeypots: list[Honeypot], event_column: Any
) -> dict[uuid.UUID, list[NotificationRule]]:
    """Every active-user `NotificationRule` that applies to each of
    `honeypots` — directly (any of `rule.honeypots`, for a
    `scope=honeypot` rule), or via any company it belongs to (any of
    `rule.companies`, for a `scope=company` rule) — with `event_column`
    (e.g. `NotificationRule.notify_on_alert`) true. `honeypots` must
    already have `.companies` loaded (selectinload) — a company-scoped
    rule is resolved against that, not a fresh query, so adding a
    honeypot to a company picks up its rules on the very next sweep with
    no rule edit needed. Returns a dict keyed by honeypot id, `{}` if none
    match."""
    by_honeypot: dict[uuid.UUID, list[NotificationRule]] = {h.id: [] for h in honeypots}
    honeypot_ids = list(by_honeypot)
    if not honeypot_ids:
        return {}
    company_ids_by_honeypot = {h.id: {c.id for c in h.companies} for h in honeypots}
    all_company_ids = {cid for cids in company_ids_by_honeypot.values() for cid in cids}

    conditions = [NotificationRule.honeypots.any(Honeypot.id.in_(honeypot_ids))]
    if all_company_ids:
        conditions.append(NotificationRule.companies.any(Company.id.in_(all_company_ids)))
    result = await session.execute(
        select(NotificationRule)
        .options(selectinload(NotificationRule.user))
        .where(event_column.is_(True), or_(*conditions))
    )
    for rule in result.scalars().all():
        if not rule.user.is_active:
            continue
        if rule.scope == NotificationScope.HONEYPOT:
            covered = {honeypot.id for honeypot in rule.honeypots}
        else:
            rule_company_ids = {company.id for company in rule.companies}
            covered = {
                honeypot_id
                for honeypot_id, company_ids in company_ids_by_honeypot.items()
                if rule_company_ids & company_ids
            }
        # A rule outlives its owner's access: somebody taken out of a company
        # must stop hearing about its honeypots at once.
        for honeypot in honeypots:
            if honeypot.id in covered and can_see_honeypot(rule.user, honeypot):
                by_honeypot[honeypot.id].append(rule)
    return by_honeypot


async def _evaluate_unavailability_notifications(
    session: AsyncSession,
    app_settings: AppSettings,
    results: list[tuple[Honeypot, ReachabilityResult]],
    now: datetime,
) -> None:
    """For every honeypot this sweep just checked, evaluate each matching
    rule's own debounce (`unavailable_after_minutes`/
    `recovered_after_minutes`) and send at most one "it's down"
    notification per continuous outage, plus one "it's back" notification
    once it's been reachable again for long enough — see
    `app.db.models.notification_rule_state`'s own docstring for the exact
    state machine this implements. Requires each `honeypot` in `results`
    to already have `.companies` loaded."""
    honeypots = [honeypot for honeypot, _outcome in results]
    rules_by_honeypot = await _matching_notification_rules(
        session,
        honeypots,
        or_(NotificationRule.notify_on_unavailable, NotificationRule.notify_on_recovered),
    )
    rule_ids = {rule.id for rules in rules_by_honeypot.values() for rule in rules}
    if not rule_ids:
        return

    states_result = await session.execute(
        select(NotificationRuleState).where(
            NotificationRuleState.rule_id.in_(rule_ids),
            NotificationRuleState.honeypot_id.in_(rules_by_honeypot.keys()),
        )
    )
    states = {(s.rule_id, s.honeypot_id): s for s in states_result.scalars().all()}

    changed = False
    for honeypot, outcome in results:
        rules = rules_by_honeypot.get(honeypot.id)
        if not rules:
            continue
        for rule in rules:
            state = states.get((rule.id, honeypot.id))
            if state is None:
                state = NotificationRuleState(rule_id=rule.id, honeypot_id=honeypot.id)
                session.add(state)
                states[(rule.id, honeypot.id)] = state

            if outcome.reachable:
                if state.unavailable_notified_at is None:
                    continue
                if not rule.notify_on_recovered:
                    # Nothing more to track for this outage if this rule
                    # never wants a "recovered" notification at all.
                    state.unavailable_notified_at = None
                    changed = True
                    continue
                if state.recovered_notified_at is not None or honeypot.reachable_since is None:
                    continue
                elapsed_minutes = (
                    now - as_aware_utc(honeypot.reachable_since)
                ).total_seconds() / 60
                if elapsed_minutes >= rule.recovered_after_minutes:
                    state.recovered_notified_at = now
                    state.unavailable_notified_at = None
                    changed = True
                    await notify_recovered(
                        app_settings,
                        rule=rule,
                        honeypot=honeypot,
                        threshold_minutes=rule.recovered_after_minutes,
                        db=session,
                    )
                continue

            if state.recovered_notified_at is not None:
                state.recovered_notified_at = None
                changed = True
            if (
                not rule.notify_on_unavailable
                or state.unavailable_notified_at is not None
                or honeypot.unreachable_since is None
            ):
                continue
            elapsed_minutes = (now - as_aware_utc(honeypot.unreachable_since)).total_seconds() / 60
            if elapsed_minutes >= rule.unavailable_after_minutes:
                state.unavailable_notified_at = now
                changed = True
                await notify_unavailable(
                    app_settings,
                    rule=rule,
                    honeypot=honeypot,
                    threshold_minutes=rule.unavailable_after_minutes,
                    db=session,
                )
    if changed:
        await session.commit()


@celery_app.task(name="app.tasks.jobs.ping_all_honeypots")
def ping_all_honeypots() -> None:
    asyncio.run(_ping_all_honeypots())


async def _check_honeypot_reachability(honeypot_id: str) -> dict[str, Any]:
    """Same single check `_ping_all_honeypots` does per-honeypot in its
    fleet-wide sweep, exposed as its own task — the Monitoring tab's
    "Refresh now" button (`app.web.routes.honeypots.refresh_monitoring_
    endpoint`) fires this alongside `sample_honeypot_monitoring` so a
    manual refresh actually updates everything the page shows, not just
    the CPU/RAM/OpenCanary sample."""
    async with db_session.AsyncSessionLocal() as session:
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.ip_address:
            return {"ok": False, "error": "No IP address set."}

        outcome = await check_reachable(honeypot.ip_address, honeypot.port)
        now = datetime.now(UTC)
        if honeypot.is_reachable is False and outcome.reachable:
            # Back again: whatever was acknowledged is over.
            acknowledgements.clear(honeypot)
        honeypot.is_reachable = outcome.reachable
        honeypot.last_ping_at = now
        session.add(
            HoneypotReachabilitySample(
                honeypot_id=honeypot.id,
                checked_at=now,
                reachable=outcome.reachable,
                latency_ms=outcome.latency_ms,
            )
        )
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_STATUS)
        await publish_fleet_event(KIND_STATUS)
        return {"ok": True, "reachable": outcome.reachable}


@celery_app.task(
    name="app.tasks.jobs.check_honeypot_reachability",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_honeypot_reachability(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_check_honeypot_reachability(honeypot_id))


async def _refresh_honeypot_facts(honeypot_id: str) -> dict[str, Any]:
    """Connect to one honeypot and refresh its OS/kernel/arch/CPU/RAM/disk/
    uptime/process-count facts. Requires a pinned host key — honeypots
    without one are skipped."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            facts = await gather_facts(honeypot, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("refresh_honeypot_facts failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        honeypot.discovered_hostname = facts["hostname"]
        honeypot.os_version = facts["os_version"]
        honeypot.os_id = facts["os_id"]
        honeypot.kernel_version = facts["kernel_version"]
        honeypot.cpu_architecture = facts["cpu_architecture"]
        honeypot.cpu_cores = facts["cpu_cores"]
        honeypot.cpu_model = facts["cpu_model"]
        honeypot.ram_bytes = facts["ram_bytes"]
        honeypot.ram_speed_mhz = facts["ram_speed_mhz"]
        honeypot.disks = facts["disks"]
        honeypot.reboot_required = facts["reboot_required"]
        honeypot.uptime_seconds = facts["uptime_seconds"]
        honeypot.process_count = facts["process_count"]
        honeypot.filesystems = facts["filesystems"]
        honeypot.network_interfaces = facts["network_interfaces"]
        honeypot.supports_readonly_root = facts["supports_readonly_root"]
        # A fact that stopped being readable keeps its last value: a serial
        # number does not change because dmidecode failed once.
        hardware = facts["hardware"]
        honeypot.hw_vendor = hardware["vendor"] or honeypot.hw_vendor
        honeypot.hw_model = hardware["model"] or honeypot.hw_model
        honeypot.hw_serial = hardware["serial"] or honeypot.hw_serial
        if hardware["is_physical"] is not None:
            honeypot.is_physical = hardware["is_physical"]
        log_path_changed = False
        if (
            is_configurable(honeypot)
            and facts["opencanary_log_path"] is not None
            and facts["opencanary_log_path"] != honeypot.opencanary_log_path
        ):
            # A byte offset from the *previous* path means nothing against
            # a different file - keeping it risks either re-parsing
            # content already counted once (if the new file happens to be
            # smaller) or, worse, silently skipping real content the poll
            # has never actually seen (if it happens to be larger). Reset
            # to 0 so the very next poll reads this file from the start.
            honeypot.opencanary_log_path = facts["opencanary_log_path"]
            honeypot.opencanary_log_offset = 0
            log_path_changed = True
        honeypot.facts_updated_at = datetime.now(UTC)
        await session.commit()
        await _announce_health(
            session,
            honeypot,
            kind=NotificationKind.REBOOT_REQUIRED,
            rule_column=NotificationRule.notify_on_reboot_required,
            current=["yes"] if honeypot.reboot_required else [],
        )
        await publish_honeypot_event(honeypot_id, KIND_FACTS)

        # The default list applies until someone edits it, so every
        # honeypot is read unless its list was deliberately emptied.
        rows = await watched_files.list_files(session, honeypot.id)
        has_watched_files = bool(rows) or watched_files.needs_defaults(honeypot, rows)
        if has_watched_files:
            check_watched_files.delay(honeypot_id)

        if log_path_changed:
            # Don't make an operator who just fixed their config (or
            # re-ran Initialize) wait out a full poll interval on top of
            # the facts refresh they already triggered - e.g. confirmed
            # live: a honeypot's log_path defaulted to the legacy tmpfs
            # path until its first facts refresh corrected it to the
            # platform-appropriate one (app.ssh.platform_detect), and the
            # Activity tab stayed empty until the next scheduled poll
            # picked that correction up.
            poll_honeypot_canary_log.delay(honeypot_id)

        return {"ok": True}


async def _announce_warranties() -> int:
    """Tell the rules that asked for it about every honeypot whose warranty
    ends within the rule's own `warranty_notice_days` (or has ended) —
    once per rule and recorded end date: `Honeypot.health_announced`
    remembers `warranty:<rule id>` -> the end date already announced, so a
    renewed warranty (a new date) is announced again when its time comes.
    Only to rule owners who may write the honeypot: a warranty is about
    maintaining it, like a pending reboot. Returns how many were sent."""
    sent = 0
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Honeypot)
            .options(*without_details(Honeypot.health_announced))
            .where(Honeypot.warranty_until.is_not(None))
        )
        honeypots = [h for h in result.scalars().all() if hardware_inventory.applies(h)]
        if not honeypots:
            return 0
        rules_by_honeypot = await _matching_notification_rules(
            session, honeypots, NotificationRule.notify_on_warranty_ending
        )
        today = datetime.now(UTC).date()
        for honeypot in honeypots:
            days_left = hardware_inventory.warranty_days_left(honeypot, today)
            if days_left is None or honeypot.warranty_until is None:
                continue
            ends = honeypot.warranty_until.isoformat()
            announced = dict(honeypot.health_announced or {})
            due = [
                rule
                for rule in rules_by_honeypot.get(honeypot.id, [])
                if days_left <= rule.warranty_notice_days
                and announced.get(f"warranty:{rule.id}") != [ends]
                and can_write_honeypot(rule.user, honeypot)
            ]
            if not due:
                continue
            for rule in due:
                announced[f"warranty:{rule.id}"] = [ends]
            honeypot.health_announced = announced
            await session.commit()
            details = (
                f"warranty ended on {ends}"
                if days_left < 0
                else f"warranty ends on {ends}, in {days_left} day(s)"
            )
            await notify_health(
                app_settings,
                rules=due,
                honeypot=honeypot,
                kind=NotificationKind.WARRANTY_ENDING,
                details=details,
                db=session,
            )
            sent += len(due)
    return sent


@celery_app.task(name="app.tasks.jobs.announce_warranties")
def announce_warranties() -> int:
    return asyncio.run(_announce_warranties())


# A report that could not be delivered is tried again this much later, this
# many times in all.
_REPORT_RETRY_SECONDS = 900
_REPORT_ATTEMPTS = 3


async def _send_due_reports() -> int:
    """Queue every regular report whose time has come, one task each.
    `next_run_at` moves on before anything is sent, and only for the run
    that moves it, so a report never goes out twice."""
    queued = 0
    async with db_session.AsyncSessionLocal() as session:
        now = datetime.now(UTC)
        result = await session.execute(
            select(NotificationReport)
            .join(NotificationReport.user)
            .where(
                NotificationReport.is_enabled.is_(True),
                NotificationReport.next_run_at <= now,
                User.is_active.is_(True),
            )
        )
        for report in result.scalars().all():
            due = report.next_run_at
            if due is None:
                continue
            claimed = await session.execute(
                update(NotificationReport)
                .where(NotificationReport.id == report.id, NotificationReport.next_run_at == due)
                .values(next_run_at=reports.next_run(report, now), updated_at=report.updated_at)
                .execution_options(synchronize_session=False)
                .returning(NotificationReport.id)
            )
            if claimed.scalar_one_or_none() is None:
                continue
            await session.commit()
            send_report.delay(str(report.id), as_aware_utc(due).isoformat())
            queued += 1
    return queued


@celery_app.task(name="app.tasks.jobs.send_due_reports")
def send_due_reports() -> int:
    return asyncio.run(_send_due_reports())


async def _send_report(
    report_id: str,
    at: str,
    recipients: list[str] | None = None,
    attempt: int = 1,
    manual: bool = False,
) -> int:
    """Send one report as of `at`, and try the addresses that failed again
    later. Returns how many failed."""
    async with db_session.AsyncSessionLocal() as session:
        report = await session.get(
            NotificationReport,
            uuid.UUID(report_id),
            options=[selectinload(NotificationReport.user)],
        )
        if report is None or not report.user.is_active or not (report.is_enabled or manual):
            return 0
        failed = await reports.send(
            session,
            report.user,
            report,
            datetime.fromisoformat(at),
            recipients=recipients,
            even_if_quiet=manual,
        )
    if failed and not manual and attempt < _REPORT_ATTEMPTS:
        send_report.apply_async(
            args=[report_id, at, failed, attempt + 1], countdown=_REPORT_RETRY_SECONDS
        )
    return len(failed)


async def _report_failed(
    report_id: str, at: str, recipients: list[str] | None, attempt: int, manual: bool
) -> None:
    """The report could not even be put together: try again later, and in
    the end say so in the owner's history."""
    if not manual and attempt < _REPORT_ATTEMPTS:
        send_report.apply_async(
            args=[report_id, at, recipients, attempt + 1], countdown=_REPORT_RETRY_SECONDS
        )
        return
    async with db_session.AsyncSessionLocal() as session:
        report = await session.get(
            NotificationReport,
            uuid.UUID(report_id),
            options=[selectinload(NotificationReport.user)],
        )
        if report is None:
            return
        for address in recipients or reports.recipients_of(report, report.user):
            session.add(
                NotificationLog(
                    user_id=report.user_id,
                    kind=NotificationKind.REPORT,
                    channel=NotificationChannel.EMAIL,
                    target=address,
                    success=False,
                    error="The report could not be put together — see the worker log for details.",
                )
            )
        await session.commit()


@celery_app.task(name="app.tasks.jobs.send_report", soft_time_limit=270)
def send_report(
    report_id: str,
    at: str,
    recipients: list[str] | None = None,
    attempt: int = 1,
    manual: bool = False,
) -> int:
    try:
        return asyncio.run(_send_report(report_id, at, recipients, attempt, manual))
    except Exception:  # also Celery's SoftTimeLimitExceeded
        logger.exception("Sending a regular report failed")
        asyncio.run(_report_failed(report_id, at, recipients, attempt, manual))
        return 0


_WATCHED_FILES_ACTOR = "watched files (automatic)"


async def _apply_default_watched_files(
    session: AsyncSession, honeypot: Honeypot, secret: str | None, app_settings: AppSettings
) -> list[HoneypotWatchedFile]:
    """Give a honeypot nobody has edited the list of the default watched
    files, with the login account's own `authorized_keys` (its home found
    with `getent`, never `~`)."""
    home: str | None = None
    if honeypot.username:
        try:
            result = await run_command(
                honeypot,
                secret,
                watched_files.home_lookup_command(honeypot.username),
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
            output = result.output.strip()
            home = output.splitlines()[0] if output else None
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("watched files: home lookup failed for %s: %s", honeypot.name, exc)
    await watched_files.set_paths(
        session, honeypot, watched_files.default_paths(honeypot, home), by_person=False
    )
    return await watched_files.list_files(session, honeypot.id)


async def _check_watched_files(honeypot_id: str) -> dict[str, Any]:
    """Read one honeypot's watched files and record what changed since the
    last reading (`app.services.watched_files`): an audit entry per file
    (so it is on the History tab) and a notification to the rules that
    asked for one."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        secret = await resolve_honeypot_credential(honeypot, session)
        rows = await watched_files.list_files(session, honeypot.id)
        if watched_files.needs_defaults(honeypot, rows):
            rows = await _apply_default_watched_files(session, honeypot, secret, app_settings)
        if not rows:
            return {"ok": True, "changed": 0}
        try:
            result = await run_command(
                honeypot,
                secret,
                watched_files.build_command([row.path for row in rows]),
                app_settings.ssh_connect_timeout,
                app_settings.ssh_connect_timeout + _SSH_COMMAND_EXTRA_SECONDS,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("check_watched_files failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}
        readings = watched_files.parse_output(result.output, len(rows))
        now = datetime.now(UTC)
        changes = []
        for index, row in enumerate(rows):
            if index not in readings:
                continue
            state, content = readings[index]
            change = watched_files.apply_reading(row, state, content, now)
            if change is not None:
                changes.append(change)
        await session.commit()
        for change in changes:
            await log_event(
                session,
                actor=_WATCHED_FILES_ACTOR,
                action="honeypot.watched_file.change",
                summary=f"Watched file {change.path} changed: {change.summary}",
                target_type="honeypot",
                target_id=honeypot.id,
                target_label=honeypot.name,
                details={"path": change.path},
            )
        if changes:
            await session.refresh(honeypot, attribute_names=["companies"])
            rules = (
                await _matching_notification_rules(
                    session, [honeypot], NotificationRule.notify_on_file_changed
                )
            ).get(honeypot.id, [])
            if rules:
                await notify_health(
                    app_settings,
                    rules=rules,
                    honeypot=honeypot,
                    kind=NotificationKind.FILE_CHANGED,
                    details="; ".join(f"{c.path} ({c.summary})" for c in changes),
                    db=session,
                )
        return {"ok": True, "changed": len(changes)}


@celery_app.task(
    name="app.tasks.jobs.check_watched_files",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def check_watched_files(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_check_watched_files(honeypot_id))


@celery_app.task(name="app.tasks.jobs.refresh_honeypot_facts")
def refresh_honeypot_facts(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_refresh_honeypot_facts(honeypot_id))


async def _refresh_all_honeypot_facts() -> None:
    """Periodic sweep scheduling a facts refresh for every honeypot with a
    pinned host key. Its cadence (`FACTS_REFRESH_INTERVAL_SECONDS`) is owned
    by Celery Beat — see `app.tasks.celery_app` — and a honeypot may raise
    its own interval via `Honeypot.facts_refresh_interval_seconds` (see
    `_due_honeypots`).

    This only *enqueues* per-honeypot tasks rather than awaiting them inline,
    so a slow or unreachable honeypot can't make this sweep itself run long
    enough to hit the default task time limit — each `refresh_honeypot_facts`
    task gets its own budget instead.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Honeypot)
            .where(Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None))
            .options(*without_details())
        )
        honeypots = _due_honeypots(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.facts_updated_at,
            override_seconds=lambda m: m.facts_refresh_interval_seconds,
            global_default_seconds=app_settings.facts_refresh_interval_seconds,
            now=datetime.now(UTC),
        )
        honeypot_ids = [m.id for m in honeypots]

    for honeypot_id in honeypot_ids:
        refresh_honeypot_facts.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.refresh_all_honeypot_facts")
def refresh_all_honeypot_facts() -> None:
    asyncio.run(_refresh_all_honeypot_facts())


async def _refresh_honeypot_packages(honeypot_id: str) -> dict[str, Any]:
    """Connect to one honeypot and refresh its installed-package snapshot
    (apt/flatpak/snap, with versions). Requires a pinned host key — honeypots
    without one are skipped. Replaces the honeypot's whole `HoneypotPackage`
    set in one transaction (delete-then-bulk-insert) rather than diffing,
    since this is a snapshot of "what's installed right now," not a
    history."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            packages = await gather_packages(honeypot, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("refresh_honeypot_packages failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        await session.execute(
            delete(HoneypotPackage).where(HoneypotPackage.honeypot_id == honeypot.id)
        )
        session.add_all(
            HoneypotPackage(
                honeypot_id=honeypot.id,
                source=entry["source"],
                name=entry["name"],
                version=entry["version"],
                held=entry["held"],
            )
            for entry in packages
        )
        honeypot.packages_updated_at = datetime.now(UTC)
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_PACKAGES)

        return {"ok": True, "package_count": len(packages)}


@celery_app.task(name="app.tasks.jobs.refresh_honeypot_packages")
def refresh_honeypot_packages(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_refresh_honeypot_packages(honeypot_id))


async def _refresh_all_honeypot_packages() -> None:
    """Periodic sweep scheduling a package refresh for every honeypot with a
    pinned host key — same fan-out pattern (and the same
    `FACTS_REFRESH_INTERVAL_SECONDS` Beat cadence) as
    `_refresh_all_honeypot_facts`, for the same reason: this only enqueues, it
    never awaits the refreshes inline, so one slow/unreachable honeypot can't
    hold up the rest.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Honeypot.id).where(
                Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None)
            )
        )
        honeypot_ids = [row[0] for row in result.all()]

    for honeypot_id in honeypot_ids:
        refresh_honeypot_packages.delay(str(honeypot_id))


async def _refresh_honeypot_services(honeypot_id: str) -> dict[str, Any]:
    """Connect to one honeypot and refresh its systemd service-unit
    snapshot. Requires a pinned host key — honeypots without one are
    skipped. Same delete-then-bulk-insert replace as
    `_refresh_honeypot_packages`, and the same reasoning: a snapshot of
    "what's running right now," not a history of state changes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            services = await gather_services(honeypot, secret, app_settings.ssh_connect_timeout)
        except SSHConnectionError as exc:
            logger.warning("refresh_honeypot_services failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        await session.execute(
            delete(HoneypotService).where(HoneypotService.honeypot_id == honeypot.id)
        )
        session.add_all(
            HoneypotService(
                honeypot_id=honeypot.id,
                unit=entry["unit"][:255],
                load_state=entry["load_state"][:32],
                active_state=entry["active_state"][:32],
                sub_state=entry["sub_state"][:32],
                description=entry["description"][:500],
            )
            for entry in services
        )
        honeypot.services_updated_at = datetime.now(UTC)
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_SERVICES)
        await _announce_health(
            session,
            honeypot,
            kind=NotificationKind.SERVICE_FAILED,
            rule_column=NotificationRule.notify_on_service_failed,
            current=sorted(
                entry["unit"][:255] for entry in services if entry["active_state"] == "failed"
            ),
        )

        return {"ok": True, "service_count": len(services)}


@celery_app.task(name="app.tasks.jobs.refresh_honeypot_services")
def refresh_honeypot_services(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_refresh_honeypot_services(honeypot_id))


async def _refresh_all_honeypot_services() -> None:
    """Periodic sweep scheduling a service-list refresh for every honeypot
    with a pinned host key — same fan-out pattern and cadence
    (`FACTS_REFRESH_INTERVAL_SECONDS`) as `_refresh_all_honeypot_packages`."""
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Honeypot.id).where(
                Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None)
            )
        )
        honeypot_ids = [row[0] for row in result.all()]

    for honeypot_id in honeypot_ids:
        refresh_honeypot_services.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.refresh_all_honeypot_services")
def refresh_all_honeypot_services() -> None:
    asyncio.run(_refresh_all_honeypot_services())


async def _sample_honeypot_monitoring(honeypot_id: str) -> dict[str, Any]:
    """Connect to one honeypot and take one CPU/RAM/disk/failed-services
    sample for the Monitoring tab. Requires a pinned host key — honeypots
    without one are skipped. Unlike facts/packages/services, this *appends*
    a new row rather than replacing a snapshot — it's a history, purged
    separately by `purge_old_monitoring_samples`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            sample = await gather_monitoring_sample(
                honeypot, secret, app_settings.ssh_connect_timeout
            )
        except SSHConnectionError as exc:
            logger.warning("sample_honeypot_monitoring failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

        now = datetime.now(UTC)
        session.add(
            HoneypotMonitoringSample(
                honeypot_id=honeypot.id,
                sampled_at=now,
                cpu_percent=sample["cpu_percent"],
                load1=sample["load1"],
                load5=sample["load5"],
                load15=sample["load15"],
                ram_used_bytes=sample["ram_used_bytes"],
                ram_total_bytes=sample["ram_total_bytes"],
                network_io=sample["network_io"],
                disk_io=sample["disk_io"],
                filesystems=sample["filesystems"],
                failed_services_count=sample["failed_services_count"],
                opencanary_active=sample["opencanary_active"],
            )
        )
        honeypot.monitoring_updated_at = now
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_MONITORING)

        return {"ok": True}


@celery_app.task(
    name="app.tasks.jobs.sample_honeypot_monitoring",
    # The `sleep 1` baked into MONITORING_COMMAND plus normal SSH connect
    # overhead — comfortably under a minute even for a slow/distant host.
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def sample_honeypot_monitoring(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_sample_honeypot_monitoring(honeypot_id))


async def _monitor_all_honeypots() -> None:
    """Periodic sweep scheduling a monitoring sample for every honeypot with
    a pinned host key, minus whichever aren't due yet under their own
    `Honeypot.monitoring_interval_seconds` override (see `_due_honeypots`) —
    same fan-out-only pattern as the other sweeps, cadence owned by Celery
    Beat (`MONITORING_INTERVAL_SECONDS`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Honeypot)
            .where(Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None))
            .options(*without_details())
        )
        honeypots = _due_honeypots(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.monitoring_updated_at,
            override_seconds=lambda m: m.monitoring_interval_seconds,
            global_default_seconds=app_settings.monitoring_interval_seconds,
            now=datetime.now(UTC),
        )
        honeypot_ids = [m.id for m in honeypots]

    for honeypot_id in honeypot_ids:
        sample_honeypot_monitoring.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.monitor_all_honeypots")
def monitor_all_honeypots() -> None:
    asyncio.run(_monitor_all_honeypots())


async def _forecast_honeypot_disks(honeypot_id: str) -> dict[str, Any]:
    """Recompute `Honeypot.disk_forecast` from the last week of monitoring
    samples (app.services.disk_forecast). No SSH — database only."""
    async with db_session.AsyncSessionLocal() as session:
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        now = datetime.now(UTC)
        result = await session.execute(
            select(HoneypotMonitoringSample.sampled_at, HoneypotMonitoringSample.filesystems)
            .where(
                HoneypotMonitoringSample.honeypot_id == honeypot.id,
                HoneypotMonitoringSample.sampled_at >= now - disk_forecast.WINDOW,
            )
            .order_by(HoneypotMonitoringSample.sampled_at)
        )
        rows = [(as_aware_utc(sampled_at), filesystems) for sampled_at, filesystems in result.all()]
        honeypot.disk_forecast = disk_forecast.forecast_filesystems(rows, now) or None
        await session.commit()
        await _announce_health(
            session,
            honeypot,
            kind=NotificationKind.DISK_FULL,
            rule_column=NotificationRule.notify_on_disk_full,
            current=sorted(
                mount
                for mount, forecast in (honeypot.disk_forecast or {}).items()
                if forecast.get("days_until_full") is not None
                and forecast["days_until_full"] <= HEALTH_DISK_FULL_DAYS
            ),
        )
        return {"ok": True, "mounts": len(honeypot.disk_forecast or {})}


@celery_app.task(name="app.tasks.jobs.forecast_honeypot_disks")
def forecast_honeypot_disks(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_forecast_honeypot_disks(honeypot_id))


async def _forecast_all_honeypot_disks() -> None:
    """Hourly fan-out — one `forecast_honeypot_disks` per honeypot that has
    monitoring data, never awaited inline."""
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Honeypot.id).where(
                Honeypot.is_active, Honeypot.monitoring_updated_at.is_not(None)
            )
        )
        honeypot_ids = [row[0] for row in result.all()]
    for honeypot_id in honeypot_ids:
        forecast_honeypot_disks.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.forecast_all_honeypot_disks")
def forecast_all_honeypot_disks() -> None:
    asyncio.run(_forecast_all_honeypot_disks())


def _note_host_key_change(honeypot: Honeypot, exc: SSHConnectionError) -> bool:
    """Record on `honeypot` that it answered with a different key than the
    pinned one, if that is what `exc` says and it isn't recorded already.
    Called from the OpenCanary log poll: the one connection every pinned
    honeypot gets regularly, so it is where a changed key is noticed.
    Returns whether anything changed."""
    presented = exc.presented_fingerprint if isinstance(exc, HostKeyMismatchError) else None
    if not presented or presented == honeypot.host_key_changed_fingerprint:
        return False
    honeypot.host_key_changed_fingerprint = presented
    honeypot.host_key_changed_at = datetime.now(UTC)
    return True


async def _locate_sources(session: AsyncSession, rows: list[HoneypotEvent]) -> None:
    """Note where each event's source is and whose network it belongs to.
    Best-effort, resolved once at ingestion time — see
    `app.services.geoip`'s module docstring. One reader for the whole
    batch: no point re-checking `GeoipDatabase.updated_at` for every event
    in the same poll."""
    geoip_reader = await get_geoip_reader(session)
    asn_reader = await get_asn_reader(session)
    for row in rows:
        geo = geoip_lookup(geoip_reader, row.src_ip) if geoip_reader is not None else None
        if geo is not None:
            row.src_country_code = geo.country_code
            row.src_country_name = geo.country_name
            row.src_city_name = geo.city_name
            row.src_latitude = geo.latitude
            row.src_longitude = geo.longitude
        provider = lookup_provider(asn_reader, row.src_ip)
        if provider is not None:
            row.src_asn, row.src_as_name = provider.asn, provider.name


async def _read_new_events(
    honeypot: Honeypot, secret: str | None, app_settings: AppSettings
) -> tuple[list[HoneypotEvent], bool, bool]:
    """`(events, read, more)`: what is new in the honeypot's log, whether
    the log was read at all, and whether another part of it is waiting.
    Moves the honeypot's place in the log."""
    if is_configurable(honeypot):
        result = await poll_log(
            honeypot,
            secret,
            app_settings.ssh_connect_timeout,
            path=honeypot.opencanary_log_path,
        )
        if result.new_offset >= 0:
            honeypot.opencanary_log_offset = result.new_offset
        # Skip OpenCanary's own internal/operational log lines ("General
        # message", "Debug message", a crash-loop's repeated startup
        # banner, ...) — never a real alert, and storing them flooded the
        # Activity tab/Dashboard with noise unrelated to actual attacker
        # activity (found live: a crash-looping opencanaryd logged its own
        # startup sequence every few seconds). See
        # app.services.opencanary_logtypes.is_internal_logtype.
        events = [
            build_event(honeypot, payload)
            for payload in result.events
            if not is_internal_logtype(payload.get("logtype"))
        ]
        return events, result.new_offset >= 0, False

    part = await poll_json_log(honeypot, secret, app_settings.ssh_connect_timeout)
    honeypot.log_unreadable = not part.readable
    if part.offset is None:
        return [], False, False
    honeypot.opencanary_log_offset, honeypot.log_inode = part.offset, part.inode
    # A log found on a honeypot just added can reach years back; what is
    # past the retention would only be deleted again tonight.
    oldest = datetime.now(UTC) - timedelta(days=effective_event_retention_days(app_settings))
    events = [build_foreign_event(honeypot, line) for line in part.events]
    return [event for event in events if event.occurred_at >= oldest], True, part.more


async def _log_place(session: AsyncSession, honeypot_id: uuid.UUID) -> tuple[Any, ...]:
    """Which log is read and how far, as stored now; locks the honeypot
    until the commit."""
    with session.no_autoflush:
        result = await session.execute(
            select(
                Honeypot.opencanary_log_path, Honeypot.opencanary_log_offset, Honeypot.log_inode
            )
            .where(Honeypot.id == honeypot_id)
            .with_for_update()
        )
    row = result.one_or_none()
    return tuple(row) if row is not None else ()


def _is_history(honeypot: Honeypot, event: HoneypotEvent) -> bool:
    """From before a Cowrie or Dionaea honeypot was added: stored, but no
    news to anybody."""
    return not is_configurable(honeypot) and event.occurred_at < as_aware_utc(honeypot.created_at)


async def _poll_honeypot_canary_log(honeypot_id: str) -> dict[str, Any]:
    """Connect to one honeypot, read whatever's new in its OpenCanary log
    since the last poll, and store each new line as a `HoneypotEvent`
    (`source="ssh_poll"`) — the Activity tab. Requires a pinned host key —
    honeypots without one are skipped, same as monitoring/facts sampling.

    Advances `Honeypot.opencanary_log_offset` even on a poll that found
    zero new events — nothing new since last time is the common case, not
    an error."""
    async with db_session.AsyncSessionLocal() as session:
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)
        app_settings = await get_or_create_app_settings(session)

        place = (
            honeypot.opencanary_log_path,
            honeypot.opencanary_log_offset,
            honeypot.log_inode,
        )
        try:
            new_rows, was_read, more = await _read_new_events(honeypot, secret, app_settings)
        except SSHConnectionError as exc:
            logger.warning("poll_honeypot_canary_log failed for %s: %s", honeypot.name, exc)
            if _note_host_key_change(honeypot, exc):
                await session.commit()
                await publish_honeypot_event(honeypot_id, KIND_STATUS)
                await publish_fleet_event(KIND_STATUS)
            return {"ok": False, "error": str(exc)}

        # Another poll (the sweep and "Refresh now" at once) stored this part
        # meanwhile, or somebody changed the path: storing it as well would
        # count every event twice.
        if await _log_place(session, honeypot.id) != place:
            return {"ok": True, "new_events": 0}

        # Connected with the pinned key — whatever answered differently
        # before (if anything did) is gone.
        honeypot.host_key_changed_fingerprint = None
        honeypot.host_key_changed_at = None

        now = datetime.now(UTC)
        honeypot.opencanary_log_polled_at = now
        if honeypot.log_unreadable:
            await session.commit()
            await publish_honeypot_event(honeypot_id, KIND_ACTIVITY)
            return {
                "ok": False,
                "error": f'The log "{honeypot.opencanary_log_path}" was not found, or the '
                f'account "{honeypot.username}" may not read it.',
            }
        # Sources on the ignore list are stored but stay quiet — no
        # notification, no syslog forward, no part in any count.
        await session.refresh(honeypot, attribute_names=["companies"])
        ignored_networks = await ignored_sources.networks_for(session, honeypot)
        for row in new_rows:
            row.ignored = ignored_sources.matches(row.src_ip, ignored_networks)
        loud_rows = [
            row for row in new_rows if not row.ignored and not _is_history(honeypot, row)
        ]
        await _locate_sources(session, new_rows)
        session.add_all(new_rows)
        if was_read:
            # A successful poll — the log file was reached and read,
            # whether or not it held any new *alert* lines this time — is
            # itself proof the honeypot is up. Gating this on new events
            # instead (the original shape) meant a
            # quiet, healthy honeypot with no attacker traffic could sit
            # marked "offline" on the Dashboard indefinitely once internal
            # log noise stopped propping last_seen_at up by accident — see
            # app.services.honeypot_status's module docstring on why this
            # signal exists independently of SSH reachability at all.
            honeypot.last_seen_at = now
            # No "connecting client" to read an IP from for a pull, unlike
            # the push endpoint — the honeypot's own configured address is
            # the closest equivalent or "last seen alive at".
            honeypot.last_seen_ip = honeypot.ip_address
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_ACTIVITY)
        if loud_rows:
            # Dashboard/Map only care once there's actually something new
            # to show — no point waking every viewer's socket on a poll
            # that ingested nothing.
            await publish_fleet_event(KIND_ACTIVITY)
        for row in loud_rows:
            await forward_honeypot_event_to_syslog(session, honeypot, row)

        if loud_rows:
            # Not gated on `app_settings.smtp_enabled` here — a webhook
            # rule fires regardless (see `notify_alert`); each rule's own
            # delivery channel decides whether SMTP being off should skip it.
            await session.refresh(honeypot, attribute_names=["companies"])
            rules_by_honeypot = await _matching_notification_rules(
                session, [honeypot], NotificationRule.notify_on_alert
            )
            rules = rules_by_honeypot.get(honeypot.id, [])
            if rules:
                for row in loud_rows:
                    wanted = [rule for rule in rules if rule.wants_alert(row.event_type)]
                    if not wanted:
                        continue
                    await notify_alert(
                        app_settings,
                        rules=wanted,
                        honeypot=honeypot,
                        event_type=row.event_type,
                        event_label=logtype_label(row.event_type),
                        src_ip=row.src_ip,
                        occurred_at=row.occurred_at,
                        db=session,
                    )

        if more:
            poll_honeypot_canary_log.delay(honeypot_id)
        return {"ok": True, "new_events": len(new_rows)}


@celery_app.task(
    name="app.tasks.jobs.poll_honeypot_canary_log",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def poll_honeypot_canary_log(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_poll_honeypot_canary_log(honeypot_id))


async def _poll_all_honeypot_canary_logs() -> None:
    """Periodic sweep scheduling a log poll for every honeypot with a
    pinned host key, minus whichever aren't due yet under their own
    `Honeypot.opencanary_log_poll_interval_seconds` override (see
    `_due_honeypots`) — same fan-out-only pattern as the other sweeps,
    cadence owned by Celery Beat (`OPENCANARY_LOG_POLL_INTERVAL_SECONDS`)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        result = await session.execute(
            select(Honeypot)
            .where(Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None))
            .options(*without_details())
        )
        honeypots = _due_honeypots(
            list(result.scalars().all()),
            last_checked_at=lambda m: m.opencanary_log_polled_at,
            override_seconds=lambda m: m.opencanary_log_poll_interval_seconds,
            global_default_seconds=app_settings.opencanary_log_poll_interval_seconds,
            now=datetime.now(UTC),
        )
        honeypot_ids = [m.id for m in honeypots]

    for honeypot_id in honeypot_ids:
        poll_honeypot_canary_log.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.poll_all_honeypot_canary_logs")
def poll_all_honeypot_canary_logs() -> None:
    asyncio.run(_poll_all_honeypot_canary_logs())


async def _check_unusual_events() -> int:
    """Tell the rules that asked about attacks from inside the network,
    spikes and addresses on several honeypots; how many were sent. See
    `app.services.unusual_events`."""
    columns = {
        NotificationKind.INTERNAL_SOURCE: NotificationRule.notify_on_internal_source,
        NotificationKind.EVENT_SPIKE: NotificationRule.notify_on_event_spike,
        NotificationKind.MULTI_HONEYPOT: NotificationRule.notify_on_multi_honeypot,
    }
    async with db_session.AsyncSessionLocal() as session:
        # Most installations have no such rule: one cheap question, done.
        asked = await session.scalar(
            select(NotificationRule.id)
            .where(or_(*(column.is_(True) for column in columns.values())))
            .limit(1)
        )
        if asked is None:
            return 0
        honeypots = list(
            (
                await session.execute(
                    select(Honeypot)
                    .options(*without_details())
                    .where(Honeypot.is_active)
                )
            ).scalars()
        )
        rules = {
            kind: await _matching_notification_rules(session, honeypots, column)
            for kind, column in columns.items()
        }
        findings = await unusual_events.check(session, honeypots, rules)
        if findings:
            app_settings = await get_or_create_app_settings(session)
            for finding in findings:
                attempted = await notify_unusual(
                    app_settings,
                    rule=finding.rule,
                    honeypot=finding.honeypot,
                    kind=finding.kind,
                    details=finding.details,
                    extra=finding.context,
                    db=session,
                )
                if not attempted and not finding.muted:
                    await unusual_events.forget(session, finding)
        return len(findings)


@celery_app.task(name="app.tasks.jobs.check_unusual_events")
def check_unusual_events() -> int:
    return asyncio.run(_check_unusual_events())


async def _reapply_ignored_sources() -> dict[str, Any]:
    """After the ignore list changed: mark or unmark the events already
    stored (`app.services.ignored_sources.reapply`)."""
    async with db_session.AsyncSessionLocal() as session:
        changed = await ignored_sources.reapply(session)
    if changed:
        await publish_fleet_event(KIND_ACTIVITY)
    return {"ok": True, "changed": changed}


@celery_app.task(name="app.tasks.jobs.reapply_ignored_sources")
def reapply_ignored_sources() -> dict[str, Any]:
    return asyncio.run(_reapply_ignored_sources())


# Retention deletes run in batches of this many rows, each its own
# transaction: one huge DELETE would hold its locks (and grow the WAL) for
# as long as it takes to remove months of rows, and an `IN (...)` list
# longer than ~32k ids exceeds asyncpg's bind-parameter limit.
_DELETE_BATCH_SIZE = 5_000


async def _delete_in_batches(
    session: AsyncSession,
    model: Any,
    time_column: Any,
    conditions: tuple[Any, ...],
) -> int:
    """Delete every `model` row matching `conditions`, oldest first
    (`time_column`), `_DELETE_BATCH_SIZE` at a time, committing after each
    batch. Oldest first, so an interrupted purge never leaves a hole in
    the middle of the hash-chained audit log. Returns how many went."""
    deleted = 0
    while True:
        ids = (
            (
                await session.execute(
                    select(model.id)
                    .where(*conditions)
                    .order_by(time_column)
                    .limit(_DELETE_BATCH_SIZE)
                )
            )
            .scalars()
            .all()
        )
        if not ids:
            return deleted
        await session.execute(delete(model).where(model.id.in_(ids)))
        await session.commit()
        deleted += len(ids)


_EVENT_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_events() -> None:
    """Delete `HoneypotEvent` rows older than the event retention (Settings →
    Checks & retention, falling back to `EVENT_RETENTION_DAYS` from `.env` —
    `app.core.app_settings.effective_event_retention_days`)
    — a fixed daily sweep referenced by `app.tasks.celery_app`'s
    `beat_schedule` since this project's very first commit, but never
    actually implemented until now: nothing ever purged old events, so
    `EVENT_RETENTION_DAYS` was a silent no-op and this table only ever grew.
    `EVENT_RETENTION_DAYS` lives in `.env` (not `AppSettings` — same reason
    `event_retention_days`'s own docstring in `app.core.config` gives), so
    unlike `_purge_old_audit_log_entries` there's no "unset = keep forever"
    case to skip here."""
    async with db_session.AsyncSessionLocal() as session:
        retention_days = effective_event_retention_days(
            await get_or_create_app_settings(session)
        )
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)

        # TimescaleDB: whole days past the cutoff go at once; the rest of
        # the oldest day still goes row by row below.
        chunks_dropped = 0
        if await timescale.enabled(session):
            chunks_dropped = await timescale.drop_old_chunks(session, timescale.EVENTS, cutoff)
        deleted_count = await _delete_in_batches(
            session, HoneypotEvent, HoneypotEvent.occurred_at, (HoneypotEvent.occurred_at < cutoff,)
        )
        if not deleted_count and not chunks_dropped:
            return

        summary = (
            f"Purged {deleted_count} honeypot event"
            f"{'' if deleted_count == 1 else 's'} older than {retention_days} day(s)"
        )
        details: dict[str, int] = {"deleted_count": deleted_count, "retention_days": retention_days}
        if chunks_dropped:
            summary += f", and {chunks_dropped} whole day chunk{'s' if chunks_dropped != 1 else ''}"
            details["chunks_dropped"] = chunks_dropped
        await log_event(
            session,
            actor=_EVENT_PURGE_ACTOR,
            action="honeypot_events.purge",
            summary=summary,
            details=details,
        )


@celery_app.task(name="app.tasks.jobs.purge_old_events")
def purge_old_events() -> None:
    asyncio.run(_purge_old_events())


_MONITORING_SAMPLE_PURGE_ACTOR = "retention policy (automatic)"


async def _drop_old_history_chunks(
    session: AsyncSession,
    honeypot_retentions: list[tuple[uuid.UUID, int | None]],
    default_retention_days: int | None,
    now: datetime,
) -> int:
    """TimescaleDB only: drop whole chunks (days) of monitoring and
    reachability history that every honeypot's retention has passed: older
    than the longest retention any honeypot has, and only when no honeypot
    keeps its history forever. What a shorter per-honeypot retention still
    covers goes row by row after this, as on PostgreSQL. Returns the number
    of chunks dropped."""
    effective = [override or default_retention_days for _, override in honeypot_retentions]
    if not effective or not all(effective):
        return 0
    horizon = now - timedelta(days=max(d for d in effective if d))
    dropped = 0
    for table in (timescale.MONITORING, timescale.REACHABILITY):
        dropped += await timescale.drop_old_chunks(session, table, horizon)
    return dropped


async def _purge_old_monitoring_samples() -> None:
    """Delete `HoneypotMonitoringSample` **and** `HoneypotReachabilitySample`
    rows older than each honeypot's effective retention —
    `Honeypot.monitoring_history_retention_days` if set, else
    `AppSettings.monitoring_history_retention_days` (`None` on both = keep
    that honeypot's samples forever). One retention setting covers both
    tables — they're the same "how long does this fleet's own history
    stick around" question, not two knobs to configure. Per honeypot per
    table rather than a single global cutoff (unlike
    `_purge_old_honeypot_update_runs`) since retention can differ per
    honeypot, and in batches (`_delete_in_batches`) so no single
    transaction removes months of samples at once."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        default_retention_days = app_settings.monitoring_history_retention_days

        result = await session.execute(
            select(Honeypot.id, Honeypot.monitoring_history_retention_days)
        )
        rows = [(row[0], row[1]) for row in result.all()]

        now = datetime.now(UTC)
        chunks_dropped = 0
        if await timescale.enabled(session):
            chunks_dropped = await _drop_old_history_chunks(
                session, rows, default_retention_days, now
            )
        total_deleted = 0
        for honeypot_id, override_days in rows:
            retention_days = override_days or default_retention_days
            if not retention_days:
                continue
            cutoff = now - timedelta(days=retention_days)

            total_deleted += await _delete_in_batches(
                session,
                HoneypotMonitoringSample,
                HoneypotMonitoringSample.sampled_at,
                (
                    HoneypotMonitoringSample.honeypot_id == honeypot_id,
                    HoneypotMonitoringSample.sampled_at < cutoff,
                ),
            )
            total_deleted += await _delete_in_batches(
                session,
                HoneypotReachabilitySample,
                HoneypotReachabilitySample.checked_at,
                (
                    HoneypotReachabilitySample.honeypot_id == honeypot_id,
                    HoneypotReachabilitySample.checked_at < cutoff,
                ),
            )

        if not total_deleted and not chunks_dropped:
            return

        summary = (
            f"Purged {total_deleted} monitoring sample"
            f"{'s' if total_deleted != 1 else ''} past their honeypot's retention window"
        )
        details: dict[str, int] = {"deleted_count": total_deleted}
        if chunks_dropped:
            summary += f", and {chunks_dropped} whole day chunk{'s' if chunks_dropped != 1 else ''}"
            details["chunks_dropped"] = chunks_dropped
        await log_event(
            session,
            actor=_MONITORING_SAMPLE_PURGE_ACTOR,
            action="monitoring_samples.purge",
            summary=summary,
            details=details,
        )


@celery_app.task(name="app.tasks.jobs.purge_old_monitoring_samples")
def purge_old_monitoring_samples() -> None:
    asyncio.run(_purge_old_monitoring_samples())


@celery_app.task(name="app.tasks.jobs.refresh_all_honeypot_packages")
def refresh_all_honeypot_packages() -> None:
    asyncio.run(_refresh_all_honeypot_packages())


def _truncate_output(output: str) -> str:
    if len(output) <= _MAX_STORED_OUTPUT_CHARS:
        return output
    return "[... output truncated ...]\n" + output[-_MAX_STORED_OUTPUT_CHARS:]


async def _run_honeypot_update(run_id: str) -> None:
    """Execute one `HoneypotUpdateRun`: apt update, the chosen upgrade
    strategy, autoremove/autoclean, then flatpak/snap if installed — see
    `app.ssh.updates`.

    Given a long, dedicated `time_limit` on its Celery task below
    (`UPDATE_TIMEOUT_SECONDS`), separate from the default task time limit
    used by every other job here.

    Once the run finishes (success or failure — the honeypot's packages and
    update counts may have changed either way, e.g. apt failed but flatpak/
    snap still updated), this enqueues a package-list refresh and a fresh
    update-availability check for the same honeypot, rather than waiting for
    the next periodic sweep, so the honeypot page reflects reality right away.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(HoneypotUpdateRun, uuid.UUID(run_id))
        if run is None:
            return

        honeypot = await session.get(Honeypot, run.honeypot_id)
        if honeypot is None:
            run.status = UpdateRunStatus.FAILED
            run.error = "Honeypot not found."
            run.finished_at = datetime.now(UTC)
            await session.commit()
            return

        run.status = UpdateRunStatus.RUNNING
        run.started_at = datetime.now(UTC)
        await session.commit()

        secret = await resolve_honeypot_credential(honeypot, session)

        # Captured before the upgrade itself starts — the "before" picture
        # "Roll back this update" (`_rollback_honeypot_update` below) later
        # diffs against. A failure here (unreachable honeypot, timeout) is
        # logged and never fails the update run itself — it only means
        # rollback won't be offered for this particular run, same as a run
        # from before this feature existed.
        try:
            snapshot = await capture_package_snapshot(
                honeypot, secret, app_settings.ssh_connect_timeout
            )
            run.package_snapshot = json.dumps(snapshot)
        except (SSHConnectionError, TimeoutError) as exc:
            logger.warning(
                "Package snapshot capture failed for %s before update run %s: %s",
                honeypot.name,
                run.id,
                exc,
            )

        # Persists apt's output as it arrives, so the update-run page (which
        # polls `partials/update_run_status.html` every 3s) shows it live
        # instead of only once the whole run has finished. Throttled to at
        # most once per _PROGRESS_COMMIT_INTERVAL_SECONDS — apt can emit
        # output far faster than that, and every call here is a DB write.
        last_progress_commit = 0.0

        async def _persist_partial_output(text: str) -> None:
            nonlocal last_progress_commit
            now = time.monotonic()
            if now - last_progress_commit < _PROGRESS_COMMIT_INTERVAL_SECONDS:
                return
            last_progress_commit = now
            run.output = _truncate_output(text)
            await session.commit()

        try:
            result = await run_system_update(
                honeypot,
                secret,
                run.strategy,
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
                on_output=_persist_partial_output,
            )
        except (SSHConnectionError, TimeoutError) as exc:
            logger.warning("run_honeypot_update failed for %s: %s", honeypot.name, exc)
            run.status = UpdateRunStatus.FAILED
            run.error = str(exc)
        else:
            run.output = _truncate_output(result.output)
            if result.exit_status == 0:
                run.status = UpdateRunStatus.SUCCEEDED
            else:
                run.status = UpdateRunStatus.FAILED
                run.error = f"apt exited with status {result.exit_status}."

        run.finished_at = datetime.now(UTC)
        await session.commit()

    refresh_honeypot_packages.delay(str(run.honeypot_id))
    check_honeypot_updates.delay(str(run.honeypot_id))
    if run.reboot_if_required or run.rollout_position is not None:
        finish_update_run.delay(str(run.id))


@celery_app.task(
    name="app.tasks.jobs.run_honeypot_update",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def run_honeypot_update(run_id: str) -> None:
    asyncio.run(_run_honeypot_update(run_id))


# After "reboot only if needed": how long a honeypot gets to go down, then to
# answer on its SSH port again, before a rolling update gives up on it.
_REBOOT_DOWN_WAIT_SECONDS = 180
_REBOOT_BACK_WAIT_SECONDS = 15 * 60
_REBOOT_POLL_SECONDS = 10
_UPDATE_FOLLOW_UP_ACTOR = "scheduler (automatic)"


async def _wait_until_back(honeypot: Honeypot) -> bool:
    """After a reboot command: wait for the honeypot to stop answering on its
    SSH port (or `_REBOOT_DOWN_WAIT_SECONDS`, for one that rebooted faster
    than a poll), then for it to answer again. True = it's back."""
    address = honeypot.ip_address
    if address is None:
        return False
    loop = asyncio.get_running_loop()
    deadline = loop.time() + _REBOOT_DOWN_WAIT_SECONDS
    while loop.time() < deadline:
        if not (await check_reachable(address, honeypot.port)).reachable:
            break
        await asyncio.sleep(_REBOOT_POLL_SECONDS)
    deadline = loop.time() + _REBOOT_BACK_WAIT_SECONDS
    while loop.time() < deadline:
        if (await check_reachable(address, honeypot.port)).reachable:
            return True
        await asyncio.sleep(_REBOOT_POLL_SECONDS)
    return False


async def _reboot_after_update(
    session: AsyncSession, run: HoneypotUpdateRun, honeypot: Honeypot, connect_timeout: int
) -> None:
    """"Reboot only if needed" for one successful run: check, reboot, wait
    for the honeypot to answer again; the outcome lands on the run, in its
    output and in the audit log."""
    secret = await resolve_honeypot_credential(honeypot, session)
    try:
        needed = await check_reboot_required(honeypot, secret, connect_timeout)
    except (SSHConnectionError, TimeoutError) as exc:
        logger.warning("Reboot check failed for %s: %s", honeypot.name, exc)
        needed = None
    note: str
    if needed:
        try:
            await send_power_command(honeypot, secret, PowerAction.REBOOT, connect_timeout)
        except (SSHConnectionError, TimeoutError) as exc:
            run.reboot_outcome = "failed"
            note = f"Reboot needed, but the reboot command failed: {exc}"
        else:
            back = await _wait_until_back(honeypot)
            run.reboot_outcome = "rebooted" if back else "not_back"
            note = (
                "Rebooted (the update needed it) and the honeypot is back."
                if back
                else "Rebooted (the update needed it), but the honeypot did not "
                f"answer again within {_REBOOT_BACK_WAIT_SECONDS // 60} minutes."
            )
    else:
        run.reboot_outcome = "not_needed"
        note = (
            "No reboot needed."
            if needed is False
            else "Couldn't tell whether a reboot is needed — not rebooted."
        )
    run.output = _truncate_output(f"{run.output or ''}\n\n[Honeypot Shelf] {note}")
    await session.commit()
    await log_event(
        session,
        actor=_UPDATE_FOLLOW_UP_ACTOR,
        action="honeypot.update.reboot",
        summary=f'After updating "{honeypot.name}": {note}',
        outcome=(
            AuditOutcome.FAILURE
            if run.reboot_outcome in ("failed", "not_back")
            else AuditOutcome.SUCCESS
        ),
        target_type="honeypot",
        target_id=honeypot.id,
        target_label=honeypot.name,
        details={"run_id": str(run.id), "reboot_outcome": run.reboot_outcome},
    )
    if run.reboot_outcome == "rebooted":
        refresh_honeypot_facts.delay(str(honeypot.id))


async def _continue_rollout(
    session: AsyncSession, run: HoneypotUpdateRun, honeypot: Honeypot
) -> None:
    """A rolling batch: start the next honeypot's run when this one went
    well, otherwise fail every run still waiting, with the reason."""
    result = await session.execute(
        select(HoneypotUpdateRun)
        .where(
            HoneypotUpdateRun.batch_id == run.batch_id,
            HoneypotUpdateRun.status == UpdateRunStatus.PENDING,
            HoneypotUpdateRun.rollout_position > run.rollout_position,
        )
        .order_by(HoneypotUpdateRun.rollout_position)
    )
    waiting = list(result.scalars().all())
    if not waiting:
        return
    did_not_come_back = run.reboot_outcome in ("failed", "not_back")
    if run.status == UpdateRunStatus.SUCCEEDED and not did_not_come_back:
        run_honeypot_update.delay(str(waiting[0].id))
        return
    now = datetime.now(UTC)
    reason = f'Rolling update stopped: "{honeypot.name}" ' + (
        "did not come back after its reboot." if did_not_come_back else "failed to update."
    )
    for pending in waiting:
        pending.status = UpdateRunStatus.FAILED
        pending.error = reason[:1024]
        pending.finished_at = now
    await session.commit()
    await log_event(
        session,
        actor=_UPDATE_FOLLOW_UP_ACTOR,
        action="honeypot.update.rollout_stopped",
        summary=f"{reason} {len(waiting)} honeypot(s) were not updated.",
        outcome=AuditOutcome.FAILURE,
        target_type="honeypot",
        target_id=honeypot.id,
        target_label=honeypot.name,
        details={"batch_id": str(run.batch_id), "not_updated": len(waiting)},
    )


async def _finish_update_run(run_id: str) -> dict[str, Any]:
    """What happens after an update run, when it asked for more than the
    update itself (`HoneypotUpdateRun.reboot_if_required` /
    `.rollout_position`, set by a scheduled "System update"):

    1. reboot only if needed — a successful run whose honeypot now needs a
       reboot (`app.ssh.facts.check_reboot_required`) is rebooted, and
       waited for until it answers again; the outcome lands on the run;
    2. rolling batches — the next honeypot's run starts only after this one
       succeeded (and came back, if it rebooted). Anything else stops the
       rollout: every run still waiting is marked failed with the reason,
       so nothing is left pending forever.
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(HoneypotUpdateRun, uuid.UUID(run_id))
        if run is None:
            return {"ok": False, "error": "Update run not found."}
        honeypot = await session.get(Honeypot, run.honeypot_id)
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}

        if run.status == UpdateRunStatus.SUCCEEDED and run.reboot_if_required:
            await _reboot_after_update(session, run, honeypot, app_settings.ssh_connect_timeout)
        if run.rollout_position is not None and run.batch_id is not None:
            await _continue_rollout(session, run, honeypot)
        return {"ok": True, "reboot_outcome": run.reboot_outcome}


@celery_app.task(
    name="app.tasks.jobs.finish_update_run",
    time_limit=_REBOOT_DOWN_WAIT_SECONDS + _REBOOT_BACK_WAIT_SECONDS + 300,
)
def finish_update_run(run_id: str) -> dict[str, Any]:
    return asyncio.run(_finish_update_run(run_id))


# A run still "running" this long after the longest an update may take was
# abandoned by its worker (the worker, or the whole Honeypot Shelf host, was
# restarted mid-run). Nothing will ever finish it.
_STALE_RUN_GRACE_SECONDS = 15 * 60
_STALE_RUN_ACTOR = "update watchdog (automatic)"
STALE_RUN_ERROR = (
    "The update did not finish: the worker running it stopped before it was done "
    "(for example Honeypot Shelf itself was restarted). "
    "The honeypot may be partly updated — check it and run the update again."
)


async def _fail_stale_update_runs() -> int:
    """Mark update runs nobody is running any more as failed, so they do not
    show as "running" for ever and a rolling batch waiting on one is
    released. Returns how many were closed."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        limit = max(app_settings.update_timeout_seconds, 0) + _STALE_RUN_GRACE_SECONDS
        cutoff = datetime.now(UTC) - timedelta(seconds=limit)
        result = await session.execute(
            select(HoneypotUpdateRun).where(
                HoneypotUpdateRun.status == UpdateRunStatus.RUNNING,
                HoneypotUpdateRun.started_at.is_not(None),
                HoneypotUpdateRun.started_at < cutoff,
            )
        )
        stale = list(result.scalars().all())
        if not stale:
            return 0
        now = datetime.now(UTC)
        for run in stale:
            run.status = UpdateRunStatus.FAILED
            run.error = STALE_RUN_ERROR
            run.finished_at = now
        await session.commit()
        await log_event(
            session,
            actor=_STALE_RUN_ACTOR,
            action="honeypot_update_runs.reap",
            summary=(
                f"Closed {len(stale)} update run{'s' if len(stale) != 1 else ''} "
                "left running by a worker that stopped"
            ),
            outcome=AuditOutcome.FAILURE,
            details={"run_ids": [str(run.id) for run in stale][:50], "count": len(stale)},
        )
        waiting_batches = [str(run.id) for run in stale if run.rollout_position is not None]
    # A rolling batch stops at a failed run: let it mark what was waiting.
    for run_id in waiting_batches:
        finish_update_run.delay(run_id)
    return len(stale)


@celery_app.task(name="app.tasks.jobs.fail_stale_update_runs")
def fail_stale_update_runs() -> int:
    return asyncio.run(_fail_stale_update_runs())


async def _rollback_honeypot_update(run_id: str) -> None:
    """Execute one rollback `HoneypotUpdateRun` (`rollback_of_run_id` set) —
    re-install every package whose version changed since the source run's
    `package_snapshot`, back to exactly what it was. See
    `app.ssh.updates.build_rollback_command` for the caveat this depends
    on (the old `.deb` still being resolvable from a configured apt
    source) and `app/web/routes/honeypots.py`'s
    `rollback_honeypot_update_endpoint` for how this run gets created.

    Diffs against a **freshly captured** current snapshot rather than
    blindly replaying every package in the source snapshot — only
    packages whose version actually differs are touched, so a rollback
    run days later doesn't also revert something *else* that was updated
    in the meantime for unrelated reasons, and a rollback with nothing
    left to undo (e.g. run twice) is a fast no-op instead of a full apt
    invocation."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        run = await session.get(HoneypotUpdateRun, uuid.UUID(run_id))
        if run is None:
            return

        honeypot = await session.get(Honeypot, run.honeypot_id)
        source_run = (
            await session.get(HoneypotUpdateRun, run.rollback_of_run_id)
            if run.rollback_of_run_id
            else None
        )
        if honeypot is None or source_run is None or not source_run.package_snapshot:
            run.status = UpdateRunStatus.FAILED
            run.error = "The source update run's package snapshot is no longer available."
            run.finished_at = datetime.now(UTC)
            await session.commit()
            return

        run.status = UpdateRunStatus.RUNNING
        run.started_at = datetime.now(UTC)
        await session.commit()

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            snapshot: dict[str, str] = json.loads(source_run.package_snapshot)
            current = await capture_package_snapshot(
                honeypot, secret, app_settings.ssh_connect_timeout
            )
            target_versions = {
                package: version
                for package, version in snapshot.items()
                if package in current and current[package] != version
            }
            if not target_versions:
                run.output = (
                    "Nothing to roll back — every snapshotted package's installed version "
                    "already matches the pre-update snapshot."
                )
                run.status = UpdateRunStatus.SUCCEEDED
            else:
                result = await run_rollback(
                    honeypot,
                    secret,
                    target_versions,
                    app_settings.ssh_connect_timeout,
                    app_settings.update_timeout_seconds,
                )
                run.output = _truncate_output(result.output)
                if result.exit_status == 0:
                    run.status = UpdateRunStatus.SUCCEEDED
                else:
                    run.status = UpdateRunStatus.FAILED
                    run.error = f"apt exited with status {result.exit_status}."
        except (SSHConnectionError, TimeoutError) as exc:
            logger.warning("rollback_honeypot_update failed for %s: %s", honeypot.name, exc)
            run.status = UpdateRunStatus.FAILED
            run.error = str(exc)

        run.finished_at = datetime.now(UTC)
        await session.commit()

    refresh_honeypot_packages.delay(str(run.honeypot_id))
    check_honeypot_updates.delay(str(run.honeypot_id))


@celery_app.task(
    name="app.tasks.jobs.rollback_honeypot_update",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def rollback_honeypot_update(run_id: str) -> None:
    asyncio.run(_rollback_honeypot_update(run_id))


async def _check_honeypot_updates(honeypot_id: str) -> dict[str, Any]:
    """Dry-run: refresh the apt cache and record how many apt packages,
    flatpak apps, and snaps are upgradable, without installing anything.
    apt requires root/sudo, same as `run_honeypot_update`; flatpak/snap
    listing never does — see `app.ssh.updates`."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            result = await check_updates(
                honeypot,
                secret,
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
            )
        except SSHConnectionError as exc:
            logger.warning("check_honeypot_updates failed for %s: %s", honeypot.name, exc)
            honeypot.updates_check_error = str(exc)
            await session.commit()
            await publish_honeypot_event(honeypot_id, KIND_UPDATES)
            await publish_fleet_event(KIND_UPDATES)
            return {"ok": False, "error": str(exc)}

        honeypot.updates_checked_at = datetime.now(UTC)
        # flatpak/snap listing runs independently of the apt step in the
        # remote script, so their counts/lists are meaningful even when
        # apt's own refresh below failed — record them either way.
        honeypot.flatpak_upgradable_count = result.flatpak_upgradable_count
        honeypot.snap_upgradable_count = result.snap_upgradable_count
        honeypot.flatpak_upgradable_packages = [dict(p) for p in result.flatpak_upgradable_packages]
        honeypot.snap_upgradable_packages = [dict(p) for p in result.snap_upgradable_packages]
        if result.held_packages is not None:
            honeypot.apt_held_packages = result.held_packages

        if result.exit_status == 0:
            honeypot.upgradable_count = result.upgradable_count
            honeypot.security_upgradable_count = result.security_upgradable_count
            honeypot.apt_upgradable_packages = [dict(p) for p in result.apt_upgradable_packages]
            honeypot.updates_check_error = None
            await session.commit()
            await publish_honeypot_event(honeypot_id, KIND_UPDATES)
            await publish_fleet_event(KIND_UPDATES)
            return {"ok": True}

        # `apt-get update` itself failed (commonly: no passwordless sudo
        # configured for this honeypot yet) — record that we tried and when,
        # but leave the apt counts/list as "unknown" rather than implying 0
        # updates.
        honeypot.upgradable_count = None
        honeypot.security_upgradable_count = None
        honeypot.apt_upgradable_packages = None
        error = f"apt-get update exited with status {result.exit_status}."
        apt_said = apt_refresh_error(result.output)
        if apt_said:
            error = f"{error}\n{apt_said}"
        honeypot.updates_check_error = error
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_UPDATES)
        await publish_fleet_event(KIND_UPDATES)
        logger.warning("check_honeypot_updates failed for %s: %s", honeypot.name, error)
        return {"ok": False, "error": error}


@celery_app.task(
    name="app.tasks.jobs.check_honeypot_updates",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def check_honeypot_updates(honeypot_id: str) -> dict[str, Any]:
    return asyncio.run(_check_honeypot_updates(honeypot_id))


async def _set_honeypot_package_hold(honeypot_id: str, package: str, hold: bool) -> dict[str, Any]:
    """`apt-mark hold`/`unhold` one package, then keep
    `Honeypot.apt_held_packages` in step with the result right away (the
    next update check refreshes it from the honeypot anyway)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        secret = await resolve_honeypot_credential(honeypot, session)
        try:
            result = await set_package_hold(
                honeypot,
                secret,
                package,
                hold=hold,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("set_honeypot_package_hold failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}
        if result.exit_status != 0:
            return {"ok": False, "error": result.output.strip()[-500:] or "apt-mark failed."}
        held = set(honeypot.apt_held_packages or [])
        if hold:
            held.add(package)
        else:
            held.discard(package)
        honeypot.apt_held_packages = sorted(held)
        await session.commit()
        await publish_honeypot_event(honeypot_id, KIND_UPDATES)
        return {"ok": True, "output": result.output}


@celery_app.task(
    name="app.tasks.jobs.set_honeypot_package_hold",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def set_honeypot_package_hold(honeypot_id: str, package: str, hold: bool) -> dict[str, Any]:
    return asyncio.run(_set_honeypot_package_hold(honeypot_id, package, hold))


async def _view_package_changelog(honeypot_id: str, package: str) -> dict[str, Any]:
    """The changelog of one pending apt update since the installed version
    (`app.ssh.updates.fetch_changelog`) — read-only, nothing stored."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}
        installed = next(
            (
                str(p.get("current_version") or "") or None
                for p in honeypot.apt_upgradable_packages or []
                if p.get("name") == package
            ),
            None,
        )
        secret = await resolve_honeypot_credential(honeypot, session)
        try:
            text = await fetch_changelog(
                honeypot,
                secret,
                package,
                installed_version=installed,
                connect_timeout_seconds=app_settings.ssh_connect_timeout,
            )
        except (SSHConnectionError, TimeoutError, ValueError) as exc:
            logger.warning("view_package_changelog failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}
        return {"ok": True, "changelog": text, "installed_version": installed}


@celery_app.task(
    name="app.tasks.jobs.view_package_changelog",
    time_limit=_SSH_TASK_TIME_LIMIT_SECONDS,
)
def view_package_changelog(honeypot_id: str, package: str) -> dict[str, Any]:
    return asyncio.run(_view_package_changelog(honeypot_id, package))


async def _preview_honeypot_update(honeypot_id: str, strategy: str) -> dict[str, Any]:
    """Dry-run preview for the manual "Run update" flow
    (`GET /honeypots/{id}/updates/preview` in `app/web/routes/honeypots.py`):
    simulate the exact update sequence with apt's `-s` flag and report what
    would be installed/upgraded and, especially, what `autoremove` would
    remove — without changing anything on the honeypot. Nothing is persisted
    to the `Honeypot` row here (unlike `check_honeypot_updates` above) — this
    is a one-off, ephemeral view for whoever's looking at the preview page
    right now, not a fact worth keeping around after they navigate away."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}
        if not honeypot.host_key_fingerprint:
            return {"ok": False, "error": "No pinned host key fingerprint yet."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            result = await preview_update(
                honeypot,
                secret,
                UpgradeStrategy(strategy),
                app_settings.ssh_connect_timeout,
                app_settings.update_timeout_seconds,
            )
        except SSHConnectionError as exc:
            logger.warning("preview_honeypot_update failed for %s: %s", honeypot.name, exc)
            return {"ok": False, "error": str(exc)}

    if result.exit_status != 0:
        error = f"apt-get update exited with status {result.exit_status} while previewing."
        logger.warning("preview_honeypot_update failed for %s: %s", honeypot.name, error)
        return {"ok": False, "error": error}

    return {
        "ok": True,
        "to_install_or_upgrade": [dict(p) for p in result.to_install_or_upgrade],
        "to_remove": [dict(p) for p in result.to_remove],
    }


@celery_app.task(
    name="app.tasks.jobs.preview_honeypot_update",
    time_limit=_UPDATE_TASK_TIME_LIMIT_SECONDS,
)
def preview_honeypot_update(honeypot_id: str, strategy: str) -> dict[str, Any]:
    return asyncio.run(_preview_honeypot_update(honeypot_id, strategy))


async def _check_all_honeypot_updates() -> None:
    """Periodic sweep scheduling an update check for every honeypot with a
    pinned host key — same fan-out pattern (and the same
    `FACTS_REFRESH_INTERVAL_SECONDS` Beat cadence) as
    `_refresh_all_honeypot_facts`, for the same reason: this only enqueues, it
    never awaits the checks inline, so one slow/unreachable/misconfigured
    honeypot can't hold up the rest.
    """
    async with db_session.AsyncSessionLocal() as session:
        result = await session.execute(
            select(Honeypot.id).where(
                Honeypot.is_active, Honeypot.host_key_fingerprint.is_not(None)
            )
        )
        honeypot_ids = [row[0] for row in result.all()]

    for honeypot_id in honeypot_ids:
        check_honeypot_updates.delay(str(honeypot_id))


@celery_app.task(name="app.tasks.jobs.check_all_honeypot_updates")
def check_all_honeypot_updates() -> None:
    asyncio.run(_check_all_honeypot_updates())


async def _send_honeypot_power_command(honeypot_id: str, action: str) -> dict[str, Any]:
    """Reboot or shut down one honeypot. Fire-and-forget — see
    `app.ssh.power` for why there's no persistent result to report beyond
    ok/error; the reachability check reflects the actual outcome over the
    following minutes."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        honeypot = await session.get(Honeypot, uuid.UUID(honeypot_id))
        if honeypot is None:
            return {"ok": False, "error": "Honeypot not found."}

        secret = await resolve_honeypot_credential(honeypot, session)

        try:
            await send_power_command(
                honeypot, secret, PowerAction(action), app_settings.ssh_connect_timeout
            )
        except SSHConnectionError as exc:
            logger.warning(
                "send_honeypot_power_command(%s) failed for %s: %s", action, honeypot.name, exc
            )
            return {"ok": False, "error": str(exc)}

        return {"ok": True}


@celery_app.task(name="app.tasks.jobs.send_honeypot_power_command")
def send_honeypot_power_command(honeypot_id: str, action: str) -> dict[str, Any]:
    return asyncio.run(_send_honeypot_power_command(honeypot_id, action))


_AUDIT_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_audit_log_entries() -> None:
    """Delete audit log entries older than `AppSettings.
    audit_log_retention_days` — a fixed daily sweep, same shape as
    the other Beat-driven sweeps, since "once a day" needs no configurable
    interval of its own (only *how many days to keep* is configurable, on the
    Settings page).

    Only ever deletes from the oldest end, never from the middle, and notes
    where it cut (`app.audit.mark_purge`) — so this can never invalidate
    `app.audit.verify_chain` for the entries that remain (see the
    Architecture wiki page). Skipped entirely when retention is unset
    (`None` = keep forever).
    """
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.audit_log_retention_days
        if not retention_days:
            return

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        # Up to a place in the chain, not a moment: two entries written at
        # the same time can carry their timestamps the other way round, and
        # deleting by time alone would then leave a hole.
        last = await mark_purge(session, cutoff)
        expired = and_(AuditLogEntry.sequence.is_(None), AuditLogEntry.created_at < cutoff)
        if last is not None:
            expired = or_(expired, AuditLogEntry.sequence <= last)
        deleted_count = await _delete_in_batches(
            session, AuditLogEntry, AuditLogEntry.created_at, (expired,)
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_AUDIT_PURGE_ACTOR,
            action="audit_log.purge",
            summary=(
                f"Purged {deleted_count} audit log entr"
                f"{'y' if deleted_count == 1 else 'ies'} older than "
                f"{retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_audit_log_entries")
def purge_old_audit_log_entries() -> None:
    asyncio.run(_purge_old_audit_log_entries())


async def _record_company_snapshots() -> int:
    """Write today's per-company snapshot row (the Dashboard trend chart)
    for every company, using the exact same queries the live Dashboard
    shows (`app.services.company_stats.compute_company_stats` for the
    SSH-management-plane counts, `app.services.honeypot_status` for the
    event-ingestion online count) so the trend line and the current
    numbers can never disagree on what they mean.

    A fixed once-a-day Beat entry, same idea as `purge_old_audit_log_entries`
    — only *how long to keep* snapshots is configurable (Settings), not this
    cadence. Idempotent per company per calendar day: if today's row for a
    company already exists (e.g. the beat process restarted and re-fired
    the entry), it's updated in place rather than duplicated —
    `CompanySnapshot`'s `(company_id, snapshot_date)` pair is also uniquely
    constrained at the DB level as a second line of defense.

    Not audit-logged — same reasoning as the other routine, unattended
    sweeps in this module.
    """
    async with db_session.AsyncSessionLocal() as session:
        today = datetime.now(UTC).date()
        cutoff = offline_cutoff()

        companies = list((await session.execute(select(Company))).scalars().all())
        for company in companies:
            stats = await compute_company_stats(session, company.id)
            online_result = await session.execute(
                select(func.count())
                .select_from(Honeypot)
                .where(
                    Honeypot.companies.any(Company.id == company.id),
                    Honeypot.last_seen_at >= cutoff,
                )
            )
            honeypots_online = online_result.scalar_one()
            event_count_result = await session.execute(
                select(func.count())
                .select_from(HoneypotEvent)
                .where(
                    HoneypotEvent.honeypot.has(Honeypot.companies.any(Company.id == company.id)),
                    func.date(HoneypotEvent.occurred_at) == today,
                    HoneypotEvent.ignored.is_(False),
                )
            )
            event_count = event_count_result.scalar_one()

            existing = await session.scalar(
                select(CompanySnapshot).where(
                    CompanySnapshot.company_id == company.id,
                    CompanySnapshot.snapshot_date == today,
                )
            )
            if existing is None:
                existing = CompanySnapshot(company_id=company.id, snapshot_date=today)
                session.add(existing)

            existing.honeypot_count = stats["total"]
            existing.honeypots_online = honeypots_online
            existing.event_count = event_count
            existing.honeypots_reachable = stats["reachable"]
            existing.needs_updates = stats["needs_updates"]
            existing.needs_security_updates = stats["needs_security_updates"]
            existing.needs_reboot = stats["needs_reboot"]

        await session.commit()
        return len(companies)


@celery_app.task(name="app.tasks.jobs.record_company_snapshots")
def record_company_snapshots() -> int:
    return asyncio.run(_record_company_snapshots())


_COMPANY_SNAPSHOT_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_company_snapshots() -> None:
    """Delete `CompanySnapshot` rows older than `AppSettings.
    dashboard_trends_retention_days` — same shape as
    `purge_old_audit_log_entries` above, including being skipped entirely
    when retention is unset (`None` = keep forever)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.dashboard_trends_retention_days
        if not retention_days:
            return

        cutoff = (datetime.now(UTC) - timedelta(days=retention_days)).date()
        deleted_count = await _delete_in_batches(
            session,
            CompanySnapshot,
            CompanySnapshot.snapshot_date,
            (CompanySnapshot.snapshot_date < cutoff,),
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_COMPANY_SNAPSHOT_PURGE_ACTOR,
            action="dashboard_trends.purge",
            summary=(
                f"Purged {deleted_count} company snapshot"
                f"{'s' if deleted_count != 1 else ''} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_company_snapshots")
def purge_old_company_snapshots() -> None:
    asyncio.run(_purge_old_company_snapshots())


_HONEYPOT_UPDATE_RUN_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_honeypot_update_runs() -> None:
    """Delete `HoneypotUpdateRun` rows older than `AppSettings.
    honeypot_update_run_retention_days` — same shape as
    `_purge_old_fleet_snapshots` above, including being skipped entirely
    when retention is unset (`None` = keep forever). Only the stored run
    record/output is purged; the `honeypot.updates.run` audit log entry
    recorded when the update was originally triggered is a separate table
    with its own (also configurable) retention and is unaffected."""
    async with db_session.AsyncSessionLocal() as session:
        await session.execute(opencanary_templates.purge_statement())
        await session.commit()
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.honeypot_update_run_retention_days
        if not retention_days:
            return

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session,
            HoneypotUpdateRun,
            HoneypotUpdateRun.created_at,
            (HoneypotUpdateRun.created_at < cutoff,),
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_HONEYPOT_UPDATE_RUN_PURGE_ACTOR,
            action="honeypot_update_runs.purge",
            summary=(
                f"Purged {deleted_count} update run record"
                f"{'s' if deleted_count != 1 else ''} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_honeypot_update_runs")
def purge_old_honeypot_update_runs() -> None:
    asyncio.run(_purge_old_honeypot_update_runs())


_TERMINAL_RECORDING_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_terminal_recordings() -> None:
    """Delete `TerminalRecording` rows older than `AppSettings.
    terminal_recording_retention_days` — the same shape as the purges above,
    skipped when retention is unset (None = keep forever). Runs whether or
    not recording is currently on: recordings made while it was on still
    age out."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.terminal_recording_retention_days
        if not retention_days:
            return
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session,
            TerminalRecording,
            TerminalRecording.started_at,
            (TerminalRecording.started_at < cutoff,),
        )
        if not deleted_count:
            return
        await log_event(
            session,
            actor=_TERMINAL_RECORDING_PURGE_ACTOR,
            action="terminal_recordings.purge",
            summary=(
                f"Purged {deleted_count} terminal recording"
                f"{'s' if deleted_count != 1 else ''} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_terminal_recordings")
def purge_old_terminal_recordings() -> None:
    asyncio.run(_purge_old_terminal_recordings())


_NOTIFICATION_LOG_PURGE_ACTOR = "retention policy (automatic)"


async def _purge_old_notification_logs() -> None:
    """Delete `NotificationLog` rows older than `AppSettings.
    notification_log_retention_days` — same shape as
    `_purge_old_honeypot_update_runs` above, including being skipped
    entirely when retention is unset (`None` = keep forever). Ported from
    an identical debcontrol feature (`NotificationLog` retention)."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        retention_days = app_settings.notification_log_retention_days
        if not retention_days:
            return

        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        deleted_count = await _delete_in_batches(
            session,
            NotificationLog,
            NotificationLog.created_at,
            (NotificationLog.created_at < cutoff,),
        )
        if not deleted_count:
            return

        await log_event(
            session,
            actor=_NOTIFICATION_LOG_PURGE_ACTOR,
            action="notification_logs.purge",
            summary=(
                f"Purged {deleted_count} notification log entr"
                f"{'ies' if deleted_count != 1 else 'y'} older than {retention_days} day(s)"
            ),
            details={"deleted_count": deleted_count, "retention_days": retention_days},
        )


@celery_app.task(name="app.tasks.jobs.purge_old_notification_logs")
def purge_old_notification_logs() -> None:
    asyncio.run(_purge_old_notification_logs())


PENDING_HONEYPOT_KEEP_DAYS = 30


async def _purge_old_pending_honeypots() -> None:
    """Delete self-registrations nobody added within
    `PENDING_HONEYPOT_KEEP_DAYS`. A device that is still there announces
    itself again."""
    async with db_session.AsyncSessionLocal() as session:
        cutoff = datetime.now(UTC) - timedelta(days=PENDING_HONEYPOT_KEEP_DAYS)
        result = await session.execute(
            delete(PendingHoneypot)
            .where(PendingHoneypot.created_at < cutoff)
            .returning(PendingHoneypot.id)
        )
        deleted_count = len(result.scalars().all())
        await session.commit()
        if not deleted_count:
            return
        await log_event(
            session,
            actor="retention policy (automatic)",
            action="pending_honeypots.purge",
            summary=(
                f"Purged {deleted_count} self-registered device(s) not added within "
                f"{PENDING_HONEYPOT_KEEP_DAYS} days"
            ),
            details={
                "deleted_count": deleted_count,
                "retention_days": PENDING_HONEYPOT_KEEP_DAYS,
            },
        )


@celery_app.task(name="app.tasks.jobs.purge_old_pending_honeypots")
def purge_old_pending_honeypots() -> None:
    asyncio.run(_purge_old_pending_honeypots())


_AUTO_BACKUP_ACTOR = "Automatic backup"


async def _run_due_app_backup(*, force: bool = False) -> dict[str, Any]:
    """Write a scheduled full backup when one is due (`force`: now, for
    "Back up now") — see `app.services.auto_backup`. A failure is recorded
    on the settings row and in the audit log."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        now = datetime.now(UTC)
        if not force and not auto_backup.is_due(app_settings, now):
            return {"ok": True, "skipped": True}
        error: str | None = None
        stored: auto_backup.StoredBackup | None = None
        try:
            stored = await auto_backup.run_backup(session, app_settings, now)
        except Exception as exc:
            logger.warning("Automatic backup failed", exc_info=True)
            await session.rollback()
            app_settings = await get_or_create_app_settings(session)
            error = (str(exc) or exc.__class__.__name__)[:1000]
        app_settings.auto_backup_last_at = now
        app_settings.auto_backup_last_error = error
        await session.commit()

        await log_event(
            session,
            actor=_AUTO_BACKUP_ACTOR,
            action="backup.auto.run",
            summary=(
                f"Automatic backup failed: {error}"
                if error
                else f"Automatic backup written: {stored.name if stored else ''}"
            ),
            outcome=AuditOutcome.FAILURE if error else AuditOutcome.SUCCESS,
            details={"error": error} if error else {"file": stored.name if stored else None},
        )
        return {"ok": error is None, "error": error, "file": stored.name if stored else None}


@celery_app.task(name="app.tasks.jobs.run_due_app_backup")
def run_due_app_backup(force: bool = False) -> dict[str, Any]:
    return asyncio.run(_run_due_app_backup(force=force))


async def _refresh_geoip_database() -> dict[str, Any]:
    """Downloads a fresh GeoIP database per `AppSettings.geoip_primary_url`/
    `geoip_backup_url` — see `app.services.geoip.refresh_geoip_database`
    for the actual download/fallback/validation logic. A no-op (not an
    error) when GeoIP isn't enabled at all, so this can run on its
    unconditional Beat schedule regardless of whether anyone's configured
    it yet. Not audit-logged — same "routine, unattended sweep" reasoning
    as `_record_company_snapshots`/the retention purges above."""
    async with db_session.AsyncSessionLocal() as session:
        app_settings = await get_or_create_app_settings(session)
        if not app_settings.geoip_enabled:
            return {"ok": True, "skipped": "GeoIP is not enabled."}
        errors: list[str] = []
        try:
            await run_geoip_download(session, app_settings)
        except GeoipDownloadError as exc:
            errors.append(str(exc))
        if app_settings.geoip_asn_url_encrypted is not None:
            # Its own download: one failing must not keep the other old.
            try:
                await refresh_asn_database(session, app_settings)
            except GeoipDownloadError as exc:
                errors.append(str(exc))
        if errors:
            logger.warning("GeoIP database refresh failed: %s", "; ".join(errors))
            return {"ok": False, "error": "; ".join(errors)}
        return {"ok": True}


@celery_app.task(name="app.tasks.jobs.refresh_geoip_database")
def refresh_geoip_database() -> dict[str, Any]:
    return asyncio.run(_refresh_geoip_database())
