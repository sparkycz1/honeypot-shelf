"""The Initialize page's WebSocket — actually runs the provisioning script
(`app.ssh.initialize.build_initialize_command`) over SSH and streams its
output live, plus a "which step is it on right now" banner. The byte-relay
counterpart to `app.web.routes.initialize`'s form/run-page shell, the same
split `app.web.routes.terminal_ws` documents for the interactive terminal
— see that module's docstring for why a WebSocket needs to re-implement
its own auth instead of using `require_write` like every other route
(`app.auth.middleware` never runs for WebSocket requests at all).

**Protocol**: text frames only, each a JSON object:
- `{"kind": "step", "label": "..."}` — a new phase started (parsed out of
  the script's own output, never shown as raw output — see
  `app.ssh.initialize.STEP_MARKER_PREFIX`).
- `{"kind": "output", "text": "..."}` — one line of the script's actual
  stdout/stderr (merged), verbatim.
- `{"kind": "done", "ok": true|false, "error": "..."|null, "fingerprint": "..."|null}`
  — the run finished (or failed); the socket closes right after.

Unlike the terminal, this is one-way (server to client) after the initial
connection — there's nothing for an operator to type back into a batch
script, so there's no input relay task here.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from typing import Any

import asyncssh
from fastapi import APIRouter, WebSocket, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.audit import log_event
from app.auth import session_policy
from app.auth.second_factor import has_unfinished_setup
from app.auth.sessions import SESSION_COOKIE_NAME, get_valid_session
from app.auth.ssh_keys import parse_ssh_public_keys
from app.auth.websocket_origin import is_same_origin
from app.core.app_settings import get_or_create_app_settings
from app.core.security import decrypt_secret
from app.db.models.audit_log import AuditOutcome
from app.db.models.honeypot import AuthMethod, Honeypot
from app.db.models.initialize_run import MAX_OUTPUT_CHARS, InitializeRun
from app.db.models.user import User
from app.ssh.client import discover_host_key_fingerprint, open_connection, open_process_session
from app.ssh.exceptions import SSHConnectionError
from app.ssh.identity import get_or_create_identity
from app.ssh.initialize import (
    INITIALIZE_RUN_MAX_SECONDS,
    INITIALIZE_SUCCESS_MARKER,
    REBOOT_GRACE_SECONDS,
    REBOOT_POLL_INTERVAL_SECONDS,
    REBOOT_WAIT_MAX_SECONDS,
    STEP_MARKER_PREFIX,
    build_initialize_command,
    service_user_for,
    wrap_for_sudo,
)
from app.ssh.platform_detect import (
    UnsupportedPlatformError,
    build_detect_command,
    parse_detect_output,
)
from app.web.routes.initialize import PENDING_RUNS, PendingInitializeRun

router = APIRouter()
logger = logging.getLogger(__name__)

_POLICY_VIOLATION = status.WS_1008_POLICY_VIOLATION


async def _authenticate(websocket: WebSocket) -> User | None:
    """Returns the user if this connection may run an Initialize job, or
    `None` after already closing the socket with an explanatory reason.
    Same two checks as every other write-gated page (`require_write`) —
    there's no company/honeypot to additionally scope against, since
    Initialize is deliberately standalone (see
    `app.web.routes.initialize`'s module docstring)."""
    # Cross-site WebSocket hijacking guard — see `app.auth.websocket_origin`.
    if not is_same_origin(websocket.headers):
        await websocket.close(code=_POLICY_VIOLATION, reason="Cross-origin request refused.")
        return None
    if not await session_policy.websocket_network_allowed(websocket):
        await websocket.close(code=_POLICY_VIOLATION, reason="Not allowed from this network.")
        return None
    raw_token = websocket.cookies.get(SESSION_COOKIE_NAME)
    if not raw_token:
        await websocket.close(code=_POLICY_VIOLATION, reason="Not authenticated.")
        return None

    db_session_factory = websocket.app.state.db_session_factory
    async with db_session_factory() as db:
        session = await get_valid_session(db, raw_token)
        if session is not None and await has_unfinished_setup(db, session):
            session = None
    if session is None:
        await websocket.close(code=_POLICY_VIOLATION, reason="Not authenticated.")
        return None

    user = session.user
    if not user.can_write():
        await websocket.close(code=_POLICY_VIOLATION, reason="Read-only account.")
        return None
    return user


# Where a run's frames go: the WebSocket for the web page, an in-memory
# record for the REST API (`app.web.routes.api_v1_initialize`).
Emit = Callable[[dict[str, Any]], Awaitable[None]]


async def _relay_output(
    emit: Emit, process: asyncssh.SSHClientProcess[str], collected: list[str]
) -> None:
    """Reads the script's output one line at a time, forwarding each as
    either a `step` or `output` frame — see the module docstring's
    protocol note. `collected` accumulates every non-step line, purely so
    the caller can still check `INITIALIZE_SUCCESS_MARKER` the same way
    `app.ssh.exec.run_command`'s callers do, without a second read pass."""
    while True:
        line = await process.stdout.readline()
        if not line:
            return
        line = line.rstrip("\n")
        if line.startswith(STEP_MARKER_PREFIX):
            await emit({"kind": "step", "label": line[len(STEP_MARKER_PREFIX) :]})
            continue
        collected.append(line)
        await emit({"kind": "output", "text": line})


async def _wait_for_reboot(
    emit: Emit,
    ip_address: str,
    new_ssh_port: int,
    expected_fingerprint: str | None,
    *,
    mac_changed: bool = False,
) -> str | None:
    """After the script's own final step triggers a reboot, wait for the
    device to actually come back up on `new_ssh_port` before reporting
    Initialize as done — see `app.ssh.initialize`'s module docstring and
    `REBOOT_GRACE_SECONDS`/`REBOOT_POLL_INTERVAL_SECONDS`/
    `REBOOT_WAIT_MAX_SECONDS`'s own comment for the timing this uses.
    Only ever probes the host-key exchange (`discover_host_key_
    fingerprint`, the same trust-on-first-use-safe probe the run started
    with) — never authenticates, so this needs no credential at all.

    Returns `None` on success, or a human-readable error string — a
    fingerprint mismatch (the presented key no longer matches the one this
    same run discovered minutes ago) is reported immediately, without
    exhausting the rest of the retry budget on what would just be the same
    surprising answer every time.
    """
    await emit({"kind": "step", "label": "Rebooting — waiting for the device to come back"})
    await asyncio.sleep(REBOOT_GRACE_SECONDS)

    deadline = time.monotonic() + REBOOT_WAIT_MAX_SECONDS
    while True:
        try:
            fingerprint = await discover_host_key_fingerprint(
                ip_address, new_ssh_port, REBOOT_POLL_INTERVAL_SECONDS
            )
        except SSHConnectionError:
            fingerprint = None

        if fingerprint is not None:
            if expected_fingerprint is not None and fingerprint != expected_fingerprint:
                return (
                    "The device came back, but presented a different SSH host key than "
                    "before the reboot — treating this as a possible problem rather than "
                    "assuming it's the same device. Verify it by hand before adding it as "
                    "a honeypot."
                )
            await emit({"kind": "step", "label": "Back up after reboot"})
            return None

        if time.monotonic() >= deadline:
            if mac_changed:
                # The likeliest reason by far, and not a failure of the run.
                return (
                    f"The device didn't come back on {ip_address} within "
                    f"{REBOOT_WAIT_MAX_SECONDS} seconds of rebooting. It now has a new MAC "
                    "address, so a DHCP server will usually have given it a different IP "
                    "address — look it up in the DHCP leases and add the honeypot with that "
                    f"address and port {new_ssh_port}."
                )
            return (
                f"The device didn't come back up on port {new_ssh_port} within "
                f"{REBOOT_WAIT_MAX_SECONDS} seconds of rebooting — it may still be "
                "booting (a slow SD card, a first-boot fsck, ...); check it manually."
            )
        await asyncio.sleep(REBOOT_POLL_INTERVAL_SECONDS)


async def _log_initialize_event(
    db_session_factory: async_sessionmaker[AsyncSession],
    *,
    user: User,
    run: PendingInitializeRun,
    error: str | None,
    duration_seconds: float,
) -> None:
    """Same reasoning as `app.web.routes.terminal_ws`'s `_log_terminal_event`
    for passing `actor` explicitly — there's no `Request` here."""
    details: dict[str, object] = {"duration_seconds": round(duration_seconds, 1)}
    if error:
        details["error"] = error
    async with db_session_factory() as db:
        await log_event(
            db,
            action="honeypot.initialize.run",
            summary=f'Ran Initialize on "{run.device_name}" ({run.ip_address})',
            outcome=AuditOutcome.SUCCESS if error is None else AuditOutcome.FAILURE,
            target_type="device",
            target_label=f"{run.device_name} ({run.ip_address})",
            actor=user.username,
            details=details,
        )


async def _persist_initialize_run(
    db_session_factory: async_sessionmaker[AsyncSession],
    *,
    user: User,
    run: PendingInitializeRun,
    started_at: datetime,
    error: str | None,
    fingerprint: str | None,
    output_lines: list[str],
) -> None:
    """The durable counterpart to the live WebSocket stream — see
    `InitializeRun`'s module docstring for why this exists (nothing else
    keeps the script's output once the run page is closed)."""
    output = "\n".join(output_lines)
    if len(output) > MAX_OUTPUT_CHARS:
        output = output[-MAX_OUTPUT_CHARS:]
    async with db_session_factory() as db:
        db.add(
            InitializeRun(
                device_name=run.device_name,
                ip_address=run.ip_address,
                port=run.port,
                username=run.username,
                started_at=started_at,
                success=error is None,
                error=error,
                fingerprint=fingerprint,
                output=output,
                triggered_by=user.username,
            )
        )
        await db.commit()


@router.websocket("/initialize/run/{run_id}/ws")
async def initialize_websocket(websocket: WebSocket, run_id: str) -> None:
    user = await _authenticate(websocket)
    if user is None:
        return

    # Another account's run is "not found" too: it carries the device's
    # credentials, and must not be claimed by whoever learns its id.
    run = PENDING_RUNS.get(run_id)
    if run is None or not run.started_by(user.id):
        await websocket.close(code=_POLICY_VIOLATION, reason="Run not found or already started.")
        return
    PENDING_RUNS.pop(run_id, None)

    await websocket.accept()

    async def emit(frame: dict[str, Any]) -> None:
        await websocket.send_text(json.dumps(frame))

    await run_initialize(run, user, websocket.app.state.db_session_factory, emit)
    with contextlib.suppress(Exception):
        await websocket.close(code=status.WS_1000_NORMAL_CLOSURE)


async def run_initialize(
    run: PendingInitializeRun,
    user: User,
    db_session_factory: async_sessionmaker[AsyncSession],
    emit: Emit,
) -> None:
    """Runs one Initialize from start to finish, sending its frames (see
    the module docstring's protocol) to `emit`, ending with `done`; then
    audits it and stores it in the run history. Never raises, except to
    pass on its own cancellation (which is still reported as a failure)."""
    error: str | None = None
    fingerprint: str | None = None
    conn: asyncssh.SSHClientConnection | None = None
    process: asyncssh.SSHClientProcess[str] | None = None
    started_at = datetime.now(UTC)
    collected: list[str] = []

    try:
        async with db_session_factory() as db:
            app_settings = await get_or_create_app_settings(db)
        await emit({"kind": "step", "label": "Connecting"})
        try:
            fingerprint = await discover_host_key_fingerprint(
                run.ip_address, run.port, app_settings.ssh_connect_timeout
            )
        except SSHConnectionError as exc:
            error = str(exc)
            return

        device = Honeypot(
            name=run.device_name,
            ip_address=run.ip_address,
            port=run.port,
            username=run.username,
            host_key_fingerprint=fingerprint,
        )
        async with db_session_factory() as db:
            identity = await get_or_create_identity(db)
            if run.auth_method == AuthMethod.PASSWORD.value:
                device.auth_method = AuthMethod.PASSWORD
                secret = run.password
            else:
                device.auth_method = AuthMethod.SSH_KEY
                secret = decrypt_secret(identity.private_key_encrypted)

            # Honeypot Shelf's own shared identity key, plus every current
            # superadmin's personal key(s) — installed onto the connecting
            # account so both can reach this device directly afterward,
            # without needing the one-time password/key this run itself
            # used. See app.ssh.initialize's module docstring for why this
            # is last-but-one, and app.ssh.authorized_keys for why it's
            # safe to re-run. A malformed stored key (shouldn't happen —
            # app.auth.ssh_keys.parse_ssh_public_keys already validates on
            # save, never stored otherwise — but this must never fail the
            # whole Initialize run over one bad row) is skipped, not fatal.
            authorized_keys = [identity.public_key]
            superadmins = await db.execute(
                select(User).where(User.is_superadmin, User.ssh_public_keys.is_not(None))
            )
            for superadmin in superadmins.scalars().all():
                assert superadmin.ssh_public_keys is not None  # filtered by the query above
                try:
                    authorized_keys.extend(parse_ssh_public_keys(superadmin.ssh_public_keys))
                except ValueError:
                    logger.warning(
                        "Skipping unparseable stored SSH key(s) for %s during Initialize",
                        superadmin.username,
                    )

        await emit({"kind": "step", "label": "Detecting OS"})
        try:
            async with await open_connection(
                device, secret, app_settings.ssh_connect_timeout
            ) as conn:
                detect_result = await conn.run(
                    build_detect_command(),
                    check=False,
                    timeout=app_settings.ssh_connect_timeout,
                )
            detect_stdout = detect_result.stdout or ""
            detect_raw = (
                detect_stdout if isinstance(detect_stdout, str) else detect_stdout.decode()
            )
            platform = parse_detect_output(detect_raw)
        except (SSHConnectionError, UnsupportedPlatformError) as exc:
            error = str(exc)
            return

        script = build_initialize_command(
            device_name=run.device_name,
            service_user=service_user_for(run.username),
            platform=platform,
            vpn_provider=run.vpn_provider,
            netbird_setup_key=run.netbird_setup_key,
            netbird_management_url=run.netbird_management_url,
            wireguard_config=run.wireguard_config,
            new_ssh_port=run.new_ssh_port,
            ssh_username=run.username,
            authorized_keys=authorized_keys,
            mac_address=run.mac_address,
        )
        script = wrap_for_sudo(
            script,
            ssh_username=run.username,
            sudo_password=run.password if run.auth_method == AuthMethod.PASSWORD.value else None,
        )

        try:
            conn, process = await open_process_session(
                device, secret, script, app_settings.ssh_connect_timeout
            )
        except SSHConnectionError as exc:
            error = str(exc)
            return

        try:
            await asyncio.wait_for(
                _relay_output(emit, process, collected),
                timeout=INITIALIZE_RUN_MAX_SECONDS,
            )
        except TimeoutError:
            error = "Timed out — the script may still be running on the device."
            return

        exit_status = await process.wait()
        if (exit_status.exit_status or 0) != 0 or not any(
            INITIALIZE_SUCCESS_MARKER in line for line in collected
        ):
            error = f"Setup script exited {exit_status.exit_status}."
        else:
            # The script's own last step triggered a reboot (see
            # app.ssh.initialize's module docstring) — this connection is
            # now on borrowed time regardless of what we do, so close it
            # up front rather than let a reboot mid-`finally` race with
            # our own cleanup.
            with contextlib.suppress(Exception):
                process.terminate()
            with contextlib.suppress(Exception):
                conn.close()
            process = None
            conn = None
            error = await _wait_for_reboot(
                emit,
                run.ip_address,
                run.new_ssh_port,
                fingerprint,
                mac_changed=run.mac_address is not None,
            )
    except asyncio.CancelledError:
        # E.g. the server shutting down mid-run: the device may be half
        # provisioned, so this must never be recorded as a success.
        error = "Initialize was interrupted before it finished."
        raise
    except Exception as exc:
        error = str(exc)
    finally:
        if process is not None:
            with contextlib.suppress(Exception):
                process.terminate()
        if conn is not None:
            with contextlib.suppress(Exception):
                conn.close()

        with contextlib.suppress(Exception):
            await emit(
                {"kind": "done", "ok": error is None, "error": error, "fingerprint": fingerprint}
            )

        duration_seconds = (datetime.now(UTC) - started_at).total_seconds()
        with contextlib.suppress(Exception):
            await _log_initialize_event(
                db_session_factory,
                user=user,
                run=run,
                error=error,
                duration_seconds=duration_seconds,
            )
        with contextlib.suppress(Exception):
            await _persist_initialize_run(
                db_session_factory,
                user=user,
                run=run,
                started_at=started_at,
                error=error,
                fingerprint=fingerprint,
                output_lines=collected,
            )
