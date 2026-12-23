"""OpenCanary templates: ready-made sets of decoy services that together
look like one kind of device — a NAS, a Windows server, a printer, a Linux
web server — applied to any number of honeypots at once.

A template decides every decoy service: the ones it names are switched on
with its port and banner, all others are switched off, because a printer
that also answers as MongoDB fools nobody. Everything else in
`opencanary.conf` stays as it is on that honeypot: its name, the ignore
lists, port-scan detection, logging, certificates.

Applying one runs as a background task per honeypot (`app.tasks.jobs.
apply_opencanary_template`), which reads the config fresh, merges the
template in and writes it back the same way the Config tab does.
"""

from __future__ import annotations

import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import selectinload

from app.auth.scope import honeypots_writable_by, writable_honeypots_by_ids
from app.db.honeypot_columns import without_details
from app.db.models.honeypot import Honeypot
from app.db.models.opencanary_deployment import DeploymentStatus, OpenCanaryDeployment
from app.db.models.user import User
from app.services.honeypot_status import as_aware_utc
from app.ssh.opencanary_config import OPENCANARY_MODULES

RECENT_LIMIT = 50
KEEP_DAYS = 90
# A task that has not reported by then was lost with its worker.
_LOST_AFTER = timedelta(minutes=15)
LOST_ERROR = "Applying the template did not finish — the worker was probably restarted."

# Not a decoy service, so no template touches it: it notices scans of the
# ports whatever answers on them.
_KEPT_MODULES = frozenset({"portscan"})
_SERVICES = {
    module.key: module
    for module in OPENCANARY_MODULES
    if module.enabled_key is not None and module.key not in _KEPT_MODULES
}


@dataclass(frozen=True)
class OpenCanaryTemplate:
    key: str
    # Module key (`ConfigModule.key`) -> its settings, by dotted config key.
    services: dict[str, dict[str, Any]]

    def port_of(self, module_key: str) -> int | None:
        for key, value in self.services[module_key].items():
            if key.endswith(".port"):
                return int(value)
        return 445 if module_key == "smb" else None

    @property
    def shown_services(self) -> list[tuple[str, int | None]]:
        """(module key, port), in the order of the ports."""
        return sorted(
            ((key, self.port_of(key)) for key in self.services), key=lambda item: item[1] or 0
        )


TEMPLATES: dict[str, OpenCanaryTemplate] = {
    template.key: template
    for template in (
        OpenCanaryTemplate(
            "nas",
            {
                "ftp": {"ftp.port": 21, "ftp.banner": "NAS FTP server ready."},
                "ssh": {"ssh.port": 22, "ssh.version": "SSH-2.0-OpenSSH_8.2"},
                "http": {"http.port": 80, "http.banner": "nginx", "http.skin": "nasLogin"},
                "smb": {},
            },
        ),
        OpenCanaryTemplate(
            "windows_server",
            {
                "http": {
                    "http.port": 80,
                    "http.banner": "Microsoft-IIS/10.0",
                    "http.skin": "basicLogin",
                },
                "smb": {},
                # The newest version OpenCanary can pretend to be.
                "mssql": {"mssql.port": 1433, "mssql.version": "2014"},
                "rdp": {"rdp.port": 3389},
            },
        ),
        OpenCanaryTemplate(
            "printer",
            {
                "ftp": {"ftp.port": 21, "ftp.banner": "JD FTP Server Ready."},
                "telnet": {"telnet.port": 23, "telnet.banner": "HP JetDirect"},
                "http": {
                    "http.port": 80,
                    "http.banner": "HP HTTP Server",
                    "http.skin": "basicLogin",
                },
                "snmp": {"snmp.port": 161},
                # Raw printing.
                "tcpbanner": {
                    "tcpbanner_1.port": 9100,
                    "tcpbanner_1.initbanner": "",
                    "tcpbanner_1.datareceivedbanner": "",
                },
            },
        ),
        OpenCanaryTemplate(
            "linux_web",
            {
                "ssh": {"ssh.port": 22, "ssh.version": "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"},
                "http": {
                    "http.port": 80,
                    "http.banner": "Apache/2.4.62 (Debian)",
                    "http.skin": "basicLogin",
                },
                "mysql": {"mysql.port": 3306, "mysql.banner": "5.7.44-log"},
                "redis": {"redis.port": 6379},
            },
        ),
    )
}


def _part_ports(config: dict[str, Any], used: set[int]) -> None:
    """Move the ports of switched-off services out of the way. OpenCanary
    refuses to start when any two `*.port` settings are the same, whether
    the services are on or not."""
    seen = set(used)
    for key in sorted(key for key in config if key.endswith(".port")):
        if config.get(key.removesuffix("port") + "enabled") is True:
            continue
        port = config[key]
        if port in seen:
            port = next(free for free in range(20001, 65536) if free not in seen)
            config[key] = port
        seen.add(port)


def merge(
    config: dict[str, Any], template: OpenCanaryTemplate, *, taken_ports: set[int]
) -> tuple[dict[str, Any], list[str]]:
    """`config` with the template's services on and every other decoy
    service off, and the services left out because the honeypot itself is
    managed over their port (`taken_ports`), which OpenCanary could not
    open."""
    # Also what the module editor doesn't know: a second TCP banner, a
    # service of a newer OpenCanary.
    merged = {
        key: False
        if key.endswith(".enabled")
        and key.count(".") == 1
        and key.removesuffix(".enabled") not in _KEPT_MODULES
        else value
        for key, value in config.items()
    }
    left_out: list[str] = []
    for key, module in _SERVICES.items():
        if module.enabled_key is None:  # never, see `_SERVICES`; narrows the type
            continue
        wanted = key in template.services
        if wanted and template.port_of(key) in taken_ports:
            left_out.append(key)
            wanted = False
        merged[module.enabled_key] = wanted
        if wanted:
            merged.update(template.services[key])
    _part_ports(
        merged,
        {
            value
            for key, value in merged.items()
            if key.endswith(".port") and merged.get(key.removesuffix("port") + "enabled") is True
        },
    )
    return merged, left_out


async def deployable_honeypots(db: AsyncSession, user: User) -> list[Honeypot]:
    """What `user` may apply a template to: writable, with a confirmed key."""
    result = await db.execute(
        honeypots_writable_by(user)
        .options(*without_details())
        .where(Honeypot.host_key_fingerprint.is_not(None))
        .order_by(Honeypot.name)
    )
    return list(result.scalars().all())


async def deploy(
    db: AsyncSession, user: User, template: OpenCanaryTemplate, honeypot_ids: Sequence[uuid.UUID]
) -> tuple[list[OpenCanaryDeployment], int]:
    """Start applying `template`; returns the deployments and how many of
    the chosen honeypots were skipped (not writable, or no confirmed key)."""
    from app.tasks import jobs  # the tasks import this module

    chosen = await writable_honeypots_by_ids(db, user, honeypot_ids)
    ready = [honeypot for honeypot in chosen if honeypot.host_key_fingerprint]
    deployments = [
        OpenCanaryDeployment(
            honeypot_id=honeypot.id, template=template.key, created_by=user.username
        )
        for honeypot in ready
    ]
    db.add_all(deployments)
    await db.commit()
    for deployment in deployments:
        jobs.apply_opencanary_template.delay(str(deployment.id))
    return deployments, len(set(honeypot_ids)) - len(ready)


@dataclass(frozen=True)
class DeploymentRow:
    deployment: OpenCanaryDeployment
    status: str
    error: str | None

    @property
    def left_out(self) -> list[str]:
        return (self.deployment.left_out or "").split(",") if self.deployment.left_out else []


async def recent(db: AsyncSession, user: User) -> list[DeploymentRow]:
    """The newest deployments on honeypots `user` may write."""
    writable = honeypots_writable_by(user).with_only_columns(Honeypot.id)
    result = await db.execute(
        select(OpenCanaryDeployment)
        .options(selectinload(OpenCanaryDeployment.honeypot))
        .where(OpenCanaryDeployment.honeypot_id.in_(writable))
        .order_by(OpenCanaryDeployment.created_at.desc(), OpenCanaryDeployment.id.desc())
        .limit(RECENT_LIMIT)
    )
    lost_before = datetime.now(UTC) - _LOST_AFTER
    rows = []
    for deployment in result.scalars().all():
        status, error = deployment.status, deployment.error
        if (
            status == DeploymentStatus.PENDING
            and as_aware_utc(deployment.created_at) < lost_before
        ):
            status, error = DeploymentStatus.FAILED.value, LOST_ERROR
        rows.append(DeploymentRow(deployment, status, error))
    return rows
