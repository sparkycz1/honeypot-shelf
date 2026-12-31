"""OpenCanary templates: ready-made sets of decoy services that together
look like one kind of device — a NAS, a printer, a mail server... — applied to
any number of honeypots at once, or to one as the starting point of its
Config tab, where services can be added and changed before saving.

A template decides every decoy service: the ones it names are switched on
with its port and banner, all others are switched off, because a printer
that also answers as MongoDB fools nobody. Everything else in
`opencanary.conf` stays as it is on that honeypot: its name, the ignore
lists, logging, certificates. So do the two `EXTRAS`, which are no decoys
but detectors, unless they are asked for.

Applying one runs as a background task per honeypot (`app.tasks.jobs.
apply_opencanary_template`), which reads the config fresh, merges the
template in and writes it back the same way the Config tab does.
"""

from __future__ import annotations

import uuid
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import Delete, delete, exists, or_, select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import aliased, selectinload

from app.auth.scope import honeypots_writable_by, writable_honeypots_by_ids
from app.db.honeypot_columns import without_details
from app.db.models.honeypot import Honeypot, HoneypotMode
from app.db.models.opencanary_deployment import DeploymentStatus, OpenCanaryDeployment
from app.db.models.user import User
from app.services.honeypot_modes import is_configurable
from app.services.honeypot_status import as_aware_utc
from app.ssh.opencanary_config import OPENCANARY_MODULES, differences, settle
from app.ssh.opencanary_skins import SKINS, Skin, skin_settings, skins_for

RECENT_LIMIT = 50
KEEP_DAYS = 90
# A task that has not reported by then was lost with its worker.
_LOST_AFTER = timedelta(minutes=15)
LOST_ERROR = "Applying the template did not finish — the worker was probably restarted."

# Not decoy services, so a template leaves them as they are, and applying
# one can switch them on: port-scan detection notices scans of the ports
# whatever answers on them, LLMNR asks the network for a name that does not
# exist and reports whoever claims to be it.
EXTRAS = ("portscan", "llmnr")
_KEPT_MODULES = frozenset(EXTRAS)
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

    def skin_of(self, module_key: str) -> Skin | None:
        """What the service looks like, when it is one of the known skins."""
        module = _SERVICES[module_key]
        return next(
            (
                skin
                for skin in skins_for(module_key)
                if (settings := skin_settings(skin, module_key, module.prefix))
                and settings.items() <= self.services[module_key].items()
            ),
            None,
        )

    @property
    def shown_services(self) -> list[tuple[str, int | None]]:
        """(module key, port), in the order of the ports."""
        return sorted(
            ((key, self.port_of(key)) for key in self.services), key=lambda item: item[1] or 0
        )


_BY_KEY = {skin.key: skin for skin in SKINS}


def _service(module_key: str, skin: str = "", **settings: Any) -> dict[str, Any]:
    """One service of a template: its usual port, the settings of `skin`,
    and `settings` over them (named without the service's prefix)."""
    module = _SERVICES[module_key]
    port = next((f.default for f in module.fields if f.key == module.port_key), None)
    return {
        **({module.port_key: port} if module.port_key else {}),
        **(skin_settings(_BY_KEY[skin], module_key, module.prefix) if skin else {}),
        **{f"{module.prefix}.{name}": value for name, value in settings.items()},
    }


def _template(key: str, **services: str | dict[str, Any]) -> OpenCanaryTemplate:
    """Services by module key: a skin, or no skin (""), or full settings."""
    return OpenCanaryTemplate(
        key,
        {
            name: _service(name, value) if isinstance(value, str) else value
            for name, value in services.items()
        },
    )


# In the order they are offered.
TEMPLATES: dict[str, OpenCanaryTemplate] = {
    template.key: template
    for template in (
        _template("nas", ftp="ftp-nas", ssh="ssh-nas", http="nasLogin", smb=""),
        _template(
            "windows_server",
            http="intranetLogin",
            smb="",
            # The newest version OpenCanary can pretend to be.
            mssql="mssql-2014",
            rdp="",
            tcpbanner="tcp-winrm",
        ),
        _template("workstation", smb="", rdp="", vnc=_service("vnc", port=5900)),
        _template(
            "linux_web",
            ssh="ssh-debian12",
            http="wikiLogin",
            https="wikiLogin",
            mysql="mysql-mariadb",
            redis="",
        ),
        _template(
            "mail_server",
            ssh="ssh-debian12",
            http="webmailLogin",
            https="webmailLogin",
            tcpbanner="tcp-smtp",
            tcpbanner_2="tcp-submission",
            tcpbanner_3="tcp-imap",
            tcpbanner_4="tcp-pop3",
        ),
        _template(
            "database",
            ssh="ssh-ubuntu2404",
            http="databaseLogin",
            mysql="mysql-57",
            mongodb="mongodb-6",
            redis="",
            tcpbanner="tcp-elasticsearch",
        ),
        _template(
            "developer",
            ssh="ssh-ubuntu2404",
            http="gitLogin",
            git="",
            redis="",
            tcpbanner="tcp-docker",
        ),
        _template(
            "hypervisor",
            ssh="ssh-debian12",
            http="hypervisorLogin",
            https="hypervisorLogin",
            vnc=_service("vnc", port=5900),
            tcpbanner="tcp-vmauth",
        ),
        _template(
            "router",
            ssh="ssh-dropbear",
            telnet="telnet-router",
            http="routerLogin",
            snmp="",
        ),
        _template(
            "firewall",
            ssh="ssh-cisco",
            http="firewallLogin",
            https="firewallLogin",
            snmp="",
        ),
        _template(
            "printer",
            ftp="ftp-jetdirect",
            telnet="telnet-jetdirect",
            http="printerLogin",
            snmp="",
            tcpbanner="tcp-jetdirect",
        ),
        _template(
            "ip_camera",
            ssh="ssh-dropbear",
            telnet="telnet-camera",
            http="cameraLogin",
            tcpbanner="tcp-rtsp",
        ),
        _template(
            "voip",
            ssh="ssh-debian12",
            telnet="telnet-voip",
            http="voipLogin",
            sip="",
            # Phones fetch their settings from it.
            tftp="",
        ),
        _template(
            "industrial",
            telnet="telnet-plc",
            http="scadaLogin",
            snmp="",
            tcpbanner="tcp-modbus",
            tcpbanner_2="tcp-s7",
        ),
    )
}


def merge(
    config: dict[str, Any],
    template: OpenCanaryTemplate,
    *,
    taken_ports: set[int],
    extras: Collection[str] = (),
) -> tuple[dict[str, Any], list[str]]:
    """`config` with the template's services on and every other decoy
    service off, and the services left out because the honeypot itself is
    managed over their port (`taken_ports`), which OpenCanary could not
    open. `extras`: which of `EXTRAS` to switch on as well."""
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
    if "http" in template.services or "https" in template.services:
        # Set by hand, it would win over the template's pages.
        merged.pop("http.skindir", None)
    for extra in extras:
        merged[f"{extra}.enabled"] = True
    return settle(merged), left_out


@dataclass(frozen=True)
class BasedOn:
    """The template a honeypot was last given and what is different now."""

    template: OpenCanaryTemplate
    deployment: OpenCanaryDeployment
    changes: list[tuple[str, str, Any, Any]]  # see `opencanary_config.differences`


async def record_applied(
    db: AsyncSession,
    honeypot: Honeypot,
    user: User,
    template: OpenCanaryTemplate,
    left_out: list[str],
) -> None:
    """A template that was filled into the Config tab and saved there."""
    db.add(
        OpenCanaryDeployment(
            honeypot_id=honeypot.id,
            template=template.key,
            status=DeploymentStatus.SUCCEEDED.value,
            left_out=",".join(left_out) or None,
            created_by=user.username,
            finished_at=datetime.now(UTC),
        )
    )
    await db.commit()


async def based_on(
    db: AsyncSession, honeypot: Honeypot, config: dict[str, Any]
) -> BasedOn | None:
    deployment = await db.scalar(
        select(OpenCanaryDeployment)
        .where(
            OpenCanaryDeployment.honeypot_id == honeypot.id,
            OpenCanaryDeployment.status == DeploymentStatus.SUCCEEDED,
        )
        .order_by(OpenCanaryDeployment.created_at.desc(), OpenCanaryDeployment.id.desc())
        .limit(1)
    )
    template = TEMPLATES.get(deployment.template) if deployment is not None else None
    if deployment is None or template is None:
        return None
    left_out = set((deployment.left_out or "").split(","))
    as_applied, _ = merge(config, template, taken_ports=set())
    for key in left_out & template.services.keys():
        as_applied[f"{_SERVICES[key].prefix}.enabled"] = False
    return BasedOn(template, deployment, differences(as_applied, config))


async def deployable_honeypots(db: AsyncSession, user: User) -> list[Honeypot]:
    """What `user` may apply a template to: writable OpenCanary honeypots
    with a confirmed key."""
    result = await db.execute(
        honeypots_writable_by(user)
        .options(*without_details())
        .where(
            Honeypot.host_key_fingerprint.is_not(None),
            Honeypot.mode == HoneypotMode.OPENCANARY,
        )
        .order_by(Honeypot.name)
    )
    return list(result.scalars().all())


async def deploy(
    db: AsyncSession,
    user: User,
    template: OpenCanaryTemplate,
    honeypot_ids: Sequence[uuid.UUID],
    extras: Collection[str] = (),
) -> tuple[list[OpenCanaryDeployment], int]:
    """Start applying `template`; returns the deployments and how many of
    the chosen honeypots were skipped (not writable, not OpenCanary, or no
    confirmed key)."""
    from app.tasks import jobs  # the tasks import this module

    chosen = await writable_honeypots_by_ids(db, user, honeypot_ids)
    ready = [h for h in chosen if h.host_key_fingerprint and is_configurable(h)]
    deployments = [
        OpenCanaryDeployment(
            honeypot_id=honeypot.id,
            template=template.key,
            extras=",".join(extra for extra in EXTRAS if extra in extras) or None,
            created_by=user.username,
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
        return self.deployment.left_out.split(",") if self.deployment.left_out else []

    @property
    def extras(self) -> list[str]:
        return self.deployment.extras.split(",") if self.deployment.extras else []


def purge_statement() -> Delete:
    """Drops what is older than `KEEP_DAYS`, except the last template each
    honeypot got: `based_on` still needs that one."""
    newer = aliased(OpenCanaryDeployment)
    replaced = exists().where(
        newer.honeypot_id == OpenCanaryDeployment.honeypot_id,
        newer.status == DeploymentStatus.SUCCEEDED,
        newer.created_at > OpenCanaryDeployment.created_at,
    )
    return delete(OpenCanaryDeployment).where(
        OpenCanaryDeployment.created_at < datetime.now(UTC) - timedelta(days=KEEP_DAYS),
        or_(OpenCanaryDeployment.status != DeploymentStatus.SUCCEEDED, replaced),
    )


async def recent(db: AsyncSession, user: User) -> list[DeploymentRow]:
    """The newest deployments on honeypots `user` may write."""
    writable = honeypots_writable_by(user).with_only_columns(Honeypot.id)
    result = await db.execute(
        select(OpenCanaryDeployment)
        .options(selectinload(OpenCanaryDeployment.honeypot))
        .where(
            OpenCanaryDeployment.honeypot_id.in_(writable),
            OpenCanaryDeployment.created_at >= datetime.now(UTC) - timedelta(days=KEEP_DAYS),
        )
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
