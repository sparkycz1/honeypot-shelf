"""A single deployed OpenCanary honeypot (a Raspberry Pi at a customer
site), managed over SSH — same model debcontrol uses for a `Machine`,
merged with the honeypot-specific event-ingestion bookkeeping this
project added first.

Security notes (identical to debcontrol's `Machine`):
- `secret_encrypted` only holds a value for `AuthMethod.PASSWORD` (the
  discouraged fallback) — encrypted via `app.core.security.encrypt_secret`.
  For `AuthMethod.SSH_KEY` (the default/recommended method), the app
  connects using its own shared identity key (see
  `app.db.models.ssh_identity.SSHIdentity`), so there's nothing
  honeypot-specific to store.
- `host_key_fingerprint` is the SSH host key fingerprint this honeypot is
  "pinned" to. Until it's set, no connection will be established
  automatically (no silent "trust on first use") — the fingerprint must be
  explicitly confirmed by an operator outside this application and only
  then stored here.

Facts (`os_version`, `kernel_version`, `cpu_cores`, `ram_bytes`, `disks`,
`discovered_hostname`, `reboot_required`) are read over SSH — see
`app.ssh.facts` — once a host key fingerprint is pinned, and refreshed
periodically by the background worker. `is_reachable`/`last_ping_at` come
from a much cheaper, unauthenticated TCP-reachability check. Update
counts/packages mirror debcontrol's `Machine` exactly — see
`app.ssh.updates`/`app.ssh.packages`.

**Two independent "is this honeypot alive" signals coexist** — don't
conflate them: `is_reachable`/`last_ping_at` is the SSH-management-plane
check (same as debcontrol); `last_seen_at`/`last_seen_ip` is when this
honeypot last *produced* an OpenCanary event, found by Honeypot Shelf
itself SSH-polling OpenCanary's own log (see `app.ssh.canary_activity`,
`app.services.honeypot_status`) — a honeypot can be SSH-reachable but have
OpenCanary itself down, or vice versa.
"""

from __future__ import annotations

import enum
import uuid
from datetime import date, datetime
from typing import TYPE_CHECKING, Any

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    Date,
    Integer,
    LargeBinary,
    String,
    Text,
    func,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.db.models.honeypot_company import honeypot_companies
from app.db.models.honeypot_tag import Tag, honeypot_tags
from app.db.pg_enum import pg_enum


class AuthMethod(enum.StrEnum):
    SSH_KEY = "ssh_key"
    PASSWORD = "password"


class HoneypotMode(enum.StrEnum):
    """Which honeypot software runs on it. Chosen when it is added and not
    changed later. Everything but OpenCanary is read-only, see
    `app.services.honeypot_modes`."""

    OPENCANARY = "opencanary"
    COWRIE = "cowrie"
    DIONAEA = "dionaea"


class Honeypot(Base):
    __tablename__ = "honeypots"

    id: Mapped[uuid.UUID] = mapped_column(primary_key=True, default=uuid.uuid4)

    # Many-to-many, optionally empty (an unassigned honeypot — superadmin
    # visibility only). Replaces the old required single `company_id` FK —
    # see `app.db.models.honeypot_company`/`app.auth.scope`.
    companies: Mapped[list[Company]] = relationship(
        secondary=honeypot_companies, back_populates="honeypots", lazy="selectin"
    )

    # e.g. "acme-honey1" — the RPI name convention from the install
    # runbook (<firma>-honey<n>). Indexed: the list orders/searches by this.
    name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    location: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # A `HoneypotMode` value. The `opencanary_log_*` columns below belong to
    # the log of whichever honeypot this is; they are older than this one.
    mode: Mapped[str] = mapped_column(
        String(20),
        nullable=False,
        default=HoneypotMode.OPENCANARY.value,
        server_default=HoneypotMode.OPENCANARY.value,
    )

    # --- SSH management plane (see app.ssh.*, same shape as debcontrol's
    # Machine) ---
    ip_address: Mapped[str | None] = mapped_column(String(255), nullable=True)
    port: Mapped[int] = mapped_column(default=22, nullable=False)
    username: Mapped[str | None] = mapped_column(String(255), nullable=True)
    auth_method: Mapped[AuthMethod | None] = mapped_column(
        pg_enum(AuthMethod, name="auth_method"), nullable=True
    )
    secret_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    host_key_fingerprint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    # Set when the honeypot last answered with a different key than the
    # pinned one (the OpenCanary log poll notices, see
    # `app.tasks.jobs._poll_honeypot_canary_log`): what it presented and
    # since when. Connections stay refused either way — this only makes
    # the refusal visible, and lets an operator who verified the new key
    # accept it. Cleared once a connection succeeds again or a key is
    # (re)trusted.
    host_key_changed_fingerprint: Mapped[str | None] = mapped_column(String(255), nullable=True)
    host_key_changed_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- A MAC address set from the Config tab (see app.ssh.mac_address):
    # what the honeypot was told to use from its next boot on, and the
    # manufacturer it was picked for, if it was picked rather than typed.
    # A record of what this app did — the Config tab reads what the
    # interface really has live. None = never set, or returned to the
    # hardware address. ---
    mac_address_override: Mapped[str | None] = mapped_column(String(17), nullable=True)
    mac_address_vendor: Mapped[str | None] = mapped_column(String(255), nullable=True)

    # Free-form, cross-cutting labels independent of `companies` above.
    tags: Mapped[list[Tag]] = relationship(
        secondary=honeypot_tags, order_by="Tag.name", lazy="selectin"
    )

    description: Mapped[str | None] = mapped_column(String(1024), nullable=True)
    # A longer, Markdown-formatted runbook — rendered via
    # app.web.templating's `markdown` filter.
    runbook: Mapped[str | None] = mapped_column(Text, nullable=True)
    is_active: Mapped[bool] = mapped_column(default=True, nullable=False, index=True)

    # --- Facts, discovered over SSH (see app.ssh.facts) ---
    discovered_hostname: Mapped[str | None] = mapped_column(String(255), nullable=True)
    os_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    kernel_version: Mapped[str | None] = mapped_column(String(255), nullable=True)
    cpu_architecture: Mapped[str | None] = mapped_column(String(64), nullable=True)
    cpu_cores: Mapped[int | None] = mapped_column(Integer, nullable=True)
    cpu_model: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ram_bytes: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    ram_speed_mhz: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # `/etc/os-release`'s `ID=` field — used only to pick an OS logo.
    os_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    disks: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    reboot_required: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Which health problems have already been announced to notification
    # rules, so each is sent once when it appears and again only after it
    # went away and came back: {"disk_full": ["/"], "service_failed":
    # ["x.service"], "reboot_required": ["yes"]}. See
    # `app.tasks.jobs._announce_health`.
    health_announced: Mapped[dict[str, list[str]] | None] = mapped_column(JSON, nullable=True)
    uptime_seconds: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    process_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    filesystems: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    network_interfaces: Mapped[list[dict[str, Any]] | None] = mapped_column(JSON, nullable=True)
    facts_updated_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Cheap per-minute reachability check (TCP connect to the SSH port) ---
    is_reachable: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    last_ping_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Acknowledged problem (app.services.acknowledgements) ---
    # Set by a person ("I know about this"): alert and "unavailable"
    # notifications about this honeypot are withheld until it recovers,
    # `acknowledged_until` passes (NULL = no end time) or someone clears it.
    acknowledged_at: Mapped[datetime | None] = mapped_column(nullable=True)
    acknowledged_until: Mapped[datetime | None] = mapped_column(nullable=True)
    acknowledged_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    acknowledged_note: Mapped[str | None] = mapped_column(String(500), nullable=True)
    # When this honeypot most recently *transitioned* from reachable (or
    # never-yet-checked) to unreachable — `None` while reachable. Distinct
    # from `last_ping_at`, which is overwritten on every sweep tick
    # regardless of outcome and so can't answer "how long has it actually
    # been down." Exists for Notifications' own debounce (`app.tasks.jobs.
    # _ping_all_honeypots`, `NotificationRule.unavailable_after_minutes`) —
    # cleared back to `None` the moment a sweep finds it reachable again.
    unreachable_since: Mapped[datetime | None] = mapped_column(nullable=True)
    # The mirror image of `unreachable_since`: when this honeypot most
    # recently transitioned from unreachable (or never-yet-checked) to
    # reachable — `None` while unreachable. Exists for the same
    # Notifications debounce, the "recovered" side of it
    # (`NotificationRule.recovered_after_minutes` — a honeypot must stay
    # reachable this long before a "recovered" notification fires, so a
    # single flapping blip doesn't immediately claim it's back).
    reachable_since: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Per-honeypot overrides of the global `.env` sweep cadences —
    # NULL means "use the global default". See app.tasks.jobs._due_honeypots.
    reachability_check_interval_seconds: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    facts_refresh_interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    monitoring_interval_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    monitoring_history_retention_days: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )
    opencanary_log_poll_interval_seconds: Mapped[int | None] = mapped_column(
        Integer, nullable=True
    )

    # --- Monitoring tab: CPU/RAM/disk-usage samples and the systemd service
    # snapshot ---
    monitoring_updated_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # `{mount: {"bytes_per_day", "days_until_full", "used_bytes",
    # "size_bytes"}}` — the disk-full forecast, recomputed hourly from the
    # last week of monitoring samples (app.services.disk_forecast).
    disk_forecast: Mapped[dict[str, Any] | None] = mapped_column(JSON, nullable=True)
    services_updated_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Post-onboarding readiness check (see app.ssh.readiness) ---
    readiness_checked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    readiness_missing: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)

    # --- Update availability: apt, flatpak, snap ---
    upgradable_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    security_upgradable_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    flatpak_upgradable_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snap_upgradable_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    updates_checked_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # Why the last update check failed (unreachable over SSH, `apt-get
    # update` exiting non-zero with apt's own messages) — None once a check
    # succeeds. Kept so the failure stays visible in the list and on the
    # Updates tab after the request that ran the check is long gone.
    updates_check_error: Mapped[str | None] = mapped_column(Text, nullable=True)
    # Someone has edited this honeypot's list of watched files (even to
    # empty it): from then on the default list is never put back
    # (`app.services.watched_files`).
    watched_files_customized: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default="false", nullable=False
    )
    # --- Hardware inventory (app.services.hardware_inventory) ---
    # From the hardware, with the facts (app.ssh.hardware): DMI on a PC,
    # the device tree on a Raspberry Pi. Kept when a later reading fails.
    hw_vendor: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hw_model: Mapped[str | None] = mapped_column(String(128), nullable=True)
    hw_serial: Mapped[str | None] = mapped_column(String(128), nullable=True)
    # True on bare metal, False in a VM or container (no hardware record
    # then), None when it could not be told.
    is_physical: Mapped[bool | None] = mapped_column(Boolean, nullable=True)
    # Recorded by a person; `asset_serial` overrides a serial the hardware
    # does not give or gets wrong.
    asset_serial: Mapped[str | None] = mapped_column(String(128), nullable=True)
    purchase_date: Mapped[date | None] = mapped_column(Date, nullable=True)
    warranty_until: Mapped[date | None] = mapped_column(Date, nullable=True)
    asset_note: Mapped[str | None] = mapped_column(String(255), nullable=True)
    apt_upgradable_packages: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSON, nullable=True
    )
    # Packages pinned with `apt-mark hold` (never upgraded until released),
    # as the last update check saw them. None = never checked.
    apt_held_packages: Mapped[list[str] | None] = mapped_column(JSON, nullable=True)
    flatpak_upgradable_packages: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSON, nullable=True
    )
    snap_upgradable_packages: Mapped[list[dict[str, Any]] | None] = mapped_column(
        JSON, nullable=True
    )
    packages_updated_at: Mapped[datetime | None] = mapped_column(nullable=True)

    # --- Event ingestion (this project's own addition — see
    # app.services.honeypot_status) ---
    last_seen_ip: Mapped[str | None] = mapped_column(String(64), nullable=True)
    last_seen_at: Mapped[datetime | None] = mapped_column(nullable=True, index=True)

    # --- Activity tab: SSH-polling OpenCanary's own log (see
    # app.ssh.canary_activity, app.tasks.jobs.poll_all_honeypot_canary_logs)
    # — the only way a HoneypotEvent row gets created; see
    # HoneypotEvent.source. ---
    # Byte offset already read from opencanary_log_path — only the bytes
    # appended since this offset are fetched on the next poll. Reset to 0 if
    # the file has shrunk since (rotated/truncated).
    opencanary_log_offset: Mapped[int] = mapped_column(
        BigInteger, nullable=False, server_default="0"
    )
    opencanary_log_polled_at: Mapped[datetime | None] = mapped_column(nullable=True)
    # The inode of the file the offset belongs to, and whether the last poll
    # could not read the log. Cowrie and Dionaea only (`app.ssh.json_log`).
    # Text: an inode is unsigned and may not fit a BIGINT.
    log_inode: Mapped[str | None] = mapped_column(String(20), nullable=True)
    log_unreadable: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="false"
    )
    # Where OpenCanary's own file logger writes on *this* honeypot — set
    # once, at Initialize, from the detected platform
    # (app.ssh.platform_detect): a tmpfs ramdisk
    # ("/mnt/tmpfs/opencanary.log") on a device with raspi-config (spares
    # an SD card the write wear — see app.ssh.readonly), a plain
    # persistent path ("/var/log/opencanary/opencanary.log") on Debian/
    # Ubuntu, which typically don't run off an SD card at all. Left at the
    # tmpfs default for a device Onboarded instead of Initialized
    # (app.ssh.onboarding never touches OpenCanary's own config), or
    # Initialized before this column existed — every row that predates
    # this feature really was that, back when Initialize only ever
    # targeted Raspberry Pi OS. Editable by hand from the honeypot's own
    # Edit form for a device whose log genuinely lives somewhere else.
    opencanary_log_path: Mapped[str] = mapped_column(
        String(255), nullable=False, server_default="/mnt/tmpfs/opencanary.log"
    )
    # Whether the Config tab should offer the read-only-root toggle
    # (app.ssh.readonly) for this honeypot at all — Raspberry Pi OS's own
    # raspi-config, detected once at Initialize
    # (app.ssh.platform_detect.DetectedPlatform.has_raspi_config).
    #
    # Python-level `default` (False) vs `server_default` ("true")
    # deliberately differ: a freshly-created `Honeypot()` row (about to be
    # Initialized, Onboarded, or added by hand) starts False and only
    # becomes True once Initialize actually detects raspi-config — no
    # claiming support without evidence. The DB-level `server_default`
    # ("true") is what backfills every row that already existed when this
    # column was added, via that migration's own ALTER TABLE default —
    # historically accurate, not a guess: Initialize only ever targeted
    # Raspberry Pi OS before this feature existed, so every one of those
    # rows really does have raspi-config.
    supports_readonly_root: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="true"
    )

    events: Mapped[list[HoneypotEvent]] = relationship(
        back_populates="honeypot", cascade="all, delete-orphan"
    )

    created_at: Mapped[datetime] = mapped_column(server_default=func.now(), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        server_default=func.now(), onupdate=func.now(), nullable=False
    )

    def __repr__(self) -> str:  # pragma: no cover - debugging aid only
        return f"Honeypot(id={self.id!r}, name={self.name!r})"


# Imported last, and only for type checking: every class above is already
# defined by the time this module points back at the models it relates
# to, so no import cycle can leave a class half-defined (CodeQL's
# "Module-level cyclic import"). SQLAlchemy resolves the relationship
# targets by name through its registry, never through these imports.
if TYPE_CHECKING:
    from app.db.models.company import Company
    from app.db.models.honeypot_event import HoneypotEvent
