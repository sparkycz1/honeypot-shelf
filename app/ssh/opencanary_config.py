"""Editing a honeypot's own `opencanary.conf` over SSH — the Honeypot
Config tab's module editor.

**Deliberately no Honeypot Shelf-side persistence** — every load is a fresh
`cat` of the file over SSH, and saving writes it straight back, the same
"the honeypot's own state is the only copy of the truth" philosophy the
Logs/Status tabs already use (see their own module docstrings). A cached
copy in this app's DB would need to be kept in sync by hand and could
silently drift from reality the moment someone edits the file directly
(e.g. over the Terminal tab) — not worth it for a form that's read
on-demand, not polled.

`OPENCANARY_MODULES` describes every module in OpenCanary's own default
config (https://github.com/thinkst/opencanary/blob/master/data/.opencanary.conf)
except two deliberately left untouched by this editor:

- `logger` — this app's own Initialize already repoints its file handler
  at the platform-appropriate path (a tmpfs ramdisk, or a plain
  persistent one — see `app.ssh.initialize`/`app.ssh.platform_detect`);
  re-exposing the whole logging/formatter tree here would be a lot of
  surface for something nobody needs to touch per-honeypot.
- `telnet.honeycreds` — a list of fake credential hashes, not a simple
  scalar/list-of-scalars field this generic form model can represent;
  left exactly as `--copyconfig` shipped it (or whatever a previous save
  already had) on every write.

How a service looks (its web page, its banner) is `app.ssh.
opencanary_skins`; whole sets of services are `app.services.
opencanary_templates`. Both end in the same settings this editor shows, so
whatever they chose can be changed here afterwards. Every way of writing
goes through `settle` and `problems`, in the job that writes.

Both keys are preserved as-is by `apply_form_to_config` (merged from the
freshly-read config, never touched by the submitted form) — a save here
never has any effect on either.

Two systemd services are toggled based on the saved config, beyond
`opencanary` itself (always restarted so any change takes effect):
Samba's own `smbd`/`nmbd`, enabled+started when `smb.enabled` is true and
disabled+stopped otherwise — see `app.ssh.initialize`'s module docstring
for why they start disabled (prepared, not live) even though Samba
itself is installed by Initialize.
"""

from __future__ import annotations

import contextlib
import json
import posixpath
import re
import shlex
from dataclasses import dataclass, field
from typing import Any, Literal

from app.i18n import get_locale, translate
from app.ssh.opencanary_skins import (
    SKINS_DIR,
    WEB_PAGES,
    WEB_SKIN_KEYS,
    page_files,
    pages_in_use,
    skin_name,
    skin_path,
)

FieldType = Literal["bool", "int", "str", "list"]

OPENCANARY_CONFIG_PATH = "/etc/opencanaryd/opencanary.conf"
# How many plain TCP ports the editor offers; OpenCanary runs up to ten.
TCP_BANNERS = 4
# Where the port of a switched-off service goes when another one took it.
_PARKING = range(20001, 20101)


@dataclass(frozen=True)
class ConfigField:
    key: str  # dotted opencanary.conf key, e.g. "ftp.port"
    label_key: str  # i18n key for this field's label
    type: FieldType
    default: Any = None
    hint_key: str | None = None  # i18n key for an optional inline hint
    # An `app.ssh.opencanary_skins` page: a list to choose from.
    is_page: bool = False


@dataclass(frozen=True)
class ConfigModule:
    key: str  # short slug, e.g. "ftp" — used in HTML ids/i18n keys
    name_key: str  # i18n key for the module's display name
    enabled_key: str | None  # dotted key, e.g. "ftp.enabled"; None = always-on section
    fields: list[ConfigField] = field(default_factory=list)
    hint_key: str | None = None  # i18n key for an optional module-level hint

    @property
    def prefix(self) -> str:
        """What its settings start with: "ftp", but "tcpbanner_1"."""
        return (self.enabled_key or "").removesuffix(".enabled")

    @property
    def port_key(self) -> str | None:
        key = f"{self.prefix}.port"
        return key if any(field_def.key == key for field_def in self.fields) else None


# Order matters: rendered top to bottom, roughly the order the upstream
# default config itself uses, grouped as the fetch/read of that file
# groups them.
OPENCANARY_MODULES: list[ConfigModule] = [
    ConfigModule(
        key="general",
        name_key="honeypots.config.module.general",
        enabled_key=None,
        fields=[
            ConfigField("device.node_id", "honeypots.config.field.node_id", "str"),
            ConfigField(
                "ip.ignorelist",
                "honeypots.config.field.ip_ignorelist",
                "list",
                hint_key="honeypots.config.field.ip_ignorelist_hint",
            ),
            ConfigField(
                "logtype.ignorelist",
                "honeypots.config.field.logtype_ignorelist",
                "list",
            ),
        ],
    ),
    ConfigModule(
        key="ftp",
        name_key="honeypots.config.module.ftp",
        enabled_key="ftp.enabled",
        fields=[
            ConfigField("ftp.port", "honeypots.config.field.port", "int", default=21),
            ConfigField("ftp.banner", "honeypots.config.field.banner", "str"),
            ConfigField(
                "ftp.log_auth_attempt_initiated",
                "honeypots.config.field.log_auth_attempt_initiated",
                "bool",
            ),
        ],
    ),
    ConfigModule(
        key="http",
        name_key="honeypots.config.module.http",
        enabled_key="http.enabled",
        fields=[
            ConfigField("http.port", "honeypots.config.field.port", "int", default=80),
            ConfigField("http.banner", "honeypots.config.field.banner", "str"),
            ConfigField(
                "http.skin",
                "honeypots.config.field.skin",
                "str",
                default="nasLogin",
                is_page=True,
            ),
            ConfigField(
                "http.log_unimplemented_method_requests",
                "honeypots.config.field.log_unimplemented_method_requests",
                "bool",
            ),
            ConfigField(
                "http.log_redirect_request", "honeypots.config.field.log_redirect_request", "bool"
            ),
        ],
        hint_key="honeypots.config.module.http_hint",
    ),
    ConfigModule(
        key="https",
        name_key="honeypots.config.module.https",
        enabled_key="https.enabled",
        fields=[
            ConfigField("https.port", "honeypots.config.field.port", "int", default=443),
            ConfigField(
                "https.skin",
                "honeypots.config.field.skin",
                "str",
                default="nasLogin",
                is_page=True,
            ),
            ConfigField(
                "https.certificate", "honeypots.config.field.certificate_path", "str"
            ),
            ConfigField("https.key", "honeypots.config.field.key_path", "str"),
        ],
    ),
    ConfigModule(
        key="httpproxy",
        name_key="honeypots.config.module.httpproxy",
        enabled_key="httpproxy.enabled",
        fields=[
            ConfigField("httpproxy.port", "honeypots.config.field.port", "int", default=8080),
            ConfigField("httpproxy.skin", "honeypots.config.field.skin", "str", default="squid"),
        ],
    ),
    ConfigModule(
        key="ssh",
        name_key="honeypots.config.module.ssh",
        enabled_key="ssh.enabled",
        fields=[
            ConfigField("ssh.port", "honeypots.config.field.port", "int", default=22),
            ConfigField("ssh.version", "honeypots.config.field.banner", "str"),
        ],
        hint_key="honeypots.config.module.ssh_hint",
    ),
    ConfigModule(
        key="telnet",
        name_key="honeypots.config.module.telnet",
        enabled_key="telnet.enabled",
        fields=[
            ConfigField("telnet.port", "honeypots.config.field.port", "int", default=23),
            ConfigField("telnet.banner", "honeypots.config.field.banner", "str"),
            ConfigField(
                "telnet.log_tcp_connection", "honeypots.config.field.log_tcp_connection", "bool"
            ),
        ],
        hint_key="honeypots.config.module.telnet_hint",
    ),
    ConfigModule(
        key="mysql",
        name_key="honeypots.config.module.mysql",
        enabled_key="mysql.enabled",
        fields=[
            ConfigField("mysql.port", "honeypots.config.field.port", "int", default=3306),
            ConfigField("mysql.banner", "honeypots.config.field.version", "str"),
            ConfigField(
                "mysql.log_connection_made", "honeypots.config.field.log_connection_made", "bool"
            ),
        ],
    ),
    ConfigModule(
        key="mssql",
        name_key="honeypots.config.module.mssql",
        enabled_key="mssql.enabled",
        fields=[
            ConfigField("mssql.port", "honeypots.config.field.port", "int", default=1433),
            ConfigField("mssql.version", "honeypots.config.field.version", "str", default="2012"),
        ],
    ),
    ConfigModule(
        key="mongodb",
        name_key="honeypots.config.module.mongodb",
        enabled_key="mongodb.enabled",
        fields=[
            ConfigField("mongodb.port", "honeypots.config.field.port", "int", default=27017),
            ConfigField("mongodb.version", "honeypots.config.field.version", "str"),
        ],
    ),
    ConfigModule(
        key="redis",
        name_key="honeypots.config.module.redis",
        enabled_key="redis.enabled",
        fields=[ConfigField("redis.port", "honeypots.config.field.port", "int", default=6379)],
    ),
    ConfigModule(
        key="rdp",
        name_key="honeypots.config.module.rdp",
        enabled_key="rdp.enabled",
        fields=[ConfigField("rdp.port", "honeypots.config.field.port", "int", default=3389)],
    ),
    ConfigModule(
        key="vnc",
        name_key="honeypots.config.module.vnc",
        enabled_key="vnc.enabled",
        fields=[ConfigField("vnc.port", "honeypots.config.field.port", "int", default=5000)],
    ),
    ConfigModule(
        key="sip",
        name_key="honeypots.config.module.sip",
        enabled_key="sip.enabled",
        fields=[ConfigField("sip.port", "honeypots.config.field.port", "int", default=5060)],
    ),
    ConfigModule(
        key="snmp",
        name_key="honeypots.config.module.snmp",
        enabled_key="snmp.enabled",
        fields=[ConfigField("snmp.port", "honeypots.config.field.port", "int", default=161)],
    ),
    ConfigModule(
        key="ntp",
        name_key="honeypots.config.module.ntp",
        enabled_key="ntp.enabled",
        fields=[ConfigField("ntp.port", "honeypots.config.field.port", "int", default=123)],
    ),
    ConfigModule(
        key="tftp",
        name_key="honeypots.config.module.tftp",
        enabled_key="tftp.enabled",
        fields=[ConfigField("tftp.port", "honeypots.config.field.port", "int", default=69)],
    ),
    ConfigModule(
        key="git",
        name_key="honeypots.config.module.git",
        enabled_key="git.enabled",
        fields=[ConfigField("git.port", "honeypots.config.field.port", "int", default=9418)],
    ),
    ConfigModule(
        key="llmnr",
        name_key="honeypots.config.module.llmnr",
        enabled_key="llmnr.enabled",
        fields=[
            ConfigField("llmnr.port", "honeypots.config.field.port", "int", default=5355),
            ConfigField("llmnr.hostname", "honeypots.config.field.hostname", "str"),
            ConfigField(
                "llmnr.query_interval", "honeypots.config.field.llmnr_query_interval", "int",
                default=60,
            ),
            ConfigField(
                "llmnr.query_splay", "honeypots.config.field.llmnr_query_splay", "int", default=5
            ),
        ],
    ),
    *(
        ConfigModule(
            key="tcpbanner" if number == 1 else f"tcpbanner_{number}",
            name_key=f"honeypots.config.module.tcpbanner{'' if number == 1 else f'_{number}'}",
            enabled_key=f"tcpbanner_{number}.enabled",
            fields=[
                ConfigField(
                    f"tcpbanner_{number}.port",
                    "honeypots.config.field.port",
                    "int",
                    default=8000 + number,
                ),
                ConfigField(
                    f"tcpbanner_{number}.initbanner",
                    "honeypots.config.field.tcpbanner_initbanner",
                    "str",
                ),
                ConfigField(
                    f"tcpbanner_{number}.datareceivedbanner",
                    "honeypots.config.field.tcpbanner_datareceivedbanner",
                    "str",
                ),
            ],
            hint_key="honeypots.config.module.tcpbanner_hint",
        )
        for number in range(1, TCP_BANNERS + 1)
    ),
    ConfigModule(
        key="portscan",
        name_key="honeypots.config.module.portscan",
        enabled_key="portscan.enabled",
        fields=[
            ConfigField(
                "portscan.ignore_localhost",
                "honeypots.config.field.portscan_ignore_localhost",
                "bool",
            ),
            ConfigField(
                "portscan.synrate", "honeypots.config.field.portscan_synrate", "int", default=5
            ),
            ConfigField(
                "portscan.nmaposrate",
                "honeypots.config.field.portscan_nmaposrate",
                "int",
                default=5,
            ),
            ConfigField(
                "portscan.lorate", "honeypots.config.field.portscan_lorate", "int", default=3
            ),
            ConfigField(
                "portscan.ignore_ports", "honeypots.config.field.portscan_ignore_ports", "list"
            ),
        ],
        hint_key="honeypots.config.module.portscan_hint",
    ),
    ConfigModule(
        key="smb",
        name_key="honeypots.config.module.smb",
        enabled_key="smb.enabled",
        fields=[],
        hint_key="honeypots.config.module.smb_hint",
    ),
]


def _get_nested(config: dict[str, Any], key: str) -> Any:
    return config.get(key)


def _set_nested(config: dict[str, Any], key: str, value: Any) -> None:
    config[key] = value


def parse_config(raw: str) -> dict[str, Any]:
    """The config is a flat JSON object keyed by dotted strings
    (`"ftp.port"`, not nested `{"ftp": {"port": ...}}`) — OpenCanary's own
    format, not this app's choice. Raises `json.JSONDecodeError` on
    malformed content (surfaced to the operator as an error, not silently
    swallowed — a broken config on disk needs to be seen), and a plain
    `ValueError` on valid JSON that isn't an object (`[]`, `true`, `0`)."""
    try:
        parsed = json.loads(raw)
    except RecursionError as exc:
        raise ValueError("the config is nested too deeply") from exc
    if not isinstance(parsed, dict):
        raise ValueError("the config must be a JSON object")
    return parsed


def field_value(config: dict[str, Any], field_def: ConfigField) -> Any:
    raw = _get_nested(config, field_def.key)
    if raw is None:
        return field_def.default if field_def.type != "list" else ""
    if field_def.type == "list" and isinstance(raw, list):
        return ", ".join(str(v) for v in raw)
    if field_def.is_page:
        return skin_name(raw)
    if (
        field_def.key.endswith(".port")
        and raw in _PARKING
        and config.get(field_def.key.removesuffix("port") + "enabled") is not True
    ):
        # Moved aside by `settle`: offer the usual port, not that one.
        return field_def.default
    if field_def.key.startswith("tcpbanner") and isinstance(raw, str):
        # A one-line box would lose real line breaks; OpenCanary reads
        # written-out ones the same.
        return raw.replace("\r", "\\r").replace("\n", "\\n")
    return raw


def module_enabled(config: dict[str, Any], module: ConfigModule) -> bool:
    if module.enabled_key is None:
        return True
    return bool(_get_nested(config, module.enabled_key))


# Every module with a real on/off switch — "general" is config-only, never
# a toggleable service, so it's never a tag. Used by
# app.services.honeypot_tags.sync_module_tags to know the full vocabulary
# of tags it owns (so it can tell those apart from a manually-added tag it
# must never touch) without hardcoding the module list a second time.
_PAGE_FIELDS = [f for module in OPENCANARY_MODULES for f in module.fields if f.is_page]
TOGGLEABLE_MODULE_KEYS: frozenset[str] = frozenset(
    module.key for module in OPENCANARY_MODULES if module.enabled_key is not None
)


def enabled_module_tag_names(config: dict[str, Any]) -> list[str]:
    """This config's currently-enabled modules, as tag names (each
    `ConfigModule.key` — already a short lowercase slug, valid as-is per
    `app.services.honeypot_tags.normalize_tag_names`'s own rules) — what
    the Honeypot Config tab's module editor tags the honeypot with on
    every successful save. Order matches `OPENCANARY_MODULES`."""
    return [
        module.key
        for module in OPENCANARY_MODULES
        if module.enabled_key is not None and module_enabled(config, module)
    ]


def apply_form_to_config(
    config: dict[str, Any], form: dict[str, str]
) -> dict[str, Any]:
    """Merges submitted form values into `config` (a copy — the input is
    never mutated), preserving every key this editor doesn't manage
    (`logger`, `telnet.honeycreds`, and any other key a hand-edit or a newer
    OpenCanary version added that this schema doesn't know about) exactly
    as read. A checkbox absent from `form` means "unchecked", the normal
    HTML forms convention — every boolean field is set explicitly either
    way, never left at its old value by omission."""
    updated = dict(config)
    for module in OPENCANARY_MODULES:
        if module.enabled_key is not None:
            updated[module.enabled_key] = module.enabled_key in form
        for field_def in module.fields:
            raw = form.get(field_def.key)
            if field_def.type == "bool":
                updated[field_def.key] = field_def.key in form
            elif field_def.type == "int":
                if raw is not None and raw.strip():
                    # leave the existing value on a bad int — caller validates before this
                    with contextlib.suppress(ValueError):
                        updated[field_def.key] = int(raw.strip())
            elif field_def.type == "list":
                items = [p.strip() for p in (raw or "").split(",") if p.strip()]
                updated[field_def.key] = items
            else:  # str
                if raw is not None:
                    updated[field_def.key] = raw
    if any(updated.get(f.key, f.default) != field_value(config, f) for f in _PAGE_FIELDS):
        # Set by hand, it would win over the page just chosen.
        updated.pop("http.skindir", None)
    return updated


def apply_settings(config: dict[str, Any], changes: dict[str, Any]) -> dict[str, Any]:
    """`config` with only `changes` (dotted keys) made, for the REST API."""
    updated = {**config, **changes}
    if WEB_SKIN_KEYS & changes.keys():
        # Set by hand, it would win over the page just chosen.
        updated.pop("http.skindir", None)
    for module in OPENCANARY_MODULES:
        for field_def in module.fields:
            if field_def.key == module.port_key and field_def.key not in changes:
                # Switched on again: back from where `settle` parked it.
                was = field_value(config, field_def)
                if changes.get(f"{module.prefix}.enabled") is True and was is not None:
                    updated[field_def.key] = was
    return updated


def _is_port(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _is_on(config: dict[str, Any], port_key: str) -> bool:
    return config.get(port_key.removesuffix("port") + "enabled") is True


def settle(config: dict[str, Any]) -> dict[str, Any]:
    """`config` ready to be written: our skins by their full path, and
    nothing about a switched-off service that would stop the others.
    OpenCanary refuses to start when any two `*.port` settings are the same
    or one is no port, and over a wrong SSH version, whether the services
    are on or not."""
    settled = dict(config)
    for key in WEB_SKIN_KEYS:
        if key in settled:
            settled[key] = skin_path(settled[key])
    ports = sorted(key for key in settled if key.endswith(".port"))
    # A list: a config edited by hand may have anything in there.
    seen = [settled[key] for key in ports if _is_on(settled, key)]
    for key in ports:
        if _is_on(settled, key):
            continue
        if settled[key] in seen or not _is_port(settled[key]):
            settled[key] = next(free for free in _PARKING if free not in seen)
        seen.append(settled[key])
    version = settled.get("ssh.version")
    if (
        settled.get("ssh.enabled") is not True
        and version is not None
        and not _ACCEPTED["ssh.version"].fullmatch(str(version))
    ):
        del settled["ssh.version"]  # OpenCanary has its own default
    return settled


# What OpenCanary 0.9.10 itself insists on; with anything else it, or the
# one service, does not start.
_ACCEPTED: dict[str, re.Pattern[str]] = {
    "ssh.version": re.compile(r"SSH-(?:2\.0|1\.99|1\.5|1\.0)-[!-~][ -~]{0,240}"),
    "mysql.banner": re.compile(r"[3-6]\.[-_~.+\w]+"),
    "mssql.version": re.compile(r"2008R2|2012|2014"),
}


def _module_label(module_key: str) -> str:
    return translate(get_locale(None), f"honeypots.config.module.{module_key}")


def problems(config: dict[str, Any], *, managed_over: int | None = None) -> list[str]:
    """Why OpenCanary would not run with `config`, in English
    (`message.*` keys translate it). `managed_over`: the port the honeypot's
    real SSH server listens on."""
    errors: list[str] = []
    owners: dict[int, str] = {}
    services = {m.prefix: (_module_label(m.key), m) for m in OPENCANARY_MODULES if m.enabled_key}
    # Also those the editor doesn't show, such as a fifth TCP banner.
    names = [*services, *(k.removesuffix(".port") for k in config if k.endswith(".port"))]
    for prefix in dict.fromkeys(names):
        if config.get(f"{prefix}.enabled") is not True:
            continue
        name, module = services.get(prefix, (prefix, None))
        port = 445 if prefix == "smb" else config.get(f"{prefix}.port")
        if port is None and module is not None:
            port = next((f.default for f in module.fields if f.key == module.port_key), None)
        if port is None:
            continue
        if not _is_port(port):
            errors.append(f"{name}: the port must be 1 to 65535.")
            continue
        if port == managed_over:
            errors.append(
                f"{name}: port {port} is the one this honeypot is managed over."
                " Choose another port or switch the service off."
            )
        if port in owners:
            errors.append(f"{owners[port]} and {name} both use port {port}.")
        owners.setdefault(port, name)
    for key, accepted in _ACCEPTED.items():
        service, value = key.split(".")[0], config.get(key)
        if config.get(f"{service}.enabled") is not True or value is None:
            continue
        if not accepted.fullmatch(str(value)):
            name = _module_label(service)
            errors.append(f"{name}: OpenCanary does not accept this version text.")
    return errors


def differences(before: dict[str, Any], after: dict[str, Any]) -> list[tuple[str, str, Any, Any]]:
    """What the services of two configurations differ in: (module key,
    label key, before, after). A service switched on or off is one entry
    with True/False, one that is off in both none."""
    found: list[tuple[str, str, Any, Any]] = []
    for module in OPENCANARY_MODULES:
        if module.enabled_key is None:
            continue
        was, now = module_enabled(before, module), module_enabled(after, module)
        if was != now:
            found.append((module.key, "honeypots.config.field.enabled", was, now))
        elif now:
            for field_def in module.fields:
                old, new = field_value(before, field_def), field_value(after, field_def)
                if (old or "") != (new or ""):
                    found.append((module.key, field_def.label_key, old, new))
    return found


def build_read_command() -> str:
    """`sudo -n` first (root-owned, common after `--copyconfig` ran under
    Initialize's own root/sudo script), falling back to a plain read for
    an already-root connection or a world-readable file — same fallback
    shape `app.ssh.readonly`/`app.ssh.power` use for everything else."""
    cmd = f"cat {shlex.quote(OPENCANARY_CONFIG_PATH)}"
    return f"(sudo -n {cmd} 2>/dev/null || {cmd})"


def _skin_lines(config: dict[str, Any]) -> tuple[list[str], list[str]]:
    """The script's lines that put our pages the config uses in place, each
    complete before it replaces an older copy, and those that remove the
    ones no longer used. Readable by everyone: OpenCanary gives up root
    before it reads some of them."""
    used = pages_in_use(config)
    install = []
    if used:
        install = [f"mkdir -p {SKINS_DIR}", f"chmod 0755 {SKINS_DIR}"]
    for skin in used:
        install.append(f"s=$(mktemp -d {SKINS_DIR}/.new.XXXXXXXX)")
        for name, content in page_files(skin).items():
            install.append(f"cat > \"$s/{name}\" <<'HONEYPOTSHELF_SKIN'")
            install.append(content.rstrip("\n"))
            install.append("HONEYPOTSHELF_SKIN")
        install += [
            'chmod 0644 "$s"/*',
            'chmod 0755 "$s"',
            f"rm -rf {SKINS_DIR}/{skin.key}",
            f'mv "$s" {SKINS_DIR}/{skin.key}',
            "s=",
        ]
    unused = " ".join(
        f"{SKINS_DIR}/{skin.key}" for skin in WEB_PAGES if skin.has_files and skin not in used
    )
    return install, [f"rm -rf {unused}"]


_PLAIN_PATH = re.compile(r"/[A-Za-z0-9_./-]+")


def _certificate_lines(config: dict[str, Any]) -> list[str]:
    """A certificate for the HTTPS decoy, for "localhost" like on so many
    devices, never the honeypot's hostname: that one may say what it is.
    OpenCanary makes one for itself when there is none, and it always says
    "Synology Inc. CA", which belongs to its NAS page and gives any other
    away. A certificate somebody put there is left alone; when this fails,
    OpenCanary still makes its own."""
    certificate, key = config.get("https.certificate"), config.get("https.key")
    if (
        config.get("https.enabled") is not True
        or skin_name(config.get("https.skin")) == "nasLogin"
        or not isinstance(certificate, str)
        or not isinstance(key, str)
        # The paths end up in a script root runs: nothing but plain ones, a
        # line break in one could end the here-document around it.
        or not _PLAIN_PATH.fullmatch(certificate)
        or not _PLAIN_PATH.fullmatch(key)
    ):
        return []
    crt, pem = shlex.quote(certificate), shlex.quote(key)
    made_by_opencanary = (
        f"openssl x509 -in {crt} -noout -issuer 2>/dev/null | grep -q 'Synology Inc. CA'"
    )
    return [
        f"if {{ [ ! -e {crt} ] && [ ! -e {pem} ]; }} || {made_by_opencanary}; then",
        f"  mkdir -p {shlex.quote(posixpath.dirname(certificate))}"
        f" {shlex.quote(posixpath.dirname(key))} || true",
        "  (umask 077; openssl req -x509 -newkey rsa:2048 -nodes -days 825"
        f' -subj "/CN=localhost" -keyout {pem}.new -out {crt}.new'
        f" && mv {pem}.new {pem} && mv {crt}.new {crt}) >/dev/null 2>&1 || true",
        "fi",
    ]


def build_write_command(config: dict[str, Any]) -> str:
    """Writes the full config back (pretty-printed, matching `--copyconfig`'s
    own style closely enough to stay diffable by hand), restarts
    `opencanary` so the change takes effect, and enables/disables+starts/
    stops Samba's `smbd`/`nmbd` to match `smb.enabled` — see module
    docstring for why only these two services need explicit handling.

    Same temp-file-then-`sudo`-it shape `app.ssh.initialize.wrap_for_sudo`
    documents in full: a small script (with the config inside it) is
    written to a fresh `mktemp` file in `/tmp` as the unprivileged login
    user, then run once under `sudo -n`, falling back to a plain run for an
    already-root connection — never a heredoc piped straight into `sudo`,
    which would either lose its content (sudo failing before exec'ing the
    reader) or fight a piped password for the same stdin.

    The config itself never sits in `/tmp` under a fixed name another local
    account could pre-create: the script, running as root, writes it to a
    temp file next to the real one and renames it into place (root-owned,
    0644, so the read fallback and `app.ssh.facts` can still read it).

    The skins of ours it uses go along, in place before the config that
    names them (`app.ssh.opencanary_skins`).
    """
    # OpenCanary starts its TCP banner module only with this overall switch
    # on, whatever the numbered banners below it say.
    banners = [
        bool(value)
        for key, value in config.items()
        if key.startswith("tcpbanner_") and key.endswith(".enabled") and key.count(".") == 1
    ]
    if banners:
        config = {**config, "tcpbanner.enabled": any(banners)}
    install_skins, remove_skins = _skin_lines(config)
    payload = json.dumps(config, indent=4)
    config_marker = "HONEYPOTSHELF_OPENCANARY_CONFIG"
    config_dir = shlex.quote(posixpath.dirname(OPENCANARY_CONFIG_PATH))
    target = shlex.quote(OPENCANARY_CONFIG_PATH)
    template = "/tmp/.honeypotshelf-opencanary-XXXXXXXX"  # noqa: S108 - mktemp, removed after

    service_lines = "systemctl enable --now smbd nmbd" if config.get("smb.enabled") else (
        "systemctl disable --now smbd nmbd"
    )
    script = (
        "set -e\n"
        "c= s=\n"
        "trap 'rm -rf \"$c\" \"$s\"' EXIT\n"
        + "".join(f"{line}\n" for line in (*install_skins, *_certificate_lines(config)))
        + f"c=$(mktemp {config_dir}/.opencanary.conf.XXXXXXXX)\n"
        f"cat > \"$c\" <<'{config_marker}'\n{payload}\n{config_marker}\n"
        "chmod 0644 \"$c\"\n"
        f"mv \"$c\" {target}\n"
        "systemctl restart opencanary\n"
        f"{service_lines} || true\n"
        + "".join(f"{line}\n" for line in remove_skins)
    )

    script_marker = "HONEYPOTSHELF_OPENCANARY_APPLY"
    return (
        f"f=$(mktemp {template}) || exit 1; "
        f"cat > \"$f\" <<'{script_marker}'\n{script}{script_marker}\n"
        'sudo -n bash "$f" 2>/dev/null || bash "$f"; status=$?; rm -f "$f"; exit $status'
    )
