"""Events of the honeypots that are not OpenCanary: Cowrie and Dionaea.

Turns one line of their JSON logs into the fields a `HoneypotEvent` has.
Every line is kept, also the technical ones. The line itself stays in
`HoneypotEvent.raw` untouched, so what a page shows of it is worked out
from there (`details`, `credentials`).

**Cowrie** writes one line per step of a session; `eventid` is the event
type as it is (`cowrie.login.failed`), see
https://docs.cowrie.org/en/latest/OUTPUT.html.

**Dionaea** (`log_json`) writes one line per connection when it ends, with
no type of its own. It gets one here: `dionaea.login.<service>` when a name
and password were tried, else `dionaea.connection.<service>`;
`dionaea.outgoing`, `dionaea.listen` and `dionaea.rejected` for the rest.

Everything in a line may come from an attacker: only what fits its column
gets there, and nothing here raises.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.db.models.honeypot import HoneypotMode

COWRIE_TYPES = (
    "cowrie.client.fingerprint",
    "cowrie.client.kex",
    "cowrie.client.kex_unexpected",
    "cowrie.client.malformed_packet",
    "cowrie.client.size",
    "cowrie.client.var",
    "cowrie.client.version",
    "cowrie.command.chpasswd",
    "cowrie.command.failed",
    "cowrie.command.input",
    "cowrie.command.success",
    "cowrie.direct-tcpip.data",
    "cowrie.direct-tcpip.ja4",
    "cowrie.direct-tcpip.ja4h",
    "cowrie.direct-tcpip.redirect",
    "cowrie.direct-tcpip.request",
    "cowrie.direct-tcpip.tunnel",
    "cowrie.greynoise.result",
    "cowrie.log.closed",
    "cowrie.log.open",
    "cowrie.login.failed",
    "cowrie.login.success",
    "cowrie.malwarebazaar.submitted",
    "cowrie.otx.submitted",
    "cowrie.proxy.backend_connect_error",
    "cowrie.proxy.backend_connected",
    "cowrie.proxy.backend_disconnected",
    "cowrie.proxy.client_disconnect",
    "cowrie.proxy.ssh",
    "cowrie.reversedns.connect",
    "cowrie.reversedns.forward",
    "cowrie.session.closed",
    "cowrie.session.connect",
    "cowrie.session.file_download",
    "cowrie.session.file_download.failed",
    "cowrie.session.file_upload",
    "cowrie.session.input",
    "cowrie.session.params",
    "cowrie.telnet.error",
    "cowrie.telnet.exploit_attempt",
    "cowrie.telnet.exploit_success",
    "cowrie.telnet.option",
    "cowrie.tunnelproxy-tcpip.data",
    "cowrie.urlhaus.submitted",
    "cowrie.virustotal.scanfile",
    "cowrie.virustotal.scanurl",
)
# Dionaea's own names of its services, lower case.
_DIONAEA_SERVICES = (
    "blackhole",
    "emulation",
    "epmapper",
    "ftpd",
    "ftpdatalisten",
    "httpd",
    "memcache",
    "mirrord",
    "mongod",
    "mqttd",
    "mssqld",
    "mysqld",
    "pptpd",
    "printerd",
    "remoteshell",
    "rtpudpstream",
    "sipcall",
    "sipsession",
    "smbd",
    "tftpserver",
    "tftpserverhandler",
    "upnpd",
)
DIONAEA_TYPES = (
    *(f"dionaea.login.{service}" for service in ("ftpd", "mssqld", "mysqld")),
    *(f"dionaea.connection.{service}" for service in _DIONAEA_SERVICES),
    "dionaea.listen",
    "dionaea.outgoing",
    "dionaea.rejected",
)
# Every type with a label of its own (`event_label.<type>` in the locales).
EVENT_TYPES = COWRIE_TYPES + DIONAEA_TYPES

# For `app.services.event_severity`. What Cowrie reports twice (a command
# also as `command.failed`, a key also as `login.failed`) counts once.
LOGIN_TYPES = frozenset(
    {
        "cowrie.command.input",
        "cowrie.direct-tcpip.request",
        "cowrie.login.failed",
        "cowrie.login.success",
        "cowrie.session.file_download",
        "cowrie.session.file_download.failed",
        "cowrie.session.file_upload",
        "cowrie.session.input",
        "cowrie.telnet.exploit_attempt",
        "cowrie.telnet.exploit_success",
        "dionaea.connection.emulation",
        "dionaea.connection.remoteshell",
        "dionaea.login.ftpd",
        "dionaea.login.mssqld",
        "dionaea.login.mysqld",
    }
)
# UDP, or a packet that never became a connection.
SPOOFABLE_TYPES = frozenset(
    {
        "dionaea.connection.rtpudpstream",
        "dionaea.connection.sipcall",
        "dionaea.connection.sipsession",
        "dionaea.connection.tftpserver",
        "dionaea.connection.tftpserverhandler",
        "dionaea.connection.upnpd",
        "dionaea.rejected",
    }
)

_COWRIE_TYPE_RE = re.compile(r"cowrie\.[A-Za-z0-9_.-]{1,80}")
_NOT_SERVICE_RE = re.compile(r"[^a-z0-9_]")
_MAX_ADDRESS_LENGTH = 64

# In these `dst_port` is where the attacker wanted to be forwarded to, not
# the port of the honeypot.
_COWRIE_FORWARDING = ("cowrie.direct-tcpip.", "cowrie.reversedns.forward")


@dataclass(frozen=True)
class ForeignEvent:
    event_type: str
    occurred_at: datetime
    src_ip: str | None
    src_port: object
    dst_port: object


def is_foreign(event_type: object) -> bool:
    return isinstance(event_type, str) and event_type.startswith(("cowrie.", "dionaea."))


def _address(value: object) -> str | None:
    """An IP address as this app stores it: `::ffff:192.0.2.1`, what a
    dual-stack listener reports, is the IPv4 address."""
    if not isinstance(value, str) or len(value) > _MAX_ADDRESS_LENGTH:
        return None
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return None
    mapped = address.ipv4_mapped if isinstance(address, ipaddress.IPv6Address) else None
    return str(mapped or address)


def _time(value: object) -> datetime:
    """ISO 8601, UTC when it names no zone (Dionaea); now when unreadable."""
    if isinstance(value, str):
        try:
            parsed = datetime.fromisoformat(value)
            return (parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)).astimezone(UTC)
        except (ValueError, OverflowError):
            pass  # as unreadable as no time at all
    return datetime.now(UTC)


def _cowrie(line: dict[str, Any]) -> ForeignEvent:
    event_id = line.get("eventid")
    known = isinstance(event_id, str) and _COWRIE_TYPE_RE.fullmatch(event_id)
    event_type = str(event_id) if known else "cowrie.unknown"
    return ForeignEvent(
        event_type=event_type,
        occurred_at=_time(line.get("timestamp")),
        src_ip=_address(line.get("src_ip")),
        src_port=line.get("src_port"),
        dst_port=None if event_type.startswith(_COWRIE_FORWARDING) else line.get("dst_port"),
    )


def _dionaea(line: dict[str, Any]) -> ForeignEvent:
    connection = line.get("connection")
    if not isinstance(connection, dict):
        connection = {}
    service = _NOT_SERVICE_RE.sub("", str(connection.get("protocol") or "").lower())[:40]
    kind = connection.get("type")
    src_ip = _address(line.get("src_ip"))
    src_port, dst_port = line.get("src_port"), line.get("dst_port")
    # The first two are Dionaea itself: opening a port, or fetching what an
    # exploit asked for. The other end is no attacker and must not get blocked.
    if kind == "listen":
        event_type = "dionaea.listen"
        src_ip = src_port = None
    elif kind == "connect" and connection.get("transport") != "udp":
        event_type = "dionaea.outgoing"
        src_ip = src_port = dst_port = None
    elif kind == "reject":
        event_type = "dionaea.rejected"
    else:
        what = "login" if _dionaea_credentials(line) else "connection"
        event_type = f"dionaea.{what}.{service or 'unknown'}"
    return ForeignEvent(event_type, _time(line.get("timestamp")), src_ip, src_port, dst_port)


def parse(mode: str, line: dict[str, Any]) -> ForeignEvent:
    """One line of the log of a `mode` honeypot (not OpenCanary)."""
    return _cowrie(line) if mode == HoneypotMode.COWRIE else _dionaea(line)


# Shown on an event's page already, or about the sensor and not the visitor.
_PROMOTED = {"timestamp", "src_ip", "src_port", "eventid", "sensor", "uuid"}


def details(event_type: str, line: dict[str, Any]) -> dict[str, Any]:
    """What the log says beyond the columns, for the event's page."""
    left_out = _PROMOTED if event_type.startswith(_COWRIE_FORWARDING) else {*_PROMOTED, "dst_port"}
    return {key: value for key, value in line.items() if key not in left_out}


def _dionaea_credentials(line: dict[str, Any]) -> list[tuple[Any, Any]]:
    """A list of pairs, or with `flat_data` on, two lists."""
    given = line.get("credentials")
    if isinstance(given, dict):
        names, passwords = given.get("username"), given.get("password")
        if isinstance(names, list) and isinstance(passwords, list):
            return list(zip(names, passwords, strict=False))
        return []
    if isinstance(given, list):
        return [
            (pair.get("username"), pair.get("password")) for pair in given if isinstance(pair, dict)
        ]
    return []


def credentials(event_type: str, line: dict[str, Any]) -> list[tuple[Any, Any]]:
    """The (user name, password) pairs tried in this event."""
    if event_type.startswith("dionaea."):
        return _dionaea_credentials(line)
    if event_type.startswith("cowrie.login.") and "password" in line:
        return [(line.get("username"), line["password"])]
    return []
